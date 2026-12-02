//! The one place in `palisade-proto` that calls a cryptography library.
//!
//! ADR 0008 picks `ring` and requires call sites to go through a thin
//! `crypto` module, so a later provider swap (for example a FIPS-validated
//! one) is a one-module change. Nothing else in the crate names `ring`.
//!
//! Algorithms, and nothing else:
//!
//! | [`SignatureAlgorithm`] | Signing and verification | Signature bytes |
//! |---|---|---|
//! | `EcdsaP384Sha384` | ECDSA over P-384, SHA-384 of the message | 96: `r ‖ s`, each 48 bytes big-endian |
//! | `Ed25519` | Pure Ed25519 (RFC 8032) | 64 |
//!
//! ECDSA signatures use the fixed-length `r ‖ s` form, not DER, so every
//! signature has exactly one length and the envelope can check it before
//! verification. `ring` generates ECDSA nonces internally and hedges them
//! with the message digest.
//!
//! MACs are HMAC-SHA-256 (ADR 0008), used for the policy anti-rollback
//! record (`policy_bundle::record`). Tags are checked in constant time.
//!
//! Data at rest is sealed with AES-256-GCM ([`AeadKey`], ADR 0017). The
//! seal call takes no nonce: each one is drawn here from the OS secure
//! random source, so no caller can choose or reuse one.

#![forbid(unsafe_code)]

use std::fmt;

use ring::rand::SystemRandom;
use ring::signature::{
    self as ring_sig, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
    VerificationAlgorithm,
};

use super::key::SignatureAlgorithm;

/// SHA-256 of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(digest.as_ref()) {
        *o = *b;
    }
    out
}

/// SHA-384 for tokens exposing only the raw CKM_ECDSA mechanism.
#[cfg(feature = "pkcs11")]
pub(crate) fn sha384(data: &[u8]) -> [u8; 48] {
    let mut out = [0; 48];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA384, data).as_ref());
    out
}

/// SHA-512 of `data`.
pub(crate) fn sha512(data: &[u8]) -> [u8; 64] {
    let digest = ring::digest::digest(&ring::digest::SHA512, data);
    let mut out = [0u8; 64];
    for (o, b) in out.iter_mut().zip(digest.as_ref()) {
        *o = *b;
    }
    out
}

/// An HMAC-SHA-256 key. `Debug` never prints it.
pub(crate) struct MacKey(ring::hmac::Key);

impl MacKey {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key))
    }

    /// The 32-byte tag over `message`.
    pub(crate) fn tag(&self, message: &[u8]) -> [u8; 32] {
        let tag = ring::hmac::sign(&self.0, message);
        let mut out = [0u8; 32];
        for (o, b) in out.iter_mut().zip(tag.as_ref()) {
            *o = *b;
        }
        out
    }

    /// Whether `tag` is the tag over `message`, compared in constant time.
    pub(crate) fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        ring::hmac::verify(&self.0, message, tag).is_ok()
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(..)")
    }
}

/// Verifies `signature` over `message` with a raw public key (the uncompressed
/// P-384 point, or the 32-byte Ed25519 key). Any failure, including a
/// malformed key, is `false`.
pub(crate) fn verify(
    alg: SignatureAlgorithm,
    raw_public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let ring_alg: &'static dyn VerificationAlgorithm = match alg {
        SignatureAlgorithm::EcdsaP384Sha384 => &ring_sig::ECDSA_P384_SHA384_FIXED,
        SignatureAlgorithm::Ed25519 => &ring_sig::ED25519,
    };
    UnparsedPublicKey::new(ring_alg, raw_public_key)
        .verify(message, signature)
        .is_ok()
}

/// Fills `out` from the operating system's secure random source.
pub(crate) fn random(out: &mut [u8]) -> Result<(), CryptoError> {
    use ring::rand::SecureRandom as _;
    SystemRandom::new()
        .fill(out)
        .map_err(|_| CryptoError("the secure random source failed"))
}

/// Derives a 32-byte key from `passphrase` and `salt` using
/// PBKDF2-HMAC-SHA256 with `iterations` rounds.
pub(crate) fn pbkdf2_hmac_sha256(
    passphrase: &[u8],
    salt: &[u8],
    iterations: std::num::NonZeroU32,
    out: &mut [u8; 32],
) {
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        passphrase,
        out,
    );
}

/// Derives a 32-byte digest from `passphrase` and `salt` using Argon2id v19
/// (RFC 9106) with the given memory cost in KiB, time cost (iterations), and
/// parallelism (lanes).
pub(crate) fn argon2id_derive(
    passphrase: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    out: &mut [u8; 32],
) -> Result<(), CryptoError> {
    let params = argon2::Params::new(memory_kib, iterations, parallelism, Some(out.len()))
        .map_err(|_| CryptoError("invalid argon2id parameters"))?;
    let hasher = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    hasher
        .hash_password_into(passphrase, salt, out)
        .map_err(|_| CryptoError("argon2id derivation failed"))
}
/// Derives a 32-byte key via HKDF-SHA256 (RFC 5869).
pub(crate) fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    struct Len32;
    impl ring::hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt).extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Len32)
        .map_err(|_| CryptoError("HKDF expand failed"))?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out)
        .map_err(|_| CryptoError("HKDF fill failed"))?;
    Ok(out)
}

/// Performs ephemeral-static X25519 key agreement using `ring::agreement::X25519`.
/// Returns `(ephemeral_public_key, shared_secret)`.
pub(crate) fn x25519_ephemeral_agree(
    peer_public: &[u8; 32],
) -> Result<([u8; 32], zeroize::Zeroizing<[u8; 32]>), CryptoError> {
    let rng = SystemRandom::new();
    let eph = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng)
        .map_err(|_| CryptoError("X25519 ephemeral key generation failed"))?;
    let pub_bytes = eph
        .compute_public_key()
        .map_err(|_| CryptoError("X25519 public key computation failed"))?;
    let mut eph_pub = [0u8; 32];
    if pub_bytes.as_ref().len() != 32 {
        return Err(CryptoError("unexpected X25519 public key length"));
    }
    eph_pub.copy_from_slice(pub_bytes.as_ref());
    let peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::X25519, peer_public);
    let mut shared = zeroize::Zeroizing::new([0u8; 32]);
    ring::agreement::agree_ephemeral(eph, &peer, |material| {
        if material.len() == 32 {
            shared.copy_from_slice(material);
            Ok(())
        } else {
            Err(())
        }
    })
    .map_err(|_| CryptoError("X25519 key agreement failed"))?
    .map_err(|()| CryptoError("X25519 key agreement returned invalid length"))?;
    if constant_time_eq(&*shared, &[0u8; 32]) {
        return Err(CryptoError("X25519 low-order point rejected"));
    }
    Ok((eph_pub, shared))
}

/// Computes the X25519 public key for a 32-byte static secret key (RFC 7748).
pub(crate) fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_raw(secret, &base)
}

/// Performs constant-time RFC 7748 X25519 scalar multiplication on a static
/// 32-byte secret key and peer public key, rejecting all-zero low-order points.
pub(crate) fn x25519_static_agree(
    secret: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let shared = zeroize::Zeroizing::new(x25519_raw(secret, peer_public));
    if constant_time_eq(&*shared, &[0u8; 32]) {
        return Err(CryptoError("X25519 low-order point rejected"));
    }
    Ok(shared)
}

/// Constant-time RFC 7748 X25519 Montgomery ladder in 16-limb radix-2^16
/// arithmetic over GF(2^255 - 19), using no secret-dependent branches or indexing.
fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    type Fe = [i64; 16];

    fn fe_zero() -> Fe {
        [0; 16]
    }

    fn fe_one() -> Fe {
        let mut out = [0; 16];
        out[0] = 1;
        out
    }

    fn fe_unpack(bytes: &[u8; 32]) -> Fe {
        let mut out = [0i64; 16];
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, &[lo, hi]) in out.iter_mut().zip(pairs) {
            *slot = i64::from(lo) + (i64::from(hi) << 8);
        }
        out[15] &= 0x7fff;
        out
    }

    fn fe_carry(o: &mut Fe) {
        for i in 0..16 {
            let Some(val) = o.get(i).copied() else {
                continue;
            };
            let carry = val >> 16;
            if let Some(cur) = o.get_mut(i) {
                *cur -= carry << 16;
            }
            if i < 15 {
                if let Some(next) = o.get_mut(i + 1) {
                    *next += carry;
                }
            } else if let Some(first) = o.get_mut(0) {
                *first += carry * 38;
            }
        }
    }

    fn fe_add(a: &Fe, b: &Fe) -> Fe {
        let mut out = [0i64; 16];
        for ((o, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
            *o = x + y;
        }
        out
    }

    fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let mut out = [0i64; 16];
        for ((o, &x), &y) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
            *o = x - y;
        }
        out
    }

    fn fe_mul(a: &Fe, b: &Fe) -> Fe {
        let mut t = [0i64; 31];
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                if let Some(slot) = t.get_mut(i + j) {
                    *slot += ai * bj;
                }
            }
        }
        let mut out = [0i64; 16];
        for (i, slot) in out.iter_mut().enumerate() {
            let low = t.get(i).copied().unwrap_or(0);
            let high = if i < 15 {
                t.get(i + 16).copied().unwrap_or(0)
            } else {
                0
            };
            *slot = low + 38 * high;
        }
        fe_carry(&mut out);
        fe_carry(&mut out);
        out
    }

    fn fe_sq(a: &Fe) -> Fe {
        fe_mul(a, a)
    }

    fn fe_cswap(p: &mut Fe, q: &mut Fe, bit: i64) {
        let mask = 0i64.wrapping_sub(bit & 1);
        for (x, y) in p.iter_mut().zip(q.iter_mut()) {
            let t = mask & (*x ^ *y);
            *x ^= t;
            *y ^= t;
        }
    }

    fn fe_inv(z: &Fe) -> Fe {
        let mut c = *z;
        for a in (0..=253).rev() {
            c = fe_sq(&c);
            if a != 2 && a != 4 {
                c = fe_mul(&c, z);
            }
        }
        c
    }

    fn fe_pack(n: &Fe) -> [u8; 32] {
        let mut t = *n;
        fe_carry(&mut t);
        fe_carry(&mut t);
        fe_carry(&mut t);
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                let prev = m.get(i - 1).copied().unwrap_or(0);
                let ti = t.get(i).copied().unwrap_or(0);
                if let Some(mi) = m.get_mut(i) {
                    *mi = ti - 0xffff - ((prev >> 16) & 1);
                }
                if let Some(prev_mut) = m.get_mut(i - 1) {
                    *prev_mut &= 0xffff;
                }
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            fe_cswap(&mut t, &mut m, 1 - b);
        }
        let mut out = [0u8; 32];
        let (chunks, _) = out.as_chunks_mut::<2>();
        for (&limb, chunk) in t.iter().zip(chunks) {
            let v = u16::try_from(limb & 0xffff).unwrap_or(0);
            *chunk = v.to_le_bytes();
        }
        out
    }

    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    let x_1 = fe_unpack(u_bytes);
    let mut x_2 = fe_one();
    let mut z_2 = fe_zero();
    let mut x_3 = x_1;
    let mut z_3 = fe_one();
    let mut a24 = fe_zero();
    a24[0] = 0xdb41;
    a24[1] = 1;

    let mut swap = 0i64;
    for t in (0..255).rev() {
        let byte = k.get(t >> 3).copied().unwrap_or(0);
        let bit = i64::from((byte >> (t & 7)) & 1);
        swap ^= bit;
        fe_cswap(&mut x_2, &mut x_3, swap);
        fe_cswap(&mut z_2, &mut z_3, swap);
        swap = bit;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_sq(&a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x_3, &z_3);
        let d = fe_sub(&x_3, &z_3);
        let da = fe_mul(&d, &a);
        let cb = fe_mul(&c, &b);
        x_3 = fe_sq(&fe_add(&da, &cb));
        z_3 = fe_mul(&x_1, &fe_sq(&fe_sub(&da, &cb)));
        x_2 = fe_mul(&aa, &bb);
        z_2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(&mut x_2, &mut x_3, swap);
    fe_cswap(&mut z_2, &mut z_3, swap);

    let res = fe_mul(&x_2, &fe_inv(&z_2));
    fe_pack(&res)
}

/// Compares two byte slices in constant time via HMAC-SHA-256 under a
/// per-process random key (`ring::hmac::verify`).
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    static KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &SystemRandom::new())
            .unwrap_or_else(|_| ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"palisade-ct-eq"))
    });
    let tag = ring::hmac::sign(key, b);
    let mac_eq = ring::hmac::verify(key, a, tag.as_ref()).is_ok();
    mac_eq && a.len() == b.len()
}

/// The AES-GCM nonce length.
pub(crate) const NONCE_LEN: usize = ring::aead::NONCE_LEN;
/// The AES-GCM tag length.
pub(crate) const TAG_LEN: usize = 16;

/// An AES-256-GCM key. `Debug` never prints it.
pub(crate) struct AeadKey(ring::aead::LessSafeKey);

impl AeadKey {
    pub(crate) fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
            .map(|k| Self(ring::aead::LessSafeKey::new(k)))
            .map_err(|_| CryptoError("not an AES-256 key"))
    }

    /// Seals `plaintext` with a fresh random nonce, authenticating `aad`
    /// too. Returns `nonce ‖ ciphertext ‖ tag`.
    pub(crate) fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        random(&mut nonce)?;
        let mut out = Vec::with_capacity(
            NONCE_LEN
                .saturating_add(plaintext.len())
                .saturating_add(TAG_LEN),
        );
        out.extend_from_slice(&nonce);
        let mut body = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(aad),
                &mut body,
            )
            .map_err(|_| CryptoError("sealing failed"))?;
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Opens `nonce ‖ ciphertext ‖ tag`. `None` unless the tag verifies
    /// over the ciphertext and `aad`.
    pub(crate) fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, body) = sealed.split_at_checked(NONCE_LEN)?;
        if body.len() < TAG_LEN {
            return None;
        }
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut body = body.to_vec();
        let len = self
            .0
            .open_in_place(nonce, ring::aead::Aad::from(aad), &mut body)
            .ok()?
            .len();
        body.truncate(len);
        Some(body)
    }

    /// Seals with a nonce the caller gives. Only for the known-answer test.
    #[cfg(test)]
    pub(crate) fn seal_with_nonce(
        &self,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut body = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(aad),
                &mut body,
            )
            .unwrap();
        body
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AeadKey(..)")
    }
}

/// The secure random source, shared by key generation and ECDSA signing.
pub(crate) struct Rng(SystemRandom);

impl Rng {
    pub(crate) fn new() -> Self {
        Self(SystemRandom::new())
    }
}

impl Rng {
    /// Fills `out` from the operating system's secure random source.
    #[cfg(feature = "issuance")]
    pub(crate) fn fill(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        use ring::rand::SecureRandom as _;
        self.0
            .fill(out)
            .map_err(|_| CryptoError("the secure random source failed"))
    }
}

impl fmt::Debug for Rng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rng")
    }
}

/// A key generation, import or signing operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CryptoError(pub(crate) &'static str);

/// Uncompressed SEC1 P-384 public point length (`0x04 || x:48 || y:48`).
pub(crate) const P384_POINT_LEN: usize = 97;

/// Ephemeral P-384 ECDH keypair for one-shot device-secret escrow (#222, #223).
pub(crate) struct EcdhP384Ephemeral {
    private: ring::agreement::EphemeralPrivateKey,
    public: [u8; P384_POINT_LEN],
}

impl fmt::Debug for EcdhP384Ephemeral {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EcdhP384Ephemeral(..)")
    }
}

impl EcdhP384Ephemeral {
    /// Generates a fresh ephemeral P-384 keypair.
    pub(crate) fn generate() -> Result<Self, CryptoError> {
        let rng = SystemRandom::new();
        let private =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng)
                .map_err(|_| CryptoError("ECDH P-384 key generation failed"))?;
        let pub_bytes = private
            .compute_public_key()
            .map_err(|_| CryptoError("ECDH P-384 public key computation failed"))?;
        let public: [u8; P384_POINT_LEN] = pub_bytes
            .as_ref()
            .try_into()
            .map_err(|_| CryptoError("unexpected P-384 public point length"))?;
        Ok(Self { private, public })
    }

    /// Uncompressed P-384 public point (`0x04 || x || y`).
    pub(crate) const fn public_point(&self) -> &[u8; P384_POINT_LEN] {
        &self.public
    }

    /// Performs ECDH P-384 with `peer_public` and derives a 32-byte AES-256
    /// key via HKDF-SHA384 with `salt` and `info`.
    pub(crate) fn agree_and_derive_aes256(
        self,
        peer_public: &[u8],
        salt: &[u8],
        info: &[&[u8]],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
        if peer_public.len() != P384_POINT_LEN || peer_public.first() != Some(&0x04) {
            return Err(CryptoError("invalid P-384 peer public point"));
        }
        let peer =
            ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P384, peer_public);
        ring::agreement::agree_ephemeral(self.private, &peer, |shared| {
            hkdf_sha384_32(salt, shared, info)
        })
        .map_err(|_| CryptoError("ECDH P-384 agreement failed"))?
    }
}

/// Marker length for HKDF output expansion into a 32-byte AES-256 key.
struct Aes256KeyLen;

impl ring::hkdf::KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_sha384_32(
    salt: &[u8],
    ikm: &[u8],
    info: &[&[u8]],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let salt = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA384, salt);
    let prk = salt.extract(ikm);
    let okm = prk
        .expand(info, Aes256KeyLen)
        .map_err(|_| CryptoError("HKDF-SHA384 expand failed"))?;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *key)
        .map_err(|_| CryptoError("HKDF-SHA384 fill failed"))?;
    Ok(key)
}

/// A private signing key held in process memory.
pub(crate) enum PrivateKey {
    EcdsaP384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl fmt::Debug for PrivateKey {
    // Never prints key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// Generates a new private key and returns its unencrypted PKCS#8 document,
/// for a key whose owner stores it (the device key, #223). The caller wipes
/// it.
pub(crate) fn generate_pkcs8(alg: SignatureAlgorithm, rng: &Rng) -> Result<Vec<u8>, CryptoError> {
    const ERR: CryptoError = CryptoError("key generation failed");
    let doc = match alg {
        SignatureAlgorithm::EcdsaP384Sha384 => {
            EcdsaKeyPair::generate_pkcs8(&ring_sig::ECDSA_P384_SHA384_FIXED_SIGNING, &rng.0)
        }
        SignatureAlgorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng.0),
    }
    .map_err(|_| ERR)?;
    Ok(doc.as_ref().to_vec())
}

impl PrivateKey {
    /// Generates a new private key. The key never leaves process memory: the
    /// PKCS#8 document `ring` produces is parsed straight back and dropped.
    pub(crate) fn generate(alg: SignatureAlgorithm, rng: &Rng) -> Result<Self, CryptoError> {
        const ERR: CryptoError = CryptoError("key generation failed");
        match alg {
            SignatureAlgorithm::EcdsaP384Sha384 => {
                let doc = EcdsaKeyPair::generate_pkcs8(
                    &ring_sig::ECDSA_P384_SHA384_FIXED_SIGNING,
                    &rng.0,
                )
                .map_err(|_| ERR)?;
                Self::from_pkcs8(alg, doc.as_ref(), rng).map_err(|_| ERR)
            }
            SignatureAlgorithm::Ed25519 => {
                let doc = Ed25519KeyPair::generate_pkcs8(&rng.0).map_err(|_| ERR)?;
                Self::from_pkcs8(alg, doc.as_ref(), rng).map_err(|_| ERR)
            }
        }
    }

    /// Reads an unencrypted PKCS#8 private key of the given algorithm.
    ///
    /// ECDSA keys must carry their public key (PKCS#8 v1 `ECPrivateKey` with
    /// the optional public key), which is checked against the private key.
    /// Ed25519 keys may be PKCS#8 v1 or v2; a v2 public key is checked.
    pub(crate) fn from_pkcs8(
        alg: SignatureAlgorithm,
        der: &[u8],
        rng: &Rng,
    ) -> Result<Self, CryptoError> {
        const ERR: CryptoError =
            CryptoError("not an unencrypted PKCS#8 key of the stated algorithm");
        match alg {
            SignatureAlgorithm::EcdsaP384Sha384 => {
                EcdsaKeyPair::from_pkcs8(&ring_sig::ECDSA_P384_SHA384_FIXED_SIGNING, der, &rng.0)
                    .map(Self::EcdsaP384)
                    .map_err(|_| ERR)
            }
            SignatureAlgorithm::Ed25519 => Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
                .map(Self::Ed25519)
                .map_err(|_| ERR),
        }
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::EcdsaP384(_) => SignatureAlgorithm::EcdsaP384Sha384,
            Self::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The raw public key, in the form [`verify`] takes.
    pub(crate) fn raw_public_key(&self) -> &[u8] {
        match self {
            Self::EcdsaP384(k) => k.public_key().as_ref(),
            Self::Ed25519(k) => k.public_key().as_ref(),
        }
    }

    /// Signs `message` (which the algorithm hashes itself).
    pub(crate) fn sign(&self, rng: &Rng, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::EcdsaP384(k) => k
                .sign(&rng.0, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| CryptoError("signing failed")),
            Self::Ed25519(k) => Ok(k.sign(message).as_ref().to_vec()),
        }
    }

    /// Signs `message` for an X.509 structure: an ECDSA P-384 signature
    /// over the SHA-384 of `message`, DER-encoded as `ECDSA-Sig-Value`
    /// (RFC 5480), the form certificates and revocation lists carry.
    /// Ed25519 keys are refused: no key purpose that issues certificates
    /// allows them.
    pub(crate) fn sign_x509(&self, rng: &Rng, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::EcdsaP384(k) => {
                let fixed = k
                    .sign(&rng.0, message)
                    .map_err(|_| CryptoError("signing failed"))?;
                Ok(ecdsa_fixed_to_der(fixed.as_ref()))
            }
            Self::Ed25519(_) => Err(CryptoError("Ed25519 keys do not sign certificates")),
        }
    }
}

/// Converts a fixed-length ECDSA signature (`r ‖ s`, each half the length)
/// to DER `SEQUENCE { INTEGER r, INTEGER s }`. Each integer is minimal:
/// leading zero bytes are dropped and one is added back when the high bit
/// is set, so the value stays positive. For P-384 the whole encoding is at
/// most 104 bytes, so every length fits the short form.
pub(crate) fn ecdsa_fixed_to_der(fixed: &[u8]) -> Vec<u8> {
    let (r, s) = fixed.split_at(fixed.len() / 2);
    let mut body = Vec::with_capacity(fixed.len().saturating_add(6));
    for half in [r, s] {
        let start = half.iter().position(|&b| b != 0).unwrap_or(half.len());
        let digits = half.get(start..).unwrap_or_default();
        let pad = digits.first().is_none_or(|&b| b & 0x80 != 0);
        body.push(0x02);
        body.push(short_len(digits.len().saturating_add(usize::from(pad))));
        if pad {
            body.push(0x00);
        }
        body.extend_from_slice(digits);
    }
    let mut der = Vec::with_capacity(body.len().saturating_add(2));
    der.push(0x30);
    der.push(short_len(body.len()));
    der.extend_from_slice(&body);
    der
}

/// A DER short-form length. Callers only pass lengths below 128.
fn short_len(len: usize) -> u8 {
    u8::try_from(len).unwrap_or(u8::MAX) & 0x7f
}

/// Converts a canonical DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`)
/// into fixed-length `r ‖ s` where each coordinate is `half_len` bytes
/// big-endian. Returns `None` for non-canonical, negative, oversized or
/// trailing-byte inputs.
#[cfg(feature = "kms")]
pub(crate) fn ecdsa_der_to_fixed(der: &[u8], half_len: usize) -> Option<Vec<u8>> {
    let (&tag, rest) = der.split_first()?;
    if tag != 0x30 {
        return None;
    }
    let (&seq_len_byte, body) = rest.split_first()?;
    if seq_len_byte & 0x80 != 0 || usize::from(seq_len_byte) != body.len() {
        return None;
    }
    let (r, rest) = parse_der_uint(body, half_len)?;
    let (s, tail) = parse_der_uint(rest, half_len)?;
    if !tail.is_empty() {
        return None;
    }
    let mut fixed = Vec::with_capacity(half_len.saturating_mul(2));
    fixed.extend_from_slice(&r);
    fixed.extend_from_slice(&s);
    Some(fixed)
}

#[cfg(feature = "kms")]
fn parse_der_uint(input: &[u8], width: usize) -> Option<(Vec<u8>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag != 0x02 {
        return None;
    }
    let (&len_byte, rest) = rest.split_first()?;
    if len_byte == 0 || len_byte & 0x80 != 0 {
        return None;
    }
    let len = usize::from(len_byte);
    let (raw, tail) = rest.split_at_checked(len)?;
    let first = *raw.first()?;
    // Negative INTEGER (sign bit set without leading 0x00) is invalid.
    if first & 0x80 != 0 {
        return None;
    }
    let digits = if first == 0x00 {
        let after = raw.get(1..)?;
        if after.is_empty() {
            // Canonical encoding of zero is a single 0x00 byte.
            raw
        } else if after.first().is_none_or(|&b| b & 0x80 == 0) {
            // Non-minimal leading zero.
            return None;
        } else {
            after
        }
    } else {
        raw
    };
    if digits.len() > width {
        return None;
    }
    let mut padded = vec![0u8; width];
    let offset = width.saturating_sub(digits.len());
    padded.get_mut(offset..)?.copy_from_slice(digits);
    Some((padded, tail))
}

/// Verifies a DER `ECDSA-Sig-Value` P-384 SHA-384 signature over `message`
/// with a raw (uncompressed) P-384 public key. For tests of the X.509 path.
#[cfg(test)]
pub(crate) fn verify_p384_der(raw_public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ring_sig::ECDSA_P384_SHA384_ASN1, raw_public_key)
        .verify(message, signature)
        .is_ok()
}

/// A fresh unencrypted PKCS#8 key, for import tests. Test keys are made at
/// run time so no private key is ever committed.
#[cfg(test)]
pub(crate) fn test_pkcs8(alg: SignatureAlgorithm) -> Vec<u8> {
    let rng = SystemRandom::new();
    let doc = match alg {
        SignatureAlgorithm::EcdsaP384Sha384 => {
            EcdsaKeyPair::generate_pkcs8(&ring_sig::ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        }
        SignatureAlgorithm::Ed25519 => Ed25519KeyPair::generate_pkcs8(&rng),
    };
    doc.unwrap().as_ref().to_vec()
}
