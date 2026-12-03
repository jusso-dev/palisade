//! The one place in `palisade-proto` that calls a cryptography library.

#![forbid(unsafe_code)]

use std::fmt;

use ring::rand::SystemRandom;
use ring::signature::{
    self as ring_sig, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
    VerificationAlgorithm,
};

use super::key::SignatureAlgorithm;

fn digest<const N: usize>(alg: &'static ring::digest::Algorithm, data: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(ring::digest::digest(alg, data).as_ref());
    out
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    digest(&ring::digest::SHA256, data)
}

#[cfg(feature = "pkcs11")]
pub(crate) fn sha384(data: &[u8]) -> [u8; 48] {
    digest(&ring::digest::SHA384, data)
}

pub(crate) fn sha512(data: &[u8]) -> [u8; 64] {
    digest(&ring::digest::SHA512, data)
}

pub(crate) struct MacKey(ring::hmac::Key);

impl MacKey {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key))
    }

    pub(crate) fn tag(&self, message: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(ring::hmac::sign(&self.0, message).as_ref());
        out
    }

    pub(crate) fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        ring::hmac::verify(&self.0, message, tag).is_ok()
    }
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MacKey(..)")
    }
}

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

pub(crate) fn random(out: &mut [u8]) -> Result<(), CryptoError> {
    use ring::rand::SecureRandom as _;
    SystemRandom::new()
        .fill(out)
        .map_err(|_| CryptoError("the secure random source failed"))
}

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
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase, salt, out)
        .map_err(|_| CryptoError("argon2id derivation failed"))
}

struct Len32;
impl ring::hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

fn hkdf_32(
    alg: ring::hkdf::Algorithm,
    salt: &[u8],
    ikm: &[u8],
    info: &[&[u8]],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let prk = ring::hkdf::Salt::new(alg, salt).extract(ikm);
    let okm = prk
        .expand(info, Len32)
        .map_err(|_| CryptoError("HKDF expand failed"))?;
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out)
        .map_err(|_| CryptoError("HKDF fill failed"))?;
    Ok(out)
}

pub(crate) fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    hkdf_32(ring::hkdf::HKDF_SHA256, salt, ikm, &[info])
}

pub(crate) fn x25519_ephemeral_agree(
    peer_public: &[u8; 32],
) -> Result<([u8; 32], zeroize::Zeroizing<[u8; 32]>), CryptoError> {
    let eph = ring::agreement::EphemeralPrivateKey::generate(
        &ring::agreement::X25519,
        &SystemRandom::new(),
    )
    .map_err(|_| CryptoError("X25519 ephemeral key generation failed"))?;
    let pub_bytes = eph
        .compute_public_key()
        .map_err(|_| CryptoError("X25519 public key computation failed"))?;
    let eph_pub: [u8; 32] = pub_bytes
        .as_ref()
        .try_into()
        .map_err(|_| CryptoError("unexpected X25519 public key length"))?;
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

pub(crate) fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    let mut base = [0u8; 32];
    base[0] = 9;
    x25519_raw(secret, &base)
}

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

/// Constant-time RFC 7748 X25519 Montgomery ladder in 16-limb radix-2^16 arithmetic over GF(2^255 - 19).
fn x25519_raw(scalar: &[u8; 32], u_bytes: &[u8; 32]) -> [u8; 32] {
    type Fe = [i64; 16];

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
        let mut o = [0i64; 16];
        for ((x, y), z) in o.iter_mut().zip(a).zip(b) {
            *x = y + z;
        }
        o
    }
    fn fe_sub(a: &Fe, b: &Fe) -> Fe {
        let mut o = [0i64; 16];
        for ((x, y), z) in o.iter_mut().zip(a).zip(b) {
            *x = y - z;
        }
        o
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
        let mut out = std::array::from_fn(|i| {
            t.get(i).copied().unwrap_or(0)
                + 38 * if i < 15 {
                    t.get(i + 16).copied().unwrap_or(0)
                } else {
                    0
                }
        });
        fe_carry(&mut out);
        fe_carry(&mut out);
        out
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
            c = fe_mul(&c, &c);
            if a != 2 && a != 4 {
                c = fe_mul(&c, z);
            }
        }
        c
    }

    fn fe_pack(n: &Fe) -> [u8; 32] {
        let mut t = *n;
        for _ in 0..3 {
            fe_carry(&mut t);
        }
        let mut m = [0i64; 16];
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                let (prev, ti) = (
                    m.get(i - 1).copied().unwrap_or(0),
                    t.get(i).copied().unwrap_or(0),
                );
                if let Some(mi) = m.get_mut(i) {
                    *mi = ti - 0xffff - ((prev >> 16) & 1);
                }
                if let Some(pm) = m.get_mut(i - 1) {
                    *pm &= 0xffff;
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
            *chunk = u16::try_from(limb & 0xffff).unwrap_or(0).to_le_bytes();
        }
        out
    }

    let mut k = *scalar;
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;

    let x_1 = fe_unpack(u_bytes);
    let (mut x_2, mut z_2, mut x_3, mut z_3) = (fe_one(), [0; 16], x_1, fe_one());
    let mut a24 = [0; 16];
    a24[0] = 0xdb41;
    a24[1] = 1;

    let mut swap = 0i64;
    for t in (0..255).rev() {
        let bit = i64::from((k.get(t >> 3).copied().unwrap_or(0) >> (t & 7)) & 1);
        swap ^= bit;
        fe_cswap(&mut x_2, &mut x_3, swap);
        fe_cswap(&mut z_2, &mut z_3, swap);
        swap = bit;

        let a = fe_add(&x_2, &z_2);
        let aa = fe_mul(&a, &a);
        let b = fe_sub(&x_2, &z_2);
        let bb = fe_mul(&b, &b);
        let e = fe_sub(&aa, &bb);
        let (c, d) = (fe_add(&x_3, &z_3), fe_sub(&x_3, &z_3));
        let (da, cb) = (fe_mul(&d, &a), fe_mul(&c, &b));
        let (s1, s2) = (fe_add(&da, &cb), fe_sub(&da, &cb));
        x_3 = fe_mul(&s1, &s1);
        z_3 = fe_mul(&x_1, &fe_mul(&s2, &s2));
        x_2 = fe_mul(&aa, &bb);
        z_2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&a24, &e)));
    }
    fe_cswap(&mut x_2, &mut x_3, swap);
    fe_cswap(&mut z_2, &mut z_3, swap);
    fe_pack(&fe_mul(&x_2, &fe_inv(&z_2)))
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    static KEY: std::sync::OnceLock<ring::hmac::Key> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &SystemRandom::new())
            .unwrap_or_else(|_| ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"palisade-ct-eq"))
    });
    let tag = ring::hmac::sign(key, b);
    ring::hmac::verify(key, a, tag.as_ref()).is_ok() && a.len() == b.len()
}

pub(crate) const NONCE_LEN: usize = ring::aead::NONCE_LEN;
pub(crate) const TAG_LEN: usize = 16;

pub(crate) struct AeadKey(ring::aead::LessSafeKey);

impl AeadKey {
    pub(crate) fn new(key: &[u8; 32]) -> Result<Self, CryptoError> {
        ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, key)
            .map(|k| Self(ring::aead::LessSafeKey::new(k)))
            .map_err(|_| CryptoError("not an AES-256 key"))
    }

    pub(crate) fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        random(&mut nonce)?;
        let mut body = plaintext.to_vec();
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(aad),
                &mut body,
            )
            .map_err(|_| CryptoError("sealing failed"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + body.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&body);
        Ok(out)
    }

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

pub(crate) struct Rng(SystemRandom);

impl Rng {
    pub(crate) fn new() -> Self {
        Self(SystemRandom::new())
    }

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CryptoError(pub(crate) &'static str);

pub(crate) const P384_POINT_LEN: usize = 97;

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
    pub(crate) fn generate() -> Result<Self, CryptoError> {
        let private = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::ECDH_P384,
            &SystemRandom::new(),
        )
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

    pub(crate) const fn public_point(&self) -> &[u8; P384_POINT_LEN] {
        &self.public
    }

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
            hkdf_32(ring::hkdf::HKDF_SHA384, salt, shared, info)
        })
        .map_err(|_| CryptoError("ECDH P-384 agreement failed"))?
    }
}

pub(crate) enum PrivateKey {
    EcdsaP384(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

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
    pub(crate) fn generate(alg: SignatureAlgorithm, rng: &Rng) -> Result<Self, CryptoError> {
        let doc = generate_pkcs8(alg, rng)?;
        Self::from_pkcs8(alg, &doc, rng).map_err(|_| CryptoError("key generation failed"))
    }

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

    pub(crate) fn raw_public_key(&self) -> &[u8] {
        match self {
            Self::EcdsaP384(k) => k.public_key().as_ref(),
            Self::Ed25519(k) => k.public_key().as_ref(),
        }
    }

    pub(crate) fn sign(&self, rng: &Rng, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::EcdsaP384(k) => k
                .sign(&rng.0, message)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| CryptoError("signing failed")),
            Self::Ed25519(k) => Ok(k.sign(message).as_ref().to_vec()),
        }
    }

    pub(crate) fn sign_x509(&self, rng: &Rng, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::EcdsaP384(k) => Ok(ecdsa_fixed_to_der(
                k.sign(&rng.0, message)
                    .map_err(|_| CryptoError("signing failed"))?
                    .as_ref(),
            )),
            Self::Ed25519(_) => Err(CryptoError("Ed25519 keys do not sign certificates")),
        }
    }
}

pub(crate) fn ecdsa_fixed_to_der(fixed: &[u8]) -> Vec<u8> {
    let (r, s) = fixed.split_at(fixed.len() / 2);
    let mut body = Vec::with_capacity(fixed.len() + 6);
    for half in [r, s] {
        let start = half.iter().position(|&b| b != 0).unwrap_or(half.len());
        let digits = half.get(start..).unwrap_or_default();
        let pad = digits.first().is_none_or(|&b| b & 0x80 != 0);
        body.push(0x02);
        body.push(short_len(digits.len() + usize::from(pad)));
        if pad {
            body.push(0x00);
        }
        body.extend_from_slice(digits);
    }
    let mut der = Vec::with_capacity(body.len() + 2);
    der.push(0x30);
    der.push(short_len(body.len()));
    der.extend_from_slice(&body);
    der
}

fn short_len(len: usize) -> u8 {
    u8::try_from(len).unwrap_or(u8::MAX) & 0x7f
}

#[cfg(feature = "kms")]
pub(crate) fn ecdsa_der_to_fixed(der: &[u8], half_len: usize) -> Option<Vec<u8>> {
    let (&tag, rest) = der.split_first()?;
    let (&seq_len, body) = rest.split_first()?;
    if tag != 0x30 || seq_len & 0x80 != 0 || usize::from(seq_len) != body.len() {
        return None;
    }
    let (r, rest) = parse_der_uint(body, half_len)?;
    let (s, tail) = parse_der_uint(rest, half_len)?;
    if !tail.is_empty() {
        return None;
    }
    let mut fixed = Vec::with_capacity(half_len * 2);
    fixed.extend_from_slice(&r);
    fixed.extend_from_slice(&s);
    Some(fixed)
}

#[cfg(feature = "kms")]
fn parse_der_uint(input: &[u8], width: usize) -> Option<(Vec<u8>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, rest) = rest.split_first()?;
    if tag != 0x02 || len_byte == 0 || len_byte & 0x80 != 0 {
        return None;
    }
    let (raw, tail) = rest.split_at_checked(usize::from(len_byte))?;
    let first = *raw.first()?;
    if first & 0x80 != 0 {
        return None;
    }
    let digits = if first == 0x00 {
        let after = raw.get(1..)?;
        if after.is_empty() {
            raw
        } else if after.first().is_none_or(|&b| b & 0x80 == 0) {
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
    padded
        .get_mut(width - digits.len()..)?
        .copy_from_slice(digits);
    Some((padded, tail))
}

#[cfg(test)]
pub(crate) fn verify_p384_der(raw_public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(&ring_sig::ECDSA_P384_SHA384_ASN1, raw_public_key)
        .verify(message, signature)
        .is_ok()
}

#[cfg(test)]
pub(crate) fn test_pkcs8(alg: SignatureAlgorithm) -> Vec<u8> {
    generate_pkcs8(alg, &Rng::new()).unwrap()
}
