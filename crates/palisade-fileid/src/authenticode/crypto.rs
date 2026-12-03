//! Thin `ring`-backed signature verification layer (ADR 0008).

#![forbid(unsafe_code)]

use ring::signature::{self as ring_sig, UnparsedPublicKey, VerificationAlgorithm};

use super::signature::{Curve, DigestAlgorithm, Unsupported};

#[derive(Debug, Clone, Copy)]
pub(crate) enum PublicKey<'a> {
    Rsa { der: &'a [u8], bits: u32 },
    Ec { curve: Curve, point: &'a [u8] },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    RsaPkcs1(DigestAlgorithm),
    RsaPss(DigestAlgorithm),
    Ecdsa(DigestAlgorithm),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verified {
    Valid,
    Invalid,
    Unsupported(Unsupported),
}

pub(crate) fn verify(
    scheme: Scheme,
    key: PublicKey<'_>,
    message: &[u8],
    signature: &[u8],
) -> Verified {
    let (alg, key_bytes): (&'static dyn VerificationAlgorithm, &[u8]) = match (scheme, key) {
        (Scheme::RsaPkcs1(digest), PublicKey::Rsa { der, bits }) => match rsa_pkcs1(digest, bits) {
            Ok(alg) => (alg, der),
            Err(why) => return Verified::Unsupported(why),
        },
        (Scheme::RsaPss(digest), PublicKey::Rsa { der, bits }) => match rsa_pss(digest, bits) {
            Ok(alg) => (alg, der),
            Err(why) => return Verified::Unsupported(why),
        },
        (Scheme::Ecdsa(digest), PublicKey::Ec { curve, point }) => match ecdsa(curve, digest) {
            Ok(alg) => (alg, point),
            Err(why) => return Verified::Unsupported(why),
        },
        _ => return Verified::Unsupported(Unsupported::KeyAlgorithmMismatch),
    };
    match UnparsedPublicKey::new(alg, key_bytes).verify(message, signature) {
        Ok(()) => Verified::Valid,
        Err(_) => Verified::Invalid,
    }
}

fn weak_or_unknown(digest: DigestAlgorithm) -> Unsupported {
    if digest.is_broken() {
        Unsupported::WeakAlgorithm(digest)
    } else {
        Unsupported::Digest(digest)
    }
}

fn rsa_pkcs1(
    digest: DigestAlgorithm,
    bits: u32,
) -> Result<&'static dyn VerificationAlgorithm, Unsupported> {
    if !(1024..=8192).contains(&bits) {
        return Err(Unsupported::RsaKeySize(bits));
    }
    Ok(match (digest, bits >= 2048) {
        (DigestAlgorithm::Sha1, true) => &ring_sig::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
        (DigestAlgorithm::Sha1, false) => &ring_sig::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY,
        (DigestAlgorithm::Sha256, true) => &ring_sig::RSA_PKCS1_2048_8192_SHA256,
        (DigestAlgorithm::Sha256, false) => {
            &ring_sig::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY
        }
        (DigestAlgorithm::Sha384, true) => &ring_sig::RSA_PKCS1_2048_8192_SHA384,
        (DigestAlgorithm::Sha512, true) => &ring_sig::RSA_PKCS1_2048_8192_SHA512,
        (DigestAlgorithm::Sha512, false) => {
            &ring_sig::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY
        }
        (DigestAlgorithm::Sha384, false) => return Err(Unsupported::RsaKeySize(bits)),
        (other, _) => return Err(weak_or_unknown(other)),
    })
}

fn rsa_pss(
    digest: DigestAlgorithm,
    bits: u32,
) -> Result<&'static dyn VerificationAlgorithm, Unsupported> {
    if !(2048..=8192).contains(&bits) {
        return Err(Unsupported::RsaKeySize(bits));
    }
    Ok(match digest {
        DigestAlgorithm::Sha256 => &ring_sig::RSA_PSS_2048_8192_SHA256,
        DigestAlgorithm::Sha384 => &ring_sig::RSA_PSS_2048_8192_SHA384,
        DigestAlgorithm::Sha512 => &ring_sig::RSA_PSS_2048_8192_SHA512,
        other => return Err(weak_or_unknown(other)),
    })
}

fn ecdsa(
    curve: Curve,
    digest: DigestAlgorithm,
) -> Result<&'static dyn VerificationAlgorithm, Unsupported> {
    Ok(match (curve, digest) {
        (Curve::P256, DigestAlgorithm::Sha256) => &ring_sig::ECDSA_P256_SHA256_ASN1,
        (Curve::P256, DigestAlgorithm::Sha384) => &ring_sig::ECDSA_P256_SHA384_ASN1,
        (Curve::P384, DigestAlgorithm::Sha256) => &ring_sig::ECDSA_P384_SHA256_ASN1,
        (Curve::P384, DigestAlgorithm::Sha384) => &ring_sig::ECDSA_P384_SHA384_ASN1,
        (Curve::P256 | Curve::P384, other) if other.is_broken() => {
            return Err(Unsupported::WeakAlgorithm(other));
        }
        (curve @ (Curve::P256 | Curve::P384), digest) => {
            return Err(Unsupported::CurveDigest { curve, digest });
        }
        (curve, _) => return Err(Unsupported::Curve(curve)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use DigestAlgorithm as D;

    #[test]
    fn unsupported_combinations_are_never_valid() {
        let rsa = |bits| PublicKey::Rsa { der: &[], bits };
        let ec = |curve| PublicKey::Ec { curve, point: &[] };
        let cases = [
            (
                Scheme::RsaPkcs1(D::Md5),
                rsa(2048),
                Unsupported::WeakAlgorithm(D::Md5),
            ),
            (
                Scheme::RsaPkcs1(D::Sha256),
                rsa(512),
                Unsupported::RsaKeySize(512),
            ),
            (
                Scheme::RsaPkcs1(D::Sha256),
                rsa(16384),
                Unsupported::RsaKeySize(16384),
            ),
            (
                Scheme::RsaPkcs1(D::Sha384),
                rsa(1024),
                Unsupported::RsaKeySize(1024),
            ),
            (
                Scheme::RsaPss(D::Sha1),
                rsa(2048),
                Unsupported::Digest(D::Sha1),
            ),
            (
                Scheme::RsaPss(D::Sha256),
                rsa(1024),
                Unsupported::RsaKeySize(1024),
            ),
            (
                Scheme::Ecdsa(D::Sha256),
                ec(Curve::P521),
                Unsupported::Curve(Curve::P521),
            ),
            (
                Scheme::Ecdsa(D::Sha512),
                ec(Curve::P256),
                Unsupported::CurveDigest {
                    curve: Curve::P256,
                    digest: D::Sha512,
                },
            ),
            (
                Scheme::Ecdsa(D::Sha1),
                ec(Curve::P384),
                Unsupported::CurveDigest {
                    curve: Curve::P384,
                    digest: D::Sha1,
                },
            ),
            (
                Scheme::Ecdsa(D::Sha256),
                rsa(2048),
                Unsupported::KeyAlgorithmMismatch,
            ),
            (
                Scheme::RsaPkcs1(D::Sha256),
                ec(Curve::P256),
                Unsupported::KeyAlgorithmMismatch,
            ),
        ];
        for (scheme, key, why) in cases {
            assert_eq!(
                verify(scheme, key, b"m", b"s"),
                Verified::Unsupported(why),
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn garbage_keys_and_signatures_are_invalid() {
        let rsa = PublicKey::Rsa {
            der: &[0x30, 0x00],
            bits: 2048,
        };
        let ec = PublicKey::Ec {
            curve: Curve::P256,
            point: &[0x04; 65],
        };
        assert_eq!(
            verify(Scheme::RsaPkcs1(D::Sha256), rsa, b"m", &[0; 256]),
            Verified::Invalid
        );
        assert_eq!(
            verify(Scheme::Ecdsa(D::Sha256), ec, b"m", &[0x30, 0x00]),
            Verified::Invalid
        );
    }
}
