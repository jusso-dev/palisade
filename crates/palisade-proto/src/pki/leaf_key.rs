//! Software keys for end-entity certificates (#223).

use std::fmt;

use zeroize::Zeroizing;

use super::Domain;
use super::crypto::{self, PrivateKey, Rng};
use super::key::{KeyError, KeyType, PublicKey, SignatureAlgorithm};
use super::signer::SignerError;

/// A leaf key's algorithm: ECDSA P-384 with SHA-384, the default of #223.
pub const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;

/// An unencrypted PKCS#8 private key document.
pub struct Pkcs8(Zeroizing<Vec<u8>>);

impl Pkcs8 {
    /// Wraps a document read back from protected storage.
    #[must_use]
    pub fn new(der: Vec<u8>) -> Self {
        Self(Zeroizing::new(der))
    }
    /// The DER bytes, to seal. Do not log or send them anywhere.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Pkcs8 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pkcs8([REDACTED])")
    }
}

/// Generates a new private key of `algorithm` and returns only its PKCS#8 document.
pub fn generate_pkcs8(algorithm: SignatureAlgorithm) -> Result<Pkcs8, SignerError> {
    crypto::generate_pkcs8(algorithm, &Rng::new())
        .map(Pkcs8::new)
        .map_err(|e| SignerError::Failed(e.0))
}

/// An end-entity private key, in process memory.
pub struct LeafKey {
    rng: Rng,
    private: PrivateKey,
    public: PublicKey,
}

impl LeafKey {
    /// Generates a new P-384 leaf key.
    pub fn generate() -> Result<(Self, Pkcs8), SignerError> {
        let rng = Rng::new();
        let pkcs8 = Pkcs8::new(
            crypto::generate_pkcs8(ALGORITHM, &rng).map_err(|e| SignerError::Failed(e.0))?,
        );
        let key = Self::from_pkcs8_with(rng, pkcs8.expose())?;
        Ok((key, pkcs8))
    }

    /// Reads a leaf key back from its PKCS#8 document.
    pub fn from_pkcs8(pkcs8: &Pkcs8) -> Result<Self, SignerError> {
        Self::from_pkcs8_with(Rng::new(), pkcs8.expose())
    }

    fn from_pkcs8_with(rng: Rng, der: &[u8]) -> Result<Self, SignerError> {
        let private = PrivateKey::from_pkcs8(ALGORITHM, der, &rng)
            .map_err(|_| SignerError::BadKeyEncoding)?;
        let public = PublicKey::from_raw(KeyType::P384, private.raw_public_key())
            .map_err(SignerError::Key)?;
        Ok(Self {
            rng,
            private,
            public,
        })
    }

    /// The public key, which the leaf certificate certifies.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign_domain(&self, domain: Domain, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.private
            .sign(&self.rng, &domain.message(payload))
            .map_err(|e| SignerError::Failed(e.0))
    }

    /// Signs an enrolment request payload over [`Domain::Enrol`].
    pub fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sign_domain(Domain::Enrol, payload)
    }
    /// Signs a certificate renewal request payload over [`Domain::Renew`].
    pub fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sign_domain(Domain::Renew, payload)
    }
    /// Signs a chain-reset attestation payload over [`Domain::ChainReset`] (#63).
    pub fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        self.sign_domain(Domain::ChainReset, payload)
    }

    /// Signs a TLS handshake message as a DER `ECDSA-Sig-Value` over SHA-384.
    pub fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        if message.starts_with(b"palisade-") {
            return Err(SignerError::NotX509);
        }
        self.private
            .sign_x509(&self.rng, message)
            .map_err(|e| SignerError::Failed(e.0))
    }
}

impl fmt::Debug for LeafKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LeafKey(kid {})", self.public.kid())
    }
}

/// Signing seam for a device's ECDSA P-384 leaf key (#223).
pub trait DeviceSigner: Send + Sync + fmt::Debug {
    /// The public key certified by the device certificate.
    fn public_key(&self) -> &PublicKey;
    /// Signs an enrolment proof of possession (`r ‖ s` over [`Domain::Enrol`]).
    fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError>;
    /// Signs a renewal proof of possession (`r ‖ s` over [`Domain::Renew`]).
    fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError>;
    /// Signs a chain-reset attestation payload (`r ‖ s` over [`Domain::ChainReset`], #63).
    fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError>;
    /// Signs a TLS handshake message as a DER `ECDSA-Sig-Value` over SHA-384.
    fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError>;
}

impl DeviceSigner for LeafKey {
    fn public_key(&self) -> &PublicKey {
        Self::public_key(self)
    }
    fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Self::sign_enrolment(self, payload)
    }
    fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Self::sign_renewal(self, payload)
    }
    fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Self::sign_chain_reset(self, payload)
    }
    fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        Self::sign_tls(self, message)
    }
}

impl<T: DeviceSigner + ?Sized> DeviceSigner for std::sync::Arc<T> {
    fn public_key(&self) -> &PublicKey {
        (**self).public_key()
    }
    fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        (**self).sign_enrolment(payload)
    }
    fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        (**self).sign_renewal(payload)
    }
    fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        (**self).sign_chain_reset(payload)
    }
    fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        (**self).sign_tls(message)
    }
}

/// Converts a 96-byte fixed-length P-384 ECDSA signature (`r ‖ s`) into a DER `ECDSA-Sig-Value`.
pub fn fixed_ecdsa_to_der(fixed: &[u8]) -> Result<Vec<u8>, SignerError> {
    if fixed.len() != ALGORITHM.signature_len() {
        return Err(SignerError::Failed(
            "expected a 96-byte P-384 r||s signature",
        ));
    }
    Ok(crypto::ecdsa_fixed_to_der(fixed))
}

fn verify_domain(
    public_key: &PublicKey,
    domain: Domain,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    if public_key.key_type() != KeyType::P384 {
        return Err(KeyError::KeyTypeMismatch);
    }
    public_key
        .verify(ALGORITHM, domain, payload, signature)
        .then_some(())
        .ok_or(KeyError::UnsupportedPublicKey)
}

/// Checks an enrolment proof of possession over [`Domain::Enrol`].
pub fn verify_enrolment(
    public_key: &PublicKey,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    verify_domain(public_key, Domain::Enrol, payload, signature)
}
/// Checks a certificate renewal proof of possession over [`Domain::Renew`].
pub fn verify_renewal(
    public_key: &PublicKey,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    verify_domain(public_key, Domain::Renew, payload, signature)
}
/// Checks a chain-reset attestation signature over [`Domain::ChainReset`] (#63).
pub fn verify_chain_reset(
    public_key: &PublicKey,
    payload: &[u8],
    signature: &[u8],
) -> Result<(), KeyError> {
    verify_domain(public_key, Domain::ChainReset, payload, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pki::{KeyPurpose, Signer, SoftwareSigner};

    #[test]
    fn leaf_key_round_trip_import_proof_and_tls() {
        let (key, pkcs8) = LeafKey::generate().unwrap();
        let (other, _) = LeafKey::generate().unwrap();
        assert_eq!(
            key.public_key(),
            LeafKey::from_pkcs8(&pkcs8).unwrap().public_key()
        );
        assert_eq!(format!("{pkcs8:?}"), "Pkcs8([REDACTED])");
        assert!(
            format!("{key:?}").starts_with("LeafKey(kid ")
                && key.public_key().key_type() == KeyType::P384
        );

        let mut signer = SoftwareSigner::new();
        let kid = signer
            .import_pkcs8(
                KeyPurpose::IssuingCa,
                ALGORITHM,
                generate_pkcs8(ALGORITHM).unwrap().expose(),
            )
            .unwrap();
        assert_eq!(signer.purpose(&kid), Some(KeyPurpose::IssuingCa));

        for bad in [
            vec![0x30, 0x00],
            crypto::test_pkcs8(SignatureAlgorithm::Ed25519),
        ] {
            assert_eq!(
                LeafKey::from_pkcs8(&Pkcs8::new(bad)).unwrap_err(),
                SignerError::BadKeyEncoding
            );
        }

        let sig = key.sign_enrolment(b"payload").unwrap();
        assert_eq!(sig.len(), ALGORITHM.signature_len());
        verify_enrolment(key.public_key(), b"payload", &sig).unwrap();
        assert!(verify_enrolment(key.public_key(), b"payloaD", &sig).is_err());
        assert!(verify_enrolment(other.public_key(), b"payload", &sig).is_err());
        assert!(verify_enrolment(key.public_key(), b"payload", sig.get(1..).unwrap()).is_err());
        assert!(
            !key.public_key()
                .verify(ALGORITHM, Domain::Policy, b"payload", &sig)
        );

        let ed_kid = signer
            .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
            .unwrap();
        assert_eq!(
            verify_enrolment(&signer.public_key(&ed_kid).unwrap(), b"x", &[0; 96]),
            Err(KeyError::KeyTypeMismatch)
        );

        let tls = key.sign_tls(b"\x20\x20handshake").unwrap();
        assert!(
            tls.first() == Some(&0x30)
                && crypto::verify_p384_der(key.public_key().raw(), b"\x20\x20handshake", &tls)
        );
        for domain in Domain::ALL {
            assert_eq!(
                key.sign_tls(&domain.message(b"x")),
                Err(SignerError::NotX509)
            );
        }
    }
}
