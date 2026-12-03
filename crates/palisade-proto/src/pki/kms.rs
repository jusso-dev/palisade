//! Feature-gated cloud KMS [`Signer`] adapter (`kms` feature, #224).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use super::Domain;
use super::crypto::{self, PrivateKey, Rng};
use super::key::{KeyError, KeyPurpose, KeyType, Kid, PublicKey, SignatureAlgorithm};
use super::signer::{Signature, Signer, SignerError, signs_x509};

const DER_SEQUENCE: u8 = 0x30;
const P384_HALF_LEN: usize = 48;

/// Wire encoding returned by a [`KmsClient`] for an asymmetric signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsRawSignature {
    /// Fixed-width signature: 96-byte `r ‖ s` for ECDSA P-384, or 64 bytes for Ed25519.
    Fixed(Vec<u8>),
    /// Canonical DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`).
    EcdsaDer(Vec<u8>),
}

/// Errors returned by a [`KmsClient`] or [`KmsSigner`] setup operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsError {
    /// The remote key reference does not exist in the KMS.
    KeyNotFound(String),
    /// A key-inventory rule was violated.
    Key(KeyError),
    /// This key ID is already registered on the signer.
    DuplicateKey(Kid),
    /// The KMS rejected or failed the operation.
    Backend(String),
}

crate::impl_display_error!(KmsError {
    Self::KeyNotFound(key_ref) => "KMS key not found: {key_ref}",
    Self::Key(e) => "{e}",
    Self::DuplicateKey(kid) => "KMS key {kid} is already registered",
    Self::Backend(msg) => "KMS backend error: {msg}",
});

/// Pluggable asymmetric signing interface for a cloud key-management service (#224).
pub trait KmsClient: Send + Sync {
    /// Fetches the DER `SubjectPublicKeyInfo` of the asymmetric key named by `key_ref`.
    fn public_key(&self, key_ref: &str) -> Result<PublicKey, KmsError>;
    /// Signs `message` using the key named by `key_ref` under `algorithm`.
    fn sign(
        &self,
        key_ref: &str,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<KmsRawSignature, KmsError>;
}

/// Metadata binding one Palisade [`Kid`] to a remote KMS key reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsKeyBinding {
    /// The remote provider key identifier (URI, ARN, resource path or alias).
    pub key_ref: String,
    /// The certified public key retrieved from the KMS.
    pub public_key: PublicKey,
    /// The single Palisade purpose this key is authorised for.
    pub purpose: KeyPurpose,
    /// The signature algorithm used with this key.
    pub algorithm: SignatureAlgorithm,
}

/// A [`Signer`] backed by a pluggable [`KmsClient`] (#224).
pub struct KmsSigner<C> {
    client: C,
    keys: BTreeMap<Kid, KmsKeyBinding>,
}

impl<C: KmsClient> KmsSigner<C> {
    /// Creates an empty KMS-backed signer around `client`.
    #[must_use]
    pub const fn new(client: C) -> Self {
        Self {
            client,
            keys: BTreeMap::new(),
        }
    }

    /// Registers a remote KMS key reference for `purpose` and `algorithm`.
    pub fn register(
        &mut self,
        key_ref: impl Into<String>,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
    ) -> Result<Kid, KmsError> {
        let key_alg = algorithm.key_algorithm();
        if !purpose.allows(key_alg) {
            return Err(KmsError::Key(KeyError::AlgorithmNotAllowed {
                purpose,
                algorithm: key_alg,
            }));
        }
        let key_ref = key_ref.into();
        let public_key = self.client.public_key(&key_ref)?;
        if key_alg.key_type() != public_key.key_type() {
            return Err(KmsError::Key(KeyError::KeyTypeMismatch));
        }
        let kid = public_key.kid();
        if self.keys.contains_key(&kid) {
            return Err(KmsError::DuplicateKey(kid));
        }
        self.keys.insert(
            kid,
            KmsKeyBinding {
                key_ref,
                public_key,
                purpose,
                algorithm,
            },
        );
        Ok(kid)
    }

    /// Returns the registered binding for `kid`, if present.
    #[must_use]
    pub fn binding(&self, kid: &Kid) -> Option<&KmsKeyBinding> {
        self.keys.get(kid)
    }
    /// The IDs of all registered KMS keys, in ascending order.
    pub fn kids(&self) -> impl Iterator<Item = Kid> + '_ {
        self.keys.keys().copied()
    }
    /// Shared access to the underlying KMS client.
    #[must_use]
    pub const fn client(&self) -> &C {
        &self.client
    }
}

impl<C> fmt::Debug for KmsSigner<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(
                self.keys
                    .iter()
                    .map(|(kid, b)| (kid, (b.purpose, b.key_ref.as_str()))),
            )
            .finish()
    }
}

impl<C: KmsClient> Signer for KmsSigner<C> {
    fn public_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.keys.get(kid).map(|b| b.public_key.clone())
    }
    fn purpose(&self, kid: &Kid) -> Option<KeyPurpose> {
        self.keys.get(kid).map(|b| b.purpose)
    }

    fn sign(&self, kid: &Kid, domain: Domain, payload: &[u8]) -> Result<Signature, SignerError> {
        let binding = self.keys.get(kid).ok_or(SignerError::UnknownKey(*kid))?;
        if !domain.signed_by(binding.purpose) {
            return Err(SignerError::WrongPurpose {
                purpose: binding.purpose,
                domain,
            });
        }
        let raw = self
            .client
            .sign(
                &binding.key_ref,
                binding.algorithm,
                &domain.message(payload),
            )
            .map_err(|_| SignerError::Failed("KMS signing failed"))?;
        let fixed = match (binding.algorithm, raw) {
            (_, KmsRawSignature::Fixed(bytes)) => bytes,
            (SignatureAlgorithm::EcdsaP384Sha384, KmsRawSignature::EcdsaDer(der)) => {
                crypto::ecdsa_der_to_fixed(&der, P384_HALF_LEN)
                    .ok_or(SignerError::BadSignatureLength)?
            }
            (SignatureAlgorithm::Ed25519, KmsRawSignature::EcdsaDer(_)) => {
                return Err(SignerError::BadSignatureLength);
            }
        };
        Signature::new(*kid, binding.algorithm, fixed)
    }

    fn sign_x509(&self, kid: &Kid, tbs: &[u8]) -> Result<Vec<u8>, SignerError> {
        let binding = self.keys.get(kid).ok_or(SignerError::UnknownKey(*kid))?;
        if !signs_x509(binding.purpose) {
            return Err(SignerError::NotACertificateKey(binding.purpose));
        }
        if tbs.first() != Some(&DER_SEQUENCE) {
            return Err(SignerError::NotX509);
        }
        if binding.algorithm != SignatureAlgorithm::EcdsaP384Sha384 {
            return Err(SignerError::Failed("only P-384 keys sign X.509 structures"));
        }
        let raw = self
            .client
            .sign(&binding.key_ref, binding.algorithm, tbs)
            .map_err(|_| SignerError::Failed("KMS X.509 signing failed"))?;
        let fixed = match raw {
            KmsRawSignature::Fixed(bytes)
                if bytes.len() == SignatureAlgorithm::EcdsaP384Sha384.signature_len() =>
            {
                bytes
            }
            KmsRawSignature::EcdsaDer(der) => crypto::ecdsa_der_to_fixed(&der, P384_HALF_LEN)
                .ok_or(SignerError::BadSignatureLength)?,
            KmsRawSignature::Fixed(_) => return Err(SignerError::BadSignatureLength),
        };
        Ok(crypto::ecdsa_fixed_to_der(&fixed))
    }
}

/// Output format produced by [`InMemoryKmsClient`] for ECDSA P-384 signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsSignatureFormat {
    /// Return fixed-width 96-byte `r ‖ s`.
    Fixed,
    /// Return canonical ASN.1 DER `ECDSA-Sig-Value`.
    EcdsaDer,
}

struct InMemoryKmsKey {
    private: PrivateKey,
    public: PublicKey,
}

/// Deterministic in-memory [`KmsClient`] for tests and local verification.
pub struct InMemoryKmsClient {
    rng: Rng,
    format: KmsSignatureFormat,
    keys: Mutex<BTreeMap<String, InMemoryKmsKey>>,
    fail_next_sign: Mutex<bool>,
}

impl InMemoryKmsClient {
    /// Creates an empty in-memory KMS returning signatures in `format`.
    #[must_use]
    pub fn new(format: KmsSignatureFormat) -> Self {
        Self {
            rng: Rng::new(),
            format,
            keys: Mutex::new(BTreeMap::new()),
            fail_next_sign: Mutex::new(false),
        }
    }

    fn lock_keys(&self) -> Result<MutexGuard<'_, BTreeMap<String, InMemoryKmsKey>>, KmsError> {
        self.keys
            .lock()
            .map_err(|_| KmsError::Backend("KMS lock poisoned".to_owned()))
    }

    /// Generates a new key inside the simulated KMS under `key_ref`.
    pub fn create_key(
        &self,
        key_ref: impl Into<String>,
        algorithm: SignatureAlgorithm,
    ) -> Result<PublicKey, KmsError> {
        let key_ref = key_ref.into();
        let private = PrivateKey::generate(algorithm, &self.rng)
            .map_err(|e| KmsError::Backend(e.0.into()))?;
        let key_type = match algorithm {
            SignatureAlgorithm::EcdsaP384Sha384 => KeyType::P384,
            SignatureAlgorithm::Ed25519 => KeyType::Ed25519,
        };
        let public =
            PublicKey::from_raw(key_type, private.raw_public_key()).map_err(KmsError::Key)?;
        let mut guard = self.lock_keys()?;
        if guard.contains_key(&key_ref) {
            return Err(KmsError::Backend(format!(
                "key_ref already exists: {key_ref}"
            )));
        }
        guard.insert(
            key_ref,
            InMemoryKmsKey {
                private,
                public: public.clone(),
            },
        );
        Ok(public)
    }

    /// Causes the next [`KmsClient::sign`] call to fail, simulating a transient KMS outage in tests.
    pub fn fail_next_sign(&self) {
        if let Ok(mut flag) = self.fail_next_sign.lock() {
            *flag = true;
        }
    }
}

impl Default for InMemoryKmsClient {
    fn default() -> Self {
        Self::new(KmsSignatureFormat::EcdsaDer)
    }
}

impl fmt::Debug for InMemoryKmsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryKmsClient")
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl KmsClient for InMemoryKmsClient {
    fn public_key(&self, key_ref: &str) -> Result<PublicKey, KmsError> {
        self.lock_keys()?
            .get(key_ref)
            .map(|k| k.public.clone())
            .ok_or_else(|| KmsError::KeyNotFound(key_ref.to_owned()))
    }

    fn sign(
        &self,
        key_ref: &str,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<KmsRawSignature, KmsError> {
        if let Ok(mut flag) = self.fail_next_sign.lock()
            && *flag
        {
            *flag = false;
            return Err(KmsError::Backend("injected KMS outage".to_owned()));
        }
        let guard = self.lock_keys()?;
        let key = guard
            .get(key_ref)
            .ok_or_else(|| KmsError::KeyNotFound(key_ref.to_owned()))?;
        if key.private.algorithm() != algorithm {
            return Err(KmsError::Backend("algorithm mismatch in KMS".to_owned()));
        }
        let fixed = key
            .private
            .sign(&self.rng, message)
            .map_err(|e| KmsError::Backend(e.0.into()))?;
        match (algorithm, self.format) {
            (SignatureAlgorithm::EcdsaP384Sha384, KmsSignatureFormat::EcdsaDer) => Ok(
                KmsRawSignature::EcdsaDer(crypto::ecdsa_fixed_to_der(&fixed)),
            ),
            _ => Ok(KmsRawSignature::Fixed(fixed)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_signer(
        fmt: KmsSignatureFormat,
        key_ref: &str,
        purpose: KeyPurpose,
        alg: SignatureAlgorithm,
    ) -> (KmsSigner<InMemoryKmsClient>, Kid) {
        let client = InMemoryKmsClient::new(fmt);
        client.create_key(key_ref, alg).unwrap();
        let mut signer = KmsSigner::new(client);
        let kid = signer.register(key_ref, purpose, alg).unwrap();
        (signer, kid)
    }

    #[test]
    fn der_and_fixed_ecdsa_round_trip() {
        let (signer, kid) = mk_signer(
            KmsSignatureFormat::EcdsaDer,
            "kms://keys/policy-1",
            KeyPurpose::PolicySigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        );
        let payload = b"canonical-policy-payload";
        let sig = signer.sign(&kid, Domain::Policy, payload).unwrap();
        assert_eq!(sig.bytes().len(), 96);
        assert!(signer.public_key(&kid).unwrap().verify(
            sig.algorithm(),
            Domain::Policy,
            payload,
            sig.bytes()
        ));
        assert_eq!(
            signer.sign(&kid, Domain::Unlock, payload).unwrap_err(),
            SignerError::WrongPurpose {
                purpose: KeyPurpose::PolicySigning,
                domain: Domain::Unlock
            }
        );
        assert_eq!(
            signer
                .sign_x509(&kid, &[0x30, 0x03, 0x02, 0x01, 0x00])
                .unwrap_err(),
            SignerError::NotACertificateKey(KeyPurpose::PolicySigning)
        );
    }

    #[test]
    fn x509_signing_works_for_both_der_and_fixed_kms_backends() {
        for format in [KmsSignatureFormat::Fixed, KmsSignatureFormat::EcdsaDer] {
            let (signer, kid) = mk_signer(
                format,
                "kms://keys/issuing-ca",
                KeyPurpose::IssuingCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            );
            assert_eq!(
                signer
                    .sign_x509(&kid, b"palisade-policy-v1\0test")
                    .unwrap_err(),
                SignerError::NotX509
            );
            let tbs = [0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00];
            let der_sig = signer.sign_x509(&kid, &tbs).unwrap();
            assert!(crypto::verify_p384_der(
                signer.public_key(&kid).unwrap().raw(),
                &tbs,
                &der_sig
            ));
            signer.client().fail_next_sign();
            assert!(matches!(
                signer.sign_x509(&kid, &tbs),
                Err(SignerError::Failed(_))
            ));
        }
    }

    #[test]
    fn ed25519_kms_key_signs_unlock_tokens_and_rejects_root_purpose() {
        let client = InMemoryKmsClient::new(KmsSignatureFormat::Fixed);
        client
            .create_key("kms://keys/unlock-ed", SignatureAlgorithm::Ed25519)
            .unwrap();
        let mut signer = KmsSigner::new(client);
        assert!(matches!(
            signer.register(
                "kms://keys/unlock-ed",
                KeyPurpose::RootCa,
                SignatureAlgorithm::Ed25519
            ),
            Err(KmsError::Key(KeyError::AlgorithmNotAllowed { .. }))
        ));
        let kid = signer
            .register(
                "kms://keys/unlock-ed",
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::Ed25519,
            )
            .unwrap();
        let sig = signer.sign(&kid, Domain::Unlock, b"token-body").unwrap();
        assert_eq!(sig.bytes().len(), 64);
        assert!(signer.public_key(&kid).unwrap().verify(
            sig.algorithm(),
            Domain::Unlock,
            b"token-body",
            sig.bytes()
        ));
        assert_eq!(
            signer
                .register(
                    "kms://keys/unlock-ed",
                    KeyPurpose::UnlockToken,
                    SignatureAlgorithm::Ed25519
                )
                .unwrap_err(),
            KmsError::DuplicateKey(kid)
        );
    }

    #[cfg(feature = "issuance")]
    #[test]
    fn kms_signer_issues_full_ca_chain() {
        use crate::events::Timestamp;
        use crate::pki::Validity;
        use crate::pki::issue::CaCertificate;
        use std::str::FromStr;

        let client = InMemoryKmsClient::new(KmsSignatureFormat::EcdsaDer);
        client
            .create_key("kms://root", SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        client
            .create_key("kms://issuing", SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let mut signer = KmsSigner::new(client);
        let root_kid = signer
            .register(
                "kms://root",
                KeyPurpose::RootCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let issuing_kid = signer
            .register(
                "kms://issuing",
                KeyPurpose::IssuingCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let validity = Validity::new(
            Timestamp::from_str("2026-01-01T00:00:00.000000Z").unwrap(),
            Timestamp::from_str("2030-01-01T00:00:00.000000Z").unwrap(),
        )
        .unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Palisade KMS Root", validity)
                .unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &signer.public_key(&issuing_kid).unwrap(),
            "Palisade KMS Issuing CA",
            validity,
        )
        .unwrap();
        let reloaded = CaCertificate::from_der(issuing.der(), KeyPurpose::IssuingCa).unwrap();
        assert_eq!(
            (reloaded.kid(), reloaded.serial(), reloaded.name()),
            (issuing.kid(), issuing.serial(), "Palisade KMS Issuing CA")
        );
    }
}
