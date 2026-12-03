//! The [`Signer`] interface and its in-memory software back end.

use std::collections::BTreeMap;
use std::fmt;

use super::Domain;
use super::crypto::{PrivateKey, Rng};
use super::key::{KeyError, KeyPurpose, KeyType, Kid, PublicKey, SignatureAlgorithm};

/// One signature: the signing key, the algorithm and the signature bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    kid: Kid,
    algorithm: SignatureAlgorithm,
    bytes: Vec<u8>,
}

impl Signature {
    /// Wraps signature bytes.
    pub fn new(
        kid: Kid,
        algorithm: SignatureAlgorithm,
        bytes: Vec<u8>,
    ) -> Result<Self, SignerError> {
        if bytes.len() != algorithm.signature_len() {
            return Err(SignerError::BadSignatureLength);
        }
        Ok(Self {
            kid,
            algorithm,
            bytes,
        })
    }

    /// The signing key's ID.
    #[must_use]
    pub const fn kid(&self) -> Kid {
        self.kid
    }
    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
    /// The signature bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({}, kid {})", self.algorithm, self.kid)
    }
}

/// A holder of private signing keys: a software key store, an HSM or a cloud key service (#224).
pub trait Signer {
    /// The public key for `kid`, if this signer holds that key.
    fn public_key(&self, kid: &Kid) -> Option<PublicKey>;
    /// The purpose of the key `kid`, if this signer holds that key.
    fn purpose(&self, kid: &Kid) -> Option<KeyPurpose>;
    /// Signs `domain`'s prefix followed by `payload` with the key `kid`.
    fn sign(&self, kid: &Kid, domain: Domain, payload: &[u8]) -> Result<Signature, SignerError>;
    /// Signs a DER X.509 structure (`tbsCertificate` or `tbsCertList`) with the key `kid` (#224).
    fn sign_x509(&self, kid: &Kid, tbs: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// Whether a key of `purpose` may sign X.509 certificates and revocation lists.
#[must_use]
pub const fn signs_x509(purpose: KeyPurpose) -> bool {
    matches!(purpose, KeyPurpose::RootCa | KeyPurpose::IssuingCa)
}

const DER_SEQUENCE: u8 = 0x30;

struct SoftwareKey {
    private: PrivateKey,
    public: PublicKey,
    purpose: KeyPurpose,
}

/// A [`Signer`] that holds software keys in process memory.
pub struct SoftwareSigner {
    rng: Rng,
    keys: BTreeMap<Kid, SoftwareKey>,
}

impl SoftwareSigner {
    /// An empty signer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rng: Rng::new(),
            keys: BTreeMap::new(),
        }
    }

    /// Generates a key for `purpose` and returns its ID.
    pub fn generate(
        &mut self,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
    ) -> Result<Kid, SignerError> {
        check_purpose(purpose, algorithm)?;
        let private =
            PrivateKey::generate(algorithm, &self.rng).map_err(|e| SignerError::Failed(e.0))?;
        self.insert(private, purpose)
    }

    /// Imports an unencrypted PKCS#8 private key for `purpose` and returns its ID.
    pub fn import_pkcs8(
        &mut self,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
        der: &[u8],
    ) -> Result<Kid, SignerError> {
        check_purpose(purpose, algorithm)?;
        let private = PrivateKey::from_pkcs8(algorithm, der, &self.rng)
            .map_err(|_| SignerError::BadKeyEncoding)?;
        self.insert(private, purpose)
    }

    /// The IDs of the keys held, in order.
    pub fn kids(&self) -> impl Iterator<Item = Kid> + '_ {
        self.keys.keys().copied()
    }

    fn insert(&mut self, private: PrivateKey, purpose: KeyPurpose) -> Result<Kid, SignerError> {
        let key_type = match private.algorithm() {
            SignatureAlgorithm::EcdsaP384Sha384 => KeyType::P384,
            SignatureAlgorithm::Ed25519 => KeyType::Ed25519,
        };
        let public =
            PublicKey::from_raw(key_type, private.raw_public_key()).map_err(SignerError::Key)?;
        let kid = public.kid();
        if self.keys.contains_key(&kid) {
            return Err(SignerError::DuplicateKey(kid));
        }
        self.keys.insert(
            kid,
            SoftwareKey {
                private,
                public,
                purpose,
            },
        );
        Ok(kid)
    }
}

impl Default for SoftwareSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.keys.iter().map(|(kid, key)| (kid, key.purpose)))
            .finish()
    }
}

impl Signer for SoftwareSigner {
    fn public_key(&self, kid: &Kid) -> Option<PublicKey> {
        self.keys.get(kid).map(|k| k.public.clone())
    }
    fn purpose(&self, kid: &Kid) -> Option<KeyPurpose> {
        self.keys.get(kid).map(|k| k.purpose)
    }

    fn sign(&self, kid: &Kid, domain: Domain, payload: &[u8]) -> Result<Signature, SignerError> {
        let key = self.keys.get(kid).ok_or(SignerError::UnknownKey(*kid))?;
        if !domain.signed_by(key.purpose) {
            return Err(SignerError::WrongPurpose {
                purpose: key.purpose,
                domain,
            });
        }
        let bytes = key
            .private
            .sign(&self.rng, &domain.message(payload))
            .map_err(|e| SignerError::Failed(e.0))?;
        Signature::new(*kid, key.private.algorithm(), bytes)
    }

    fn sign_x509(&self, kid: &Kid, tbs: &[u8]) -> Result<Vec<u8>, SignerError> {
        let key = self.keys.get(kid).ok_or(SignerError::UnknownKey(*kid))?;
        if !signs_x509(key.purpose) {
            return Err(SignerError::NotACertificateKey(key.purpose));
        }
        if tbs.first() != Some(&DER_SEQUENCE) {
            return Err(SignerError::NotX509);
        }
        key.private
            .sign_x509(&self.rng, tbs)
            .map_err(|e| SignerError::Failed(e.0))
    }
}

fn check_purpose(purpose: KeyPurpose, algorithm: SignatureAlgorithm) -> Result<(), SignerError> {
    let key_alg = algorithm.key_algorithm();
    purpose
        .allows(key_alg)
        .then_some(())
        .ok_or(SignerError::Key(KeyError::AlgorithmNotAllowed {
            purpose,
            algorithm: key_alg,
        }))
}

/// A signing operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerError {
    /// The signer does not hold this key.
    UnknownKey(Kid),
    /// The signer already holds this key.
    DuplicateKey(Kid),
    /// The key's purpose may not sign for this domain.
    WrongPurpose {
        /// The key's purpose.
        purpose: KeyPurpose,
        /// The requested domain.
        domain: Domain,
    },
    /// A key-inventory rule was broken.
    Key(KeyError),
    /// The private key is not a valid unencrypted PKCS#8 key.
    BadKeyEncoding,
    /// The signature is not the algorithm's exact length.
    BadSignatureLength,
    /// A key of this purpose may not sign X.509 structures.
    NotACertificateKey(KeyPurpose),
    /// The message to sign as X.509 is not a DER `SEQUENCE`.
    NotX509,
    /// The cryptographic back end failed.
    Failed(&'static str),
}

crate::impl_display_error!(SignerError {
    Self::UnknownKey(kid) => "no key {kid}",
    Self::DuplicateKey(kid) => "key {kid} is already held",
    Self::WrongPurpose { purpose, domain } => "a {purpose} key may not sign {domain}",
    Self::Key(e) => "{e}",
    Self::BadKeyEncoding => "not an unencrypted PKCS#8 key of the stated algorithm, or its halves disagree",
    Self::BadSignatureLength => "the signature has the wrong length",
    Self::NotACertificateKey(purpose) => "a {purpose} key may not sign certificates",
    Self::NotX509 => "the message is not a DER X.509 structure",
    Self::Failed(what) => "{what}",
});
