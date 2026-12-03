//! Feature-gated PKCS#11 / HSM [`Signer`] adapter (`pkcs11` feature, #224).

#![forbid(unsafe_code)]

mod native;
pub use native::CryptokiProvider;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};

use zeroize::Zeroizing;

use super::Domain;
use super::crypto::{self, PrivateKey, Rng};
use super::key::{KeyError, KeyPurpose, KeyType, Kid, PublicKey, SignatureAlgorithm};
use super::signer::{Signature, Signer, SignerError, signs_x509};

const DER_SEQUENCE: u8 = 0x30;

/// PKCS#11 signing mechanisms supported by Palisade (ADR 0008, #224).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pkcs11Mechanism {
    /// `CKM_ECDSA_SHA384` over NIST P-384, producing 96-byte fixed `r ‖ s`.
    EcdsaSha384,
    /// `CKM_EDDSA` (pure Ed25519), producing a 64-byte signature.
    Eddsa,
}

impl Pkcs11Mechanism {
    /// The PKCS#11 mechanism corresponding to `algorithm`.
    #[must_use]
    pub const fn for_algorithm(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::EcdsaP384Sha384 => Self::EcdsaSha384,
            SignatureAlgorithm::Ed25519 => Self::Eddsa,
        }
    }
}

/// Identifies one asymmetric key object on a PKCS#11 token slot.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pkcs11KeyHandle {
    /// PKCS#11 slot ID (`CK_SLOT_ID`).
    pub slot_id: u64,
    /// Token label (`CK_TOKEN_INFO::label`).
    pub token_label: String,
    /// Object label (`CKA_LABEL`).
    pub object_label: String,
    /// Optional object identifier (`CKA_ID`).
    pub cka_id: Vec<u8>,
}

impl Pkcs11KeyHandle {
    /// Creates a handle for a key object on `slot_id`.
    #[must_use]
    pub fn new(
        slot_id: u64,
        token_label: impl Into<String>,
        object_label: impl Into<String>,
        cka_id: Vec<u8>,
    ) -> Self {
        Self {
            slot_id,
            token_label: token_label.into(),
            object_label: object_label.into(),
            cka_id,
        }
    }
}

/// Errors from a [`Pkcs11Provider`] or [`Pkcs11Signer`] registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pkcs11Error {
    /// The requested slot or token label is not present.
    SlotNotFound(u64),
    /// The token user session is not logged in or the PIN was rejected.
    AuthFailed,
    /// No key object matches the handle (`CKR_KEY_HANDLE_INVALID`).
    ObjectNotFound(String),
    /// A key-inventory rule was violated.
    Key(KeyError),
    /// This key ID is already registered on the signer.
    DuplicateKey(Kid),
    /// The PKCS#11 module returned an error (`CKR_*`).
    Module(String),
}

crate::impl_display_error!(Pkcs11Error {
    Self::SlotNotFound(slot) => "PKCS#11 slot {slot} not found",
    Self::AuthFailed => "PKCS#11 token login failed",
    Self::ObjectNotFound(label) => "PKCS#11 key object not found: {label}",
    Self::Key(e) => "{e}",
    Self::DuplicateKey(kid) => "PKCS#11 key {kid} is already registered",
    Self::Module(msg) => "PKCS#11 module error: {msg}",
});

/// Pluggable PKCS#11 module / HSM session seam (#224).
pub trait Pkcs11Provider: Send + Sync {
    /// Reads the public key of `handle` from the token as canonical DER SPKI.
    fn public_key(&self, handle: &Pkcs11KeyHandle) -> Result<PublicKey, Pkcs11Error>;
    /// Signs `message` inside the token using `handle` and `mechanism`.
    fn sign(
        &self,
        handle: &Pkcs11KeyHandle,
        mechanism: Pkcs11Mechanism,
        message: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error>;
}

/// Metadata binding one Palisade [`Kid`] to a PKCS#11 token object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pkcs11KeyBinding {
    /// The slot and object coordinates on the token.
    pub handle: Pkcs11KeyHandle,
    /// The certified public key read from the token.
    pub public_key: PublicKey,
    /// The single Palisade purpose authorised for this key.
    pub purpose: KeyPurpose,
    /// The signature algorithm used with this key.
    pub algorithm: SignatureAlgorithm,
}

/// A [`Signer`] backed by a [`Pkcs11Provider`] (HSM or SoftHSM2, #224).
pub struct Pkcs11Signer<P> {
    provider: P,
    keys: BTreeMap<Kid, Pkcs11KeyBinding>,
}

impl<P: Pkcs11Provider> Pkcs11Signer<P> {
    /// Creates an empty PKCS#11-backed signer around `provider`.
    #[must_use]
    pub const fn new(provider: P) -> Self {
        Self {
            provider,
            keys: BTreeMap::new(),
        }
    }

    /// Registers a token key object for `purpose` and `algorithm`.
    pub fn register(
        &mut self,
        handle: Pkcs11KeyHandle,
        purpose: KeyPurpose,
        algorithm: SignatureAlgorithm,
    ) -> Result<Kid, Pkcs11Error> {
        let key_alg = algorithm.key_algorithm();
        if !purpose.allows(key_alg) {
            return Err(Pkcs11Error::Key(KeyError::AlgorithmNotAllowed {
                purpose,
                algorithm: key_alg,
            }));
        }
        let public_key = self.provider.public_key(&handle)?;
        if key_alg.key_type() != public_key.key_type() {
            return Err(Pkcs11Error::Key(KeyError::KeyTypeMismatch));
        }
        let kid = public_key.kid();
        if self.keys.contains_key(&kid) {
            return Err(Pkcs11Error::DuplicateKey(kid));
        }
        self.keys.insert(
            kid,
            Pkcs11KeyBinding {
                handle,
                public_key,
                purpose,
                algorithm,
            },
        );
        Ok(kid)
    }

    fn sign_verified(
        &self,
        kid: Kid,
        binding: &Pkcs11KeyBinding,
        message: &[u8],
    ) -> Result<Signature, SignerError> {
        let mechanism = Pkcs11Mechanism::for_algorithm(binding.algorithm);
        let bytes = self
            .provider
            .sign(&binding.handle, mechanism, message)
            .map_err(|_| SignerError::Failed("PKCS#11 signing failed"))?;
        let signature = Signature::new(kid, binding.algorithm, bytes)?;
        if !crypto::verify(
            binding.algorithm,
            binding.public_key.raw(),
            message,
            signature.bytes(),
        ) {
            return Err(SignerError::Failed(
                "PKCS#11 signature does not match registered key",
            ));
        }
        Ok(signature)
    }

    /// Returns the registered binding for `kid`, if present.
    #[must_use]
    pub fn binding(&self, kid: &Kid) -> Option<&Pkcs11KeyBinding> {
        self.keys.get(kid)
    }
    /// The IDs of all registered PKCS#11 keys, in ascending order.
    pub fn kids(&self) -> impl Iterator<Item = Kid> + '_ {
        self.keys.keys().copied()
    }
    /// Shared access to the underlying PKCS#11 provider.
    #[must_use]
    pub const fn provider(&self) -> &P {
        &self.provider
    }
}

impl<P> fmt::Debug for Pkcs11Signer<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map()
            .entries(self.keys.iter().map(|(kid, b)| {
                (
                    kid,
                    (
                        b.purpose,
                        b.handle.slot_id,
                        b.handle.token_label.as_str(),
                        b.handle.object_label.as_str(),
                    ),
                )
            }))
            .finish()
    }
}

impl<P: Pkcs11Provider> Signer for Pkcs11Signer<P> {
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
        self.sign_verified(*kid, binding, &domain.message(payload))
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
        Ok(crypto::ecdsa_fixed_to_der(
            self.sign_verified(*kid, binding, tbs)?.bytes(),
        ))
    }
}

struct TokenObject {
    private: PrivateKey,
    public: PublicKey,
}

struct SimulatedSlot {
    token_label: String,
    user_pin: Zeroizing<Vec<u8>>,
    logged_in: bool,
    objects: BTreeMap<(String, Vec<u8>), TokenObject>,
}

/// Deterministic in-memory PKCS#11 token simulator for tests.
pub struct InMemoryPkcs11Provider {
    rng: Rng,
    slots: Mutex<BTreeMap<u64, SimulatedSlot>>,
}

impl InMemoryPkcs11Provider {
    /// Creates an empty simulated PKCS#11 module with no initialised slots.
    #[must_use]
    pub fn new() -> Self {
        Self {
            rng: Rng::new(),
            slots: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock_slots(&self) -> Result<MutexGuard<'_, BTreeMap<u64, SimulatedSlot>>, Pkcs11Error> {
        self.slots
            .lock()
            .map_err(|_| Pkcs11Error::Module("PKCS#11 lock poisoned".to_owned()))
    }

    /// Initialises a simulated token slot with `token_label` and `user_pin`.
    pub fn init_slot(
        &self,
        slot_id: u64,
        token_label: impl Into<String>,
        user_pin: &[u8],
    ) -> Result<(), Pkcs11Error> {
        if user_pin.is_empty() {
            return Err(Pkcs11Error::Module(
                "token PIN must not be empty".to_owned(),
            ));
        }
        let mut slots = self.lock_slots()?;
        if slots.contains_key(&slot_id) {
            return Err(Pkcs11Error::Module(format!(
                "slot {slot_id} is already initialised"
            )));
        }
        slots.insert(
            slot_id,
            SimulatedSlot {
                token_label: token_label.into(),
                user_pin: Zeroizing::new(user_pin.to_vec()),
                logged_in: false,
                objects: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Opens an authenticated `CKU_USER` session on `slot_id`.
    pub fn login(&self, slot_id: u64, user_pin: &[u8]) -> Result<(), Pkcs11Error> {
        let mut slots = self.lock_slots()?;
        let slot = slots
            .get_mut(&slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(slot_id))?;
        if !crypto::constant_time_eq(slot.user_pin.as_slice(), user_pin) {
            return Err(Pkcs11Error::AuthFailed);
        }
        slot.logged_in = true;
        Ok(())
    }

    /// Logs out of `slot_id` (`C_Logout`), blocking subsequent signing until [`Self::login`] succeeds.
    pub fn logout(&self, slot_id: u64) -> Result<(), Pkcs11Error> {
        let mut slots = self.lock_slots()?;
        slots
            .get_mut(&slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(slot_id))?
            .logged_in = false;
        Ok(())
    }

    /// Generates a non-exportable key pair inside `handle`'s token slot.
    pub fn generate_keypair(
        &self,
        handle: &Pkcs11KeyHandle,
        algorithm: SignatureAlgorithm,
    ) -> Result<PublicKey, Pkcs11Error> {
        let private = PrivateKey::generate(algorithm, &self.rng)
            .map_err(|e| Pkcs11Error::Module(e.0.into()))?;
        let key_type = match algorithm {
            SignatureAlgorithm::EcdsaP384Sha384 => KeyType::P384,
            SignatureAlgorithm::Ed25519 => KeyType::Ed25519,
        };
        let public =
            PublicKey::from_raw(key_type, private.raw_public_key()).map_err(Pkcs11Error::Key)?;
        let mut slots = self.lock_slots()?;
        let slot = slots
            .get_mut(&handle.slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(handle.slot_id))?;
        if slot.token_label != handle.token_label {
            return Err(Pkcs11Error::ObjectNotFound(handle.object_label.clone()));
        }
        if !slot.logged_in {
            return Err(Pkcs11Error::AuthFailed);
        }
        let key = (handle.object_label.clone(), handle.cka_id.clone());
        if slot.objects.contains_key(&key) {
            return Err(Pkcs11Error::Module(format!(
                "PKCS#11 object already exists: {}",
                handle.object_label
            )));
        }
        slot.objects.insert(
            key,
            TokenObject {
                private,
                public: public.clone(),
            },
        );
        Ok(public)
    }
}

impl Default for InMemoryPkcs11Provider {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for InMemoryPkcs11Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryPkcs11Provider")
            .finish_non_exhaustive()
    }
}

impl Pkcs11Provider for InMemoryPkcs11Provider {
    fn public_key(&self, handle: &Pkcs11KeyHandle) -> Result<PublicKey, Pkcs11Error> {
        let slots = self.lock_slots()?;
        let slot = slots
            .get(&handle.slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(handle.slot_id))?;
        if slot.token_label != handle.token_label {
            return Err(Pkcs11Error::ObjectNotFound(handle.object_label.clone()));
        }
        slot.objects
            .get(&(handle.object_label.clone(), handle.cka_id.clone()))
            .map(|o| o.public.clone())
            .ok_or_else(|| Pkcs11Error::ObjectNotFound(handle.object_label.clone()))
    }

    fn sign(
        &self,
        handle: &Pkcs11KeyHandle,
        mechanism: Pkcs11Mechanism,
        message: &[u8],
    ) -> Result<Vec<u8>, Pkcs11Error> {
        let slots = self.lock_slots()?;
        let slot = slots
            .get(&handle.slot_id)
            .ok_or(Pkcs11Error::SlotNotFound(handle.slot_id))?;
        if slot.token_label != handle.token_label {
            return Err(Pkcs11Error::ObjectNotFound(handle.object_label.clone()));
        }
        if !slot.logged_in {
            return Err(Pkcs11Error::AuthFailed);
        }
        let obj = slot
            .objects
            .get(&(handle.object_label.clone(), handle.cka_id.clone()))
            .ok_or_else(|| Pkcs11Error::ObjectNotFound(handle.object_label.clone()))?;
        if Pkcs11Mechanism::for_algorithm(obj.private.algorithm()) != mechanism {
            return Err(Pkcs11Error::Module(
                "mechanism does not match token key type".to_owned(),
            ));
        }
        obj.private
            .sign(&self.rng, message)
            .map_err(|e| Pkcs11Error::Module(e.0.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_login_signing_and_logout_enforced() {
        let hsm = InMemoryPkcs11Provider::new();
        hsm.init_slot(0, "palisade-hsm", b"123456").unwrap();
        let h = Pkcs11KeyHandle::new(0, "palisade-hsm", "policy-active", vec![0x01]);
        assert_eq!(
            hsm.generate_keypair(&h, SignatureAlgorithm::EcdsaP384Sha384)
                .unwrap_err(),
            Pkcs11Error::AuthFailed
        );
        assert_eq!(
            hsm.login(0, b"wrong-pin").unwrap_err(),
            Pkcs11Error::AuthFailed
        );
        hsm.login(0, b"123456").unwrap();
        hsm.generate_keypair(&h, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let mut signer = Pkcs11Signer::new(hsm);
        let kid = signer
            .register(
                h,
                KeyPurpose::PolicySigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let sig = signer.sign(&kid, Domain::Policy, b"bundle").unwrap();
        assert_eq!(sig.bytes().len(), 96);
        assert!(signer.public_key(&kid).unwrap().verify(
            sig.algorithm(),
            Domain::Policy,
            b"bundle",
            sig.bytes()
        ));
        let dbg = format!("{signer:?}");
        assert!(!dbg.contains("123456") && dbg.contains("policy-active"));
        signer.provider().logout(0).unwrap();
        assert!(matches!(
            signer.sign(&kid, Domain::Policy, b"bundle"),
            Err(SignerError::Failed(_))
        ));
    }

    #[test]
    fn pkcs11_signer_enforces_purpose_and_x509_separation() {
        let hsm = InMemoryPkcs11Provider::new();
        hsm.init_slot(1, "ca-token", b"token-pin").unwrap();
        hsm.login(1, b"token-pin").unwrap();
        let issuing_h = Pkcs11KeyHandle::new(1, "ca-token", "issuing-ca", vec![0x10]);
        let unlock_h = Pkcs11KeyHandle::new(1, "ca-token", "unlock-ed", vec![0x20]);
        hsm.generate_keypair(&issuing_h, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        hsm.generate_keypair(&unlock_h, SignatureAlgorithm::Ed25519)
            .unwrap();
        let mut signer = Pkcs11Signer::new(hsm);
        let issuing_kid = signer
            .register(
                issuing_h,
                KeyPurpose::IssuingCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let unlock_kid = signer
            .register(
                unlock_h,
                KeyPurpose::UnlockToken,
                SignatureAlgorithm::Ed25519,
            )
            .unwrap();
        assert_eq!(
            signer
                .sign_x509(&issuing_kid, b"not-a-sequence")
                .unwrap_err(),
            SignerError::NotX509
        );
        let tbs = [0x30, 0x05, 0x02, 0x01, 0x01, 0x05, 0x00];
        let der_sig = signer.sign_x509(&issuing_kid, &tbs).unwrap();
        assert!(crypto::verify_p384_der(
            signer.public_key(&issuing_kid).unwrap().raw(),
            &tbs,
            &der_sig
        ));
        assert_eq!(
            signer.sign_x509(&unlock_kid, &tbs).unwrap_err(),
            SignerError::NotACertificateKey(KeyPurpose::UnlockToken)
        );
        assert_eq!(
            signer.sign(&unlock_kid, Domain::Policy, b"x").unwrap_err(),
            SignerError::WrongPurpose {
                purpose: KeyPurpose::UnlockToken,
                domain: Domain::Policy
            }
        );
    }

    #[cfg(feature = "issuance")]
    #[test]
    fn pkcs11_signer_issues_ca_and_crl() {
        use crate::events::Timestamp;
        use crate::pki::Validity;
        use crate::pki::issue::{CaCertificate, RevocationReason, Revoked, revocation_list};
        use std::str::FromStr;

        let hsm = InMemoryPkcs11Provider::new();
        hsm.init_slot(2, "root-token", b"root-pin").unwrap();
        hsm.login(2, b"root-pin").unwrap();
        let root_h = Pkcs11KeyHandle::new(2, "root-token", "root-ca", vec![0x01]);
        let issuing_h = Pkcs11KeyHandle::new(2, "root-token", "issuing-ca", vec![0x02]);
        hsm.generate_keypair(&root_h, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        hsm.generate_keypair(&issuing_h, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let mut signer = Pkcs11Signer::new(hsm);
        let root_kid = signer
            .register(
                root_h,
                KeyPurpose::RootCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let issuing_kid = signer
            .register(
                issuing_h,
                KeyPurpose::IssuingCa,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let ts = |s| Timestamp::from_str(s).unwrap();
        let validity = Validity::new(
            ts("2026-01-01T00:00:00.000000Z"),
            ts("2030-01-01T00:00:00.000000Z"),
        )
        .unwrap();
        let root =
            CaCertificate::self_signed_root(&signer, &root_kid, "Palisade HSM Root", validity)
                .unwrap();
        let issuing = CaCertificate::issuing_ca(
            &signer,
            &root,
            &signer.public_key(&issuing_kid).unwrap(),
            "Palisade HSM Issuing CA",
            validity,
        )
        .unwrap();
        let crl = revocation_list(
            &signer,
            &root,
            1,
            ts("2026-06-01T00:00:00.000000Z"),
            ts("2026-06-08T00:00:00.000000Z"),
            &[Revoked {
                serial: issuing.serial().to_vec(),
                revoked_at: ts("2026-06-01T00:00:00.000000Z"),
                reason: Some(RevocationReason::CaCompromise),
            }],
        )
        .unwrap();
        assert!(!crl.is_empty());
    }
}
