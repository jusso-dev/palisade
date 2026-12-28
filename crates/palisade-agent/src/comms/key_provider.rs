//! Device private-key protection abstraction (#223): software-protected keys
//! (sealed by machine DPAPI on Windows) and non-exportable Windows TPM 2.0
//! CNG Key Storage Provider (`platform-crypto-provider`) keys.
//!
//! Every signing operation goes through [`DeviceKey`] (which extends
//! [`DeviceSigner`]), so enrolment proofs of possession, certificate renewal,
//! and TLS 1.2/1.3 `CertificateVerify` signatures all work identically whether
//! the private key lives in software or inside a TPM 2.0 chip.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use palisade_proto::comms::{Base64, KeyProtection};
use palisade_proto::pki::leaf_key::{DeviceSigner, LeafKey, Pkcs8, fixed_ecdsa_to_der};
use palisade_proto::pki::{PublicKey, SignerError};
use serde::{Deserialize, Serialize};

/// Storage provider identifier for Windows TPM 2.0 CNG KSP non-exportable keys.
pub const TPM_KSP_PROVIDER: &str = "platform-crypto-provider";

/// Prefix for unique per-generation TPM 2.0 CNG key container names.
pub const TPM_KEY_NAME_PREFIX: &str = "palisade-device-identity";

/// Allocates a unique per-generation TPM 2.0 CNG key container name so
/// enrolment, re-enrolment, and renewal never collide with or overwrite an
/// active predecessor key (#223).
///
/// # Errors
///
/// Returns an error if the OS secure random source fails.
pub fn allocate_tpm_key_name() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    super::tls::provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| "secure random source failed while allocating TPM key name".to_owned())?;
    let mut suffix = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(suffix, "{b:02x}");
    }
    Ok(format!("{TPM_KEY_NAME_PREFIX}-{suffix}"))
}

/// Domain separator for enrolment proof of possession (matches `palisade-proto`).
#[cfg(windows)]
const ENROL_DOMAIN: &[u8] = b"palisade-enrol-v1\0";
/// Domain separator for renewal proof of possession (matches `palisade-proto`).
#[cfg(windows)]
const RENEW_DOMAIN: &[u8] = b"palisade-renew-v1\0";
/// Domain separator for signed `agent.chain_reset` attestations (matches `palisade-proto`).
#[cfg(windows)]
const CHAIN_RESET_DOMAIN: &[u8] = b"palisade-chain-reset-v1\0";

/// Non-secret reference to a persisted hardware-protected device key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwareKeyHandle {
    /// Storage provider identifier (e.g. [`TPM_KSP_PROVIDER`]).
    pub provider: String,
    /// Persisted key container name inside the provider.
    pub key_name: String,
    /// Cached DER `SubjectPublicKeyInfo` of the hardware key.
    pub spki_der: Base64<{ palisade_proto::pki::key::MAX_SPKI_LEN }>,
}

/// Key material persisted inside the sealed device identity file.
pub enum PersistedKeyMaterial {
    /// Software-protected PKCS#8 private key (wiped on drop, sealed by DPAPI).
    Software(Pkcs8),
    /// Non-exportable hardware key reference (private material stays in TPM).
    Hardware(HardwareKeyHandle),
}

impl PersistedKeyMaterial {
    /// Returns the protection level of this persisted key material.
    #[must_use]
    pub const fn key_protection(&self) -> KeyProtection {
        match self {
            Self::Software(_) => KeyProtection::Software,
            Self::Hardware(_) => KeyProtection::Hardware,
        }
    }

    /// Returns the hardware key handle when this material is hardware-backed.
    #[must_use]
    pub const fn hardware_handle(&self) -> Option<&HardwareKeyHandle> {
        match self {
            Self::Software(_) => None,
            Self::Hardware(handle) => Some(handle),
        }
    }
}

impl fmt::Debug for PersistedKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Software(_) => f.write_str("PersistedKeyMaterial::Software([REDACTED])"),
            Self::Hardware(h) => f
                .debug_struct("PersistedKeyMaterial::Hardware")
                .field("provider", &h.provider)
                .field("key_name", &h.key_name)
                .finish_non_exhaustive(),
        }
    }
}

/// A live device signing key that knows whether it is hardware- or
/// software-protected.
pub trait DeviceKey: DeviceSigner + Send + Sync + fmt::Debug {
    /// Reports whether the private key is protected by hardware (TPM 2.0 KSP)
    /// or software storage.
    fn key_protection(&self) -> KeyProtection;
}

impl DeviceKey for LeafKey {
    fn key_protection(&self) -> KeyProtection {
        KeyProtection::Software
    }
}

/// A newly generated device key paired with what must be persisted in the
/// sealed identity file.
#[derive(Debug)]
pub struct ProvisionedKey {
    /// Live signing handle.
    pub key: Arc<dyn DeviceKey>,
    /// Material to persist inside the identity store.
    pub material: PersistedKeyMaterial,
}

/// Strategy for generating and reloading device keys (#223).
pub trait DeviceKeyProvider: Send + Sync + fmt::Debug {
    /// Generates a new ECDSA P-384 device key using `key_name` as the container
    /// name when backed by a hardware KSP.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if key creation fails (or if hardware
    /// protection was required and no TPM 2.0 KSP is available).
    fn generate(&self, key_name: &str) -> Result<ProvisionedKey, String>;

    /// Reloads a previously persisted key from `material`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if the key cannot be opened or verified.
    fn load(&self, material: &PersistedKeyMaterial) -> Result<Arc<dyn DeviceKey>, String>;

    /// Deletes a persisted hardware key container (for example after a
    /// replacement identity has been durably committed, or when a staged key is
    /// abandoned before use).
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if hardware key deletion fails.
    fn delete(&self, _handle: &HardwareKeyHandle) -> Result<(), String> {
        Ok(())
    }
}

/// Always provisions software ECDSA P-384 keys ([`LeafKey`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareKeyProvider;

impl DeviceKeyProvider for SoftwareKeyProvider {
    fn generate(&self, _key_name: &str) -> Result<ProvisionedKey, String> {
        let (key, pkcs8) = LeafKey::generate().map_err(|e| e.to_string())?;
        Ok(ProvisionedKey {
            key: Arc::new(key),
            material: PersistedKeyMaterial::Software(pkcs8),
        })
    }

    fn load(&self, material: &PersistedKeyMaterial) -> Result<Arc<dyn DeviceKey>, String> {
        match material {
            PersistedKeyMaterial::Software(pkcs8) => {
                let key = LeafKey::from_pkcs8(pkcs8).map_err(|e| e.to_string())?;
                Ok(Arc::new(key))
            }
            PersistedKeyMaterial::Hardware(_) => {
                Err("software key provider cannot open a hardware key handle".to_owned())
            }
        }
    }
}

/// Hardware-backed device key persisted in the Windows TPM 2.0 CNG KSP.
pub struct HardwareDeviceKey {
    handle: HardwareKeyHandle,
    public: PublicKey,
}

impl fmt::Debug for HardwareDeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardwareDeviceKey")
            .field("provider", &self.handle.provider)
            .field("key_name", &self.handle.key_name)
            .field("kid", &self.public.kid())
            .finish()
    }
}

impl HardwareDeviceKey {
    /// Opens an existing persisted hardware key handle and verifies its
    /// cached SPKI is a valid NIST P-384 public key.
    ///
    /// # Errors
    ///
    /// Returns an error if the platform does not support the CNG TPM KSP or
    /// the persisted key cannot be opened.
    pub fn open(handle: HardwareKeyHandle) -> Result<Self, String> {
        let public = PublicKey::from_spki_der(handle.spki_der.as_bytes())
            .map_err(|e| format!("invalid hardware key SPKI: {e}"))?;
        if public.key_type() != palisade_proto::pki::KeyType::P384 {
            return Err("hardware device key must be ECDSA P-384".to_owned());
        }
        #[cfg(windows)]
        {
            let live_spki = crate::ffi::cng::open_p384_key_spki(&handle.key_name)
                .map_err(|e| format!("cannot open TPM CNG key `{}`: {e}", handle.key_name))?;
            if live_spki != handle.spki_der.as_bytes() {
                return Err(format!(
                    "TPM CNG key `{}` public key does not match stored identity",
                    handle.key_name
                ));
            }
            Ok(Self { handle, public })
        }
        #[cfg(not(windows))]
        {
            let _ = (&handle, &public);
            Err("TPM 2.0 CNG hardware keys are only supported on Windows".to_owned())
        }
    }

    #[cfg(windows)]
    fn sign_domain(&self, domain: &[u8], payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let mut message = Vec::with_capacity(domain.len() + payload.len());
        message.extend_from_slice(domain);
        message.extend_from_slice(payload);
        crate::ffi::cng::sign_p384_sha384_fixed(&self.handle.key_name, &message)
            .map_err(|_| SignerError::Failed("CNG TPM signing failed"))
    }
}

impl DeviceSigner for HardwareDeviceKey {
    fn public_key(&self) -> &PublicKey {
        &self.public
    }

    fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        #[cfg(windows)]
        {
            self.sign_domain(ENROL_DOMAIN, payload)
        }
        #[cfg(not(windows))]
        {
            let _ = payload;
            Err(SignerError::Failed("TPM 2.0 CNG signing requires Windows"))
        }
    }

    fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        #[cfg(windows)]
        {
            self.sign_domain(RENEW_DOMAIN, payload)
        }
        #[cfg(not(windows))]
        {
            let _ = payload;
            Err(SignerError::Failed("TPM 2.0 CNG signing requires Windows"))
        }
    }

    fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        #[cfg(windows)]
        {
            self.sign_domain(CHAIN_RESET_DOMAIN, payload)
        }
        #[cfg(not(windows))]
        {
            let _ = payload;
            Err(SignerError::Failed("TPM 2.0 CNG signing requires Windows"))
        }
    }

    fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
        #[cfg(windows)]
        {
            let fixed = crate::ffi::cng::sign_p384_sha384_fixed(&self.handle.key_name, message)
                .map_err(|_| SignerError::Failed("CNG TPM TLS signing failed"))?;
            fixed_ecdsa_to_der(&fixed)
        }
        #[cfg(not(windows))]
        {
            let _ = (message, fixed_ecdsa_to_der);
            Err(SignerError::Failed(
                "TPM 2.0 CNG TLS signing requires Windows",
            ))
        }
    }
}

impl DeviceKey for HardwareDeviceKey {
    fn key_protection(&self) -> KeyProtection {
        KeyProtection::Hardware
    }
}

/// Platform-aware key provider: prefers Windows TPM 2.0 CNG KSP non-exportable
/// keys and falls back to software keys unless `require_hardware` is set (#223).
#[derive(Clone, Copy, Debug, Default)]
pub struct PlatformKeyProvider {
    /// When `true`, refuse to fall back to software keys if TPM 2.0 KSP is
    /// unavailable.
    pub require_hardware: bool,
}

impl DeviceKeyProvider for PlatformKeyProvider {
    fn generate(&self, key_name: &str) -> Result<ProvisionedKey, String> {
        #[cfg(windows)]
        {
            match crate::ffi::cng::create_p384_key(key_name) {
                Ok(spki_der) => {
                    let public = PublicKey::from_spki_der(&spki_der)
                        .map_err(|e| format!("TPM generated invalid SPKI: {e}"))?;
                    let handle = HardwareKeyHandle {
                        provider: TPM_KSP_PROVIDER.to_owned(),
                        key_name: key_name.to_owned(),
                        spki_der: Base64::new(spki_der)
                            .map_err(|e| format!("TPM SPKI exceeds wire bound: {e}"))?,
                    };
                    let key = HardwareDeviceKey {
                        handle: handle.clone(),
                        public,
                    };
                    return Ok(ProvisionedKey {
                        key: Arc::new(key),
                        material: PersistedKeyMaterial::Hardware(handle),
                    });
                }
                Err(e) if self.require_hardware => {
                    return Err(format!(
                        "hardware TPM 2.0 key required, but CNG KSP failed: {e}"
                    ));
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "TPM 2.0 CNG KSP unavailable; falling back to software device key"
                    );
                }
            }
        }
        #[cfg(not(windows))]
        if self.require_hardware {
            return Err("hardware TPM 2.0 key required, but this OS has no CNG TPM KSP".to_owned());
        }
        SoftwareKeyProvider.generate(key_name)
    }

    fn load(&self, material: &PersistedKeyMaterial) -> Result<Arc<dyn DeviceKey>, String> {
        match material {
            PersistedKeyMaterial::Software(_) => SoftwareKeyProvider.load(material),
            PersistedKeyMaterial::Hardware(handle) => {
                let key = HardwareDeviceKey::open(handle.clone())?;
                Ok(Arc::new(key))
            }
        }
    }

    fn delete(&self, handle: &HardwareKeyHandle) -> Result<(), String> {
        #[cfg(windows)]
        {
            if handle.provider == TPM_KSP_PROVIDER {
                crate::ffi::cng::delete_key(&handle.key_name)
                    .map_err(|e| format!("cannot delete TPM CNG key `{}`: {e}", handle.key_name))?;
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = handle;
            Ok(())
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Deterministic test-only hardware key backed by a simulated non-overwriting
    /// TPM container store. Every signing call resolves `key_name` from `store`
    /// just like [`HardwareDeviceKey`] re-opens by container name in CNG.
    pub(crate) struct MockHardwareKey {
        key_name: String,
        public: PublicKey,
        store: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    }

    impl fmt::Debug for MockHardwareKey {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("MockHardwareKey")
                .field("key_name", &self.key_name)
                .field("kid", &self.public.kid())
                .finish()
        }
    }

    impl MockHardwareKey {
        fn with_leaf<T>(
            &self,
            f: impl FnOnce(&LeafKey) -> Result<T, SignerError>,
        ) -> Result<T, SignerError> {
            let guard = self
                .store
                .lock()
                .map_err(|_| SignerError::Failed("mock TPM store poisoned"))?;
            let pkcs8 = guard
                .get(&self.key_name)
                .ok_or(SignerError::Failed("mock TPM key missing or deleted"))?;
            let leaf = LeafKey::from_pkcs8(&Pkcs8::new(pkcs8.clone()))
                .map_err(|_| SignerError::Failed("mock TPM key corrupt"))?;
            if leaf.public_key().spki_der() != self.public.spki_der() {
                return Err(SignerError::Failed("mock TPM key overwritten"));
            }
            f(&leaf)
        }
    }

    impl DeviceSigner for MockHardwareKey {
        fn public_key(&self) -> &PublicKey {
            &self.public
        }

        fn sign_enrolment(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.with_leaf(|leaf| leaf.sign_enrolment(payload))
        }

        fn sign_renewal(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.with_leaf(|leaf| leaf.sign_renewal(payload))
        }

        fn sign_chain_reset(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.with_leaf(|leaf| leaf.sign_chain_reset(payload))
        }

        fn sign_tls(&self, message: &[u8]) -> Result<Vec<u8>, SignerError> {
            self.with_leaf(|leaf| leaf.sign_tls(message))
        }
    }

    impl DeviceKey for MockHardwareKey {
        fn key_protection(&self) -> KeyProtection {
            KeyProtection::Hardware
        }
    }

    #[derive(Debug, Default)]
    pub(crate) struct MockHardwareKeyProvider {
        keys: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        deleted: Mutex<Vec<String>>,
    }

    impl MockHardwareKeyProvider {
        pub(crate) fn live_key_names(&self) -> Vec<String> {
            self.keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
                .cloned()
                .collect()
        }

        pub(crate) fn deleted_key_names(&self) -> Vec<String> {
            self.deleted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl DeviceKeyProvider for MockHardwareKeyProvider {
        fn generate(&self, key_name: &str) -> Result<ProvisionedKey, String> {
            let mut guard = self
                .keys
                .lock()
                .map_err(|_| "mock TPM store poisoned".to_owned())?;
            if guard.contains_key(key_name) {
                return Err(format!(
                    "TPM container `{key_name}` already exists (overwrite forbidden)"
                ));
            }
            let (leaf, pkcs8) = LeafKey::generate().map_err(|e| e.to_string())?;
            let public = leaf.public_key().clone();
            let spki_der = Base64::new(public.spki_der().to_vec()).map_err(|e| e.to_string())?;
            guard.insert(key_name.to_owned(), pkcs8.expose().to_vec());
            drop(guard);
            let handle = HardwareKeyHandle {
                provider: TPM_KSP_PROVIDER.to_owned(),
                key_name: key_name.to_owned(),
                spki_der,
            };
            Ok(ProvisionedKey {
                key: Arc::new(MockHardwareKey {
                    key_name: key_name.to_owned(),
                    public,
                    store: Arc::clone(&self.keys),
                }),
                material: PersistedKeyMaterial::Hardware(handle),
            })
        }

        fn load(&self, material: &PersistedKeyMaterial) -> Result<Arc<dyn DeviceKey>, String> {
            match material {
                PersistedKeyMaterial::Software(_) => SoftwareKeyProvider.load(material),
                PersistedKeyMaterial::Hardware(handle) => {
                    let public = PublicKey::from_spki_der(handle.spki_der.as_bytes())
                        .map_err(|e| format!("invalid hardware key SPKI: {e}"))?;
                    let guard = self
                        .keys
                        .lock()
                        .map_err(|_| "mock TPM store poisoned".to_owned())?;
                    let pkcs8 = guard
                        .get(&handle.key_name)
                        .ok_or_else(|| format!("mock TPM key `{}` not found", handle.key_name))?;
                    let leaf = LeafKey::from_pkcs8(&Pkcs8::new(pkcs8.clone()))
                        .map_err(|e| e.to_string())?;
                    if leaf.public_key().spki_der() != handle.spki_der.as_bytes() {
                        return Err("mock TPM key SPKI mismatch".to_owned());
                    }
                    Ok(Arc::new(MockHardwareKey {
                        key_name: handle.key_name.clone(),
                        public,
                        store: Arc::clone(&self.keys),
                    }))
                }
            }
        }

        fn delete(&self, handle: &HardwareKeyHandle) -> Result<(), String> {
            let mut guard = self
                .keys
                .lock()
                .map_err(|_| "mock TPM store poisoned".to_owned())?;
            if guard.remove(&handle.key_name).is_none() {
                return Err(format!("mock TPM key `{}` not found", handle.key_name));
            }
            drop(guard);
            self.deleted
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(handle.key_name.clone());
            Ok(())
        }
    }

    #[test]
    fn allocate_tpm_key_name_is_unique_per_generation() {
        let a = allocate_tpm_key_name().unwrap();
        let b = allocate_tpm_key_name().unwrap();
        assert_ne!(a, b);
        assert!(a.starts_with(TPM_KEY_NAME_PREFIX));
        assert!(b.starts_with(TPM_KEY_NAME_PREFIX));
    }

    #[test]
    fn software_provider_round_trips_and_reports_software_protection() {
        let provider = SoftwareKeyProvider;
        let provisioned = provider.generate("test-key").unwrap();
        assert_eq!(provisioned.key.key_protection(), KeyProtection::Software);
        let reloaded = provider.load(&provisioned.material).unwrap();
        assert_eq!(reloaded.key_protection(), KeyProtection::Software);
        assert_eq!(
            reloaded.public_key().spki_der(),
            provisioned.key.public_key().spki_der()
        );
    }

    #[test]
    fn platform_provider_rejects_require_hardware_when_unavailable() {
        #[cfg(not(windows))]
        {
            let strict = PlatformKeyProvider {
                require_hardware: true,
            };
            assert!(strict.generate("palisade-device-test").is_err());

            let fallback = PlatformKeyProvider {
                require_hardware: false,
            };
            let provisioned = fallback.generate("palisade-device-test").unwrap();
            assert_eq!(provisioned.key.key_protection(), KeyProtection::Software);
        }
    }

    #[test]
    fn mock_hardware_provider_reports_hardware_protection_forbids_overwrite_and_signs() {
        let provider = MockHardwareKeyProvider::default();
        let provisioned = provider.generate("palisade-hw-1").unwrap();
        assert!(provider.generate("palisade-hw-1").is_err());
        assert_eq!(provisioned.key.key_protection(), KeyProtection::Hardware);
        let reloaded = provider.load(&provisioned.material).unwrap();
        assert_eq!(
            reloaded.public_key().spki_der(),
            provisioned.key.public_key().spki_der()
        );
        let sig = provisioned.key.sign_enrolment(b"payload").unwrap();
        palisade_proto::pki::leaf_key::verify_enrolment(
            provisioned.key.public_key(),
            b"payload",
            &sig,
        )
        .unwrap();
        let reset_sig = provisioned.key.sign_chain_reset(b"reset-payload").unwrap();
        palisade_proto::pki::leaf_key::verify_chain_reset(
            provisioned.key.public_key(),
            b"reset-payload",
            &reset_sig,
        )
        .unwrap();
        assert!(provisioned.key.sign_tls(b"handshake").is_ok());
        let handle = provisioned.material.hardware_handle().unwrap();
        provider.delete(handle).unwrap();
        assert!(provisioned.key.sign_renewal(b"after-delete").is_err());
        assert_eq!(provider.deleted_key_names(), vec!["palisade-hw-1"]);
    }
}
