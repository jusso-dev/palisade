//! The device identity the agent keeps after enrolment (#223): device,
//! tenant and group IDs, the certificate chain, the pinned root key, the
//! last accepted trust set, the check-in URL, and the device key.
//!
//! It is stored as one file, sealed by a [`Protector`] (machine-scope DPAPI
//! on Windows) under its own purpose, in the agent's SYSTEM-only data
//! directory. The device key's PKCS#8 document is inside the sealed blob
//! and is wiped from memory after loading. A TPM-backed key (#220) would
//! keep only a key handle here.
//!
//! A file that is missing means "not enrolled". A file that is present but
//! cannot be unsealed or parsed is an error, never a reason to enrol again
//! silently: re-enrolment needs a registration code, which an attacker who
//! can corrupt the file must not be able to make the agent ask for.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_proto::comms::{Base64, KeyProtection};
use palisade_proto::events::{HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::leaf_key::{LeafKey, Pkcs8};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::key_provider::{
    DeviceKey, DeviceKeyProvider, HardwareKeyHandle, PersistedKeyMaterial, PlatformKeyProvider,
};
use crate::policy_cache::Protector;
use crate::tamper::memory::LockedSecret;

/// The protection purpose of the identity file.
pub const IDENTITY_PURPOSE: &[u8] = b"palisade-device-identity-v1";
/// The identity file's name.
pub const IDENTITY_FILE: &str = "identity.bin";
/// The largest identity file read, in bytes.
const MAX_IDENTITY: u64 = 512 * 1024;

/// The pinned response's policy reference, scoped by the enclosing machine-sealed
/// identity. Presence selects a private cache even if the server had no policy.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClonePolicy {
    pub(crate) head: Option<palisade_proto::comms::PolicyHead>,
}

pub(crate) fn clone_cache_dir(data: &Path, device: HostId) -> PathBuf {
    data.join("policy/devices").join(device.0.to_string())
}

/// What enrolment produced.
pub struct Identity {
    /// The device ID.
    pub device: HostId,
    /// First certificate's issuance time (Unix seconds), captured at authenticated
    /// enrolment. Legacy identities have no trustworthy value after renewal.
    pub(super) enrolled_at_secs: Option<i64>,
    pub(crate) clone_policy: Option<ClonePolicy>,
    /// The tenant.
    pub tenant: TenantId,
    /// The group.
    pub group: Uuid7,
    /// The device certificate first, then the issuing CA, DER.
    pub chain: Vec<Vec<u8>>,
    /// The root key's DER `SubjectPublicKeyInfo`, pinned for trust sets.
    pub root_key: Vec<u8>,
    /// The last accepted signed trust set.
    pub trust_set: Vec<u8>,
    /// Sealed predecessor used to verify the last accepted signature on restart.
    pub(super) previous_trust: Option<PreviousTrust>,
    /// Where to check in.
    pub checkin_url: String,
    /// The device signing key (software [`LeafKey`] or hardware TPM 2.0 CNG key).
    pub key: Arc<dyn DeviceKey>,
    /// How the device key is protected (`hardware` | `software`).
    pub key_protection: KeyProtection,
    /// Optional non-secret hardware key handle when `key_protection == Hardware`.
    pub hardware_handle: Option<HardwareKeyHandle>,
    /// Replacement key material sealed before the first renewal request.
    pub(super) pending_key: Option<Arc<PersistedKeyMaterial>>,
    /// Per-device 256-bit offline daily-code secret (#222 Mechanism C), if
    /// provisioned at enrolment. Never printed in `Debug`.
    pub daily_code_secret: Option<Zeroizing<[u8; 32]>>,
}

impl Identity {
    /// Original enrolment time in Unix seconds, if recorded in the sealed identity.
    pub(crate) fn enrolled_at_secs(&self) -> Option<i64> {
        self.enrolled_at_secs
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("device", &self.device)
            .field("tenant", &self.tenant)
            .field("group", &self.group)
            .field("checkin_url", &self.checkin_url)
            .field("key_protection", &self.key_protection)
            .field("key", &self.key)
            .field(
                "daily_code_secret",
                &self.daily_code_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreviousTrust {
    pub(super) envelope: Base64<{ palisade_proto::pki::trust_set::MAX_ENVELOPE_LEN }>,
    /// When the successor was accepted using this set's signers.
    pub(super) replaced_at: Timestamp,
}

fn default_software_protection() -> KeyProtection {
    KeyProtection::Software
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u8,
    device: HostId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrolled_at_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clone_policy: Option<ClonePolicy>,
    tenant: TenantId,
    group: Uuid7,
    chain: Vec<Base64<{ palisade_proto::comms::MAX_CERT_DER }>>,
    root_key: Base64<{ palisade_proto::pki::key::MAX_SPKI_LEN }>,
    trust_set: Base64<{ palisade_proto::pki::trust_set::MAX_ENVELOPE_LEN }>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_trust: Option<PreviousTrust>,
    checkin_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<Base64<4096>>,
    #[serde(default = "default_software_protection")]
    key_protection: KeyProtection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hardware_handle: Option<HardwareKeyHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_key: Option<Base64<4096>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_hardware_handle: Option<HardwareKeyHandle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    daily_code_secret: Option<Base64<32>>,
}

/// Reads and writes the sealed identity file.
pub struct IdentityStore {
    path: PathBuf,
    pub(super) protector: Arc<dyn Protector>,
    binding: Option<crate::image::DeviceBinding>,
}

impl fmt::Debug for IdentityStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

impl IdentityStore {
    /// The store for `dir`/[`IDENTITY_FILE`].
    #[must_use]
    pub fn new(dir: &Path, protector: Box<dyn Protector>) -> Self {
        Self {
            path: dir.join(IDENTITY_FILE),
            protector: protector.into(),
            #[cfg(windows)]
            binding: Some(crate::image::DeviceBinding::installed(dir)),
            #[cfg(not(windows))]
            binding: None,
        }
    }

    /// The identity, or `None` if the device is not enrolled.
    ///
    /// # Errors
    ///
    /// A file that cannot be read, unsealed or parsed.
    pub fn load(&self) -> io::Result<Option<Identity>> {
        self.load_with_provider(&PlatformKeyProvider::default())
    }

    /// Loads the identity using `provider` to open any hardware-backed key.
    ///
    /// # Errors
    ///
    /// A file that cannot be read, unsealed, parsed, or whose hardware key
    /// cannot be opened.
    pub fn load_with_provider(
        &self,
        provider: &dyn DeviceKeyProvider,
    ) -> io::Result<Option<Identity>> {
        if let Some(binding) = &self.binding
            && !binding.may_load()?
        {
            return Ok(None);
        }
        self.read_credential(provider)
    }

    /// Run the clone gate before reading a device key or sending a request.
    /// The template and machines with an unreadable GUID stay offline.
    pub(super) fn prepare_enrol_with_provider(
        &self,
        provider: &dyn DeviceKeyProvider,
    ) -> io::Result<Option<Identity>> {
        if let Some(binding) = &self.binding {
            binding.prepare(&self.path)?;
        }
        self.read_credential(provider)
    }

    pub(super) fn finish_enrol(&self) -> io::Result<()> {
        if let Some(binding) = &self.binding {
            binding.finish()?;
        }
        Ok(())
    }

    pub(super) fn image_origin(&self) -> io::Result<Option<palisade_proto::comms::ImageOrigin>> {
        self.binding
            .as_ref()
            .map_or(Ok(None), crate::image::DeviceBinding::origin)
    }

    #[cfg(test)]
    pub(super) fn with_binding(mut self, binding: crate::image::DeviceBinding) -> Self {
        self.binding = Some(binding);
        self
    }

    fn read_credential(&self, provider: &dyn DeviceKeyProvider) -> io::Result<Option<Identity>> {
        let sealed = match std::fs::metadata(&self.path) {
            Ok(m) if m.len() > MAX_IDENTITY => {
                return Err(invalid("the identity file is too large"));
            }
            Ok(_) => std::fs::read(&self.path)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let plain = LockedSecret::new(self.protector.unprotect(&sealed, IDENTITY_PURPOSE)?);
        let stored: Stored = serde_json::from_slice(plain.expose())
            .map_err(|_| invalid("the identity file is malformed"))?;
        if stored.version != 1 {
            return Err(invalid("the identity file has an unknown version"));
        }
        let (key, key_protection, hardware_handle): (
            Arc<dyn DeviceKey>,
            KeyProtection,
            Option<HardwareKeyHandle>,
        ) = match (stored.hardware_handle, stored.key) {
            (Some(handle), _) => {
                let hw = provider
                    .load(&PersistedKeyMaterial::Hardware(handle.clone()))
                    .map_err(|e| invalid(&format!("hardware device key: {e}")))?;
                (hw, KeyProtection::Hardware, Some(handle))
            }
            (None, Some(pkcs8_bytes)) => {
                let leaf = LeafKey::from_pkcs8(&Pkcs8::new(pkcs8_bytes.into_bytes()))
                    .map_err(|_| invalid("the identity file holds no usable device key"))?;
                (Arc::new(leaf), KeyProtection::Software, None)
            }
            (None, None) => {
                return Err(invalid("the identity file holds no device key material"));
            }
        };
        let pending_key = match (stored.pending_hardware_handle, stored.pending_key) {
            (Some(handle), _) => Some(Arc::new(PersistedKeyMaterial::Hardware(handle))),
            (None, Some(k)) => Some(Arc::new(PersistedKeyMaterial::Software(Pkcs8::new(
                k.into_bytes(),
            )))),
            (None, None) => None,
        };
        let daily_code_secret = stored
            .daily_code_secret
            .map(|b| {
                let raw = Zeroizing::new(b.into_bytes());
                let arr: [u8; 32] = raw
                    .as_slice()
                    .try_into()
                    .map_err(|_| invalid("the daily-code secret must be 32 bytes"))?;
                Ok::<_, io::Error>(Zeroizing::new(arr))
            })
            .transpose()?;
        Ok(Some(Identity {
            device: stored.device,
            enrolled_at_secs: stored.enrolled_at_secs,
            clone_policy: stored.clone_policy,
            tenant: stored.tenant,
            group: stored.group,
            chain: stored.chain.into_iter().map(Base64::into_bytes).collect(),
            root_key: stored.root_key.into_bytes(),
            trust_set: stored.trust_set.into_bytes(),
            previous_trust: stored.previous_trust,
            checkin_url: stored.checkin_url,
            key,
            key_protection,
            hardware_handle,
            pending_key,
            daily_code_secret,
        }))
    }

    /// Writes the identity with software `pkcs8` as its key: to a temporary
    /// file, then renamed over the old one.
    ///
    /// # Errors
    ///
    /// The I/O or protection error.
    pub fn save(&self, identity: &Identity, pkcs8: &Pkcs8) -> io::Result<()> {
        self.save_material(
            identity,
            &PersistedKeyMaterial::Software(Pkcs8::new(pkcs8.expose().to_vec())),
        )
    }

    /// Writes the identity with either software PKCS#8 material or a hardware
    /// TPM 2.0 key handle: to a temporary file, then renamed atomically (#223).
    ///
    /// # Errors
    ///
    /// The I/O or protection error.
    pub fn save_material(
        &self,
        identity: &Identity,
        material: &PersistedKeyMaterial,
    ) -> io::Result<()> {
        fn b64<const N: usize>(v: &[u8]) -> io::Result<Base64<N>> {
            Base64::new(v.to_vec()).map_err(|_| invalid("a value is too large"))
        }
        let (key, key_protection, hardware_handle) = match material {
            PersistedKeyMaterial::Software(pkcs8) => {
                (Some(b64(pkcs8.expose())?), KeyProtection::Software, None)
            }
            PersistedKeyMaterial::Hardware(handle) => {
                (None, KeyProtection::Hardware, Some(handle.clone()))
            }
        };
        let (pending_key, pending_hardware_handle) = match identity.pending_key.as_deref() {
            Some(PersistedKeyMaterial::Software(k)) => (Some(b64(k.expose())?), None),
            Some(PersistedKeyMaterial::Hardware(h)) => (None, Some(h.clone())),
            None => (None, None),
        };
        let stored = Stored {
            version: 1,
            device: identity.device,
            enrolled_at_secs: identity.enrolled_at_secs,
            clone_policy: identity.clone_policy,
            tenant: identity.tenant,
            group: identity.group,
            chain: identity
                .chain
                .iter()
                .map(|c| b64(c))
                .collect::<io::Result<_>>()?,
            root_key: b64(&identity.root_key)?,
            trust_set: b64(&identity.trust_set)?,
            previous_trust: identity.previous_trust.clone(),
            checkin_url: identity.checkin_url.clone(),
            key,
            key_protection,
            hardware_handle,
            pending_key,
            pending_hardware_handle,
            daily_code_secret: identity
                .daily_code_secret
                .as_ref()
                .map(|s| b64(s.as_slice()))
                .transpose()?,
        };
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        self.write_stored(&stored)
    }

    /// Updates the stored trust set after the agent accepted a newer one.
    ///
    /// # Errors
    ///
    /// As [`Self::load`] and [`Self::save`].
    pub(super) fn update_trust_set(
        &self,
        previous: &[u8],
        trust_set: &[u8],
        now: Timestamp,
    ) -> io::Result<()> {
        let mut stored = self.read_stored()?;
        // Keep the exact set that authorised this update. A previous rename
        // may have succeeded even if its directory flush failed.
        stored.previous_trust = Some(PreviousTrust {
            envelope: Base64::new(previous.to_vec())
                .map_err(|_| invalid("the previous trust set is too large"))?,
            replaced_at: now,
        });
        stored.trust_set =
            Base64::new(trust_set.to_vec()).map_err(|_| invalid("the trust set is too large"))?;
        self.write_stored(&stored)
    }

    fn read_stored(&self) -> io::Result<Stored> {
        let sealed = std::fs::read(&self.path)?;
        let plain = Zeroizing::new(self.protector.unprotect(&sealed, IDENTITY_PURPOSE)?);
        serde_json::from_slice(&plain).map_err(|_| invalid("the identity file is malformed"))
    }

    pub(super) fn stage_renewal(&self, material: &PersistedKeyMaterial) -> io::Result<()> {
        let mut stored = self.read_stored()?;
        match material {
            PersistedKeyMaterial::Software(pkcs8) => {
                stored.pending_key = Some(
                    Base64::new(pkcs8.expose().to_vec())
                        .map_err(|_| invalid("the replacement key is too large"))?,
                );
                stored.pending_hardware_handle = None;
            }
            PersistedKeyMaterial::Hardware(handle) => {
                stored.pending_key = None;
                stored.pending_hardware_handle = Some(handle.clone());
            }
        }
        self.write_stored(&stored)
    }

    /// Atomically updates the stored certificate chain and rotated device key
    /// material (software or hardware TPM 2.0) after a successful certificate
    /// renewal (`POST /v1/renew`, #223, #224).
    ///
    /// # Errors
    ///
    /// As [`Self::load`] and [`Self::save`].
    pub fn update_certificate(
        &self,
        chain: &[Vec<u8>],
        material: &PersistedKeyMaterial,
    ) -> io::Result<()> {
        let mut stored = self.read_stored()?;
        stored.pending_key = None;
        stored.pending_hardware_handle = None;
        stored.chain = chain
            .iter()
            .map(|c| Base64::new(c.clone()).map_err(|_| invalid("a certificate is too large")))
            .collect::<io::Result<_>>()?;
        match material {
            PersistedKeyMaterial::Software(pkcs8) => {
                stored.key = Some(
                    Base64::new(pkcs8.expose().to_vec())
                        .map_err(|_| invalid("the device key is too large"))?,
                );
                stored.key_protection = KeyProtection::Software;
                stored.hardware_handle = None;
            }
            PersistedKeyMaterial::Hardware(handle) => {
                stored.key = None;
                stored.key_protection = KeyProtection::Hardware;
                stored.hardware_handle = Some(handle.clone());
            }
        }
        self.write_stored(&stored)
    }

    fn write_stored(&self, stored: &Stored) -> io::Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(stored).map_err(io::Error::other)?);
        let sealed = self.protector.protect(&plain, IDENTITY_PURPOSE)?;
        crate::policy_cache::store::write_atomic(
            self.path.parent().unwrap_or(Path::new(".")),
            &self.path,
            &sealed,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy_cache::MemoryProtector;
    use std::str::FromStr;

    fn dir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("palisade-identity-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn identity(key: Arc<LeafKey>) -> Identity {
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap();
        Identity {
            device: HostId(id),
            enrolled_at_secs: None,
            clone_policy: None,
            tenant: TenantId(id),
            group: id,
            chain: vec![vec![1, 2, 3]],
            root_key: key.public_key().spki_der().to_vec(),
            trust_set: vec![9],
            previous_trust: None,
            checkin_url: "https://localhost:8444".to_owned(),
            key,
            key_protection: KeyProtection::Software,
            hardware_handle: None,
            pending_key: None,
            daily_code_secret: None,
        }
    }

    /// Disposable enrolled identity with an in-memory protector and no host binding.
    pub(crate) fn enrolled_store(dir: &Path) -> IdentityStore {
        let store = IdentityStore {
            path: dir.join(IDENTITY_FILE),
            protector: Arc::new(MemoryProtector::new().unwrap()),
            binding: None,
        };
        let (key, pkcs8) = LeafKey::generate().unwrap();
        store.save(&identity(Arc::new(key)), &pkcs8).unwrap();
        store
    }

    #[test]
    fn the_identity_round_trips_sealed_and_never_holds_the_key_in_clear() {
        let d = dir("roundtrip");
        let store = IdentityStore::new(&d, Box::new(MemoryProtector::new().unwrap()));
        assert!(store.load().unwrap().is_none());
        let (key, pkcs8) = LeafKey::generate().unwrap();
        let key = Arc::new(key);
        store.save(&identity(key.clone()), &pkcs8).unwrap();
        let raw = std::fs::read(d.join(IDENTITY_FILE)).unwrap();
        assert!(
            !raw.windows(pkcs8.expose().len())
                .any(|w| w == pkcs8.expose())
        );
        let back = store.load().unwrap().unwrap();
        assert_eq!(back.key.public_key(), key.public_key());
        assert_eq!(back.chain, vec![vec![1, 2, 3]]);
        store
            .update_trust_set(
                &back.trust_set,
                &[7, 7],
                Timestamp::from_unix_micros(0).unwrap(),
            )
            .unwrap();
        assert_eq!(store.load().unwrap().unwrap().trust_set, vec![7, 7]);
        assert!(!format!("{back:?}").contains("PRIVATE"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_corrupt_or_foreign_identity_is_an_error_not_unenrolled() {
        let d = dir("corrupt");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(IDENTITY_FILE), b"garbage").unwrap();
        let store = IdentityStore::new(&d, Box::new(MemoryProtector::new().unwrap()));
        assert!(store.load().is_err());
        // Sealed by another machine's key: also an error.
        let (key, pkcs8) = LeafKey::generate().unwrap();
        let other = IdentityStore::new(&d, Box::new(MemoryProtector::new().unwrap()));
        other.save(&identity(Arc::new(key)), &pkcs8).unwrap();
        assert!(store.load().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hardware_renewal_staging_and_certificate_update_preserve_hardware_protection() {
        use super::super::key_provider::tests::MockHardwareKeyProvider;

        let d = dir("hw-renew");
        let store = IdentityStore {
            path: d.join(IDENTITY_FILE),
            protector: Arc::new(MemoryProtector::new().unwrap()),
            binding: None,
        };
        let provider = MockHardwareKeyProvider::default();
        let gen1 = provider.generate("palisade-hw-gen1").unwrap();
        let gen2 = provider.generate("palisade-hw-gen2").unwrap();
        let id = Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap();
        let hw_identity = Identity {
            device: HostId(id),
            enrolled_at_secs: Some(1_700_000_000),
            clone_policy: None,
            tenant: TenantId(id),
            group: id,
            chain: vec![vec![1, 2, 3]],
            root_key: gen1.key.public_key().spki_der().to_vec(),
            trust_set: vec![9],
            previous_trust: None,
            checkin_url: "https://localhost:8444".to_owned(),
            key: Arc::clone(&gen1.key),
            key_protection: KeyProtection::Hardware,
            hardware_handle: gen1.material.hardware_handle().cloned(),
            pending_key: None,
            daily_code_secret: None,
        };
        store.save_material(&hw_identity, &gen1.material).unwrap();

        // Stage hardware renewal key and verify reload preserves both active and pending hardware handles.
        store.stage_renewal(&gen2.material).unwrap();
        let staged = store.load_with_provider(&provider).unwrap().unwrap();
        assert_eq!(staged.key_protection, KeyProtection::Hardware);
        assert_eq!(
            staged.hardware_handle.as_ref().map(|h| h.key_name.as_str()),
            Some("palisade-hw-gen1")
        );
        assert_eq!(
            staged
                .pending_key
                .as_deref()
                .and_then(PersistedKeyMaterial::hardware_handle)
                .map(|h| h.key_name.as_str()),
            Some("palisade-hw-gen2")
        );

        // Commit renewed certificate with hardware material: must stay Hardware, never downgrade to Software.
        store
            .update_certificate(&[vec![4, 5, 6]], &gen2.material)
            .unwrap();
        let renewed = store.load_with_provider(&provider).unwrap().unwrap();
        assert_eq!(renewed.key_protection, KeyProtection::Hardware);
        assert_eq!(renewed.chain, vec![vec![4, 5, 6]]);
        assert_eq!(
            renewed
                .hardware_handle
                .as_ref()
                .map(|h| h.key_name.as_str()),
            Some("palisade-hw-gen2")
        );
        assert!(renewed.pending_key.is_none());
        assert_eq!(
            renewed.key.public_key().spki_der(),
            gen2.key.public_key().spki_der()
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}
