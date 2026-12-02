//! Air-gapped offline trust-anchor storage (#57).
//!
//! An air-gapped installation (`SKIP_ENROLL=1` or `offline = true`) has no
//! enrolled device certificate, yet still verifies signed policy bundles
//! against the tenant's trust set at install time and on subsequent
//! `pal policy import <file>` updates (#61, #67).
//!
//! [`OfflineTrustStore`] seals the verified root key, signed trust set, and
//! target `(tenant, group)` with machine-scope data protection under
//! [`OFFLINE_TRUST_PURPOSE`] in `%ProgramData%\Palisade\data\offline_trust.bin`.
//! Both [`OfflineTrustStore::save`] and [`OfflineTrustStore::load`] verify the
//! trust set against the pinned root key before trusting it. If the device
//! later enrols with a management server, the enrolled
//! [`IdentityStore`](crate::comms::identity::IdentityStore) takes precedence.

#![forbid(unsafe_code)]

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use palisade_proto::{
    comms::Base64,
    events::{TenantId, Timestamp, Uuid7},
    pki::{PublicKey, SkewTolerance, TrustAnchor, TrustSet},
};
use serde::{Deserialize, Serialize};

use crate::policy_cache::protect::Protector;

/// File name inside the agent's data directory.
pub const OFFLINE_TRUST_FILE: &str = "offline_trust.bin";
/// DPAPI purpose (entropy) binding the offline trust anchor.
pub const OFFLINE_TRUST_PURPOSE: &[u8] = b"palisade-offline-trust-v1";
/// Maximum sealed file size accepted on disk.
const MAX_OFFLINE_TRUST_BYTES: u64 = 512 * 1024;
/// Maximum SPKI DER bytes for a root public key.
const MAX_ROOT_KEY_BYTES: usize = 512;
/// Maximum signed trust-set envelope bytes.
const MAX_TRUST_SET_BYTES: usize = 256 * 1024;

/// The verified offline trust anchor and policy target for an air-gapped host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineTrust {
    /// Tenant the bundled policy targets.
    pub tenant: TenantId,
    /// Policy group the bundled policy targets.
    pub group: Uuid7,
    /// Root CA `SubjectPublicKeyInfo` DER bytes.
    pub root_key: Vec<u8>,
    /// Verified `SignedTrustSet` envelope bytes.
    pub trust_set: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredOfflineTrust {
    version: u8,
    tenant: TenantId,
    group: Uuid7,
    root_key: Base64<MAX_ROOT_KEY_BYTES>,
    trust_set: Base64<MAX_TRUST_SET_BYTES>,
}

impl OfflineTrust {
    /// Verifies that `self.trust_set` is validly signed under `self.root_key`
    /// at `now`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] if the root key or trust set fails
    /// verification.
    pub fn verify(&self, now: Timestamp) -> io::Result<TrustSet> {
        let root = PublicKey::from_spki_der(&self.root_key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("root key: {e}")))?;
        let mut anchor = TrustAnchor::new(root, SkewTolerance::DEFAULT).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("trust anchor: {e}"))
        })?;
        anchor.accept(&self.trust_set, now).cloned().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("offline trust set does not verify: {e}"),
            )
        })
    }
}

/// Machine-protected persistence for [`OfflineTrust`].
#[derive(Debug)]
pub struct OfflineTrustStore {
    dir: PathBuf,
    protector: Box<dyn Protector>,
}

impl OfflineTrustStore {
    /// Opens a store rooted at `dir` (typically `%ProgramData%\Palisade\data`).
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, protector: Box<dyn Protector>) -> Self {
        Self {
            dir: dir.into(),
            protector,
        }
    }

    /// Path to the sealed offline trust file.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.dir.join(OFFLINE_TRUST_FILE)
    }

    /// Verifies `trust` at `now`, seals it with machine-scope data protection,
    /// and writes it atomically to disk.
    ///
    /// # Errors
    ///
    /// Verification, encoding, protection, or I/O failure.
    pub fn save(&self, trust: &OfflineTrust, now: Timestamp) -> io::Result<TrustSet> {
        let verified = trust.verify(now)?;
        let stored = StoredOfflineTrust {
            version: 1,
            tenant: trust.tenant,
            group: trust.group,
            root_key: Base64::new(trust.root_key.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            trust_set: Base64::new(trust.trust_set.clone())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
        };
        let encoded = serde_json::to_vec(&stored).map_err(io::Error::other)?;
        let sealed = self.protector.protect(&encoded, OFFLINE_TRUST_PURPOSE)?;
        fs::create_dir_all(&self.dir)?;
        super::write_new(&self.path(), &sealed)?;
        Ok(verified)
    }

    /// Loads and verifies the stored offline trust anchor, if one exists.
    ///
    /// # Errors
    ///
    /// Any I/O, unprotection, decoding, or trust-set verification failure.
    pub fn load(&self, now: Timestamp) -> io::Result<Option<(OfflineTrust, TrustSet)>> {
        let Some(sealed) = super::read_limited(&self.path(), MAX_OFFLINE_TRUST_BYTES)? else {
            return Ok(None);
        };
        let plain = self.protector.unprotect(&sealed, OFFLINE_TRUST_PURPOSE)?;
        let stored: StoredOfflineTrust = serde_json::from_slice(&plain).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "stored offline trust file is malformed",
            )
        })?;
        if stored.version != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported offline trust version {}", stored.version),
            ));
        }
        let trust = OfflineTrust {
            tenant: stored.tenant,
            group: stored.group,
            root_key: stored.root_key.into_bytes(),
            trust_set: stored.trust_set.into_bytes(),
        };
        let verified = trust.verify(now)?;
        Ok(Some((trust, verified)))
    }

    /// Deletes the offline trust file if present.
    ///
    /// # Errors
    ///
    /// Any I/O error other than [`io::ErrorKind::NotFound`].
    pub fn clear(dir: &Path) -> io::Result<()> {
        super::remove(&dir.join(OFFLINE_TRUST_FILE))
    }
}
