//! TUF-style 4-role update metadata chain (#226).
//!
//! # Role hierarchy
//!
//! ```text
//! pinned root v1 ──(old & new threshold, v1 -> v2 -> ...)──▶ root vN
//!     ├── delegates (threshold)──▶ timestamp (short-lived, default 7d)
//!     │       ──pins version, length, SHA-256──▶ snapshot
//!     ├── delegates (threshold)──▶ snapshot
//!     │       ──pins version, length, SHA-256──▶ targets
//!     ├── delegates (threshold)──▶ targets
//!     │       ──length, SHA-256, SHA-512, metadata──▶ release artefact
//!     └── carries optional Authenticode publisher SPKI pins
//! ```
//!
//! Each role is signed as exact UTF-8 JSON bytes inside a [`SignedTufMetadata`]
//! envelope over `Domain::Update` prefixed with a role-specific tag
//! (`tuf-<role>-v1\0`), preventing cross-role and cross-domain signature replay.
//! Both ECDSA P-384 (default, ADR 0017) and Ed25519 keys are supported.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::comms::Base64;
use crate::events::{BoundedVec, HostId, Sha256Hex, TenantId, Text, Timestamp};
use crate::pki::crypto::{PrivateKey, Rng};
use crate::pki::key::MAX_SPKI_LEN;
use crate::pki::unlock::{Operation, UnlockToken};
use crate::pki::{
    Domain, Kid, PublicKey, Signature, SignatureAlgorithm, Signer, SignerError, SkewTolerance,
    TrustSet, UpdateRootPointer,
};

use super::publisher::{PublisherPinError, VerifiedPublisher, verify_authenticode_publisher_pins};
use super::{
    AgentVersion, Arch, Decision, MAX_PACKAGE, ManifestSignature, PackageDigests, Sha512Hex,
    UpdateError, alg_of, sha256,
};

/// TUF metadata specification version supported by this module.
pub const TUF_SPEC_VERSION: u8 = 1;
/// Default offline root threshold (2-of-3 maintainer keys).
pub const DEFAULT_ROOT_THRESHOLD: u8 = 2;
/// Default lifetime of `timestamp` metadata, in days (7 days).
pub const DEFAULT_TIMESTAMP_EXPIRES_DAYS: u32 = 7;
/// Default lifetime of `timestamp` metadata, in microseconds (7 days).
pub const DEFAULT_TIMESTAMP_LIFETIME_MICROS: i64 = 7 * 86_400 * 1_000_000;
/// Event name raised when TUF timestamp metadata is expired/stale.
pub const EVENT_METADATA_STALE: &str = "update.metadata_stale";

/// Largest `root` metadata envelope accepted, in bytes (64 KiB).
pub const MAX_TUF_ROOT_BYTES: usize = 64 * 1024;
/// Largest `targets` metadata envelope accepted, in bytes (256 KiB).
pub const MAX_TUF_TARGETS_BYTES: usize = 256 * 1024;
/// Largest `snapshot` metadata envelope accepted, in bytes (64 KiB).
pub const MAX_TUF_SNAPSHOT_BYTES: usize = 64 * 1024;
/// Largest `timestamp` metadata envelope accepted, in bytes (16 KiB).
pub const MAX_TUF_TIMESTAMP_BYTES: usize = 16 * 1024;
/// Maximum number of distinct keys declared in a `root` document.
pub const MAX_TUF_KEYS: usize = 32;
/// Maximum number of key IDs delegated to a single TUF role.
pub const MAX_TUF_ROLE_KEYS: usize = 16;
/// Maximum number of signatures carried by one TUF envelope.
pub const MAX_TUF_SIGNATURES: usize = 16;
/// Maximum number of target entries in a single `targets` document.
pub const MAX_TUF_TARGETS: usize = 64;
/// Maximum number of Authenticode publisher SPKI pins in root or target metadata.
pub const MAX_PUBLISHER_SPKI_PINS: usize = 16;

/// One of the four TUF update metadata roles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufRole {
    /// Offline root of trust delegating keys and thresholds for all four roles.
    Root,
    /// Lists release artefacts, hashes, versions, platforms, channels and rules.
    Targets,
    /// Pins the exact version, length and SHA-256 of `targets`.
    Snapshot,
    /// Short-lived role pinning the exact version, length and SHA-256 of `snapshot`.
    Timestamp,
}

impl TufRole {
    /// Role-specific domain separation prefix appended after `Domain::Update`.
    #[must_use]
    pub const fn signing_prefix(self) -> &'static [u8] {
        match self {
            Self::Root => b"tuf-root-v1\0",
            Self::Targets => b"tuf-targets-v1\0",
            Self::Snapshot => b"tuf-snapshot-v1\0",
            Self::Timestamp => b"tuf-timestamp-v1\0",
        }
    }

    /// Maximum accepted envelope size in bytes for this role (endless-data cap).
    #[must_use]
    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Root => MAX_TUF_ROOT_BYTES,
            Self::Targets => MAX_TUF_TARGETS_BYTES,
            Self::Snapshot => MAX_TUF_SNAPSHOT_BYTES,
            Self::Timestamp => MAX_TUF_TIMESTAMP_BYTES,
        }
    }

    /// Lowercase role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Targets => "targets",
            Self::Snapshot => "snapshot",
            Self::Timestamp => "timestamp",
        }
    }
}

impl fmt::Display for TufRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Target platform identifier in TUF `targets` metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TufPlatform {
    /// 64-bit x86 Windows (`windows-x64`).
    #[serde(rename = "windows-x64")]
    WindowsX64,
    /// 64-bit Arm Windows (`windows-arm64`).
    #[serde(rename = "windows-arm64")]
    WindowsArm64,
}

impl TufPlatform {
    /// Converts from an [`Arch`] to the corresponding Windows target platform.
    #[must_use]
    pub const fn from_arch(arch: Arch) -> Self {
        match arch {
            Arch::X86_64 => Self::WindowsX64,
            Arch::Aarch64 => Self::WindowsArm64,
        }
    }

    /// Converts to [`Arch`].
    #[must_use]
    pub const fn to_arch(self) -> Arch {
        match self {
            Self::WindowsX64 => Arch::X86_64,
            Self::WindowsArm64 => Arch::Aarch64,
        }
    }

    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WindowsX64 => "windows-x64",
            Self::WindowsArm64 => "windows-arm64",
        }
    }
}

impl fmt::Display for TufPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TufPlatform {
    type Err = TufError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "windows-x64" => Ok(Self::WindowsX64),
            "windows-arm64" => Ok(Self::WindowsArm64),
            _ => Err(TufError::Malformed(TufRole::Targets)),
        }
    }
}

/// Release channel identifier in TUF `targets` metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufChannel {
    /// Production stable release channel.
    Stable,
    /// Pre-release beta channel.
    Beta,
    /// Early canary channel.
    Canary,
}

impl TufChannel {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Canary => "canary",
        }
    }
}

impl fmt::Display for TufChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TufChannel {
    type Err = TufError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            "canary" => Ok(Self::Canary),
            _ => Err(TufError::Malformed(TufRole::Targets)),
        }
    }
}

/// A signing key pair for TUF update roles, supporting ECDSA P-384 and Ed25519.
pub struct TufKeyPair {
    private: PrivateKey,
    public: PublicKey,
    rng: Rng,
}

impl fmt::Debug for TufKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TufKeyPair({}, kid {})",
            self.algorithm().label(),
            self.kid()
        )
    }
}

impl TufKeyPair {
    /// Generates a new in-memory TUF key pair for `alg` (`EcdsaP384Sha384` or `Ed25519`).
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] if key generation fails.
    pub fn generate(alg: SignatureAlgorithm) -> Result<Self, TufError> {
        let rng = Rng::new();
        let private = PrivateKey::generate(alg, &rng).map_err(|_| TufError::Sign)?;
        let public = PublicKey::from_raw(alg.key_algorithm().key_type(), private.raw_public_key())
            .map_err(|_| TufError::Sign)?;
        Ok(Self {
            private,
            public,
            rng,
        })
    }

    /// Generates a new PKCS#8 private key document and matching [`TufKeyPair`].
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] if key generation fails.
    pub fn generate_with_pkcs8(
        alg: SignatureAlgorithm,
    ) -> Result<(Zeroizing<Vec<u8>>, Self), TufError> {
        let rng = Rng::new();
        let pkcs8 = Zeroizing::new(
            crate::pki::crypto::generate_pkcs8(alg, &rng).map_err(|_| TufError::Sign)?,
        );
        let pair = Self::from_pkcs8(alg, &pkcs8)?;
        Ok((pkcs8, pair))
    }

    /// Loads a TUF key pair from unencrypted PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] if the bytes are not a valid PKCS#8 key for `alg`.
    pub fn from_pkcs8(alg: SignatureAlgorithm, der: &[u8]) -> Result<Self, TufError> {
        let rng = Rng::new();
        let private = PrivateKey::from_pkcs8(alg, der, &rng).map_err(|_| TufError::Sign)?;
        let public = PublicKey::from_raw(alg.key_algorithm().key_type(), private.raw_public_key())
            .map_err(|_| TufError::Sign)?;
        Ok(Self {
            private,
            public,
            rng,
        })
    }

    /// Loads a TUF key pair from unencrypted PKCS#8 DER bytes, trying ECDSA P-384
    /// first and then Ed25519.
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] if neither algorithm parses the key.
    pub fn from_pkcs8_auto(der: &[u8]) -> Result<Self, TufError> {
        Self::from_pkcs8(SignatureAlgorithm::EcdsaP384Sha384, der)
            .or_else(|_| Self::from_pkcs8(SignatureAlgorithm::Ed25519, der))
    }

    /// The public key half.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The key's derived [`Kid`].
    #[must_use]
    pub fn kid(&self) -> Kid {
        self.public.kid()
    }

    /// The signature algorithm.
    #[must_use]
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.private.algorithm()
    }

    /// Signs a role payload with full domain and role separation.
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] if signing fails.
    pub fn sign_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        let role_payload = role_payload_bytes(role, payload);
        let message = Domain::Update.message(&role_payload);
        let sig_bytes = self
            .private
            .sign(&self.rng, &message)
            .map_err(|_| TufError::Sign)?;
        let alg = self.private.algorithm();
        let sig = Signature::new(self.kid(), alg, sig_bytes).map_err(|_| TufError::Sign)?;
        Ok(ManifestSignature {
            kid: Text::new(self.kid().to_string()).map_err(|_| TufError::Sign)?,
            alg: Text::new(alg.label()).map_err(|_| TufError::Sign)?,
            sig: Base64::new(sig.bytes().to_vec()).map_err(|_| TufError::Sign)?,
        })
    }
}

/// Abstract signer for one TUF role signature, implemented for [`TufKeyPair`]
/// and for PKI [`Signer`] handles with a specific [`Kid`].
pub trait TufRoleSigner {
    /// Produces a signature for `role` over the exact JSON `payload` bytes.
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] on signing failure.
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError>;
}

impl TufRoleSigner for TufKeyPair {
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        self.sign_role(role, payload)
    }
}

/// Adapter allowing any [`Signer`] key with `KeyPurpose::UpdateSigning` to sign
/// TUF metadata roles.
#[derive(Debug)]
pub struct PkiTufSigner<'a, S: Signer + ?Sized> {
    /// Underlying PKI signer.
    pub signer: &'a S,
    /// Key ID inside `signer`.
    pub kid: Kid,
}

impl<S: Signer + ?Sized> TufRoleSigner for PkiTufSigner<'_, S> {
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        let role_payload = role_payload_bytes(role, payload);
        let sig = self
            .signer
            .sign(&self.kid, Domain::Update, &role_payload)
            .map_err(|_: SignerError| TufError::Sign)?;
        Ok(ManifestSignature {
            kid: Text::new(self.kid.to_string()).map_err(|_| TufError::Sign)?,
            alg: Text::new(sig.algorithm().label()).map_err(|_| TufError::Sign)?,
            sig: Base64::new(sig.bytes().to_vec()).map_err(|_| TufError::Sign)?,
        })
    }
}

fn role_payload_bytes(role: TufRole, payload: &[u8]) -> Vec<u8> {
    let prefix = role.signing_prefix();
    let mut out = Vec::with_capacity(prefix.len().saturating_add(payload.len()));
    out.extend_from_slice(prefix);
    out.extend_from_slice(payload);
    out
}

/// Key IDs and signature threshold delegated to one TUF role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDelegation {
    /// Authorized key IDs (32-char lowercase hex).
    pub key_ids: BoundedVec<Text<32>, MAX_TUF_ROLE_KEYS>,
    /// Minimum number of distinct authorized keys that must sign.
    pub threshold: u8,
}

impl RoleDelegation {
    /// Constructs a validated role delegation from key IDs and threshold.
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if `key_ids` is empty, has duplicates, exceeds
    /// [`MAX_TUF_ROLE_KEYS`], or `threshold` is 0 or larger than `key_ids.len()`.
    pub fn new(kids: &[Kid], threshold: u8) -> Result<Self, TufError> {
        if kids.is_empty()
            || kids.len() > MAX_TUF_ROLE_KEYS
            || threshold == 0
            || usize::from(threshold) > kids.len()
        {
            return Err(TufError::BadRoot);
        }
        let mut unique = BTreeSet::new();
        let mut encoded = Vec::with_capacity(kids.len());
        for kid in kids {
            if !unique.insert(*kid) {
                return Err(TufError::BadRoot);
            }
            encoded.push(Text::new(kid.to_string()).map_err(|_| TufError::BadRoot)?);
        }
        Ok(Self {
            key_ids: BoundedVec::new(encoded).map_err(|_| TufError::BadRoot)?,
            threshold,
        })
    }

    fn parsed_kids(&self) -> Result<BTreeSet<Kid>, TufError> {
        if self.key_ids.is_empty()
            || self.threshold == 0
            || usize::from(self.threshold) > self.key_ids.len()
        {
            return Err(TufError::BadRoot);
        }
        let mut kids = BTreeSet::new();
        for text in self.key_ids.iter() {
            let kid: Kid = text.as_str().parse().map_err(|_| TufError::BadRoot)?;
            if !kids.insert(kid) {
                return Err(TufError::BadRoot);
            }
        }
        Ok(kids)
    }
}

/// Role delegations carried in [`RootMetadata`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootRoles {
    /// Offline root role (default 2-of-3 maintainer keys).
    pub root: RoleDelegation,
    /// Release targets signing role.
    pub targets: RoleDelegation,
    /// Snapshot signing role.
    pub snapshot: RoleDelegation,
    /// Short-lived timestamp signing role.
    pub timestamp: RoleDelegation,
}

impl RootRoles {
    /// Returns the delegation for `role`.
    #[must_use]
    pub const fn for_role(&self, role: TufRole) -> &RoleDelegation {
        match role {
            TufRole::Root => &self.root,
            TufRole::Targets => &self.targets,
            TufRole::Snapshot => &self.snapshot,
            TufRole::Timestamp => &self.timestamp,
        }
    }
}

/// TUF `root` role metadata: offline trust anchor delegating keys and
/// thresholds for `root`, `targets`, `snapshot`, and `timestamp`, plus
/// optional Authenticode publisher certificate SPKI pins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootMetadata {
    /// Specification version (`1`).
    pub spec_version: u8,
    /// Must be [`TufRole::Root`].
    pub role: TufRole,
    /// Consecutive monotonic root version (`1`, `2`, `3`, ...).
    pub version: u64,
    /// When this root version was issued.
    pub issued_at: Timestamp,
    /// When this root version expires.
    pub expires_at: Timestamp,
    /// Map of lowercase hex [`Kid`] to base64 DER `SubjectPublicKeyInfo`.
    pub keys: BTreeMap<Text<32>, Base64<MAX_SPKI_LEN>>,
    /// Role key delegations and thresholds.
    pub roles: RootRoles,
    /// Optional Authenticode publisher certificate SPKI SHA-256 pins
    /// (leaf or intermediate certificates).
    #[serde(default, skip_serializing_if = "is_empty_pins")]
    pub publisher_spki_pins: BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>,
}

fn is_empty_pins(pins: &BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>) -> bool {
    pins.is_empty()
}

impl RootMetadata {
    /// Constructs a validated `root` metadata document from public keys, role
    /// delegations, validity window, and optional Authenticode publisher SPKI pins.
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if the version is 0, keys exceed [`MAX_TUF_KEYS`],
    /// any delegated key is missing from `public_keys`, or pins exceed
    /// [`MAX_PUBLISHER_SPKI_PINS`].
    pub fn new(
        version: u64,
        issued_at: Timestamp,
        expires_at: Timestamp,
        public_keys: &[PublicKey],
        roles: RootRoles,
        publisher_spki_pins: Vec<Sha256Hex>,
    ) -> Result<Self, TufError> {
        if version == 0 || public_keys.is_empty() || public_keys.len() > MAX_TUF_KEYS {
            return Err(TufError::BadRoot);
        }
        let mut keys = BTreeMap::new();
        for pk in public_keys {
            let kid_text = Text::new(pk.kid().to_string()).map_err(|_| TufError::BadRoot)?;
            let spki = Base64::new(pk.spki_der().to_vec()).map_err(|_| TufError::BadRoot)?;
            if let Some(existing) = keys.insert(kid_text, spki.clone())
                && existing != spki
            {
                return Err(TufError::BadRoot);
            }
        }
        let pins = BoundedVec::new(publisher_spki_pins).map_err(|_| TufError::BadRoot)?;
        let root = Self {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Root,
            version,
            issued_at,
            expires_at,
            keys,
            roles,
            publisher_spki_pins: pins,
        };
        root.validate()?;
        Ok(root)
    }

    /// Validates every structural invariant of this `root` metadata document.
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if any invariant fails.
    pub fn validate(&self) -> Result<(), TufError> {
        if self.spec_version != TUF_SPEC_VERSION
            || self.role != TufRole::Root
            || self.version == 0
            || self.expires_at <= self.issued_at
            || self.keys.is_empty()
            || self.keys.len() > MAX_TUF_KEYS
        {
            return Err(TufError::BadRoot);
        }
        let parsed = self.parsed_keys()?;
        for role in [
            TufRole::Root,
            TufRole::Targets,
            TufRole::Snapshot,
            TufRole::Timestamp,
        ] {
            let kids = self.roles.for_role(role).parsed_kids()?;
            for kid in kids {
                if !parsed.contains_key(&kid) {
                    return Err(TufError::BadRoot);
                }
            }
        }
        Ok(())
    }

    /// Parses and returns the validated public key map keyed by [`Kid`].
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if any key fails SPKI parsing or its [`Kid`] does
    /// not match the map key.
    pub fn parsed_keys(&self) -> Result<BTreeMap<Kid, PublicKey>, TufError> {
        let mut out = BTreeMap::new();
        for (kid_text, spki) in &self.keys {
            let declared_kid: Kid = kid_text.as_str().parse().map_err(|_| TufError::BadRoot)?;
            let pk = PublicKey::from_spki_der(spki.as_bytes()).map_err(|_| TufError::BadRoot)?;
            if pk.kid() != declared_kid {
                return Err(TufError::BadRoot);
            }
            out.insert(declared_kid, pk);
        }
        Ok(out)
    }

    /// Verifies `envelope` as a valid signed document for `role` against this
    /// root's key map and threshold.
    ///
    /// # Errors
    ///
    /// [`TufError::BadSignature`] if an authorized key produced an invalid or
    /// mislabelled signature, or [`TufError::NotEnoughSignatures`] if fewer
    /// than the role's threshold of distinct authorized keys signed.
    pub fn verify_role_signatures(
        &self,
        role: TufRole,
        envelope: &SignedTufMetadata,
    ) -> Result<(), TufError> {
        let parsed_keys = self.parsed_keys()?;
        let delegation = self.roles.for_role(role);
        let authorized = delegation.parsed_kids()?;
        let role_payload = role_payload_bytes(role, envelope.payload.as_bytes());
        let mut valid: BTreeSet<Kid> = BTreeSet::new();

        for s in envelope.signatures.iter() {
            let Ok(kid) = s.kid.as_str().parse::<Kid>() else {
                continue;
            };
            if !authorized.contains(&kid) {
                // Unknown or non-authorized key: ignored for rotation overlap.
                continue;
            }
            let Some(key) = parsed_keys.get(&kid) else {
                return Err(TufError::BadRoot);
            };
            let alg = alg_of(key);
            let sig = Signature::new(kid, alg, s.sig.as_bytes().to_vec())
                .map_err(|_| TufError::BadSignature(role))?;
            if s.alg.as_str() != alg.label()
                || !key.verify(alg, Domain::Update, &role_payload, sig.bytes())
            {
                return Err(TufError::BadSignature(role));
            }
            valid.insert(kid);
        }

        if valid.len() < usize::from(delegation.threshold) {
            return Err(TufError::NotEnoughSignatures(role));
        }
        Ok(())
    }

    /// Computes the [`UpdateRootPointer`] for a serialized signed root envelope.
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if the root bytes exceed [`MAX_TUF_ROOT_BYTES`].
    pub fn pointer_for_bytes(
        version: u64,
        root_envelope_bytes: &[u8],
    ) -> Result<UpdateRootPointer, TufError> {
        if version == 0 || root_envelope_bytes.len() > MAX_TUF_ROOT_BYTES {
            return Err(TufError::BadRoot);
        }
        Ok(UpdateRootPointer {
            version,
            sha256: sha256(root_envelope_bytes),
        })
    }
}

/// One release artefact listed in [`TargetsMetadata`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetEntry {
    /// Artefact filename (e.g. `Palisade-0.2.0-x64.msi`).
    pub name: Text<256>,
    /// Exact artefact size in bytes (`1..=MAX_PACKAGE`).
    pub length: u64,
    /// Exact SHA-256 digest of the artefact.
    pub sha256: Sha256Hex,
    /// Exact SHA-512 digest of the artefact.
    pub sha512: Sha512Hex,
    /// Agent release version installed by this artefact.
    pub version: AgentVersion,
    /// Target platform (`windows-x64` or `windows-arm64`).
    pub platform: TufPlatform,
    /// Release channel (`stable`, `beta`, `canary`).
    pub channel: TufChannel,
    /// Oldest installed version allowed to upgrade directly to this version.
    pub min_from_version: AgentVersion,
    /// Whether this target is signed as an explicit downgrade target.
    /// Installing a downgrade STILL requires a verified `#222` unlock token
    /// with `Operation::Downgrade`.
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Whether installing this package requires a reboot.
    #[serde(default)]
    pub requires_reboot: bool,
    /// Optional release notes HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<Text<2048>>,
    /// Optional per-target Authenticode publisher SPKI pins. When non-empty,
    /// these pins are combined with [`RootMetadata::publisher_spki_pins`].
    #[serde(default, skip_serializing_if = "is_empty_pins")]
    pub publisher_spki_pins: BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>,
}

impl TargetEntry {
    /// Checks a downloaded package's length, SHA-256, and SHA-512 against this
    /// target entry.
    ///
    /// # Errors
    ///
    /// [`TufError::EndlessData`] if `package.size > self.length`, or
    /// [`TufError::HashMismatch`] if the length or either digest differs.
    pub fn check_package(&self, package: &PackageDigests) -> Result<(), TufError> {
        if package.size > self.length {
            return Err(TufError::EndlessData(TufRole::Targets));
        }
        if package.size != self.length
            || package.sha256 != self.sha256
            || package.sha512 != self.sha512
        {
            return Err(TufError::HashMismatch);
        }
        Ok(())
    }

    /// Checks both the package digests and Authenticode publisher SPKI pins.
    ///
    /// Pins are collected from `root.publisher_spki_pins`, `self.publisher_spki_pins`,
    /// and any additional `extra_pins`. If the combined pin set is empty, fails
    /// closed with [`TufError::PublisherPin`].
    ///
    /// # Errors
    ///
    /// Returns [`TufError::EndlessData`], [`TufError::HashMismatch`], or
    /// [`TufError::PublisherPin`].
    pub fn verify_package_bytes(
        &self,
        package_bytes: &[u8],
        root: &RootMetadata,
        extra_pins: &[Sha256Hex],
    ) -> Result<VerifiedPublisher, TufError> {
        let size = u64::try_from(package_bytes.len()).unwrap_or(u64::MAX);
        if size > self.length {
            return Err(TufError::EndlessData(TufRole::Targets));
        }
        let digests = PackageDigests::of(package_bytes);
        self.check_package(&digests)?;
        let mut pins = Vec::new();
        for &p in root.publisher_spki_pins.iter() {
            if !pins.contains(&p) {
                pins.push(p);
            }
        }
        for &p in self.publisher_spki_pins.iter() {
            if !pins.contains(&p) {
                pins.push(p);
            }
        }
        for &p in extra_pins {
            if !pins.contains(&p) {
                pins.push(p);
            }
        }
        verify_authenticode_publisher_pins(package_bytes, &pins).map_err(TufError::PublisherPin)
    }
}

/// TUF `targets` role metadata listing signed release artefacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetsMetadata {
    /// Specification version (`1`).
    pub spec_version: u8,
    /// Must be [`TufRole::Targets`].
    pub role: TufRole,
    /// Monotonically increasing targets metadata version (`>= 1`).
    pub version: u64,
    /// When this metadata was issued.
    pub issued_at: Timestamp,
    /// When this metadata expires.
    pub expires_at: Timestamp,
    /// Signed release artefacts.
    pub targets: BoundedVec<TargetEntry, MAX_TUF_TARGETS>,
}

impl TargetsMetadata {
    /// Validates structural invariants of `targets` metadata.
    ///
    /// # Errors
    ///
    /// [`TufError::Malformed`] if any field is invalid or duplicate names exist.
    pub fn validate(&self) -> Result<(), TufError> {
        if self.spec_version != TUF_SPEC_VERSION
            || self.role != TufRole::Targets
            || self.version == 0
            || self.expires_at <= self.issued_at
        {
            return Err(TufError::Malformed(TufRole::Targets));
        }
        let mut names = BTreeSet::new();
        for t in self.targets.iter() {
            if t.name.as_str().is_empty()
                || t.length == 0
                || t.length > MAX_PACKAGE
                || !names.insert(t.name.as_str())
            {
                return Err(TufError::Malformed(TufRole::Targets));
            }
        }
        Ok(())
    }

    /// Finds a target entry by exact artefact filename.
    #[must_use]
    pub fn find_by_name(&self, name: &str) -> Option<&TargetEntry> {
        self.targets.iter().find(|t| t.name.as_str() == name)
    }

    /// Finds a target entry matching version, platform, and channel.
    #[must_use]
    pub fn find(
        &self,
        version: AgentVersion,
        platform: TufPlatform,
        channel: TufChannel,
    ) -> Option<&TargetEntry> {
        self.targets
            .iter()
            .find(|t| t.version == version && t.platform == platform && t.channel == channel)
    }
}

/// Pinned reference to another TUF metadata file (version, exact length, SHA-256).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetaFileRef {
    /// Exact version number of the referenced metadata file.
    pub version: u64,
    /// Exact byte length of the referenced metadata envelope.
    pub length: u64,
    /// Exact SHA-256 of the referenced metadata envelope bytes.
    pub sha256: Sha256Hex,
}

impl MetaFileRef {
    /// Computes a [`MetaFileRef`] for a serialized metadata envelope.
    ///
    /// # Errors
    ///
    /// [`TufError::Malformed`] if `version == 0` or the byte length overflows `u64`.
    pub fn of(role: TufRole, version: u64, envelope_bytes: &[u8]) -> Result<Self, TufError> {
        if version == 0 || envelope_bytes.is_empty() {
            return Err(TufError::Malformed(role));
        }
        let length = u64::try_from(envelope_bytes.len()).map_err(|_| TufError::Malformed(role))?;
        Ok(Self {
            version,
            length,
            sha256: sha256(envelope_bytes),
        })
    }
}

/// TUF `snapshot` role metadata pinning the exact `targets` metadata file
/// (mix-and-match protection).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadata {
    /// Specification version (`1`).
    pub spec_version: u8,
    /// Must be [`TufRole::Snapshot`].
    pub role: TufRole,
    /// Monotonically increasing snapshot version (`>= 1`).
    pub version: u64,
    /// When this metadata was issued.
    pub issued_at: Timestamp,
    /// When this metadata expires.
    pub expires_at: Timestamp,
    /// Exact version, length, and SHA-256 of the `targets` envelope.
    pub targets: MetaFileRef,
}

impl SnapshotMetadata {
    /// Validates structural invariants of `snapshot` metadata.
    ///
    /// # Errors
    ///
    /// [`TufError::Malformed`] or [`TufError::EndlessData`] if invalid.
    pub fn validate(&self) -> Result<(), TufError> {
        if self.spec_version != TUF_SPEC_VERSION
            || self.role != TufRole::Snapshot
            || self.version == 0
            || self.expires_at <= self.issued_at
            || self.targets.version == 0
            || self.targets.length == 0
        {
            return Err(TufError::Malformed(TufRole::Snapshot));
        }
        let max_targets = u64::try_from(MAX_TUF_TARGETS_BYTES).unwrap_or(u64::MAX);
        if self.targets.length > max_targets {
            return Err(TufError::EndlessData(TufRole::Targets));
        }
        Ok(())
    }
}

/// TUF `timestamp` role metadata (short-lived, default 7 days) pinning the
/// exact `snapshot` metadata file (freeze protection).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampMetadata {
    /// Specification version (`1`).
    pub spec_version: u8,
    /// Must be [`TufRole::Timestamp`].
    pub role: TufRole,
    /// Monotonically increasing timestamp version (`>= 1`).
    pub version: u64,
    /// When this timestamp was signed.
    pub issued_at: Timestamp,
    /// Short-lived expiry (default 7 days). Expiry raises `update.metadata_stale`.
    pub expires_at: Timestamp,
    /// Exact version, length, and SHA-256 of the `snapshot` envelope.
    pub snapshot: MetaFileRef,
}

impl TimestampMetadata {
    /// Validates structural invariants of `timestamp` metadata.
    ///
    /// # Errors
    ///
    /// [`TufError::Malformed`] or [`TufError::EndlessData`] if invalid.
    pub fn validate(&self) -> Result<(), TufError> {
        if self.spec_version != TUF_SPEC_VERSION
            || self.role != TufRole::Timestamp
            || self.version == 0
            || self.expires_at <= self.issued_at
            || self.snapshot.version == 0
            || self.snapshot.length == 0
        {
            return Err(TufError::Malformed(TufRole::Timestamp));
        }
        let max_snapshot = u64::try_from(MAX_TUF_SNAPSHOT_BYTES).unwrap_or(u64::MAX);
        if self.snapshot.length > max_snapshot {
            return Err(TufError::EndlessData(TufRole::Snapshot));
        }
        Ok(())
    }
}

/// Signed envelope for any TUF role: exact JSON payload bytes plus signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTufMetadata {
    /// Exact JSON payload bytes as signed.
    pub payload: Base64<MAX_TUF_TARGETS_BYTES>,
    /// One or more role signatures.
    pub signatures: BoundedVec<ManifestSignature, MAX_TUF_SIGNATURES>,
}

impl SignedTufMetadata {
    /// Decodes a served TUF envelope, enforcing `role.max_bytes()` before
    /// parsing any JSON (endless-data protection).
    ///
    /// # Errors
    ///
    /// [`TufError::EndlessData`] if `bytes.len() > role.max_bytes()`, or
    /// [`TufError::Malformed`] if JSON parsing fails.
    pub fn decode(role: TufRole, bytes: &[u8]) -> Result<Self, TufError> {
        if bytes.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        serde_json::from_slice(bytes).map_err(|_| TufError::Malformed(role))
    }

    /// Serializes this signed envelope to JSON bytes.
    ///
    /// # Errors
    ///
    /// [`TufError::Malformed`] if serialization fails.
    pub fn encode(&self, role: TufRole) -> Result<Vec<u8>, TufError> {
        let bytes = serde_json::to_vec(self).map_err(|_| TufError::Malformed(role))?;
        if bytes.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        Ok(bytes)
    }

    /// Signs a serializable TUF role document with one or more signers.
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] or [`TufError::Malformed`] if signing or encoding fails.
    pub fn sign<T: Serialize, S: TufRoleSigner + ?Sized>(
        role: TufRole,
        doc: &T,
        signers: &[&S],
    ) -> Result<Self, TufError> {
        let payload = serde_json::to_vec(doc).map_err(|_| TufError::Malformed(role))?;
        if payload.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        let mut sigs = Vec::with_capacity(signers.len());
        for signer in signers {
            sigs.push(signer.sign_tuf_role(role, &payload)?);
        }
        Ok(Self {
            payload: Base64::new(payload).map_err(|_| TufError::EndlessData(role))?,
            signatures: BoundedVec::new(sigs).map_err(|_| TufError::Malformed(role))?,
        })
    }

    /// Appends another signature over the exact existing payload bytes
    /// (useful for multi-party offline threshold signing).
    ///
    /// # Errors
    ///
    /// [`TufError::Sign`] or [`TufError::Malformed`] if signing fails or the
    /// signature cap is exceeded.
    pub fn add_signature<S: TufRoleSigner + ?Sized>(
        &mut self,
        role: TufRole,
        signer: &S,
    ) -> Result<(), TufError> {
        let sig = signer.sign_tuf_role(role, self.payload.as_bytes())?;
        let mut sigs = self.signatures.as_slice().to_vec();
        sigs.push(sig);
        self.signatures = BoundedVec::new(sigs).map_err(|_| TufError::Malformed(role))?;
        Ok(())
    }
}

/// Checks whether `now` is within `[issued_at - skew, expires_at + skew]`.
fn check_window(
    role: TufRole,
    issued_at: Timestamp,
    expires_at: Timestamp,
    now: Timestamp,
    skew: SkewTolerance,
) -> Result<(), TufError> {
    let skew = skew.as_micros();
    if now.unix_micros() < issued_at.unix_micros().saturating_sub(skew) {
        return Err(TufError::NotYetValid(role));
    }
    if now.unix_micros() > expires_at.unix_micros().saturating_add(skew) {
        if role == TufRole::Timestamp {
            return Err(TufError::MetadataStale);
        }
        return Err(TufError::Expired(role));
    }
    Ok(())
}

/// Opens an initial trusted root envelope against an [`UpdateRootPointer`],
/// verifying its SHA-256, self-signatures, and structure.
///
/// # Errors
///
/// Returns [`TufError`] if the pointer is missing, the bytes do not match the
/// pointer's SHA-256 or version, the root is malformed, or it does not meet
/// its own root signing threshold.
pub fn open_pinned_root(
    bytes: &[u8],
    pointer: Option<UpdateRootPointer>,
) -> Result<RootMetadata, TufError> {
    let pointer = pointer.ok_or(TufError::NoRoot)?;
    if bytes.len() > MAX_TUF_ROOT_BYTES {
        return Err(TufError::EndlessData(TufRole::Root));
    }
    if sha256(bytes) != pointer.sha256 {
        return Err(TufError::RootPointerMismatch);
    }
    let env = SignedTufMetadata::decode(TufRole::Root, bytes)?;
    let root: RootMetadata =
        serde_json::from_slice(env.payload.as_bytes()).map_err(|_| TufError::BadRoot)?;
    root.validate()?;
    if root.version != pointer.version {
        return Err(TufError::RootPointerMismatch);
    }
    root.verify_role_signatures(TufRole::Root, &env)?;
    Ok(root)
}

/// Verifies a chained version-by-version root rotation (`v1 -> v2 -> ... -> vN`)
/// starting from `trusted_root`.
///
/// Each step must:
/// 1. Fit within [`MAX_TUF_ROOT_BYTES`];
/// 2. Have `next.version == current.version + 1` (strict consecutive versions);
/// 3. Pass structural validation;
/// 4. Satisfy the `root` threshold of `current` (old root keys);
/// 5. Satisfy the `root` threshold of `next` (new root keys).
///
/// After applying the entire chain, the final root must be valid at `now`.
///
/// # Errors
///
/// Returns [`TufError`] on any chain gap, rollback, signature failure,
/// endless-data violation, or final root expiry.
pub fn verify_root_chain(
    trusted_root: &RootMetadata,
    chain: &[&[u8]],
    now: Timestamp,
    skew: SkewTolerance,
) -> Result<RootMetadata, TufError> {
    trusted_root.validate()?;
    let mut current = trusted_root.clone();

    for &next_bytes in chain {
        let env = SignedTufMetadata::decode(TufRole::Root, next_bytes)?;
        let next: RootMetadata =
            serde_json::from_slice(env.payload.as_bytes()).map_err(|_| TufError::BadRoot)?;
        next.validate()?;

        let expected_version = current.version.checked_add(1).ok_or(TufError::BadRoot)?;
        match next.version.cmp(&expected_version) {
            Ordering::Less => return Err(TufError::Rollback(TufRole::Root)),
            Ordering::Greater => {
                return Err(TufError::RootChainGap {
                    expected: expected_version,
                    found: next.version,
                });
            }
            Ordering::Equal => {}
        }

        // Must be signed by threshold of OLD root keys AND threshold of NEW root keys.
        current.verify_role_signatures(TufRole::Root, &env)?;
        next.verify_role_signatures(TufRole::Root, &env)?;
        current = next;
    }

    check_window(
        TufRole::Root,
        current.issued_at,
        current.expires_at,
        now,
        skew,
    )?;
    Ok(current)
}

/// Persistent client state for TUF rollback and equivocation protection across
/// all four roles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TufClientState {
    /// Current verified root metadata.
    pub root: RootMetadata,
    /// Last accepted `timestamp` version (0 if none accepted yet).
    pub timestamp_version: u64,
    /// SHA-256 of the last accepted `timestamp` envelope bytes.
    pub timestamp_sha256: Option<Sha256Hex>,
    /// Last accepted `snapshot` version (0 if none accepted yet).
    pub snapshot_version: u64,
    /// SHA-256 of the last accepted `snapshot` envelope bytes.
    pub snapshot_sha256: Option<Sha256Hex>,
    /// Last accepted `targets` version (0 if none accepted yet).
    pub targets_version: u64,
    /// SHA-256 of the last accepted `targets` envelope bytes.
    pub targets_sha256: Option<Sha256Hex>,
}

/// Raw TUF metadata inputs fetched from a server, mirror, or air-gapped bundle.
#[derive(Clone, Copy, Debug)]
pub struct TufMetadataBundle<'a> {
    /// Zero or more consecutive next root envelopes (`(current+1).root.json`, ...).
    pub root_chain: &'a [&'a [u8]],
    /// Raw `timestamp.json` envelope bytes.
    pub timestamp: &'a [u8],
    /// Raw `snapshot.json` envelope bytes.
    pub snapshot: &'a [u8],
    /// Raw `targets.json` envelope bytes.
    pub targets: &'a [u8],
}

/// Output of a full verified TUF metadata refresh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTufMetadata {
    /// The active verified `root` metadata (after any rotation).
    pub root: RootMetadata,
    /// The verified `timestamp` metadata.
    pub timestamp: TimestampMetadata,
    /// The verified `snapshot` metadata.
    pub snapshot: SnapshotMetadata,
    /// The verified `targets` metadata.
    pub targets: TargetsMetadata,
}

impl TufClientState {
    /// Initializes client state from a trusted root metadata document.
    ///
    /// # Errors
    ///
    /// [`TufError::BadRoot`] if `root` is structurally invalid.
    pub fn new(root: RootMetadata) -> Result<Self, TufError> {
        root.validate()?;
        Ok(Self {
            root,
            timestamp_version: 0,
            timestamp_sha256: None,
            snapshot_version: 0,
            snapshot_sha256: None,
            targets_version: 0,
            targets_sha256: None,
        })
    }

    /// Runs the full TUF client verification workflow (`root` rotation ->
    /// `timestamp` -> `snapshot` -> `targets`) atomically.
    ///
    /// State is updated ONLY if all four roles pass verification. On any
    /// failure, `self` remains unchanged (fail closed; existing enforcement
    /// continues uninterrupted).
    ///
    /// # Errors
    ///
    /// Returns [`TufError`] describing the exact security check that failed,
    /// including [`TufError::MetadataStale`] for expired timestamp metadata.
    pub fn verify_and_advance(
        &mut self,
        bundle: &TufMetadataBundle<'_>,
        now: Timestamp,
        skew: SkewTolerance,
    ) -> Result<VerifiedTufMetadata, TufError> {
        // Step 1: Verify root rotation chain (v1 -> v2 -> ... -> vN).
        let root = verify_root_chain(&self.root, bundle.root_chain, now, skew)?;

        // Step 2: Verify `timestamp` (freeze, rollback, equivocation, endless-data).
        let timestamp_env = SignedTufMetadata::decode(TufRole::Timestamp, bundle.timestamp)?;
        root.verify_role_signatures(TufRole::Timestamp, &timestamp_env)?;
        let timestamp: TimestampMetadata = serde_json::from_slice(timestamp_env.payload.as_bytes())
            .map_err(|_| TufError::Malformed(TufRole::Timestamp))?;
        timestamp.validate()?;
        let timestamp_hash = sha256(bundle.timestamp);
        check_monotonic(
            TufRole::Timestamp,
            timestamp.version,
            timestamp_hash,
            self.timestamp_version,
            self.timestamp_sha256,
        )?;
        check_window(
            TufRole::Timestamp,
            timestamp.issued_at,
            timestamp.expires_at,
            now,
            skew,
        )?;
        if timestamp.snapshot.version < self.snapshot_version {
            return Err(TufError::Rollback(TufRole::Snapshot));
        }

        // Step 3: Verify `snapshot` pinned by `timestamp` (mix-and-match, rollback, endless-data).
        check_pinned_bytes(TufRole::Snapshot, bundle.snapshot, &timestamp.snapshot)?;
        let snapshot_env = SignedTufMetadata::decode(TufRole::Snapshot, bundle.snapshot)?;
        root.verify_role_signatures(TufRole::Snapshot, &snapshot_env)?;
        let snapshot: SnapshotMetadata = serde_json::from_slice(snapshot_env.payload.as_bytes())
            .map_err(|_| TufError::Malformed(TufRole::Snapshot))?;
        snapshot.validate()?;
        if snapshot.version != timestamp.snapshot.version {
            return Err(TufError::MixAndMatch(TufRole::Snapshot));
        }
        let snapshot_hash = sha256(bundle.snapshot);
        check_monotonic(
            TufRole::Snapshot,
            snapshot.version,
            snapshot_hash,
            self.snapshot_version,
            self.snapshot_sha256,
        )?;
        check_window(
            TufRole::Snapshot,
            snapshot.issued_at,
            snapshot.expires_at,
            now,
            skew,
        )?;
        if snapshot.targets.version < self.targets_version {
            return Err(TufError::Rollback(TufRole::Targets));
        }

        // Step 4: Verify `targets` pinned by `snapshot` (mix-and-match, rollback, endless-data).
        check_pinned_bytes(TufRole::Targets, bundle.targets, &snapshot.targets)?;
        let targets_env = SignedTufMetadata::decode(TufRole::Targets, bundle.targets)?;
        root.verify_role_signatures(TufRole::Targets, &targets_env)?;
        let targets: TargetsMetadata = serde_json::from_slice(targets_env.payload.as_bytes())
            .map_err(|_| TufError::Malformed(TufRole::Targets))?;
        targets.validate()?;
        if targets.version != snapshot.targets.version {
            return Err(TufError::MixAndMatch(TufRole::Targets));
        }
        let targets_hash = sha256(bundle.targets);
        check_monotonic(
            TufRole::Targets,
            targets.version,
            targets_hash,
            self.targets_version,
            self.targets_sha256,
        )?;
        check_window(
            TufRole::Targets,
            targets.issued_at,
            targets.expires_at,
            now,
            skew,
        )?;

        // Commit state atomically now that all four roles verified.
        self.root = root.clone();
        self.timestamp_version = timestamp.version;
        self.timestamp_sha256 = Some(timestamp_hash);
        self.snapshot_version = snapshot.version;
        self.snapshot_sha256 = Some(snapshot_hash);
        self.targets_version = targets.version;
        self.targets_sha256 = Some(targets_hash);

        Ok(VerifiedTufMetadata {
            root,
            timestamp,
            snapshot,
            targets,
        })
    }
}

fn check_monotonic(
    role: TufRole,
    new_version: u64,
    new_hash: Sha256Hex,
    prev_version: u64,
    prev_hash: Option<Sha256Hex>,
) -> Result<(), TufError> {
    if new_version < prev_version {
        return Err(TufError::Rollback(role));
    }
    if new_version == prev_version
        && prev_version > 0
        && prev_hash.is_some_and(|prev| prev != new_hash)
    {
        return Err(TufError::Equivocation(role));
    }
    Ok(())
}

fn check_pinned_bytes(role: TufRole, bytes: &[u8], expected: &MetaFileRef) -> Result<(), TufError> {
    let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let max_len = u64::try_from(role.max_bytes()).unwrap_or(u64::MAX);
    if actual_len > max_len || actual_len > expected.length {
        return Err(TufError::EndlessData(role));
    }
    if actual_len != expected.length || sha256(bytes) != expected.sha256 {
        return Err(TufError::MixAndMatch(role));
    }
    Ok(())
}

/// Verifies a `#222` break-glass [`UnlockToken`] specifically for authorizing
/// an agent downgrade (`Operation::Downgrade`).
///
/// # Errors
///
/// [`UpdateError::Downgrade`] if the token fails cryptographic/device/window
/// verification against `trust_set` or does not authorize [`Operation::Downgrade`].
pub fn verify_downgrade_token(
    token: &UnlockToken,
    trust_set: &TrustSet,
    device: HostId,
    tenant: TenantId,
    now: Timestamp,
    skew: SkewTolerance,
) -> Result<(), UpdateError> {
    let claims = token
        .verify(trust_set, device, tenant, now, skew)
        .map_err(|_| UpdateError::Downgrade)?;
    if !claims.ops.contains(Operation::Downgrade) {
        return Err(UpdateError::Downgrade);
    }
    Ok(())
}

/// Decides what the agent should do with a verified TUF [`TargetEntry`].
///
/// Downgrades (`target.version < running`) require **BOTH**:
/// 1. `target.allow_downgrade == true` in the signed TUF `targets` entry; AND
/// 2. `downgrade_token_verified == true` (from a verified `#222` unlock token
///    carrying [`Operation::Downgrade`]).
#[must_use]
pub fn decide_target(
    target: &TargetEntry,
    offered: AgentVersion,
    running: AgentVersion,
    platform: Option<TufPlatform>,
    channel: TufChannel,
    downgrade_token_verified: bool,
) -> Decision {
    if target.version != offered {
        return Decision::Refuse(UpdateError::NotOffered);
    }
    if Some(target.platform) != platform {
        return Decision::Refuse(UpdateError::WrongArch);
    }
    if target.channel != channel {
        return Decision::Refuse(UpdateError::NotOffered);
    }
    match target.version.cmp(&running) {
        Ordering::Equal => Decision::Current,
        Ordering::Less if !(target.allow_downgrade && downgrade_token_verified) => {
            Decision::Refuse(UpdateError::Downgrade)
        }
        Ordering::Greater if running < target.min_from_version => {
            Decision::Refuse(UpdateError::UpgradePath)
        }
        _ => Decision::Install,
    }
}

/// Why TUF update metadata or target verification failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TufError {
    /// No update root pointer is configured in the trust set.
    NoRoot,
    /// The served root bytes do not match the trust set's update-root pointer.
    RootPointerMismatch,
    /// The root metadata document is structurally invalid.
    BadRoot,
    /// A root rotation skipped one or more intermediate versions.
    RootChainGap {
        /// Expected next consecutive root version.
        expected: u64,
        /// Version actually presented.
        found: u64,
    },
    /// A metadata envelope or payload is malformed.
    Malformed(TufRole),
    /// Metadata or package exceeded its declared or maximum allowed size.
    EndlessData(TufRole),
    /// An authorized key produced an invalid or mislabelled signature.
    BadSignature(TufRole),
    /// Fewer distinct authorized signatures than the role threshold.
    NotEnoughSignatures(TufRole),
    /// Role metadata is not valid yet (`now < issued_at - skew`).
    NotYetValid(TufRole),
    /// Role metadata (`root`, `snapshot`, or `targets`) has expired.
    Expired(TufRole),
    /// Short-lived `timestamp` metadata has expired (freeze protection);
    /// enforcement continues and raises `update.metadata_stale`.
    MetadataStale,
    /// Role version is older than the last accepted version (rollback attack).
    Rollback(TufRole),
    /// Same role version presented with different signed bytes.
    Equivocation(TufRole),
    /// Cross-role version, length, or SHA-256 pin mismatch (mix-and-match attack).
    MixAndMatch(TufRole),
    /// Package length, SHA-256, or SHA-512 does not match `targets` metadata.
    HashMismatch,
    /// Authenticode publisher SPKI pin check failed.
    PublisherPin(PublisherPinError),
    /// Signing failed.
    Sign,
}

impl TufError {
    /// Returns `true` when this error should raise [`EVENT_METADATA_STALE`].
    #[must_use]
    pub const fn is_metadata_stale(&self) -> bool {
        matches!(self, Self::MetadataStale)
    }
}

impl fmt::Display for TufError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRoot => f.write_str("the trust set names no update root"),
            Self::RootPointerMismatch => {
                f.write_str("the update root does not match the trust set's update-root pointer")
            }
            Self::BadRoot => f.write_str("the TUF root metadata is invalid"),
            Self::RootChainGap { expected, found } => write!(
                f,
                "TUF root rotation skipped versions: expected v{expected}, got v{found}"
            ),
            Self::Malformed(role) => write!(f, "TUF {role} metadata is malformed"),
            Self::EndlessData(role) => {
                write!(f, "TUF {role} data exceeded its maximum allowed length")
            }
            Self::BadSignature(role) => {
                write!(f, "TUF {role} signature from an authorized key is invalid")
            }
            Self::NotEnoughSignatures(role) => {
                write!(f, "TUF {role} metadata has too few valid signatures")
            }
            Self::NotYetValid(role) => write!(f, "TUF {role} metadata is not valid yet"),
            Self::Expired(role) => write!(f, "TUF {role} metadata has expired"),
            Self::MetadataStale => write!(
                f,
                "TUF timestamp metadata is expired ({EVENT_METADATA_STALE})"
            ),
            Self::Rollback(role) => {
                write!(f, "TUF {role} metadata version rolled back")
            }
            Self::Equivocation(role) => {
                write!(
                    f,
                    "TUF {role} metadata equivocated at an already-accepted version"
                )
            }
            Self::MixAndMatch(role) => {
                write!(
                    f,
                    "TUF {role} metadata does not match the pinned hash or version"
                )
            }
            Self::HashMismatch => {
                f.write_str("package length or digest does not match TUF targets metadata")
            }
            Self::PublisherPin(e) => write!(f, "publisher SPKI pin check failed: {e}"),
            Self::Sign => f.write_str("TUF metadata could not be signed"),
        }
    }
}

impl std::error::Error for TufError {}
