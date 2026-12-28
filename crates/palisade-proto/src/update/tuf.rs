//! TUF-style 4-role update metadata chain (#226).

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::comms::Base64;
use crate::events::{BoundedVec, Hex, HostId, Sha256Hex, TenantId, Text, Timestamp};
use crate::pki::crypto::{PrivateKey, Rng};
use crate::pki::key::MAX_SPKI_LEN;
use crate::pki::unlock::recovery::{self, RecoveryScope};
use crate::pki::unlock::{Operations, UnlockToken};
use crate::pki::{
    Domain, Kid, PublicKey, Signature, SignatureAlgorithm, Signer, SignerError, SkewTolerance,
    TrustSet, UpdateRootPointer,
};

use super::publisher::{
    PublisherPinError, VerifiedPublisher, extract_authenticode_spkis,
    verify_authenticode_publisher_pins,
};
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
/// Maximum number of consumed single-use downgrade nonces retained in [`TufClientState`].
pub const MAX_CONSUMED_DOWNGRADE_NONCES: usize = 256;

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
crate::impl_display!(TufRole, |s, f| f.write_str(s.as_str()));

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
crate::impl_display!(TufPlatform, |s, f| f.write_str(s.as_str()));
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
crate::impl_display!(TufChannel, |s, f| f.write_str(s.as_str()));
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
    fn from_private(
        alg: SignatureAlgorithm,
        private: PrivateKey,
        rng: Rng,
    ) -> Result<Self, TufError> {
        let public = PublicKey::from_raw(alg.key_algorithm().key_type(), private.raw_public_key())
            .map_err(|_| TufError::Sign)?;
        Ok(Self {
            private,
            public,
            rng,
        })
    }
    /// Generates a new in-memory TUF key pair for `alg`.
    pub fn generate(alg: SignatureAlgorithm) -> Result<Self, TufError> {
        let rng = Rng::new();
        let private = PrivateKey::generate(alg, &rng).map_err(|_| TufError::Sign)?;
        Self::from_private(alg, private, rng)
    }
    /// Generates a new PKCS#8 private key document and matching [`TufKeyPair`].
    pub fn generate_with_pkcs8(
        alg: SignatureAlgorithm,
    ) -> Result<(Zeroizing<Vec<u8>>, Self), TufError> {
        let pkcs8 = Zeroizing::new(
            crate::pki::crypto::generate_pkcs8(alg, &Rng::new()).map_err(|_| TufError::Sign)?,
        );
        let pair = Self::from_pkcs8(alg, &pkcs8)?;
        Ok((pkcs8, pair))
    }
    /// Loads a TUF key pair from unencrypted PKCS#8 DER bytes.
    pub fn from_pkcs8(alg: SignatureAlgorithm, der: &[u8]) -> Result<Self, TufError> {
        let rng = Rng::new();
        let private = PrivateKey::from_pkcs8(alg, der, &rng).map_err(|_| TufError::Sign)?;
        Self::from_private(alg, private, rng)
    }
    /// Loads a TUF key pair from unencrypted PKCS#8 DER bytes, trying ECDSA P-384 then Ed25519.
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
    pub fn sign_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        let msg = Domain::Update.message(&role_payload_bytes(role, payload));
        let sig_bytes = self
            .private
            .sign(&self.rng, &msg)
            .map_err(|_| TufError::Sign)?;
        let alg = self.private.algorithm();
        let sig = Signature::new(self.kid(), alg, sig_bytes).map_err(|_| TufError::Sign)?;
        manifest_sig(self.kid(), alg, sig.bytes())
    }
}

fn manifest_sig(
    kid: Kid,
    alg: SignatureAlgorithm,
    bytes: &[u8],
) -> Result<ManifestSignature, TufError> {
    Ok(ManifestSignature {
        kid: Text::new(kid.to_string()).map_err(|_| TufError::Sign)?,
        alg: Text::new(alg.label()).map_err(|_| TufError::Sign)?,
        sig: Base64::new(bytes.to_vec()).map_err(|_| TufError::Sign)?,
    })
}

/// Abstract signer for one TUF role signature.
pub trait TufRoleSigner {
    /// Produces a signature for `role` over the exact JSON `payload` bytes.
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError>;
}

impl TufRoleSigner for TufKeyPair {
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        self.sign_role(role, payload)
    }
}

/// Adapter allowing any [`Signer`] key with `KeyPurpose::UpdateSigning` to sign TUF metadata roles.
#[derive(Debug)]
pub struct PkiTufSigner<'a, S: Signer + ?Sized> {
    /// Underlying PKI signer.
    pub signer: &'a S,
    /// Key ID inside `signer`.
    pub kid: Kid,
}

impl<S: Signer + ?Sized> TufRoleSigner for PkiTufSigner<'_, S> {
    fn sign_tuf_role(&self, role: TufRole, payload: &[u8]) -> Result<ManifestSignature, TufError> {
        let sig = self
            .signer
            .sign(
                &self.kid,
                Domain::Update,
                &role_payload_bytes(role, payload),
            )
            .map_err(|_: SignerError| TufError::Sign)?;
        manifest_sig(self.kid, sig.algorithm(), sig.bytes())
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
    pub fn new(kids: &[Kid], threshold: u8) -> Result<Self, TufError> {
        if kids.is_empty()
            || kids.len() > MAX_TUF_ROLE_KEYS
            || threshold == 0
            || usize::from(threshold) > kids.len()
        {
            return Err(TufError::BadRoot);
        }
        let (mut unique, mut encoded) = (BTreeSet::new(), Vec::with_capacity(kids.len()));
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

/// TUF `root` role metadata delegating keys and thresholds for all four roles.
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
    /// Optional Authenticode publisher certificate SPKI SHA-256 pins.
    #[serde(default, skip_serializing_if = "is_empty_pins")]
    pub publisher_spki_pins: BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>,
}

fn is_empty_pins(pins: &BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>) -> bool {
    pins.is_empty()
}

impl RootMetadata {
    /// Constructs a validated `root` metadata document.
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
            if keys
                .insert(kid_text, spki.clone())
                .is_some_and(|e| e != spki)
            {
                return Err(TufError::BadRoot);
            }
        }
        let root = Self {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Root,
            version,
            issued_at,
            expires_at,
            keys,
            roles,
            publisher_spki_pins: BoundedVec::new(publisher_spki_pins)
                .map_err(|_| TufError::BadRoot)?,
        };
        root.validate()?;
        Ok(root)
    }

    /// Validates every structural invariant of this `root` metadata document.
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
            if self
                .roles
                .for_role(role)
                .parsed_kids()?
                .iter()
                .any(|k| !parsed.contains_key(k))
            {
                return Err(TufError::BadRoot);
            }
        }
        Ok(())
    }

    /// Parses and returns the validated public key map keyed by [`Kid`].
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

    /// Verifies `envelope` as a valid signed document for `role` against this root's key map and threshold.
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
                continue;
            }
            let key = parsed_keys.get(&kid).ok_or(TufError::BadRoot)?;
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
    #[serde(default)]
    pub allow_downgrade: bool,
    /// Whether installing this package requires a reboot.
    #[serde(default)]
    pub requires_reboot: bool,
    /// Optional release notes HTTPS URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<Text<2048>>,
    /// Optional per-target Authenticode publisher SPKI pins.
    #[serde(default, skip_serializing_if = "is_empty_pins")]
    pub publisher_spki_pins: BoundedVec<Sha256Hex, MAX_PUBLISHER_SPKI_PINS>,
}

impl TargetEntry {
    /// Checks a downloaded package's length, SHA-256, and SHA-512 against this target entry.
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

    /// Resolves the effective Authenticode publisher SPKI pin set for this target.
    ///
    /// Lower-trust pin sources may only narrow (intersect) higher-trust pin sets,
    /// never widen them:
    /// - When `root.publisher_spki_pins` is non-empty, it establishes the trusted
    ///   baseline; non-empty `self.publisher_spki_pins` or `extra_pins` intersect
    ///   with it so a compromised `targets` key cannot append its own pin.
    /// - When `root.publisher_spki_pins` is empty, `extra_pins` (if non-empty)
    ///   establishes the baseline, intersected with `self.publisher_spki_pins` if
    ///   non-empty; otherwise `self.publisher_spki_pins` is used.
    ///
    /// Returns `None` only when all three pin sources are empty. Returns
    /// `Some(Vec::new())` when pins are configured but have an empty intersection
    /// (which callers must treat as a pin mismatch, never as unchecked).
    #[must_use]
    pub fn effective_publisher_spki_pins(
        &self,
        root: &RootMetadata,
        extra_pins: &[Sha256Hex],
    ) -> Option<Vec<Sha256Hex>> {
        let dedup = |slice: &[Sha256Hex]| {
            let mut out = Vec::new();
            for &p in slice {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
            out
        };
        let root_pins = root.publisher_spki_pins.as_slice();
        let target_pins = self.publisher_spki_pins.as_slice();
        if root_pins.is_empty() && target_pins.is_empty() && extra_pins.is_empty() {
            return None;
        }
        let mut effective = if !root_pins.is_empty() {
            dedup(root_pins)
        } else if !extra_pins.is_empty() {
            dedup(extra_pins)
        } else {
            dedup(target_pins)
        };
        if !target_pins.is_empty() {
            effective.retain(|p| target_pins.contains(p));
        }
        if !extra_pins.is_empty() {
            effective.retain(|p| extra_pins.contains(p));
        }
        Some(effective)
    }

    /// Checks both the package digests and Authenticode publisher SPKI pins.
    pub fn verify_package_bytes(
        &self,
        package_bytes: &[u8],
        root: &RootMetadata,
        extra_pins: &[Sha256Hex],
    ) -> Result<VerifiedPublisher, TufError> {
        if u64::try_from(package_bytes.len()).unwrap_or(u64::MAX) > self.length {
            return Err(TufError::EndlessData(TufRole::Targets));
        }
        self.check_package(&PackageDigests::of(package_bytes))?;
        let Some(pins) = self.effective_publisher_spki_pins(root, extra_pins) else {
            return Err(TufError::PublisherPin(PublisherPinError::NoPinsConfigured));
        };
        if pins.is_empty() {
            let extracted =
                extract_authenticode_spkis(package_bytes).map_err(TufError::PublisherPin)?;
            return Err(TufError::PublisherPin(PublisherPinError::PinMismatch {
                leaf_spki_sha256: extracted.leaf_spki_sha256,
                intermediate_spki_sha256: extracted.intermediate_spki_sha256,
            }));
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
    pub fn validate(&self) -> Result<(), TufError> {
        if self.spec_version != TUF_SPEC_VERSION
            || self.role != TufRole::Targets
            || self.version == 0
            || self.expires_at <= self.issued_at
        {
            return Err(TufError::Malformed(TufRole::Targets));
        }
        let mut names = BTreeSet::new();
        let mut coordinates = BTreeSet::new();
        for t in self.targets.iter() {
            if !is_safe_target_name(t.name.as_str())
                || t.length == 0
                || t.length > MAX_PACKAGE
                || !names.insert(t.name.as_str().to_ascii_lowercase())
                || !coordinates.insert((t.version, t.platform, t.channel))
                || t.release_notes_url
                    .as_ref()
                    .is_some_and(|u| !super::is_safe_https_url(u.as_str()))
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

/// TUF `snapshot` role metadata pinning the exact `targets` metadata file.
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
    pub fn validate(&self) -> Result<(), TufError> {
        validate_ref_meta(
            TufRole::Snapshot,
            self.spec_version,
            self.role,
            self.version,
            self.issued_at,
            self.expires_at,
            self.targets,
            TufRole::Targets,
        )
    }
}

/// TUF `timestamp` role metadata pinning the exact `snapshot` metadata file.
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
    pub fn validate(&self) -> Result<(), TufError> {
        validate_ref_meta(
            TufRole::Timestamp,
            self.spec_version,
            self.role,
            self.version,
            self.issued_at,
            self.expires_at,
            self.snapshot,
            TufRole::Snapshot,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_ref_meta(
    expected_role: TufRole,
    spec: u8,
    role: TufRole,
    version: u64,
    issued_at: Timestamp,
    expires_at: Timestamp,
    pinned: MetaFileRef,
    child_role: TufRole,
) -> Result<(), TufError> {
    if spec != TUF_SPEC_VERSION
        || role != expected_role
        || version == 0
        || expires_at <= issued_at
        || pinned.version == 0
        || pinned.length == 0
    {
        return Err(TufError::Malformed(expected_role));
    }
    if pinned.length > u64::try_from(child_role.max_bytes()).unwrap_or(u64::MAX) {
        return Err(TufError::EndlessData(child_role));
    }
    Ok(())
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
    /// Decodes a served TUF envelope, enforcing `role.max_bytes()` before parsing any JSON.
    pub fn decode(role: TufRole, bytes: &[u8]) -> Result<Self, TufError> {
        if bytes.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        serde_json::from_slice(bytes).map_err(|_| TufError::Malformed(role))
    }
    /// Serializes this signed envelope to JSON bytes.
    pub fn encode(&self, role: TufRole) -> Result<Vec<u8>, TufError> {
        let bytes = serde_json::to_vec(self).map_err(|_| TufError::Malformed(role))?;
        if bytes.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        Ok(bytes)
    }
    /// Signs a serializable TUF role document with one or more signers.
    pub fn sign<T: Serialize, S: TufRoleSigner + ?Sized>(
        role: TufRole,
        doc: &T,
        signers: &[&S],
    ) -> Result<Self, TufError> {
        let payload = serde_json::to_vec(doc).map_err(|_| TufError::Malformed(role))?;
        if payload.len() > role.max_bytes() {
            return Err(TufError::EndlessData(role));
        }
        let sigs = signers
            .iter()
            .map(|s| s.sign_tuf_role(role, &payload))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            payload: Base64::new(payload).map_err(|_| TufError::EndlessData(role))?,
            signatures: BoundedVec::new(sigs).map_err(|_| TufError::Malformed(role))?,
        })
    }
    /// Appends another signature over the exact existing payload bytes.
    pub fn add_signature<S: TufRoleSigner + ?Sized>(
        &mut self,
        role: TufRole,
        signer: &S,
    ) -> Result<(), TufError> {
        let mut sigs = self.signatures.as_slice().to_vec();
        sigs.push(signer.sign_tuf_role(role, self.payload.as_bytes())?);
        self.signatures = BoundedVec::new(sigs).map_err(|_| TufError::Malformed(role))?;
        Ok(())
    }
}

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
        return Err(if role == TufRole::Timestamp {
            TufError::MetadataStale
        } else {
            TufError::Expired(role)
        });
    }
    Ok(())
}

/// Opens an initial trusted root envelope against an [`UpdateRootPointer`].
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

/// Verifies a chained version-by-version root rotation (`v1 -> v2 -> ... -> vN`) starting from `trusted_root`.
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
        let expected = current.version.checked_add(1).ok_or(TufError::BadRoot)?;
        match next.version.cmp(&expected) {
            Ordering::Less => return Err(TufError::Rollback(TufRole::Root)),
            Ordering::Greater => {
                return Err(TufError::RootChainGap {
                    expected,
                    found: next.version,
                });
            }
            Ordering::Equal => {}
        }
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

/// Persistent client state for TUF rollback and equivocation protection across all four roles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Consumed single-use downgrade nonces mapped to their token expiry
    /// timestamp (pruned only after expiry; never evicted while unexpired).
    #[serde(default)]
    consumed_downgrade_nonces: BTreeMap<Hex<16>, Timestamp>,
}

/// Raw TUF metadata inputs fetched from a server, mirror, or air-gapped bundle.
#[derive(Clone, Copy, Debug)]
pub struct TufMetadataBundle<'a> {
    /// Zero or more consecutive next root envelopes.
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
            consumed_downgrade_nonces: BTreeMap::new(),
        })
    }

    /// Returns `true` if `nonce` has already been consumed by a prior downgrade.
    #[must_use]
    pub fn is_downgrade_nonce_consumed(&self, nonce: &[u8; 16]) -> bool {
        self.consumed_downgrade_nonces
            .contains_key(&Hex::from_bytes(*nonce))
    }

    /// Prunes consumed downgrade nonces whose token expiry is at or before `now`.
    pub fn prune_expired_downgrade_nonces(&mut self, now: Timestamp) {
        self.consumed_downgrade_nonces.retain(|_, exp| *exp > now);
    }

    /// Durably records a verified single-use downgrade nonce in this state so
    /// the same token cannot be replayed during its validity window.
    ///
    /// Expired entries are pruned first; unexpired entries are NEVER evicted
    /// (fails closed if [`MAX_CONSUMED_DOWNGRADE_NONCES`] unexpired nonces are active).
    pub fn consume_downgrade_nonce(
        &mut self,
        grant: VerifiedDowngradeGrant,
        now: Timestamp,
    ) -> Result<(), UpdateError> {
        self.prune_expired_downgrade_nonces(now);
        let key = Hex::from_bytes(grant.nonce);
        if self.consumed_downgrade_nonces.contains_key(&key)
            || self.consumed_downgrade_nonces.len() >= MAX_CONSUMED_DOWNGRADE_NONCES
        {
            return Err(UpdateError::Downgrade);
        }
        self.consumed_downgrade_nonces.insert(key, grant.expires);
        Ok(())
    }

    /// Number of currently tracked consumed downgrade nonces.
    #[must_use]
    pub fn consumed_downgrade_nonce_count(&self) -> usize {
        self.consumed_downgrade_nonces.len()
    }

    /// Runs the full TUF client verification workflow atomically.
    pub fn verify_and_advance(
        &mut self,
        bundle: &TufMetadataBundle<'_>,
        now: Timestamp,
        skew: SkewTolerance,
    ) -> Result<VerifiedTufMetadata, TufError> {
        let root = verify_root_chain(&self.root, bundle.root_chain, now, skew)?;

        // TUF §5.3.11: if the root rotation changed the `timestamp` or `snapshot`
        // keys or thresholds, discard previously tracked timestamp/snapshot
        // versions so rotated online keys can recover cleanly from version 1.
        let reset_ts_snap = role_delegation_changed(&self.root, &root, TufRole::Timestamp)?
            || role_delegation_changed(&self.root, &root, TufRole::Snapshot)?;
        let (prev_ts_ver, prev_ts_hash, prev_snap_ver, prev_snap_hash) = if reset_ts_snap {
            (0, None, 0, None)
        } else {
            (
                self.timestamp_version,
                self.timestamp_sha256,
                self.snapshot_version,
                self.snapshot_sha256,
            )
        };

        let (timestamp, ts_hash): (TimestampMetadata, _) =
            decode_and_verify(&root, TufRole::Timestamp, bundle.timestamp, None)?;
        timestamp.validate()?;
        check_monotonic(
            TufRole::Timestamp,
            timestamp.version,
            ts_hash,
            prev_ts_ver,
            prev_ts_hash,
        )?;
        check_window(
            TufRole::Timestamp,
            timestamp.issued_at,
            timestamp.expires_at,
            now,
            skew,
        )?;
        if timestamp.snapshot.version < prev_snap_ver {
            return Err(TufError::Rollback(TufRole::Snapshot));
        }

        let (snapshot, snap_hash): (SnapshotMetadata, _) = decode_and_verify(
            &root,
            TufRole::Snapshot,
            bundle.snapshot,
            Some(&timestamp.snapshot),
        )?;
        snapshot.validate()?;
        if snapshot.version != timestamp.snapshot.version {
            return Err(TufError::MixAndMatch(TufRole::Snapshot));
        }
        check_monotonic(
            TufRole::Snapshot,
            snapshot.version,
            snap_hash,
            prev_snap_ver,
            prev_snap_hash,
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

        let (targets, tgt_hash): (TargetsMetadata, _) = decode_and_verify(
            &root,
            TufRole::Targets,
            bundle.targets,
            Some(&snapshot.targets),
        )?;
        targets.validate()?;
        if targets.version != snapshot.targets.version {
            return Err(TufError::MixAndMatch(TufRole::Targets));
        }
        check_monotonic(
            TufRole::Targets,
            targets.version,
            tgt_hash,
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

        self.root = root.clone();
        self.timestamp_version = timestamp.version;
        self.timestamp_sha256 = Some(ts_hash);
        self.snapshot_version = snapshot.version;
        self.snapshot_sha256 = Some(snap_hash);
        self.targets_version = targets.version;
        self.targets_sha256 = Some(tgt_hash);
        Ok(VerifiedTufMetadata {
            root,
            timestamp,
            snapshot,
            targets,
        })
    }
}

fn is_safe_target_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.ends_with(' ')
        && !name.contains("..")
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b'\\' || b == b':' || b == 0 || b < 0x20 || b == 0x7f)
}

fn role_delegation_changed(
    old_root: &RootMetadata,
    new_root: &RootMetadata,
    role: TufRole,
) -> Result<bool, TufError> {
    let old_del = old_root.roles.for_role(role);
    let new_del = new_root.roles.for_role(role);
    if old_del.threshold != new_del.threshold {
        return Ok(true);
    }
    Ok(old_del.parsed_kids()? != new_del.parsed_kids()?)
}

fn decode_and_verify<T: serde::de::DeserializeOwned>(
    root: &RootMetadata,
    role: TufRole,
    bytes: &[u8],
    pinned: Option<&MetaFileRef>,
) -> Result<(T, Sha256Hex), TufError> {
    if let Some(expected) = pinned {
        check_pinned_bytes(role, bytes, expected)?;
    }
    let env = SignedTufMetadata::decode(role, bytes)?;
    root.verify_role_signatures(role, &env)?;
    let doc: T =
        serde_json::from_slice(env.payload.as_bytes()).map_err(|_| TufError::Malformed(role))?;
    Ok((doc, sha256(bytes)))
}

fn check_monotonic(
    role: TufRole,
    new_v: u64,
    new_h: Sha256Hex,
    prev_v: u64,
    prev_h: Option<Sha256Hex>,
) -> Result<(), TufError> {
    if new_v < prev_v {
        return Err(TufError::Rollback(role));
    }
    if new_v == prev_v && prev_v > 0 && prev_h.is_some_and(|p| p != new_h) {
        return Err(TufError::Equivocation(role));
    }
    Ok(())
}

fn check_pinned_bytes(role: TufRole, bytes: &[u8], expected: &MetaFileRef) -> Result<(), TufError> {
    let actual = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual > u64::try_from(role.max_bytes()).unwrap_or(u64::MAX) || actual > expected.length {
        return Err(TufError::EndlessData(role));
    }
    if actual != expected.length || sha256(bytes) != expected.sha256 {
        return Err(TufError::MixAndMatch(role));
    }
    Ok(())
}

/// Target release metadata cryptographically bound to a single-use TUF downgrade token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TufDowngradeBinding {
    /// Target agent version authorized for downgrade.
    pub version: AgentVersion,
    /// Target platform authorized for downgrade.
    pub platform: TufPlatform,
    /// Exact SHA-256 digest of the authorized target package.
    pub sha256: Sha256Hex,
}

impl TufDowngradeBinding {
    /// Constructs a binding from a verified TUF [`TargetEntry`].
    #[must_use]
    pub const fn from_target(target: &TargetEntry) -> Self {
        Self {
            version: target.version,
            platform: target.platform,
            sha256: target.sha256,
        }
    }

    /// Canonical `Claims::reason` string binding a `#222` downgrade [`UnlockToken`]
    /// to this exact target release: `tuf-downgrade:<version>:<platform>:<sha256>`.
    #[must_use]
    pub fn canonical_reason(&self) -> String {
        format!(
            "tuf-downgrade:{}:{}:{}",
            self.version, self.platform, self.sha256
        )
    }

    /// Returns `true` when `reason` matches this exact target binding.
    #[must_use]
    pub fn matches_reason(&self, reason: &str) -> bool {
        reason == self.canonical_reason()
    }
}

/// Verified single-use downgrade grant returned by [`verify_downgrade_token`]
/// or [`verify_recovery_downgrade_token`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifiedDowngradeGrant {
    /// Random 128-bit replay nonce from the verified claims.
    pub nonce: [u8; 16],
    /// Token expiry timestamp; callers MUST keep `nonce` marked spent until at least `expires`.
    pub expires: Timestamp,
    /// Exact target release bound by this downgrade authorization.
    pub binding: TufDowngradeBinding,
}

/// Verifies a `#222` break-glass [`UnlockToken`] specifically for authorizing
/// a single-use, target-bound agent downgrade.
///
/// Enforces:
/// - valid signature, device/tenant binding, and validity window via [`UnlockToken::verify`]
/// - `claims.single_use == true` and `claims.ops == Operations::DOWNGRADE`
/// - exact target binding (`AgentVersion`, `TufPlatform`, and package `Sha256Hex`)
/// - `nonce_unavailable(&claims.nonce) == false` (replay/revocation protection)
#[allow(clippy::too_many_arguments)]
pub fn verify_downgrade_token(
    token: &UnlockToken,
    trust_set: &TrustSet,
    device: HostId,
    tenant: TenantId,
    target: &TargetEntry,
    now: Timestamp,
    skew: SkewTolerance,
    nonce_unavailable: impl FnOnce(&[u8; 16]) -> bool,
) -> Result<VerifiedDowngradeGrant, UpdateError> {
    let claims = token
        .verify(trust_set, device, tenant, now, skew)
        .map_err(|_| UpdateError::Downgrade)?;
    if !claims.single_use || claims.ops != Operations::DOWNGRADE {
        return Err(UpdateError::Downgrade);
    }
    let binding = TufDowngradeBinding::from_target(target);
    if !binding.matches_reason(&claims.reason) {
        return Err(UpdateError::Downgrade);
    }
    if nonce_unavailable(&claims.nonce) {
        return Err(UpdateError::Downgrade);
    }
    Ok(VerifiedDowngradeGrant {
        nonce: claims.nonce,
        expires: claims.expires,
        binding,
    })
}

/// Verifies a transaction-scoped v2 recovery approval (`pki::unlock::recovery`)
/// against a verified TUF downgrade [`TargetEntry`] and [`RecoveryScope`].
#[allow(clippy::too_many_arguments)]
pub fn verify_recovery_downgrade_token(
    recovery_token_text: &str,
    trust_set: &TrustSet,
    device: HostId,
    tenant: TenantId,
    target: &TargetEntry,
    expected_scope: &RecoveryScope,
    now: Timestamp,
    nonce_unavailable: impl FnOnce(&[u8; 16]) -> bool,
) -> Result<VerifiedDowngradeGrant, UpdateError> {
    if expected_scope.arch != target.platform.to_arch()
        || expected_scope.destination.version != target.version
        || expected_scope.destination.sha256 != target.sha256
        || expected_scope.destination.sha512 != target.sha512
    {
        return Err(UpdateError::Downgrade);
    }
    let verified = recovery::verify_grant(
        recovery_token_text,
        trust_set,
        tenant,
        device,
        expected_scope,
        now,
    )
    .map_err(|_| UpdateError::Downgrade)?;
    if nonce_unavailable(&verified.nonce) {
        return Err(UpdateError::Downgrade);
    }
    Ok(VerifiedDowngradeGrant {
        nonce: verified.nonce,
        expires: verified.expires,
        binding: TufDowngradeBinding::from_target(target),
    })
}

/// Decides what the agent should do with a verified TUF [`TargetEntry`].
#[must_use]
pub fn decide_target(
    target: &TargetEntry,
    offered: AgentVersion,
    running: AgentVersion,
    platform: Option<TufPlatform>,
    channel: TufChannel,
    downgrade_grant: Option<&VerifiedDowngradeGrant>,
) -> Decision {
    if target.version != offered || target.channel != channel {
        return Decision::Refuse(UpdateError::NotOffered);
    }
    if Some(target.platform) != platform {
        return Decision::Refuse(UpdateError::WrongArch);
    }
    match target.version.cmp(&running) {
        Ordering::Equal => Decision::Current,
        Ordering::Less
            if !(target.allow_downgrade
                && downgrade_grant
                    .is_some_and(|g| g.binding == TufDowngradeBinding::from_target(target))) =>
        {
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
    /// Short-lived `timestamp` metadata has expired (freeze protection).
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

crate::impl_display_error!(TufError, |s, f| match s {
    Self::NoRoot => f.write_str("the trust set names no update root"),
    Self::RootPointerMismatch =>
        f.write_str("the update root does not match the trust set's update-root pointer"),
    Self::BadRoot => f.write_str("the TUF root metadata is invalid"),
    Self::RootChainGap { expected, found } => write!(
        f,
        "TUF root rotation skipped versions: expected v{expected}, got v{found}"
    ),
    Self::Malformed(r) => write!(f, "TUF {r} metadata is malformed"),
    Self::EndlessData(r) => write!(f, "TUF {r} data exceeded its maximum allowed length"),
    Self::BadSignature(r) => write!(f, "TUF {r} signature from an authorized key is invalid"),
    Self::NotEnoughSignatures(r) => write!(f, "TUF {r} metadata has too few valid signatures"),
    Self::NotYetValid(r) => write!(f, "TUF {r} metadata is not valid yet"),
    Self::Expired(r) => write!(f, "TUF {r} metadata has expired"),
    Self::MetadataStale => write!(
        f,
        "TUF timestamp metadata is expired ({EVENT_METADATA_STALE})"
    ),
    Self::Rollback(r) => write!(f, "TUF {r} metadata version rolled back"),
    Self::Equivocation(r) => write!(
        f,
        "TUF {r} metadata equivocated at an already-accepted version"
    ),
    Self::MixAndMatch(r) => write!(
        f,
        "TUF {r} metadata does not match the pinned hash or version"
    ),
    Self::HashMismatch =>
        f.write_str("package length or digest does not match TUF targets metadata"),
    Self::PublisherPin(e) => write!(f, "publisher SPKI pin check failed: {e}"),
    Self::Sign => f.write_str("TUF metadata could not be signed"),
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Uuid7;
    use crate::pki::unlock::{Claims, Operation};
    use crate::pki::{KeyPurpose, KeyStatus, SoftwareSigner, TrustedKey, Validity};

    fn ts(days: i64) -> Timestamp {
        Timestamp::from_unix_micros(1_800_000_000_000_000 + days * 86_400 * 1_000_000).unwrap()
    }

    fn uuid7(seed: u8) -> Uuid7 {
        let mut b = [seed; 16];
        b[6] = 0x70 | (seed & 0x0f);
        b[8] = 0x80 | (seed & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn sample_target(version: &str, platform: TufPlatform, digest_byte: u8) -> TargetEntry {
        TargetEntry {
            name: Text::new("Palisade-0.2.0-x64.msi").unwrap(),
            length: 4096,
            sha256: Sha256Hex::from_bytes([digest_byte; 32]),
            sha512: Sha512Hex::from_bytes([digest_byte; 64]),
            version: version.parse().unwrap(),
            platform,
            channel: TufChannel::Stable,
            min_from_version: "0.1.0".parse().unwrap(),
            allow_downgrade: true,
            requires_reboot: false,
            release_notes_url: None,
            publisher_spki_pins: BoundedVec::new(Vec::new()).unwrap(),
        }
    }

    fn setup_trust() -> (SoftwareSigner, Kid, TrustSet) {
        let mut signer = SoftwareSigner::new();
        let root_kid = signer
            .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let unlock_kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let validity = Validity::new(ts(-10), ts(365)).unwrap();
        let mut trust = TrustSet::new(
            1,
            ts(0),
            &[
                SignatureAlgorithm::EcdsaP384Sha384,
                SignatureAlgorithm::Ed25519,
            ],
        )
        .unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_kid).unwrap(),
                    KeyPurpose::RootCa,
                    SignatureAlgorithm::EcdsaP384Sha384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    SignatureAlgorithm::Ed25519,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        (signer, unlock_kid, trust)
    }

    #[test]
    fn downgrade_token_enforces_exact_op_target_binding_and_single_use_nonce() {
        let (signer, unlock_kid, trust) = setup_trust();
        let device = HostId(uuid7(1));
        let tenant = TenantId(uuid7(2));
        let target = sample_target("0.2.0", TufPlatform::WindowsX64, 0xaa);
        let binding = TufDowngradeBinding::from_target(&target);

        let sign_with = |ops: Operations, reason: String, nonce: [u8; 16]| {
            UnlockToken::sign(
                Claims {
                    kid: unlock_kid,
                    device,
                    tenant,
                    ops,
                    not_before: ts(0),
                    expires: ts(5),
                    nonce,
                    issuer: uuid7(9),
                    reason,
                    ticket: None,
                    single_use: true,
                },
                &signer,
            )
            .unwrap()
        };

        // Multi-op token containing Downgrade + Stop MUST be rejected.
        let multi_op = sign_with(
            Operations::new(&[Operation::Downgrade, Operation::Stop]).unwrap(),
            binding.canonical_reason(),
            [1; 16],
        );
        assert_eq!(
            verify_downgrade_token(
                &multi_op,
                &trust,
                device,
                tenant,
                &target,
                ts(1),
                SkewTolerance::DEFAULT,
                |_| false
            ),
            Err(UpdateError::Downgrade)
        );

        // Unbound generic reason MUST be rejected.
        let unbound = sign_with(
            Operations::DOWNGRADE,
            "emergency rollback".to_owned(),
            [2; 16],
        );
        assert_eq!(
            verify_downgrade_token(
                &unbound,
                &trust,
                device,
                tenant,
                &target,
                ts(1),
                SkewTolerance::DEFAULT,
                |_| false
            ),
            Err(UpdateError::Downgrade)
        );

        // Target-bound token verifies for exact target, fails for wrong version/platform/digest.
        let valid = sign_with(Operations::DOWNGRADE, binding.canonical_reason(), [3; 16]);
        let grant = verify_downgrade_token(
            &valid,
            &trust,
            device,
            tenant,
            &target,
            ts(1),
            SkewTolerance::DEFAULT,
            |_| false,
        )
        .unwrap();
        assert_eq!(grant.nonce, [3; 16]);
        assert_eq!(grant.expires, ts(5));
        assert_eq!(grant.binding, binding);

        let other_ver = sample_target("0.1.9", TufPlatform::WindowsX64, 0xaa);
        let other_plat = sample_target("0.2.0", TufPlatform::WindowsArm64, 0xaa);
        let other_hash = sample_target("0.2.0", TufPlatform::WindowsX64, 0xbb);
        for mismatched in [&other_ver, &other_plat, &other_hash] {
            assert_eq!(
                verify_downgrade_token(
                    &valid,
                    &trust,
                    device,
                    tenant,
                    mismatched,
                    ts(1),
                    SkewTolerance::DEFAULT,
                    |_| false
                ),
                Err(UpdateError::Downgrade)
            );
            // decide_target also rejects mismatched grant binding.
            assert_eq!(
                decide_target(
                    mismatched,
                    mismatched.version,
                    "0.3.0".parse().unwrap(),
                    Some(mismatched.platform),
                    TufChannel::Stable,
                    Some(&grant),
                ),
                Decision::Refuse(UpdateError::Downgrade)
            );
        }

        // Consumed nonce is rejected on replay.
        assert_eq!(
            verify_downgrade_token(
                &valid,
                &trust,
                device,
                tenant,
                &target,
                ts(1),
                SkewTolerance::DEFAULT,
                |n| *n == grant.nonce
            ),
            Err(UpdateError::Downgrade)
        );
    }

    #[test]
    fn tuf_client_state_tracks_consumed_nonces_and_never_evicts_unexpired() {
        let kp = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
        let roles = RootRoles {
            root: RoleDelegation::new(&[kp.kid()], 1).unwrap(),
            targets: RoleDelegation::new(&[kp.kid()], 1).unwrap(),
            snapshot: RoleDelegation::new(&[kp.kid()], 1).unwrap(),
            timestamp: RoleDelegation::new(&[kp.kid()], 1).unwrap(),
        };
        let root = RootMetadata::new(
            1,
            ts(0),
            ts(365),
            &[kp.public_key().clone()],
            roles,
            Vec::new(),
        )
        .unwrap();
        let mut state = TufClientState::new(root).unwrap();
        let target = sample_target("0.2.0", TufPlatform::WindowsX64, 0xaa);
        let binding = TufDowngradeBinding::from_target(&target);

        for i in 0..MAX_CONSUMED_DOWNGRADE_NONCES {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let grant = VerifiedDowngradeGrant {
                nonce,
                expires: ts(10),
                binding,
            };
            state.consume_downgrade_nonce(grant, ts(1)).unwrap();
        }
        assert_eq!(
            state.consumed_downgrade_nonce_count(),
            MAX_CONSUMED_DOWNGRADE_NONCES
        );

        // Next unexpired nonce fails closed without evicting any existing nonce.
        let extra = VerifiedDowngradeGrant {
            nonce: [0xff; 16],
            expires: ts(10),
            binding,
        };
        assert_eq!(
            state.consume_downgrade_nonce(extra, ts(1)),
            Err(UpdateError::Downgrade)
        );
        assert!(state.is_downgrade_nonce_consumed(&[0u8; 16]));

        // After expiry, expired nonces prune and new nonces are accepted.
        let fresh = VerifiedDowngradeGrant {
            nonce: [0xee; 16],
            expires: ts(20),
            binding,
        };
        state.consume_downgrade_nonce(fresh, ts(11)).unwrap();
        assert_eq!(state.consumed_downgrade_nonce_count(), 1);
        assert!(state.is_downgrade_nonce_consumed(&[0xee; 16]));
    }

    #[test]
    fn recovery_downgrade_token_verifies_exact_target_and_blocks_replay() {
        let (signer, unlock_kid, trust) = setup_trust();
        let device = HostId(uuid7(1));
        let tenant = TenantId(uuid7(2));
        let target = sample_target("0.2.0", TufPlatform::WindowsX64, 0xaa);
        let scope = RecoveryScope {
            transaction: uuid7(5),
            arch: Arch::X86_64,
            source: recovery::RecoveryRelease {
                version: "0.3.0".parse().unwrap(),
                sha256: Sha256Hex::from_bytes([0x11; 32]),
                sha512: Sha512Hex::from_bytes([0x11; 64]),
            },
            destination: recovery::RecoveryRelease {
                version: target.version,
                sha256: target.sha256,
                sha512: target.sha512,
            },
        };
        let claims = Claims {
            kid: unlock_kid,
            device,
            tenant,
            ops: Operations::DOWNGRADE,
            not_before: ts(0),
            expires: ts(5),
            nonce: [0x77; 16],
            issuer: uuid7(9),
            reason: "rollback".to_owned(),
            ticket: None,
            single_use: true,
        };
        let text = recovery::sign(&claims, &scope, &signer).unwrap();
        let grant = verify_recovery_downgrade_token(
            &text,
            &trust,
            device,
            tenant,
            &target,
            &scope,
            ts(1),
            |_| false,
        )
        .unwrap();
        assert_eq!(grant.nonce, [0x77; 16]);
        assert_eq!(grant.binding, TufDowngradeBinding::from_target(&target));

        // Mismatched target digest fails closed.
        let other = sample_target("0.2.0", TufPlatform::WindowsX64, 0xcc);
        assert_eq!(
            verify_recovery_downgrade_token(
                &text,
                &trust,
                device,
                tenant,
                &other,
                &scope,
                ts(1),
                |_| false
            ),
            Err(UpdateError::Downgrade)
        );
        // Consumed nonce fails closed.
        assert_eq!(
            verify_recovery_downgrade_token(
                &text,
                &trust,
                device,
                tenant,
                &target,
                &scope,
                ts(1),
                |n| *n == [0x77; 16]
            ),
            Err(UpdateError::Downgrade)
        );
    }

    #[test]
    fn targets_validate_rejects_case_collisions_duplicate_coords_trailing_dots_and_unsafe_urls() {
        let make_targets = |entries: Vec<TargetEntry>| TargetsMetadata {
            spec_version: TUF_SPEC_VERSION,
            role: TufRole::Targets,
            version: 1,
            issued_at: ts(0),
            expires_at: ts(30),
            targets: BoundedVec::new(entries).unwrap(),
        };

        // Case-insensitive filename collision on Windows.
        let a = sample_target("0.2.0", TufPlatform::WindowsX64, 0x11);
        let mut b = sample_target("0.3.0", TufPlatform::WindowsArm64, 0x22);
        b.name = Text::new("palisade-0.2.0-x64.msi").unwrap();
        assert_eq!(
            make_targets(vec![a.clone(), b]).validate(),
            Err(TufError::Malformed(TufRole::Targets))
        );

        // Duplicate (version, platform, channel) coordinates with distinct names.
        let mut dup_coord = sample_target("0.2.0", TufPlatform::WindowsX64, 0x33);
        dup_coord.name = Text::new("Palisade-alt-0.2.0-x64.msi").unwrap();
        assert_eq!(
            make_targets(vec![a.clone(), dup_coord]).validate(),
            Err(TufError::Malformed(TufRole::Targets))
        );

        // Trailing dot or space on Windows filenames.
        for bad_name in ["Palisade.msi.", "Palisade.msi "] {
            let mut t = a.clone();
            t.name = Text::new(bad_name).unwrap();
            assert_eq!(
                make_targets(vec![t]).validate(),
                Err(TufError::Malformed(TufRole::Targets)),
                "{bad_name:?}"
            );
        }

        // Unsafe release_notes_url schemes or userinfo/whitespace.
        for bad_url in [
            "http://example.com/notes",
            "javascript:alert(1)",
            "file:///C:/Windows/cmd.exe",
            "https://",
            "https://user:pass@example.com/notes",
            "https://example.com/notes with space",
        ] {
            let mut t = a.clone();
            t.release_notes_url = Some(Text::new(bad_url).unwrap());
            assert_eq!(
                make_targets(vec![t]).validate(),
                Err(TufError::Malformed(TufRole::Targets)),
                "{bad_url:?}"
            );
        }

        // Valid HTTPS release_notes_url passes.
        let mut good = a;
        good.release_notes_url =
            Some(Text::new("https://releases.example.org/palisade/v0.2.0").unwrap());
        assert!(make_targets(vec![good]).validate().is_ok());
    }
}
