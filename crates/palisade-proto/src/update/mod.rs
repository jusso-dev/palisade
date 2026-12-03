//! Agent self-update: the signed update manifest, the update root that says
//! who may sign it, and the messages that carry them (#66, #226).
//!
//! # Chain of trust
//!
//! ```text
//! pinned root ──signs──▶ trust set ──update_root pointer (version, SHA-256)──▶
//!     update root { version, threshold, update-signing keys }
//!         ──threshold of signatures, domain palisade-update-v1──▶ manifest
//!             ──sha256, size──▶ package (the signed MSI)
//! ```
//!
//! The trust set already carries an [`UpdateRootPointer`]. The agent accepts
//! update-root bytes only if their SHA-256 and version are the pointer's
//! ([`UpdateRoot::open`]), so the update root is as trustworthy as the trust
//! set, and the server can serve it but not choose it. Manifests are signed
//! by `update-signing` keys, which are held by the release pipeline and
//! never by the server (threat AC-08, T-update-01): a compromised server can
//! withhold an update, never push one.
//!
//! A manifest is accepted ([`SignedManifest::verify`]) only when:
//!
//! 1. the envelope and payload parse strictly (unknown fields refused);
//! 2. at least `threshold` distinct keys listed in the update root made a
//!    valid signature over `palisade-update-v1\0 ‖ payload` with their own
//!    algorithm; a listed key whose signature does not verify is tampering
//!    and fails the manifest; unknown keys are ignored (rotation);
//! 3. `now` is inside `[issued_at - skew, expires_at + skew]`, so old
//!    metadata cannot be replayed forever (T-update-02) and withheld
//!    metadata shows up as expiry (T-update-03);
//! 4. `manifest_version` is not below the last one the agent accepted
//!    ([`Accepted`]), and a manifest at the same `manifest_version` is the
//!    same bytes: an older manifest is a rollback, a different one at an
//!    accepted version is equivocation (T-update-02).
//!
//! [`SignedManifest::decode`] refuses an envelope over
//! [`MAX_MANIFEST_BYTES`] before parsing anything, and every wire type
//! refuses unknown and duplicate fields.
//!
//! A downloaded package is accepted only if its length, SHA-256 and
//! SHA-512 are all the manifest's ([`UpdateManifest::check_package`]).
//!
//! What to do with an accepted manifest (downgrade, upgrade path, ring) is
//! decided by the agent ([`decide`]).
//!
//! # Formats
//!
//! The update root and manifest payload are JSON, signed as the exact bytes
//! sent (as enrolment requests are), so there is no canonical form to agree
//! on. The update-root format is provisional: #226 owns the release
//! metadata, and its `format` member lets a later version replace it.

#![forbid(unsafe_code)]

pub mod publisher;
pub mod tuf;

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::comms::Base64;
use crate::events::{BoundedVec, Hex, HostId, Sha256Hex, Text, Timestamp, Uuid7};
use crate::pki::key::MAX_SPKI_LEN;
use crate::pki::{
    Domain, KeyPurpose, Kid, PublicKey, Signature, SignatureAlgorithm, Signer, SignerError,
    SkewTolerance, UpdateRootPointer,
};

/// The update-root document (GET, mTLS).
pub const PATH_UPDATE_ROOT: &str = "/v1/update/root";
/// The signed manifest of the offered update (GET, mTLS).
pub const PATH_UPDATE_MANIFEST: &str = "/v1/update/manifest";
/// The package, a piece at a time: `GET /v1/update/package?offset=N`
/// returns up to [`PACKAGE_CHUNK`] bytes from `N`.
pub const PATH_UPDATE_PACKAGE: &str = "/v1/update/package";

/// The update-root format this module reads.
pub const ROOT_FORMAT: u8 = 1;
/// The largest update-root document, in bytes.
pub const MAX_ROOT_BYTES: usize = 64 * 1024;
/// The largest signed manifest, in bytes.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// The most keys an update root lists.
pub const MAX_ROOT_KEYS: usize = 16;
/// The most signatures on a manifest.
pub const MAX_MANIFEST_SIGNATURES: usize = 8;
/// The bytes of package served per request.
pub const PACKAGE_CHUNK: usize = 4 * 1024 * 1024;
/// The largest package accepted, in bytes (512 MiB).
pub const MAX_PACKAGE: u64 = 512 * 1024 * 1024;

/// A SHA-512 digest.
pub type Sha512Hex = Hex<64>;

/// An agent version, `major.minor.patch`. Pre-release and build labels are
/// not accepted: an update target is a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentVersion {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
}

impl AgentVersion {
    /// The version of the code calling it, if it is a release version.
    #[must_use]
    pub fn running(pkg_version: &str) -> Option<Self> {
        pkg_version.parse().ok()
    }
}

impl FromStr for AgentVersion {
    type Err = UpdateError;

    fn from_str(s: &str) -> Result<Self, UpdateError> {
        let mut parts = s.split('.');
        let mut next = || -> Result<u32, UpdateError> {
            let p = parts.next().ok_or(UpdateError::Malformed)?;
            if p.is_empty() || p.len() > 9 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(UpdateError::Malformed);
            }
            p.parse().map_err(|_| UpdateError::Malformed)
        };
        let v = Self {
            major: next()?,
            minor: next()?,
            patch: next()?,
        };
        if parts.next().is_some() {
            return Err(UpdateError::Malformed);
        }
        Ok(v)
    }
}

impl fmt::Display for AgentVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl Serialize for AgentVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AgentVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| D::Error::custom("a major.minor.patch release version expected"))
    }
}

/// A release channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// The default channel.
    Stable,
    /// Long-term support.
    Lts,
    /// Early builds.
    Preview,
}

/// A CPU architecture a package is built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit x86.
    X86_64,
    /// 64-bit Arm.
    Aarch64,
}

impl Arch {
    /// The architecture this code was built for, if a package exists for it.
    #[must_use]
    pub fn current() -> Option<Self> {
        match std::env::consts::ARCH {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            _ => None,
        }
    }
}

/// The update root: which `update-signing` keys sign manifests, and how
/// many must agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateRoot {
    version: u64,
    threshold: u8,
    keys: Vec<PublicKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RootWire {
    format: u8,
    version: u64,
    threshold: u8,
    keys: BoundedVec<Base64<MAX_SPKI_LEN>, MAX_ROOT_KEYS>,
}

impl UpdateRoot {
    /// A root listing `keys`, of which `threshold` must sign.
    ///
    /// # Errors
    ///
    /// [`UpdateError::BadRoot`] if there are no keys, too many, duplicates,
    /// a key that is not a P-384 key, or a threshold of 0 or more than the
    /// number of keys.
    pub fn new(version: u64, threshold: u8, keys: Vec<PublicKey>) -> Result<Self, UpdateError> {
        let mut kids: Vec<Kid> = keys.iter().map(PublicKey::kid).collect();
        kids.sort_unstable();
        kids.dedup();
        if keys.is_empty()
            || keys.len() > MAX_ROOT_KEYS
            || kids.len() != keys.len()
            || threshold == 0
            || usize::from(threshold) > keys.len()
            // `update-signing` keys are ECDSA P-384 only (ADR 0008).
            || keys
                .iter()
                .any(|k| !KeyPurpose::UpdateSigning.allows(alg_of(k).key_algorithm()))
        {
            return Err(UpdateError::BadRoot);
        }
        Ok(Self {
            version,
            threshold,
            keys,
        })
    }

    /// The JSON document, as published. Its SHA-256 goes in the trust
    /// set's update-root pointer.
    ///
    /// # Errors
    ///
    /// [`UpdateError::BadRoot`] if a key is too long to encode.
    pub fn encode(&self) -> Result<Vec<u8>, UpdateError> {
        let keys = self
            .keys
            .iter()
            .map(|k| Base64::new(k.spki_der().to_vec()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| UpdateError::BadRoot)?;
        serde_json::to_vec(&RootWire {
            format: ROOT_FORMAT,
            version: self.version,
            threshold: self.threshold,
            keys: BoundedVec::new(keys).map_err(|_| UpdateError::BadRoot)?,
        })
        .map_err(|_| UpdateError::BadRoot)
    }

    /// The pointer a trust set carries for this root.
    ///
    /// # Errors
    ///
    /// As [`Self::encode`].
    pub fn pointer(&self) -> Result<UpdateRootPointer, UpdateError> {
        Ok(UpdateRootPointer {
            version: self.version,
            sha256: sha256(&self.encode()?),
        })
    }

    /// Opens update-root bytes the server served, checking them against the
    /// trust set's `pointer` before parsing anything.
    ///
    /// # Errors
    ///
    /// [`UpdateError::NoRoot`] without a pointer, [`UpdateError::RootMismatch`]
    /// if the bytes are not the ones the pointer names, and
    /// [`UpdateError::BadRoot`] if they do not parse.
    pub fn open(bytes: &[u8], pointer: Option<UpdateRootPointer>) -> Result<Self, UpdateError> {
        let pointer = pointer.ok_or(UpdateError::NoRoot)?;
        if bytes.len() > MAX_ROOT_BYTES || sha256(bytes) != pointer.sha256 {
            return Err(UpdateError::RootMismatch);
        }
        let wire: RootWire = serde_json::from_slice(bytes).map_err(|_| UpdateError::BadRoot)?;
        if wire.format != ROOT_FORMAT || wire.version != pointer.version {
            return Err(UpdateError::BadRoot);
        }
        let keys = wire
            .keys
            .iter()
            .map(|k| PublicKey::from_spki_der(k.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| UpdateError::BadRoot)?;
        Self::new(wire.version, wire.threshold, keys)
    }

    /// The root's version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    fn key(&self, kid: &Kid) -> Option<&PublicKey> {
        self.keys.iter().find(|k| k.kid() == *kid)
    }
}

fn sha256(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(crate::pki::crypto::sha256(bytes))
}

/// What a package is: its length and both digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageDigests {
    /// Its length, in bytes.
    pub size: u64,
    /// Its SHA-256.
    pub sha256: Sha256Hex,
    /// Its SHA-512.
    pub sha512: Sha512Hex,
}

impl PackageDigests {
    /// The digests of `bytes`.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        Self {
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            sha256: sha256(bytes),
            sha512: Sha512Hex::from_bytes(crate::pki::crypto::sha512(bytes)),
        }
    }
}

fn alg_of(key: &PublicKey) -> SignatureAlgorithm {
    match key.key_type() {
        crate::pki::KeyType::P384 => SignatureAlgorithm::EcdsaP384Sha384,
        crate::pki::KeyType::Ed25519 => SignatureAlgorithm::Ed25519,
    }
}

/// What a release says about one of its packages (#66 update package
/// manifest). A release has one per architecture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateManifest {
    /// Rises with every manifest published, re-signings included. An agent
    /// never accepts a lower one than it last accepted, nor a different
    /// manifest at the same one ([`Accepted`]).
    pub manifest_version: u64,
    /// The version the package installs.
    pub version: AgentVersion,
    /// Its channel.
    pub channel: Channel,
    /// Its architecture.
    pub arch: Arch,
    /// The oldest version that may install it directly.
    pub min_from_version: AgentVersion,
    /// Whether the install needs a reboot to finish.
    pub requires_reboot: bool,
    /// The package's SHA-256.
    pub sha256: Sha256Hex,
    /// The package's SHA-512.
    pub sha512: Sha512Hex,
    /// The package's size, in bytes, at most [`MAX_PACKAGE`].
    pub size: u64,
    /// Where the release notes are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_url: Option<Text<2048>>,
    /// When the release metadata was signed.
    pub issued_at: Timestamp,
    /// When it stops being valid; re-signed before then while current.
    pub expires_at: Timestamp,
}

impl UpdateManifest {
    /// Checks a package against this manifest: its length, then both
    /// digests.
    ///
    /// # Errors
    ///
    /// [`UpdateError::PackageMismatch`] if any of them differs.
    pub fn check_package(&self, package: &PackageDigests) -> Result<(), UpdateError> {
        if package.size != self.size
            || package.sha256 != self.sha256
            || package.sha512 != self.sha512
        {
            return Err(UpdateError::PackageMismatch);
        }
        Ok(())
    }
}

/// What the agent keeps of the last manifest it accepted, for rollback and
/// replay protection: its `manifest_version` and the SHA-256 of its exact
/// payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Its `manifest_version`.
    pub manifest_version: u64,
    /// The SHA-256 of its payload bytes.
    pub payload_sha256: Sha256Hex,
}

/// One manifest signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSignature {
    /// The key ID, hex.
    pub kid: Text<32>,
    /// The algorithm.
    pub alg: Text<32>,
    /// The signature bytes.
    pub sig: Base64<96>,
}

/// A manifest as served: the exact payload bytes and their signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    /// The JSON of an [`UpdateManifest`], exactly as signed.
    pub payload: Base64<{ MAX_MANIFEST_BYTES / 2 }>,
    /// The signatures.
    pub signatures: BoundedVec<ManifestSignature, MAX_MANIFEST_SIGNATURES>,
}

impl SignedManifest {
    /// Reads a served envelope, refusing one over [`MAX_MANIFEST_BYTES`]
    /// before parsing anything (endless-data protection).
    ///
    /// # Errors
    ///
    /// [`UpdateError::Malformed`] if it is too large or does not parse
    /// strictly.
    pub fn decode(bytes: &[u8]) -> Result<Self, UpdateError> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateError::Malformed);
        }
        serde_json::from_slice(bytes).map_err(|_| UpdateError::Malformed)
    }

    /// The envelope as published.
    ///
    /// # Errors
    ///
    /// [`UpdateError::Malformed`] if it does not encode.
    pub fn encode(&self) -> Result<Vec<u8>, UpdateError> {
        serde_json::to_vec(self).map_err(|_| UpdateError::Malformed)
    }

    /// What to remember once `manifest`, verified from this envelope, is
    /// acted on.
    #[must_use]
    pub fn accepted(&self, manifest: &UpdateManifest) -> Accepted {
        Accepted {
            manifest_version: manifest.manifest_version,
            payload_sha256: sha256(self.payload.as_bytes()),
        }
    }

    /// Signs `manifest` with each of `kids` (release tooling; #226).
    ///
    /// # Errors
    ///
    /// [`UpdateError::Sign`] if a key cannot sign for updates, and
    /// [`UpdateError::Malformed`] if the result is too large.
    pub fn sign<S: Signer + ?Sized>(
        manifest: &UpdateManifest,
        signer: &S,
        kids: &[Kid],
    ) -> Result<Self, UpdateError> {
        let payload = serde_json::to_vec(manifest).map_err(|_| UpdateError::Malformed)?;
        let mut sigs = Vec::new();
        for kid in kids {
            let s = signer
                .sign(kid, Domain::Update, &payload)
                .map_err(UpdateError::Sign)?;
            sigs.push(ManifestSignature {
                kid: Text::new(kid.to_string()).map_err(|_| UpdateError::Malformed)?,
                alg: Text::new(s.algorithm().label()).map_err(|_| UpdateError::Malformed)?,
                sig: Base64::new(s.bytes().to_vec()).map_err(|_| UpdateError::Malformed)?,
            });
        }
        Ok(Self {
            payload: Base64::new(payload).map_err(|_| UpdateError::Malformed)?,
            signatures: BoundedVec::new(sigs).map_err(|_| UpdateError::Malformed)?,
        })
    }

    /// Verifies the signatures against `root`, then parses the payload,
    /// checks its validity window at trusted time `now`, and checks it
    /// against `previous`, the last manifest accepted, if any.
    ///
    /// # Errors
    ///
    /// [`UpdateError`]: a bad or mislabelled signature from a listed key,
    /// too few valid signatures, a malformed payload, a manifest outside
    /// its window, an older manifest than `previous`
    /// ([`UpdateError::Rollback`]), or a different manifest at its
    /// version ([`UpdateError::Equivocation`]).
    pub fn verify(
        &self,
        root: &UpdateRoot,
        now: Timestamp,
        skew: SkewTolerance,
        previous: Option<Accepted>,
    ) -> Result<UpdateManifest, UpdateError> {
        let payload = self.payload.as_bytes();
        let mut valid: Vec<Kid> = Vec::new();
        for s in self.signatures.iter() {
            let Ok(kid) = s.kid.as_str().parse::<Kid>() else {
                continue;
            };
            let Some(key) = root.key(&kid) else {
                // Not a key this root lists: ignored, so a manifest can be
                // signed for agents on both sides of a rotation.
                continue;
            };
            let alg = alg_of(key);
            let sig = Signature::new(kid, alg, s.sig.as_bytes().to_vec())
                .map_err(|_| UpdateError::BadSignature)?;
            if s.alg.as_str() != alg.label()
                || !key.verify(alg, Domain::Update, payload, sig.bytes())
            {
                return Err(UpdateError::BadSignature);
            }
            if !valid.contains(&kid) {
                valid.push(kid);
            }
        }
        if valid.len() < usize::from(root.threshold) {
            return Err(UpdateError::NotEnoughSignatures);
        }
        let manifest: UpdateManifest =
            serde_json::from_slice(payload).map_err(|_| UpdateError::Malformed)?;
        if manifest.size == 0 || manifest.size > MAX_PACKAGE {
            return Err(UpdateError::Malformed);
        }
        let skew = skew.as_micros();
        if now.unix_micros() < manifest.issued_at.unix_micros().saturating_sub(skew) {
            return Err(UpdateError::NotYetValid);
        }
        if now.unix_micros() > manifest.expires_at.unix_micros().saturating_add(skew) {
            return Err(UpdateError::Expired);
        }
        if let Some(previous) = previous {
            let current = self.accepted(&manifest);
            if current.manifest_version < previous.manifest_version {
                return Err(UpdateError::Rollback);
            }
            if current.manifest_version == previous.manifest_version
                && current.payload_sha256 != previous.payload_sha256
            {
                return Err(UpdateError::Equivocation);
            }
        }
        Ok(manifest)
    }
}

/// What the server offers a device at check-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOffer {
    /// The version the device should run.
    pub version: AgentVersion,
    /// The rollout this offer belongs to; with the device ID it picks the
    /// device's place in the percentage rollout.
    pub rollout: Uuid7,
    /// The share of devices, 0 to 100, that take it now. The server raises
    /// it ring by ring (`canary`, `early`, `broad`) as health gates pass.
    pub percent: u8,
}

/// Whether `device` is inside the first `percent` of `rollout`: a stable
/// bucket from the SHA-256 of both IDs, so the same devices go first every
/// time and a raised percentage only adds devices.
#[must_use]
pub fn in_rollout(device: HostId, rollout: Uuid7, percent: u8) -> bool {
    let mut input = Vec::with_capacity(32);
    input.extend_from_slice(device.0.as_bytes());
    input.extend_from_slice(rollout.as_bytes());
    let h = sha256(&input);
    let [a, b, ..] = *h.as_bytes();
    let n = u16::from_be_bytes([a, b]);
    (n % 100) < u16::from(percent.min(100))
}

/// What the agent reports about an update with check-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateReport {
    /// The target version.
    pub version: AgentVersion,
    /// Where it stands.
    pub state: UpdateState,
    /// Why it is blocked, failed or rolled back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<Text<256>>,
}

/// Where an update stands, as reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// Waiting for a pre-flight condition or the window.
    Blocked,
    /// Downloading.
    Downloading,
    /// Downloaded and verified; waiting to install.
    Staged,
    /// Installed; waiting for the health-verified commit.
    Installing,
    /// Committed.
    Succeeded,
    /// Failed health checks; the previous version was restored.
    RolledBack,
    /// Refused or failed for good (a bad signature, a hash mismatch).
    Failed,
}

/// What the agent should do with a verified manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Already running it.
    Current,
    /// Install it.
    Install,
    /// Do not install it.
    Refuse(UpdateError),
}

/// Decides on a verified `manifest` for an agent running `running` on
/// `arch`, which the server offered as `offered`. A downgrade is refused
/// unless `downgrade_authorised`, which only a verified #222 downgrade
/// token may set.
#[must_use]
pub fn decide(
    manifest: &UpdateManifest,
    offered: AgentVersion,
    running: AgentVersion,
    arch: Option<Arch>,
    downgrade_authorised: bool,
) -> Decision {
    if manifest.version != offered {
        return Decision::Refuse(UpdateError::NotOffered);
    }
    if Some(manifest.arch) != arch {
        return Decision::Refuse(UpdateError::WrongArch);
    }
    match manifest.version.cmp(&running) {
        Ordering::Equal => Decision::Current,
        Ordering::Less if !downgrade_authorised => Decision::Refuse(UpdateError::Downgrade),
        Ordering::Greater if running < manifest.min_from_version => {
            Decision::Refuse(UpdateError::UpgradePath)
        }
        _ => Decision::Install,
    }
}

/// Why an update was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateError {
    /// A value does not parse.
    Malformed,
    /// The trust set names no update root (no signed releases yet, #226).
    NoRoot,
    /// The update-root bytes are not the ones the trust set names.
    RootMismatch,
    /// The update root is not valid.
    BadRoot,
    /// A listed key's signature is bad or mislabelled.
    BadSignature,
    /// Fewer valid signatures than the threshold.
    NotEnoughSignatures,
    /// The manifest is not valid yet.
    NotYetValid,
    /// The manifest has expired.
    Expired,
    /// The manifest is not the version offered.
    NotOffered,
    /// The package is for another architecture.
    WrongArch,
    /// An older version without an authorised downgrade.
    Downgrade,
    /// The running version is older than the manifest's `min_from_version`.
    UpgradePath,
    /// The manifest is older than the last one accepted.
    Rollback,
    /// A different manifest was accepted at the same `manifest_version`.
    Equivocation,
    /// A package's length or a digest is not the manifest's.
    PackageMismatch,
    /// Signing failed.
    Sign(SignerError),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "the update metadata is malformed",
            Self::NoRoot => "the trust set names no update root",
            Self::RootMismatch => "the update root is not the one the trust set names",
            Self::BadRoot => "the update root is not valid",
            Self::BadSignature => "a manifest signature from a listed key is bad",
            Self::NotEnoughSignatures => "the manifest has too few valid signatures",
            Self::NotYetValid => "the manifest is not valid yet",
            Self::Expired => "the manifest has expired",
            Self::NotOffered => "the manifest is not the version offered",
            Self::WrongArch => "the package is for another architecture",
            Self::Downgrade => "a downgrade needs an authorised downgrade token",
            Self::UpgradePath => "this version cannot upgrade to it directly",
            Self::Rollback => "the manifest is older than the last one accepted",
            Self::Equivocation => "a different manifest was accepted at the same manifest version",
            Self::PackageMismatch => "the package's length or digest does not match the manifest",
            Self::Sign(_) => "the manifest could not be signed",
        })
    }
}

impl std::error::Error for UpdateError {}

#[cfg(test)]
mod tests;
