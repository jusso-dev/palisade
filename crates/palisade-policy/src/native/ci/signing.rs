//! Signed code integrity policies, PKCS#7 SignedData (CMS) envelope builder
//! and structural verifier, and pluggable HSM/KMS signer traits (#85).
//!
//! # Security & Ceremony Notice
//!
//! Production signing of OS code integrity policies MUST use hardware-backed
//! keys (PKCS#11 HSM, Cloud KMS with hardware protection, or an offline
//! Windows CNG/KSP signing ceremony) with dual-control approval for
//! `UpdatePolicySigner` keys. Compromising an update signer key allows an
//! attacker to replace code integrity policies across the entire fleet.
//!
//! [`LabSoftwareSigner`] is provided strictly for development, CI, and lab
//! testing. It produces structurally valid RFC 5652 PKCS#7 SignedData envelopes
//! carrying the OS code integrity content OID (`1.3.6.1.4.1.311.79.1`), but it
//! MUST NEVER be used for production Secure Boot deployments.

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::Guid;
use palisade_core::codeintegrity::{RuleOption, VersionEx};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::native::ci::bin::{compile_cip, inspect_cip};
use crate::native::ci::ir::{
    CertRoot, CiPolicy, IdGenerator, Origin, PolicyFormat, PolicyType, Signer,
};
use crate::native::ci::multi::PolicyUnit;
use crate::native::ci::translate::TargetProfile;
use crate::native::os_ids::{OS_CI_POLICY_CONTENT_OID, OS_CI_POLICY_CONTENT_OID_DER};
use crate::native::{hex_encode_lower, hex_encode_upper};

/// Loud warning attached to artifacts signed with [`LabSoftwareSigner`].
pub const LAB_SIGNER_WARNING: &str = "LAB-ONLY SOFTWARE SIGNER: not backed by an HSM/KMS or EV signing ceremony; never deploy to production Secure Boot endpoints";

/// DER-encoded OID `1.2.840.113549.1.7.2` (`pkcs7-signedData`).
const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
/// DER-encoded OID `2.16.840.1.101.3.4.2.1` (`id-sha256`).
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
/// DER-encoded OID `2.16.840.1.101.3.4.2.2` (`id-sha384`).
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
/// DER-encoded OID `2.16.840.1.101.3.4.2.3` (`id-sha512`).
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
/// DER-encoded OID `1.2.840.113549.1.1.1` (`rsaEncryption`).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// DER-encoded OID `1.2.840.113549.1.9.3` (`contentType` authenticated attribute).
const OID_ATTR_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
/// DER-encoded OID `1.2.840.113549.1.9.4` (`messageDigest` authenticated attribute).
const OID_ATTR_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// Key custody backend kind for a [`PolicySigner`] (#85).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerBackendKind {
    /// Local software / PKCS#12 key (dev and lab use only).
    LocalSoftware,
    /// PKCS#11 hardware security module (private key never leaves HSM).
    Pkcs11Hsm,
    /// Cloud KMS signing API adapter (digest sent remotely, signature returned).
    CloudKms,
    /// Windows CNG / KSP certificate store on a dedicated signing host.
    WindowsCertStore,
    /// External air-gapped or build-host signing ceremony.
    ExternalBuildHost,
}

/// Public-key algorithm of a policy signing certificate (#85).
///
/// Windows code integrity policy signing supports RSA 2048, 3072, and 4096
/// only; ECDSA is rejected by the OS policy loader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningKeyAlgorithm {
    /// RSA 2048-bit key (minimum supported).
    Rsa2048,
    /// RSA 3072-bit key.
    Rsa3072,
    /// RSA 4096-bit key.
    Rsa4096,
    /// ECDSA key (explicitly rejected for OS code integrity signing).
    EcdsaUnsupported,
}

impl SigningKeyAlgorithm {
    /// Returns `true` if this algorithm is accepted by the OS code integrity loader.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096)
    }
}

/// Digest algorithm used for PKCS#7 policy signing (#85).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SigningDigestAlgorithm {
    /// SHA-256 (default; supported on all Windows 10/11 and Server 2016+ builds).
    #[default]
    Sha256,
    /// SHA-384 (requires Windows 11 or Windows 10 / Server 2019+ Nov 2022 update).
    Sha384,
    /// SHA-512 (requires Windows 11 or Windows 10 / Server 2019+ Nov 2022 update).
    Sha512,
}

impl SigningDigestAlgorithm {
    /// DER-encoded OID bytes (value only) for this digest algorithm.
    #[must_use]
    pub const fn oid_der(self) -> &'static [u8] {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
        }
    }

    /// Parses a DER-encoded OID body into a [`SigningDigestAlgorithm`].
    #[must_use]
    pub fn from_oid_der(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA256 {
            Some(Self::Sha256)
        } else if oid == OID_SHA384 {
            Some(Self::Sha384)
        } else if oid == OID_SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    /// Computes the raw digest bytes of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// Authorization role of a policy signer key (#85).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerRole {
    /// Authorized to sign and replace base policies (`<UpdatePolicySigners>`).
    UpdatePolicySigner,
    /// Authorized to sign supplemental policies (`<SupplementalPolicySigners>`).
    SupplementalPolicySigner,
    /// Trusted user-mode code signer (`<CiSigners>`).
    CiSigner,
}

/// Descriptive metadata for a policy signing key and certificate chain (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyMetadata {
    /// Logical key identifier in the custody backend.
    pub key_id: String,
    /// Custody backend kind.
    pub backend: SignerBackendKind,
    /// Role authorized for this key.
    pub role: SignerRole,
    /// Public-key algorithm.
    pub algorithm: SigningKeyAlgorithm,
    /// Leaf certificate subject CN (`CertPublisher`).
    pub subject_cn: String,
    /// Issuing CA CN (`Signer/@Name`).
    pub issuer_cn: String,
    /// Uppercase hex SHA-256 TBS hash of the signing certificate (for `<CertRoot Type="TBS"/>`).
    pub cert_tbs_sha256_hex: String,
    /// DER-encoded certificate serial number bytes (big-endian positive integer).
    pub cert_serial: Vec<u8>,
    /// DER-encoded issuer `Name` SEQUENCE bytes (for `IssuerAndSerialNumber`).
    pub cert_issuer_der: Vec<u8>,
    /// DER-encoded signing certificate chain up to (but not including) the root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_chain_der: Vec<Vec<u8>>,
    /// Whether signing operations with this key require dual approval.
    pub requires_dual_approval: bool,
}

/// Structured custody configuration for PKCS#11 HSM signing (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pkcs11HsmConfig {
    /// Path to the vendor PKCS#11 shared library.
    pub module_path: String,
    /// HSM slot label or token serial.
    pub token_label: String,
    /// CKA_LABEL of the RSA private key object inside the token.
    pub key_label: String,
    /// Whether dual-control approval is enforced before invoking `C_Sign`.
    pub require_dual_approval: bool,
}

/// Structured custody configuration for Cloud KMS signing (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudKmsConfig {
    /// KMS API endpoint URL (TLS verified).
    pub endpoint_url: String,
    /// Key resource identifier / ARN / version URI.
    pub key_resource_id: String,
    /// Whether dual-control approval is enforced before invoking remote sign.
    pub require_dual_approval: bool,
}

/// Structured custody configuration for an external build-host signing ceremony (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBuildHostConfig {
    /// mTLS signing host address.
    pub host_endpoint: String,
    /// Expected leaf certificate thumbprint on the signing host.
    pub cert_thumbprint_sha256: String,
}

/// Dual-control approval record required for `UpdatePolicySigner` operations (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualApprovalRecord {
    /// Distinct approver identities (minimum 2 for dual control).
    pub approvers: Vec<String>,
    /// Optional change ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// RFC 3339 approval timestamp.
    pub approved_at: String,
}

impl DualApprovalRecord {
    /// Validates that at least two distinct non-empty approvers signed off.
    #[must_use]
    pub fn is_valid_dual_control(&self) -> bool {
        let mut distinct = std::collections::BTreeSet::new();
        for a in &self.approvers {
            let trimmed = a.trim();
            if !trimmed.is_empty() {
                distinct.insert(trimmed);
            }
        }
        distinct.len() >= 2
    }
}

/// Error returned during policy signing preparation, signing, or verification (#85).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigningError {
    /// Unsupported key algorithm (for example ECDSA).
    UnsupportedKeyAlgorithm(String),
    /// Digest algorithm unsupported on the target OS profile.
    UnsupportedDigestForTarget {
        /// Requested digest algorithm.
        digest: SigningDigestAlgorithm,
        /// Target OS build floor.
        target_build: u32,
    },
    /// Missing required `UpdatePolicySigner` or `SupplementalPolicySigner`.
    MissingRequiredSigner(&'static str),
    /// Missing valid dual-control approval for an update-signer operation.
    DualApprovalRequired(String),
    /// Signed policy version rollback or equal-version overwrite attempted.
    VersionNotMonotonic {
        /// Policy GUID.
        policy_id: Guid,
        /// Candidate version.
        candidate: VersionEx,
        /// Highest deployed version.
        previous: VersionEx,
    },
    /// Key rotation phase 2 blocked because endpoints have not all reported phase 1.
    KeyRotationIncomplete {
        /// Number of endpoints still on old version.
        pending_endpoints: usize,
    },
    /// Underlying binary compilation failed.
    BinaryCompile(String),
    /// Signer backend returned an error or empty signature.
    BackendFailure(String),
    /// Malformed or tampered PKCS#7 SignedData envelope.
    InvalidEnvelope(String),
}

impl fmt::Display for SigningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedKeyAlgorithm(msg) => {
                write!(f, "unsupported signing key algorithm: {msg}")
            }
            Self::UnsupportedDigestForTarget {
                digest,
                target_build,
            } => write!(
                f,
                "digest algorithm {digest:?} is not supported on target OS build {target_build}; use SHA-256"
            ),
            Self::MissingRequiredSigner(role) => {
                write!(f, "signed policy requires at least one {role}")
            }
            Self::DualApprovalRequired(msg) => write!(f, "dual-control approval required: {msg}"),
            Self::VersionNotMonotonic {
                policy_id,
                candidate,
                previous,
            } => write!(
                f,
                "signed policy {} version {} must be strictly greater than previous version {}",
                policy_id.to_braced_upper(),
                candidate,
                previous
            ),
            Self::KeyRotationIncomplete { pending_endpoints } => write!(
                f,
                "cannot drop old UpdatePolicySigner: {pending_endpoints} endpoint(s) have not yet reported the transitional version"
            ),
            Self::BinaryCompile(msg) => {
                write!(f, "failed to compile binary policy before signing: {msg}")
            }
            Self::BackendFailure(msg) => write!(f, "policy signer backend error: {msg}"),
            Self::InvalidEnvelope(msg) => write!(f, "invalid PKCS#7 SignedData envelope: {msg}"),
        }
    }
}

impl std::error::Error for SigningError {}

/// Pluggable cryptographic policy signer trait (#85).
///
/// Private key material stays inside the implementation (HSM, KMS, CNG store,
/// or external signing host); only the digest of the authenticated attributes
/// (or raw content) crosses the boundary.
pub trait PolicySigner {
    /// Returns metadata describing this signing key and certificate chain.
    fn metadata(&self) -> &SigningKeyMetadata;

    /// Signs `digest` using the requested [`SigningDigestAlgorithm`], returning
    /// raw PKCS#1 v1.5 RSA signature bytes.
    fn sign_digest(
        &self,
        digest: &[u8],
        algorithm: SigningDigestAlgorithm,
    ) -> Result<Vec<u8>, SigningError>;
}

/// Callback-backed [`PolicySigner`] adapter for integrating HSM/KMS/RSA engines
/// without coupling `palisade-policy` to I/O or OS libraries.
pub struct CallbackPolicySigner<F> {
    metadata: SigningKeyMetadata,
    callback: F,
}

impl<F> CallbackPolicySigner<F>
where
    F: Fn(&[u8], SigningDigestAlgorithm) -> Result<Vec<u8>, SigningError>,
{
    /// Creates a new callback-backed signer after validating key algorithm support.
    pub fn new(metadata: SigningKeyMetadata, callback: F) -> Result<Self, SigningError> {
        if !metadata.algorithm.is_supported() {
            return Err(SigningError::UnsupportedKeyAlgorithm(format!(
                "{:?} is rejected by the OS code integrity loader; use RSA 2048/3072/4096",
                metadata.algorithm
            )));
        }
        Ok(Self { metadata, callback })
    }
}

impl<F> PolicySigner for CallbackPolicySigner<F>
where
    F: Fn(&[u8], SigningDigestAlgorithm) -> Result<Vec<u8>, SigningError>,
{
    fn metadata(&self) -> &SigningKeyMetadata {
        &self.metadata
    }

    fn sign_digest(
        &self,
        digest: &[u8],
        algorithm: SigningDigestAlgorithm,
    ) -> Result<Vec<u8>, SigningError> {
        (self.callback)(digest, algorithm)
    }
}

/// Deterministic dev/lab-only software [`PolicySigner`] (#85).
///
/// Produces repeatable, structurally valid PKCS#7 SignedData envelopes for
/// offline testing and CI verification. Never use for production Secure Boot
/// deployments — see [`LAB_SIGNER_WARNING`].
#[derive(Clone, Debug)]
pub struct LabSoftwareSigner {
    metadata: SigningKeyMetadata,
    seed: Vec<u8>,
}

impl LabSoftwareSigner {
    /// Constructs a deterministic lab signer for `role` and `algorithm`.
    pub fn new(
        key_id: impl Into<String>,
        role: SignerRole,
        algorithm: SigningKeyAlgorithm,
        subject_cn: impl Into<String>,
        issuer_cn: impl Into<String>,
        seed: &[u8],
    ) -> Result<Self, SigningError> {
        if !algorithm.is_supported() {
            return Err(SigningError::UnsupportedKeyAlgorithm(format!(
                "{algorithm:?} is rejected by the OS code integrity loader; use RSA 2048/3072/4096"
            )));
        }
        let key_id = key_id.into();
        let subject_cn = subject_cn.into();
        let issuer_cn = issuer_cn.into();

        // Build a minimal syntactically valid DER X.509-like certificate blob for
        // structural CMS inclusion and TBS hashing.
        let issuer_der = build_cn_name_der(&issuer_cn);
        let subject_der = build_cn_name_der(&subject_cn);
        let serial_digest = Sha256::digest(seed);
        let mut serial = vec![0x01]; // positive leading byte
        serial.extend_from_slice(&serial_digest[..8]);

        let synthetic_cert = build_synthetic_cert_der(&serial, &issuer_der, &subject_der);
        let tbs_hash = hex_encode_upper(&Sha256::digest(&synthetic_cert));

        Ok(Self {
            metadata: SigningKeyMetadata {
                key_id,
                backend: SignerBackendKind::LocalSoftware,
                role,
                algorithm,
                subject_cn,
                issuer_cn,
                cert_tbs_sha256_hex: tbs_hash,
                cert_serial: serial,
                cert_issuer_der: issuer_der,
                cert_chain_der: vec![synthetic_cert],
                requires_dual_approval: role == SignerRole::UpdatePolicySigner,
            },
            seed: seed.to_vec(),
        })
    }
}

impl PolicySigner for LabSoftwareSigner {
    fn metadata(&self) -> &SigningKeyMetadata {
        &self.metadata
    }

    fn sign_digest(
        &self,
        digest: &[u8],
        algorithm: SigningDigestAlgorithm,
    ) -> Result<Vec<u8>, SigningError> {
        // Produce a deterministic 256-byte (2048-bit) signature block derived
        // from the seed, algorithm tag, and digest so tests are byte-stable.
        let mut out = Vec::with_capacity(256);
        for block in 0_u8..8 {
            let mut hasher = Sha256::new();
            hasher.update(b"palisade-lab-ci-sig-v1:");
            hasher.update(&self.seed);
            hasher.update([block]);
            hasher.update(algorithm.oid_der());
            hasher.update(digest);
            out.extend_from_slice(&hasher.finalize());
        }
        Ok(out)
    }
}

/// Configuration for injecting signing signers into a [`CiPolicy`] (#85).
#[derive(Clone, Debug, Default)]
pub struct SigningPolicyConfig {
    /// Update policy signers (at least one required for signed bases).
    pub update_signers: Vec<SigningKeyMetadata>,
    /// Supplemental policy signers (at least one required if base has Option 17).
    pub supplemental_signers: Vec<SigningKeyMetadata>,
    /// Optional user-mode `<CiSigners>`.
    pub ci_signers: Vec<SigningKeyMetadata>,
    /// Highest previously deployed version for monotonicity enforcement.
    pub previous_deployed_version: Option<VersionEx>,
}

/// Prepares `policy` for cryptographic signing (#85):
/// - removes Option 6 (`EnabledUnsignedPolicy`),
/// - injects `UpdatePolicySigners` (required on base policies),
/// - injects `SupplementalPolicySigners` (required when Option 17 is set on a base),
/// - optionally injects `CiSigners`, and
/// - enforces strict `VersionEx` monotonicity against `previous_deployed_version`.
pub fn prepare_policy_for_signing(
    policy: &mut CiPolicy,
    cfg: &SigningPolicyConfig,
) -> Result<(), SigningError> {
    if let Some(prev) = cfg.previous_deployed_version
        && policy.version <= prev
    {
        return Err(SigningError::VersionNotMonotonic {
            policy_id: policy.policy_id,
            candidate: policy.version,
            previous: prev,
        });
    }

    let has_existing_update = policy
        .update_policy_signers
        .iter()
        .any(|id| policy.signers.iter().any(|s| s.id == *id));
    if policy.policy_type == PolicyType::Base
        && cfg.update_signers.is_empty()
        && !has_existing_update
    {
        return Err(SigningError::MissingRequiredSigner("UpdatePolicySigner"));
    }
    let has_existing_supp = policy
        .supplemental_policy_signers
        .iter()
        .any(|id| policy.signers.iter().any(|s| s.id == *id));
    if policy.policy_type == PolicyType::Base
        && policy
            .options
            .contains(&RuleOption::EnabledAllowSupplementalPolicies)
        && cfg.supplemental_signers.is_empty()
        && !has_existing_supp
    {
        return Err(SigningError::MissingRequiredSigner(
            "SupplementalPolicySigner",
        ));
    }

    for meta in cfg
        .update_signers
        .iter()
        .chain(cfg.supplemental_signers.iter())
        .chain(cfg.ci_signers.iter())
    {
        if !meta.algorithm.is_supported() {
            return Err(SigningError::UnsupportedKeyAlgorithm(format!(
                "key `{}` uses unsupported algorithm {:?}",
                meta.key_id, meta.algorithm
            )));
        }
    }

    // Remove Option 6 (unsigned policy allowed)
    policy.options.remove(&RuleOption::EnabledUnsignedPolicy);

    let mut id_gen = IdGenerator::new();
    for s in &policy.signers {
        id_gen.reserve(&s.id);
    }

    let mut update_refs = std::mem::take(&mut policy.update_policy_signers);
    for meta in &cfg.update_signers {
        let signer_id = ensure_signer_in_policy(policy, &mut id_gen, meta);
        if !update_refs.contains(&signer_id) {
            update_refs.push(signer_id);
        }
    }
    policy.update_policy_signers = update_refs;

    let mut supp_refs = std::mem::take(&mut policy.supplemental_policy_signers);
    for meta in &cfg.supplemental_signers {
        let signer_id = ensure_signer_in_policy(policy, &mut id_gen, meta);
        if !supp_refs.contains(&signer_id) {
            supp_refs.push(signer_id);
        }
    }
    policy.supplemental_policy_signers = supp_refs;

    let mut ci_refs = std::mem::take(&mut policy.ci_signers);
    for meta in &cfg.ci_signers {
        let signer_id = ensure_signer_in_policy(policy, &mut id_gen, meta);
        if !ci_refs.contains(&signer_id) {
            ci_refs.push(signer_id);
        }
    }
    policy.ci_signers = ci_refs;

    Ok(())
}

/// Builds the step-1 unsigned-transition retirement policy required to safely
/// remove a signed base policy without disabling Secure Boot (#85):
/// - preserves `PolicyID`, `BasePolicyID`, and `UpdatePolicySigners`,
/// - bumps `VersionEx` strictly above `current.version`, and
/// - adds Option 6 (`EnabledUnsignedPolicy`).
pub fn build_signed_retirement_policy(
    current: &CiPolicy,
    new_version: VersionEx,
) -> Result<CiPolicy, SigningError> {
    if new_version <= current.version {
        return Err(SigningError::VersionNotMonotonic {
            policy_id: current.policy_id,
            candidate: new_version,
            previous: current.version,
        });
    }
    if current.update_policy_signers.is_empty() {
        return Err(SigningError::MissingRequiredSigner("UpdatePolicySigner"));
    }

    let mut retirement = current.clone();
    retirement.version = new_version;
    retirement.options.insert(RuleOption::EnabledUnsignedPolicy);
    retirement.options.insert(RuleOption::EnabledAuditMode);
    retirement.friendly_name = format!("{} (Retirement Transition)", current.friendly_name);
    retirement.set_policy_info(
        &retirement.friendly_name.clone(),
        &retirement.policy_id.to_braced_upper(),
    );
    Ok(retirement)
}

/// Two-phase `UpdatePolicySigner` key rotation helper (#85).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRotationPlan {
    /// Signer being retired.
    pub old_signer: SigningKeyMetadata,
    /// New replacement signer.
    pub new_signer: SigningKeyMetadata,
    /// Transitional version N carrying both old and new signers.
    pub phase1_version: VersionEx,
    /// Final version N+1 carrying only the new signer.
    pub phase2_version: VersionEx,
}

impl KeyRotationPlan {
    /// Builds Phase 1 policy (adds `new_signer` alongside `old_signer` at `phase1_version`).
    pub fn build_phase1(&self, current: &CiPolicy) -> Result<CiPolicy, SigningError> {
        let mut next = current.clone();
        next.version = self.phase1_version;
        let cfg = SigningPolicyConfig {
            update_signers: vec![self.old_signer.clone(), self.new_signer.clone()],
            supplemental_signers: Vec::new(),
            ci_signers: Vec::new(),
            previous_deployed_version: Some(current.version),
        };
        prepare_policy_for_signing(&mut next, &cfg)?;
        Ok(next)
    }

    /// Builds Phase 2 policy (drops `old_signer` at `phase2_version`), refusing
    /// if any targeted endpoint has not yet reported `phase1_version`.
    ///
    /// Preserves existing `supplemental_policy_signers` and retains any `Signer`
    /// entry matching `old_signer` if it is still referenced outside
    /// `update_policy_signers` (such as `supplemental_policy_signers`, `ci_signers`,
    /// or scenario allow/deny rules).
    pub fn build_phase2(
        &self,
        phase1_policy: &CiPolicy,
        pending_endpoints: usize,
    ) -> Result<CiPolicy, SigningError> {
        if pending_endpoints > 0 {
            return Err(SigningError::KeyRotationIncomplete { pending_endpoints });
        }
        let mut next = phase1_policy.clone();
        next.version = self.phase2_version;
        let old_tbs = self.old_signer.cert_tbs_sha256_hex.to_ascii_uppercase();
        let old_signer_ids: std::collections::BTreeSet<String> = next
            .signers
            .iter()
            .filter(|s| match &s.cert_root {
                CertRoot::Tbs(h) => h.to_ascii_uppercase() == old_tbs,
                CertRoot::Wellknown(_) => false,
            })
            .map(|s| s.id.clone())
            .collect();
        next.update_policy_signers
            .retain(|id| !old_signer_ids.contains(id));

        let still_referenced: std::collections::BTreeSet<String> = next
            .update_policy_signers
            .iter()
            .chain(next.supplemental_policy_signers.iter())
            .chain(next.ci_signers.iter())
            .chain(next.scenarios.iter().flat_map(|sc| {
                sc.product_signers
                    .allowed_signers
                    .iter()
                    .chain(sc.test_signers.allowed_signers.iter())
                    .chain(sc.test_signing_signers.allowed_signers.iter())
                    .map(|a| &a.signer_id)
                    .chain(
                        sc.product_signers
                            .denied_signers
                            .iter()
                            .chain(sc.test_signers.denied_signers.iter())
                            .chain(sc.test_signing_signers.denied_signers.iter())
                            .map(|d| &d.signer_id),
                    )
            }))
            .cloned()
            .collect();

        next.signers
            .retain(|s| !old_signer_ids.contains(&s.id) || still_referenced.contains(&s.id));

        let cfg = SigningPolicyConfig {
            update_signers: vec![self.new_signer.clone()],
            supplemental_signers: Vec::new(),
            ci_signers: Vec::new(),
            previous_deployed_version: Some(phase1_policy.version),
        };
        prepare_policy_for_signing(&mut next, &cfg)?;
        Ok(next)
    }
}

/// Request options for [`sign_policy_ir`].
#[derive(Clone, Debug)]
pub struct SignRequest {
    /// Digest algorithm (`Sha256` default).
    pub digest: SigningDigestAlgorithm,
    /// Target OS profile (used to validate SHA-384/512 support).
    pub target: TargetProfile,
    /// Optional dual-control approval record (required when signer mandates dual control).
    pub approval: Option<DualApprovalRecord>,
}

impl Default for SignRequest {
    fn default() -> Self {
        Self {
            digest: SigningDigestAlgorithm::Sha256,
            target: TargetProfile::win11_24h2(),
            approval: None,
        }
    }
}

/// Signed policy binary artifact ready for deployment (#85).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyArtifact {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Base policy GUID.
    pub base_policy_id: Guid,
    /// Policy `VersionEx`.
    pub version: VersionEx,
    /// Target deployment filename (`{GUID}.cip` or `SiPolicy.p7b`).
    pub filename: String,
    /// Lowercase SHA-256 hex digest of the raw unsigned `.cip` payload.
    pub raw_sha256: String,
    /// Lowercase SHA-256 hex digest of the PKCS#7-wrapped signed artifact.
    pub signed_sha256: String,
    /// Digest algorithm used inside the PKCS#7 SignedData envelope.
    pub digest_algorithm: SigningDigestAlgorithm,
    /// Complete DER-encoded PKCS#7 SignedData envelope bytes.
    pub signed_bytes: Vec<u8>,
    /// Metadata of the key that produced the signature.
    pub signer: SigningKeyMetadata,
    /// Optional dual-control approval record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<DualApprovalRecord>,
    /// Warnings emitted during signing (for example [`LAB_SIGNER_WARNING`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Structural verification report returned by [`verify_pkcs7_structure`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignedEnvelope {
    /// Encapsulated content-type OID string (expected [`OS_CI_POLICY_CONTENT_OID`]).
    pub content_type_oid: String,
    /// Digest algorithm declared in `SignedData.digestAlgorithms`.
    pub digest_algorithm: SigningDigestAlgorithm,
    /// Lowercase SHA-256 hex of the extracted raw `.cip` payload.
    pub raw_payload_sha256: String,
    /// Number of embedded certificates in `SignedData.certificates`.
    pub certificate_count: usize,
    /// Number of `SignerInfo` entries in `SignedData.signerInfos`.
    pub signer_info_count: usize,
    /// Whether the embedded `messageDigest` attribute matched the raw payload digest.
    pub message_digest_verified: bool,
    /// Extracted raw `.cip` payload bytes.
    pub raw_payload: Vec<u8>,
}

/// Compiles `policy` to binary `.cip`, wraps it in a deterministic RFC 5652
/// PKCS#7 SignedData (CMS) envelope using `signer`, and structurally verifies
/// the resulting artifact before returning it (#85).
pub fn sign_policy_ir(
    policy: &CiPolicy,
    signer: &dyn PolicySigner,
    request: &SignRequest,
) -> Result<SignedPolicyArtifact, SigningError> {
    let meta = signer.metadata();
    if !meta.algorithm.is_supported() {
        return Err(SigningError::UnsupportedKeyAlgorithm(format!(
            "{:?} is unsupported for OS code integrity signing",
            meta.algorithm
        )));
    }
    if matches!(
        request.digest,
        SigningDigestAlgorithm::Sha384 | SigningDigestAlgorithm::Sha512
    ) && request.target.os_build < 17763
    {
        return Err(SigningError::UnsupportedDigestForTarget {
            digest: request.digest,
            target_build: request.target.os_build,
        });
    }
    if meta.requires_dual_approval {
        let valid = request
            .approval
            .as_ref()
            .is_some_and(DualApprovalRecord::is_valid_dual_control);
        if !valid {
            return Err(SigningError::DualApprovalRequired(format!(
                "key `{}` (role {:?}) requires at least two distinct approvers",
                meta.key_id, meta.role
            )));
        }
    }

    let raw_cip = compile_cip(policy).map_err(|e| SigningError::BinaryCompile(e.to_string()))?;
    let signed_bytes = build_pkcs7_signed_data(&raw_cip, signer, request.digest)?;

    // Structural self-check and round-trip via bin::inspect_cip
    let verified = verify_pkcs7_structure(&signed_bytes)?;
    if !verified.message_digest_verified {
        return Err(SigningError::InvalidEnvelope(
            "messageDigest verification failed after signing".to_owned(),
        ));
    }
    let fp = inspect_cip(&signed_bytes)
        .map_err(|e| SigningError::InvalidEnvelope(format!("bin::inspect_cip failed: {e}")))?;
    if !fp.is_signed_envelope {
        return Err(SigningError::InvalidEnvelope(
            "bin::inspect_cip did not recognize PKCS#7 envelope".to_owned(),
        ));
    }

    let raw_sha256 = hex_encode_lower(&Sha256::digest(&raw_cip));
    let signed_sha256 = hex_encode_lower(&Sha256::digest(&signed_bytes));
    let filename = match policy.format {
        PolicyFormat::SingleLegacy => "SiPolicy.p7b".to_owned(),
        PolicyFormat::Multiple => PolicyUnit::canonical_filename(policy),
    };

    let mut warnings = Vec::new();
    if meta.backend == SignerBackendKind::LocalSoftware {
        warnings.push(LAB_SIGNER_WARNING.to_owned());
    }

    Ok(SignedPolicyArtifact {
        policy_id: policy.policy_id,
        base_policy_id: policy.base_policy_id,
        version: policy.version,
        filename,
        raw_sha256,
        signed_sha256,
        digest_algorithm: request.digest,
        signed_bytes,
        signer: meta.clone(),
        approval: request.approval.clone(),
        warnings,
    })
}

/// Wraps `raw_cip` in a deterministic RFC 5652 PKCS#7 SignedData DER envelope
/// carrying `eContentType = 1.3.6.1.4.1.311.79.1`.
pub fn build_pkcs7_signed_data(
    raw_cip: &[u8],
    signer: &dyn PolicySigner,
    digest_alg: SigningDigestAlgorithm,
) -> Result<Vec<u8>, SigningError> {
    let meta = signer.metadata();
    let content_digest = digest_alg.digest(raw_cip);

    // Authenticated attributes (sorted by DER encoding as required by CMS SET OF):
    // 1. contentType (1.2.840.113549.1.9.3) -> OID(1.3.6.1.4.1.311.79.1)
    let attr_content_type = der_sequence(&[
        der_oid(OID_ATTR_CONTENT_TYPE),
        der_set(&[der_oid(OS_CI_POLICY_CONTENT_OID_DER)]),
    ]);
    // 2. messageDigest (1.2.840.113549.1.9.4) -> OCTET STRING(content_digest)
    let attr_message_digest = der_sequence(&[
        der_oid(OID_ATTR_MESSAGE_DIGEST),
        der_set(&[der_octet_string(&content_digest)]),
    ]);

    let mut attrs = vec![attr_content_type, attr_message_digest];
    attrs.sort();
    // For signing, RFC 5652 §5.4 hashes the SET OF (tag 0x31) encoding of signedAttrs
    let signed_attrs_set_for_hash = der_set(&attrs);
    let attrs_digest = digest_alg.digest(&signed_attrs_set_for_hash);
    let signature_bytes = signer.sign_digest(&attrs_digest, digest_alg)?;
    if signature_bytes.is_empty() {
        return Err(SigningError::BackendFailure(
            "signer returned empty signature".to_owned(),
        ));
    }

    // In SignerInfo, signedAttrs is encoded with IMPLICIT [0] constructed tag (0xA0)
    let signed_attrs_implicit = der_wrap(0xA0, &concat_slices(&attrs));

    let alg_id_digest = der_sequence(&[der_oid(digest_alg.oid_der()), der_null()]);
    let alg_id_rsa = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_null()]);

    // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber INTEGER }
    let issuer_der = if meta.cert_issuer_der.is_empty() {
        build_cn_name_der(&meta.issuer_cn)
    } else {
        meta.cert_issuer_der.clone()
    };
    let serial_der = der_integer_positive(if meta.cert_serial.is_empty() {
        &[0x01]
    } else {
        &meta.cert_serial
    });
    let sid = der_sequence(&[issuer_der, serial_der]);

    let signer_info = der_sequence(&[
        der_integer_u8(1),
        sid,
        alg_id_digest.clone(),
        signed_attrs_implicit,
        alg_id_rsa,
        der_octet_string(&signature_bytes),
    ]);

    // EncapsulatedContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING }
    let encap_content_info = der_sequence(&[
        der_oid(OS_CI_POLICY_CONTENT_OID_DER),
        der_wrap(0xA0, &der_octet_string(raw_cip)),
    ]);

    // Optional certificates [0] IMPLICIT CertificateSet
    let mut signed_data_children = vec![
        der_integer_u8(1),
        der_set(&[alg_id_digest]),
        encap_content_info,
    ];
    if !meta.cert_chain_der.is_empty() {
        signed_data_children.push(der_wrap(0xA0, &concat_slices(&meta.cert_chain_der)));
    }
    signed_data_children.push(der_set(&[signer_info]));

    let signed_data = der_sequence(&signed_data_children);
    let content_info =
        der_sequence(&[der_oid(OID_PKCS7_SIGNED_DATA), der_wrap(0xA0, &signed_data)]);
    Ok(content_info)
}

/// Structurally parses and verifies a DER PKCS#7 SignedData envelope (#85).
///
/// Rejects non-minimal DER lengths, trailing bytes in any outer or inner DER
/// container, missing/mismatched `digestAlgorithm` or `contentType`, and any
/// `SignerInfo` lacking a verified `messageDigest` matching the encapsulated payload.
pub fn verify_pkcs7_structure(input: &[u8]) -> Result<VerifiedSignedEnvelope, SigningError> {
    let content_info = read_der_tlv_exact(input, 0x30, "PKCS#7 ContentInfo")?;
    let (content_oid, rest) = read_der_tlv(content_info, 0x06)?;
    if content_oid != OID_PKCS7_SIGNED_DATA {
        return Err(SigningError::InvalidEnvelope(
            "outer ContentInfo OID is not pkcs7-signedData (1.2.840.113549.1.7.2)".to_owned(),
        ));
    }
    let explicit_0 = read_der_tlv_exact(rest, 0xA0, "ContentInfo.content")?;
    let signed_data = read_der_tlv_exact(explicit_0, 0x30, "SignedData")?;

    // version INTEGER
    let (_, after_ver) = read_der_tlv(signed_data, 0x02)?;
    // digestAlgorithms SET OF AlgorithmIdentifier
    let (digest_algs_body, after_algs) = read_der_tlv(after_ver, 0x31)?;
    let mut declared_algs = Vec::new();
    let mut alg_cur = digest_algs_body;
    while !alg_cur.is_empty() {
        let (alg_seq, next) = read_der_tlv(alg_cur, 0x30)?;
        let alg = parse_digest_algorithm_identifier(alg_seq)?;
        declared_algs.push(alg);
        alg_cur = next;
    }
    let Some(&digest_algorithm) = declared_algs.first() else {
        return Err(SigningError::InvalidEnvelope(
            "SignedData.digestAlgorithms is empty".to_owned(),
        ));
    };

    // encapContentInfo SEQUENCE
    let (encap_body, mut tail) = read_der_tlv(after_algs, 0x30)?;
    let (econtent_oid, after_eoid) = read_der_tlv(encap_body, 0x06)?;
    if econtent_oid != OS_CI_POLICY_CONTENT_OID_DER {
        return Err(SigningError::InvalidEnvelope(format!(
            "eContentType OID does not match code integrity policy OID {OS_CI_POLICY_CONTENT_OID}"
        )));
    }
    let econtent_wrap = read_der_tlv_exact(after_eoid, 0xA0, "EncapsulatedContentInfo.eContent")?;
    let raw_payload_slice = read_der_tlv_exact(
        econtent_wrap,
        0x04,
        "EncapsulatedContentInfo.eContent OCTET STRING",
    )?;
    let raw_payload = raw_payload_slice.to_vec();

    // Optional certificates [0] IMPLICIT (0xA0)
    let mut certificate_count = 0_usize;
    if tail.first() == Some(&0xA0) {
        let (certs_body, rest_after_certs) = read_der_tlv(tail, 0xA0)?;
        let mut cur = certs_body;
        while !cur.is_empty() {
            let (_, next) = read_der_tlv(cur, 0x30)?;
            certificate_count = certificate_count.saturating_add(1);
            cur = next;
        }
        tail = rest_after_certs;
    }
    // Optional crls [1] IMPLICIT (0xA1)
    if tail.first() == Some(&0xA1) {
        let (_, rest_after_crls) = read_der_tlv(tail, 0xA1)?;
        tail = rest_after_crls;
    }

    // signerInfos SET OF SignerInfo (must consume remainder of SignedData)
    let signer_infos_body = read_der_tlv_exact(tail, 0x31, "SignedData.signerInfos")?;
    let mut signer_info_count = 0_usize;
    let mut cur = signer_infos_body;
    while !cur.is_empty() {
        let (si_body, next) = read_der_tlv(cur, 0x30)?;
        signer_info_count = signer_info_count.saturating_add(1);
        verify_signer_info(si_body, &declared_algs, &raw_payload)?;
        cur = next;
    }

    if signer_info_count == 0 {
        return Err(SigningError::InvalidEnvelope(
            "SignedData contains zero SignerInfo entries".to_owned(),
        ));
    }

    Ok(VerifiedSignedEnvelope {
        content_type_oid: OS_CI_POLICY_CONTENT_OID.to_owned(),
        digest_algorithm,
        raw_payload_sha256: hex_encode_lower(&Sha256::digest(&raw_payload)),
        certificate_count,
        signer_info_count,
        message_digest_verified: true,
        raw_payload,
    })
}

fn parse_algorithm_identifier_oid(alg_seq: &[u8]) -> Result<&[u8], SigningError> {
    let (oid, params) = read_der_tlv(alg_seq, 0x06)?;
    if !params.is_empty() {
        let null_body = read_der_tlv_exact(params, 0x05, "AlgorithmIdentifier.parameters")?;
        if !null_body.is_empty() {
            return Err(SigningError::InvalidEnvelope(
                "AlgorithmIdentifier NULL parameters must be empty".to_owned(),
            ));
        }
    }
    Ok(oid)
}

fn parse_digest_algorithm_identifier(
    alg_seq: &[u8],
) -> Result<SigningDigestAlgorithm, SigningError> {
    let oid = parse_algorithm_identifier_oid(alg_seq)?;
    SigningDigestAlgorithm::from_oid_der(oid).ok_or_else(|| {
        SigningError::InvalidEnvelope("unrecognised digestAlgorithm OID in SignedData".to_owned())
    })
}

fn verify_signer_info(
    si_body: &[u8],
    declared_algs: &[SigningDigestAlgorithm],
    raw_payload: &[u8],
) -> Result<(), SigningError> {
    let (_, rest) = read_der_tlv(si_body, 0x02)?; // version
    let (_, rest) = read_der_tlv(rest, 0x30)?; // sid (IssuerAndSerialNumber)
    let (si_alg_seq, rest) = read_der_tlv(rest, 0x30)?; // digestAlgorithm
    let si_digest_alg = parse_digest_algorithm_identifier(si_alg_seq)?;
    if !declared_algs.contains(&si_digest_alg) {
        return Err(SigningError::InvalidEnvelope(
            "SignerInfo.digestAlgorithm is not listed in SignedData.digestAlgorithms".to_owned(),
        ));
    }
    let expected_digest = si_digest_alg.digest(raw_payload);

    // signedAttrs [0] IMPLICIT is mandatory and must carry valid contentType and messageDigest
    let (attrs_body, rest) = read_der_tlv(rest, 0xA0).map_err(|_| {
        SigningError::InvalidEnvelope(
            "SignerInfo missing required signedAttrs (contentType and messageDigest)".to_owned(),
        )
    })?;
    let mut seen_content_type = false;
    let mut seen_message_digest = false;
    let mut cur = attrs_body;
    while !cur.is_empty() {
        let (attr_seq, next) = read_der_tlv(cur, 0x30)?;
        let (oid, val_rest) = read_der_tlv(attr_seq, 0x06)?;
        let val_set = read_der_tlv_exact(val_rest, 0x31, "Attribute.values")?;
        if oid == OID_ATTR_CONTENT_TYPE {
            if seen_content_type {
                return Err(SigningError::InvalidEnvelope(
                    "duplicate contentType authenticated attribute in SignerInfo".to_owned(),
                ));
            }
            let ct_oid = read_der_tlv_exact(val_set, 0x06, "contentType attribute value")?;
            if ct_oid != OS_CI_POLICY_CONTENT_OID_DER {
                return Err(SigningError::InvalidEnvelope(format!(
                    "SignerInfo contentType attribute does not match {OS_CI_POLICY_CONTENT_OID}"
                )));
            }
            seen_content_type = true;
        } else if oid == OID_ATTR_MESSAGE_DIGEST {
            if seen_message_digest {
                return Err(SigningError::InvalidEnvelope(
                    "duplicate messageDigest authenticated attribute in SignerInfo".to_owned(),
                ));
            }
            let digest_bytes = read_der_tlv_exact(val_set, 0x04, "messageDigest attribute value")?;
            if digest_bytes != expected_digest.as_slice() {
                return Err(SigningError::InvalidEnvelope(
                    "PKCS#7 messageDigest attribute does not match encapsulated policy digest"
                        .to_owned(),
                ));
            }
            seen_message_digest = true;
        }
        cur = next;
    }
    if !seen_content_type {
        return Err(SigningError::InvalidEnvelope(
            "SignerInfo missing required contentType authenticated attribute".to_owned(),
        ));
    }
    if !seen_message_digest {
        return Err(SigningError::InvalidEnvelope(
            "SignerInfo missing required messageDigest authenticated attribute".to_owned(),
        ));
    }

    let (sig_alg_seq, rest) = read_der_tlv(rest, 0x30)?; // signatureAlgorithm
    let _ = parse_algorithm_identifier_oid(sig_alg_seq)?;
    let (sig_bytes, rest) = read_der_tlv(rest, 0x04)?; // signature OCTET STRING
    if sig_bytes.is_empty() {
        return Err(SigningError::InvalidEnvelope(
            "SignerInfo contains empty signature bytes".to_owned(),
        ));
    }
    if rest.first() == Some(&0xA1) {
        let _ = read_der_tlv_exact(rest, 0xA1, "SignerInfo.unsignedAttrs")?;
    } else if !rest.is_empty() {
        return Err(SigningError::InvalidEnvelope(
            "trailing bytes after SignerInfo.signature".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_signer_in_policy(
    policy: &mut CiPolicy,
    id_gen: &mut IdGenerator,
    meta: &SigningKeyMetadata,
) -> String {
    let tbs = meta.cert_tbs_sha256_hex.to_ascii_uppercase();
    if let Some(existing) = policy.signers.iter().find(|s| match &s.cert_root {
        CertRoot::Tbs(h) => h.to_ascii_uppercase() == tbs,
        CertRoot::Wellknown(_) => false,
    }) {
        return existing.id.clone();
    }
    let id = id_gen.signer_id(&format!("policy-signer:{}:{tbs}", meta.key_id));
    policy.signers.push(Signer {
        id: id.clone(),
        name: meta.issuer_cn.clone(),
        sign_time_after: None,
        cert_root: CertRoot::Tbs(tbs),
        cert_ekus: Vec::new(),
        cert_issuer: Some(meta.issuer_cn.clone()),
        cert_publisher: Some(meta.subject_cn.clone()),
        cert_oem_id: None,
        file_attrib_refs: Vec::new(),
        comment: Some(format!("role={:?} key_id={}", meta.role, meta.key_id)),
        origin: Origin::Palisade,
        backref: None,
    });
    id
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust ASN.1 DER encoder/decoder (#![forbid(unsafe_code)])
// ---------------------------------------------------------------------------

fn concat_slices(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn der_wrap(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    encode_der_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if let Ok(short) = u8::try_from(len) {
        if short < 0x80 {
            out.push(short);
        } else {
            out.push(0x81);
            out.push(short);
        }
    } else if let Ok(med) = u16::try_from(len) {
        out.push(0x82);
        out.extend_from_slice(&med.to_be_bytes());
    } else if len <= 0xFF_FFFF {
        let wide = u32::try_from(len).unwrap_or(0xFF_FFFF);
        let bytes = wide.to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&bytes[1..]);
    } else {
        let wide = u32::try_from(len).unwrap_or(u32::MAX);
        out.push(0x84);
        out.extend_from_slice(&wide.to_be_bytes());
    }
}

fn der_sequence(items: &[Vec<u8>]) -> Vec<u8> {
    der_wrap(0x30, &concat_slices(items))
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted = items.to_vec();
    sorted.sort();
    der_wrap(0x31, &concat_slices(&sorted))
}

fn der_oid(oid_body: &[u8]) -> Vec<u8> {
    der_wrap(0x06, oid_body)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn der_integer_u8(v: u8) -> Vec<u8> {
    der_wrap(0x02, &[v])
}

fn der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[0x00],
    };
    if trimmed[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(trimmed);
        der_wrap(0x02, &padded)
    } else {
        der_wrap(0x02, trimmed)
    }
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_wrap(0x04, bytes)
}

fn build_cn_name_der(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (id-at-commonName) = 55 04 03
    let atv = der_sequence(&[der_oid(&[0x55, 0x04, 0x03]), der_wrap(0x0C, cn.as_bytes())]);
    let rdn = der_set(&[atv]);
    der_sequence(&[rdn])
}

fn build_synthetic_cert_der(serial: &[u8], issuer_der: &[u8], subject_der: &[u8]) -> Vec<u8> {
    let alg = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_null()]);
    let tbs = der_sequence(&[
        der_wrap(0xA0, &der_integer_u8(2)), // v3
        der_integer_positive(serial),
        alg.clone(),
        issuer_der.to_vec(),
        subject_der.to_vec(),
    ]);
    der_sequence(&[tbs, alg, der_wrap(0x03, &[0x00, 0xAA, 0xBB])])
}

fn read_der_tlv_exact<'a>(
    input: &'a [u8],
    expected_tag: u8,
    context: &str,
) -> Result<&'a [u8], SigningError> {
    let (body, trailing) = read_der_tlv(input, expected_tag)?;
    if !trailing.is_empty() {
        return Err(SigningError::InvalidEnvelope(format!(
            "trailing bytes after {context}"
        )));
    }
    Ok(body)
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), SigningError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| SigningError::InvalidEnvelope("truncated DER TLV".to_owned()))?;
    if tag != expected_tag {
        return Err(SigningError::InvalidEnvelope(format!(
            "expected DER tag 0x{expected_tag:02X}, found 0x{tag:02X}"
        )));
    }
    let (&first_len, rest) = rest
        .split_first()
        .ok_or_else(|| SigningError::InvalidEnvelope("truncated DER length".to_owned()))?;
    let (len, body_and_tail) = if (first_len & 0x80) == 0 {
        (usize::from(first_len), rest)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 || rest.len() < num_octets {
            return Err(SigningError::InvalidEnvelope(
                "invalid DER length octets".to_owned(),
            ));
        }
        if rest[0] == 0x00 {
            return Err(SigningError::InvalidEnvelope(
                "non-minimal DER length (leading zero octet)".to_owned(),
            ));
        }
        let mut acc = 0_usize;
        for &b in &rest[..num_octets] {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return Err(SigningError::InvalidEnvelope(
                "non-minimal DER length (short form required)".to_owned(),
            ));
        }
        (acc, &rest[num_octets..])
    };
    if body_and_tail.len() < len {
        return Err(SigningError::InvalidEnvelope(
            "DER element length exceeds input buffer".to_owned(),
        ));
    }
    Ok((&body_and_tail[..len], &body_and_tail[len..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::bin::decompile_cip;
    use crate::native::ci::ir::deterministic_guid;

    fn sample_policy() -> CiPolicy {
        let mut pol = CiPolicy::new_base(deterministic_guid("sign-test"), "Signed Base");
        pol.version = VersionEx::new(10, 1, 0, 1);
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledUnsignedPolicy);
        pol.options
            .insert(RuleOption::EnabledAllowSupplementalPolicies);
        pol.options.insert(RuleOption::EnabledUpdatePolicyNoReboot);
        pol
    }

    fn lab_update_signer() -> LabSoftwareSigner {
        LabSoftwareSigner::new(
            "update-key-1",
            SignerRole::UpdatePolicySigner,
            SigningKeyAlgorithm::Rsa3072,
            "Palisade Lab Update Signer",
            "Palisade Lab CA",
            b"update-seed-1",
        )
        .unwrap()
    }

    fn lab_supp_signer() -> LabSoftwareSigner {
        LabSoftwareSigner::new(
            "supp-key-1",
            SignerRole::SupplementalPolicySigner,
            SigningKeyAlgorithm::Rsa2048,
            "Palisade Lab Supplemental Signer",
            "Palisade Lab CA",
            b"supp-seed-1",
        )
        .unwrap()
    }

    #[test]
    fn rejects_ecdsa_keys() {
        let err = LabSoftwareSigner::new(
            "bad-ecdsa",
            SignerRole::UpdatePolicySigner,
            SigningKeyAlgorithm::EcdsaUnsupported,
            "ECDSA Signer",
            "Lab CA",
            b"seed",
        )
        .unwrap_err();
        assert!(matches!(err, SigningError::UnsupportedKeyAlgorithm(_)));
        assert!(err.to_string().contains("RSA"));
    }

    #[test]
    fn prepare_sign_verify_and_decompile_round_trip() {
        let mut policy = sample_policy();
        let upd = lab_update_signer();
        let supp = lab_supp_signer();
        let cfg = SigningPolicyConfig {
            update_signers: vec![upd.metadata().clone()],
            supplemental_signers: vec![supp.metadata().clone()],
            ci_signers: Vec::new(),
            previous_deployed_version: Some(VersionEx::new(10, 1, 0, 0)),
        };

        prepare_policy_for_signing(&mut policy, &cfg).unwrap();
        assert!(!policy.options.contains(&RuleOption::EnabledUnsignedPolicy));
        assert_eq!(policy.update_policy_signers.len(), 1);
        assert_eq!(policy.supplemental_policy_signers.len(), 1);

        // Missing dual approval must fail for UpdatePolicySigner
        let err = sign_policy_ir(&policy, &upd, &SignRequest::default()).unwrap_err();
        assert!(matches!(err, SigningError::DualApprovalRequired(_)));

        // Single approver (not dual) also fails
        let single_approval = DualApprovalRecord {
            approvers: vec!["alice".to_owned(), "alice".to_owned()],
            ticket_ref: None,
            approved_at: "2026-12-06T00:00:00Z".to_owned(),
        };
        assert!(!single_approval.is_valid_dual_control());

        // Valid dual approval succeeds
        let req = SignRequest {
            digest: SigningDigestAlgorithm::Sha256,
            target: TargetProfile::win11_24h2(),
            approval: Some(DualApprovalRecord {
                approvers: vec!["alice".to_owned(), "bob".to_owned()],
                ticket_ref: Some("CHG-1001".to_owned()),
                approved_at: "2026-12-06T00:00:00Z".to_owned(),
            }),
        };
        let artifact = sign_policy_ir(&policy, &upd, &req).unwrap();
        assert_eq!(artifact.policy_id, policy.policy_id);
        assert!(artifact.warnings.iter().any(|w| w.contains("LAB-ONLY")));

        // Verify PKCS#7 structure and decompile via bin::decompile_cip
        let verified = verify_pkcs7_structure(&artifact.signed_bytes).unwrap();
        assert_eq!(verified.content_type_oid, OS_CI_POLICY_CONTENT_OID);
        assert_eq!(verified.digest_algorithm, SigningDigestAlgorithm::Sha256);
        assert_eq!(verified.certificate_count, 1);
        assert_eq!(verified.signer_info_count, 1);
        assert!(verified.message_digest_verified);

        let decompiled = decompile_cip(&artifact.signed_bytes).unwrap();
        let fp = inspect_cip(&artifact.signed_bytes).unwrap();
        assert!(fp.is_signed_envelope);
        assert_eq!(decompiled.policy_id, policy.policy_id);
        assert_eq!(decompiled.version, policy.version);
    }

    #[test]
    fn detects_tampered_payload_digest_and_bad_digest_for_old_target() {
        let mut policy = sample_policy();
        let upd = lab_update_signer();
        let supp = lab_supp_signer();
        prepare_policy_for_signing(
            &mut policy,
            &SigningPolicyConfig {
                update_signers: vec![upd.metadata().clone()],
                supplemental_signers: vec![supp.metadata().clone()],
                ci_signers: Vec::new(),
                previous_deployed_version: None,
            },
        )
        .unwrap();

        let approval = Some(DualApprovalRecord {
            approvers: vec!["alice".to_owned(), "bob".to_owned()],
            ticket_ref: None,
            approved_at: "2026-12-06T00:00:00Z".to_owned(),
        });

        // SHA-384 on old build (< 17763) fails
        let mut old_target = TargetProfile::server_2019_legacy();
        old_target.os_build = 14393;
        let err = sign_policy_ir(
            &policy,
            &upd,
            &SignRequest {
                digest: SigningDigestAlgorithm::Sha384,
                target: old_target,
                approval: approval.clone(),
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            SigningError::UnsupportedDigestForTarget { .. }
        ));

        // SHA-512 on Win11 succeeds
        let art = sign_policy_ir(
            &policy,
            &upd,
            &SignRequest {
                digest: SigningDigestAlgorithm::Sha512,
                target: TargetProfile::win11_24h2(),
                approval,
            },
        )
        .unwrap();
        let mut tampered = art.signed_bytes.clone();
        // Flip a byte inside the encapsulated raw policy payload (near middle of buffer)
        let flip_idx = tampered.len() / 4;
        tampered[flip_idx] ^= 0xFF;
        assert!(verify_pkcs7_structure(&tampered).is_err());
    }

    #[test]
    fn retirement_and_key_rotation_enforce_safety_invariants() {
        let mut policy = sample_policy();
        policy
            .options
            .remove(&RuleOption::EnabledAllowSupplementalPolicies);
        let old_s = lab_update_signer();
        let new_s = LabSoftwareSigner::new(
            "update-key-2",
            SignerRole::UpdatePolicySigner,
            SigningKeyAlgorithm::Rsa4096,
            "Palisade Lab Update Signer V2",
            "Palisade Lab CA",
            b"update-seed-2",
        )
        .unwrap();

        prepare_policy_for_signing(
            &mut policy,
            &SigningPolicyConfig {
                update_signers: vec![old_s.metadata().clone()],
                ..SigningPolicyConfig::default()
            },
        )
        .unwrap();

        // Retirement policy must bump version strictly
        assert!(build_signed_retirement_policy(&policy, policy.version).is_err());
        let retired = build_signed_retirement_policy(&policy, VersionEx::new(10, 1, 0, 2)).unwrap();
        assert!(retired.options.contains(&RuleOption::EnabledUnsignedPolicy));
        assert_eq!(retired.update_policy_signers, policy.update_policy_signers);

        // Two-phase key rotation
        let rot = KeyRotationPlan {
            old_signer: old_s.metadata().clone(),
            new_signer: new_s.metadata().clone(),
            phase1_version: VersionEx::new(10, 1, 0, 2),
            phase2_version: VersionEx::new(10, 1, 0, 3),
        };
        let p1 = rot.build_phase1(&policy).unwrap();
        assert_eq!(p1.update_policy_signers.len(), 2);

        // Phase 2 blocked while endpoints are pending
        assert!(matches!(
            rot.build_phase2(&p1, 3),
            Err(SigningError::KeyRotationIncomplete {
                pending_endpoints: 3
            })
        ));
        let p2 = rot.build_phase2(&p1, 0).unwrap();
        assert_eq!(p2.update_policy_signers.len(), 1);
    }

    #[test]
    fn callback_signer_and_missing_signer_errors() {
        let mut policy = sample_policy();
        assert!(matches!(
            prepare_policy_for_signing(&mut policy, &SigningPolicyConfig::default()),
            Err(SigningError::MissingRequiredSigner("UpdatePolicySigner"))
        ));

        let upd = lab_update_signer();
        assert!(matches!(
            prepare_policy_for_signing(
                &mut policy,
                &SigningPolicyConfig {
                    update_signers: vec![upd.metadata().clone()],
                    ..SigningPolicyConfig::default()
                }
            ),
            Err(SigningError::MissingRequiredSigner(
                "SupplementalPolicySigner"
            ))
        ));

        let cb = CallbackPolicySigner::new(upd.metadata().clone(), |d, _| Ok(d.to_vec())).unwrap();
        assert_eq!(
            cb.sign_digest(b"abc", SigningDigestAlgorithm::Sha256)
                .unwrap(),
            b"abc"
        );

        let mut bad_meta = upd.metadata().clone();
        bad_meta.algorithm = SigningKeyAlgorithm::EcdsaUnsupported;
        assert!(CallbackPolicySigner::new(bad_meta, |_, _| Ok(vec![1])).is_err());
    }

    #[test]
    fn signing_errors_display_der_edges_and_ci_signers() {
        for err in [
            SigningError::UnsupportedKeyAlgorithm("ecdsa".into()),
            SigningError::UnsupportedDigestForTarget {
                digest: SigningDigestAlgorithm::Sha384,
                target_build: 14393,
            },
            SigningError::MissingRequiredSigner("UpdatePolicySigner"),
            SigningError::DualApprovalRequired("need 2".into()),
            SigningError::VersionNotMonotonic {
                policy_id: deterministic_guid("v"),
                candidate: VersionEx::new(10, 0, 0, 1),
                previous: VersionEx::new(10, 0, 0, 2),
            },
            SigningError::KeyRotationIncomplete {
                pending_endpoints: 4,
            },
            SigningError::BinaryCompile("bin".into()),
            SigningError::BackendFailure("hsm".into()),
            SigningError::InvalidEnvelope("der".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }

        // SHA-384 round trip + CiSigners injection + version rollback rejection
        let mut pol = sample_policy();
        let upd = lab_update_signer();
        let supp = lab_supp_signer();
        let ci_s = LabSoftwareSigner::new(
            "ci-key-1",
            SignerRole::CiSigner,
            SigningKeyAlgorithm::Rsa2048,
            "CI Signer",
            "Lab CA",
            b"ci-seed",
        )
        .unwrap();

        // Version rollback in prepare_policy_for_signing
        let cur_ver = pol.version;
        assert!(matches!(
            prepare_policy_for_signing(
                &mut pol,
                &SigningPolicyConfig {
                    update_signers: vec![upd.metadata().clone()],
                    supplemental_signers: vec![supp.metadata().clone()],
                    ci_signers: vec![ci_s.metadata().clone()],
                    previous_deployed_version: Some(cur_ver),
                }
            ),
            Err(SigningError::VersionNotMonotonic { .. })
        ));

        // Unsupported ECDSA metadata in SigningPolicyConfig
        let mut bad_upd = upd.metadata().clone();
        bad_upd.algorithm = SigningKeyAlgorithm::EcdsaUnsupported;
        assert!(matches!(
            prepare_policy_for_signing(
                &mut pol,
                &SigningPolicyConfig {
                    update_signers: vec![bad_upd],
                    supplemental_signers: vec![supp.metadata().clone()],
                    ci_signers: vec![],
                    previous_deployed_version: None,
                }
            ),
            Err(SigningError::UnsupportedKeyAlgorithm(_))
        ));

        // Success with CiSigners + duplicate idempotency
        let good_cfg = SigningPolicyConfig {
            update_signers: vec![upd.metadata().clone()],
            supplemental_signers: vec![supp.metadata().clone()],
            ci_signers: vec![ci_s.metadata().clone()],
            previous_deployed_version: None,
        };
        prepare_policy_for_signing(&mut pol, &good_cfg).unwrap();
        prepare_policy_for_signing(&mut pol, &good_cfg).unwrap();
        assert_eq!(pol.ci_signers.len(), 1);

        // SHA-384 sign and verify
        let approval = Some(DualApprovalRecord {
            approvers: vec!["alice".into(), "bob".into()],
            ticket_ref: Some("T-1".into()),
            approved_at: "2026-12-06T00:00:00Z".into(),
        });
        let art384 = sign_policy_ir(
            &pol,
            &upd,
            &SignRequest {
                digest: SigningDigestAlgorithm::Sha384,
                target: TargetProfile::win11_24h2(),
                approval,
            },
        )
        .unwrap();
        let ver384 = verify_pkcs7_structure(&art384.signed_bytes).unwrap();
        assert_eq!(ver384.digest_algorithm, SigningDigestAlgorithm::Sha384);

        // Empty signature from callback signer fails
        let mut empty_meta = upd.metadata().clone();
        empty_meta.cert_issuer_der.clear();
        empty_meta.cert_serial = vec![0x80, 0x01]; // tests positive-padding branch in der_integer_positive
        empty_meta.cert_chain_der.clear();
        let empty_cb = CallbackPolicySigner::new(empty_meta, |_, _| Ok(Vec::new())).unwrap();
        assert!(matches!(
            build_pkcs7_signed_data(b"raw", &empty_cb, SigningDigestAlgorithm::Sha256),
            Err(SigningError::BackendFailure(_))
        ));

        // Malformed DER inputs for verify_pkcs7_structure
        assert!(verify_pkcs7_structure(&[]).is_err());
        assert!(verify_pkcs7_structure(&[0x30, 0x00, 0x01]).is_err()); // trailing bytes
        assert!(verify_pkcs7_structure(&[0x31, 0x00]).is_err()); // wrong tag
        assert!(verify_pkcs7_structure(&[0x30, 0x80]).is_err()); // invalid length octets
        assert!(verify_pkcs7_structure(&[0x30, 0x10, 0x01]).is_err()); // length exceeds buffer
        assert_eq!(SigningDigestAlgorithm::from_oid_der(&[0x01, 0x02]), None);

        // Retirement without UpdatePolicySigners fails
        let raw_pol = CiPolicy::new_base(deterministic_guid("no-upd"), "No Upd");
        assert!(matches!(
            build_signed_retirement_policy(&raw_pol, VersionEx::new(10, 0, 0, 5)),
            Err(SigningError::MissingRequiredSigner(_))
        ));
    }

    #[test]
    fn der_length_minimality_0x83_and_strict_pkcs7_verifier() {
        // 1. Minimal DER length encoding across all length tiers including 0x83 (64 KiB..16 MiB)
        let mut buf = Vec::new();
        encode_der_len(&mut buf, 127);
        assert_eq!(buf, vec![0x7F]);
        buf.clear();
        encode_der_len(&mut buf, 128);
        assert_eq!(buf, vec![0x81, 0x80]);
        buf.clear();
        encode_der_len(&mut buf, 300);
        assert_eq!(buf, vec![0x82, 0x01, 0x2C]);
        buf.clear();
        encode_der_len(&mut buf, 70_000);
        assert_eq!(buf, vec![0x83, 0x01, 0x11, 0x70]);
        buf.clear();
        encode_der_len(&mut buf, 0x0100_0000);
        assert_eq!(buf, vec![0x84, 0x01, 0x00, 0x00, 0x00]);

        // Round-trip 70 KiB payload through build_pkcs7_signed_data + verify_pkcs7_structure
        let upd = lab_update_signer();
        let big_payload = vec![0x42_u8; 70_000];
        let big_signed =
            build_pkcs7_signed_data(&big_payload, &upd, SigningDigestAlgorithm::Sha256).unwrap();
        let big_verified = verify_pkcs7_structure(&big_signed).unwrap();
        assert_eq!(big_verified.raw_payload.len(), 70_000);
        assert!(big_verified.message_digest_verified);

        // 2. Non-minimal DER lengths MUST be rejected
        // Long form for < 0x80
        assert!(read_der_tlv(&[0x04, 0x81, 0x01, 0xAA], 0x04).is_err());
        // Leading zero octet in 2-byte length
        assert!(read_der_tlv(&[0x04, 0x82, 0x00, 0x80], 0x04).is_err());
        // Leading zero octet in 4-byte length (the old buggy 0x84 encoding for 64 KiB)
        assert!(read_der_tlv(&[0x04, 0x84, 0x00, 0x01, 0x00, 0x00], 0x04).is_err());

        // 3. Helper to assemble custom SignedData envelopes for adversarial verifier tests
        let raw = b"test-cip-payload";
        let sha256_digest = SigningDigestAlgorithm::Sha256.digest(raw);
        let alg_sha256 = der_sequence(&[der_oid(OID_SHA256), der_null()]);
        let alg_sha384 = der_sequence(&[der_oid(OID_SHA384), der_null()]);
        let alg_rsa = der_sequence(&[der_oid(OID_RSA_ENCRYPTION), der_null()]);
        let sid = der_sequence(&[build_cn_name_der("Lab CA"), der_integer_positive(&[0x01])]);
        let attr_ct_ok = der_sequence(&[
            der_oid(OID_ATTR_CONTENT_TYPE),
            der_set(&[der_oid(OS_CI_POLICY_CONTENT_OID_DER)]),
        ]);
        let attr_ct_bad = der_sequence(&[
            der_oid(OID_ATTR_CONTENT_TYPE),
            der_set(&[der_oid(OID_PKCS7_SIGNED_DATA)]),
        ]);
        let attr_md_ok = der_sequence(&[
            der_oid(OID_ATTR_MESSAGE_DIGEST),
            der_set(&[der_octet_string(&sha256_digest)]),
        ]);
        let encap = der_sequence(&[
            der_oid(OS_CI_POLICY_CONTENT_OID_DER),
            der_wrap(0xA0, &der_octet_string(raw)),
        ]);

        let wrap_signed_data =
            |digest_algs: Vec<Vec<u8>>, signer_infos: Vec<Vec<u8>>, extra_sd: Option<Vec<u8>>| {
                let mut children = vec![der_integer_u8(1), der_set(&digest_algs), encap.clone()];
                children.push(der_set(&signer_infos));
                if let Some(ex) = extra_sd {
                    children.push(ex);
                }
                let sd = der_sequence(&children);
                der_sequence(&[der_oid(OID_PKCS7_SIGNED_DATA), der_wrap(0xA0, &sd)])
            };

        let make_si =
            |digest_alg: Vec<u8>, signed_attrs: Option<Vec<Vec<u8>>>, extra_si: Option<Vec<u8>>| {
                let mut parts = vec![der_integer_u8(1), sid.clone(), digest_alg];
                if let Some(attrs) = signed_attrs {
                    parts.push(der_wrap(0xA0, &concat_slices(&attrs)));
                }
                parts.push(alg_rsa.clone());
                parts.push(der_octet_string(&[0x11, 0x22, 0x33]));
                if let Some(ex) = extra_si {
                    parts.push(ex);
                }
                der_sequence(&parts)
            };

        let good_si = make_si(
            alg_sha256.clone(),
            Some(vec![attr_ct_ok.clone(), attr_md_ok.clone()]),
            None,
        );
        // Valid baseline + valid with optional unsignedAttrs [1]
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![good_si.clone()],
                None
            ))
            .is_ok()
        );
        let good_with_unsigned = make_si(
            alg_sha256.clone(),
            Some(vec![attr_ct_ok.clone(), attr_md_ok.clone()]),
            Some(der_wrap(0xA1, &[])),
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![good_with_unsigned],
                None
            ))
            .is_ok()
        );

        // Inner trailing bytes inside SignedData rejected
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![good_si.clone()],
                Some(der_octet_string(&[0x99]))
            ))
            .is_err()
        );

        // Inner trailing bytes inside SignerInfo rejected
        let trailing_si = make_si(
            alg_sha256.clone(),
            Some(vec![attr_ct_ok.clone(), attr_md_ok.clone()]),
            Some(der_octet_string(&[0x99])),
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![trailing_si],
                None
            ))
            .is_err()
        );

        // Missing signedAttrs (omitted messageDigest) rejected
        let no_attrs_si = make_si(alg_sha256.clone(), None, None);
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![no_attrs_si.clone()],
                None
            ))
            .is_err()
        );

        // Missing contentType rejected
        let no_ct_si = make_si(alg_sha256.clone(), Some(vec![attr_md_ok.clone()]), None);
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![no_ct_si],
                None
            ))
            .is_err()
        );

        // Wrong contentType rejected
        let bad_ct_si = make_si(
            alg_sha256.clone(),
            Some(vec![attr_ct_bad, attr_md_ok.clone()]),
            None,
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![bad_ct_si],
                None
            ))
            .is_err()
        );

        // Duplicate contentType / duplicate messageDigest rejected
        let dup_ct_si = make_si(
            alg_sha256.clone(),
            Some(vec![
                attr_ct_ok.clone(),
                attr_ct_ok.clone(),
                attr_md_ok.clone(),
            ]),
            None,
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![dup_ct_si],
                None
            ))
            .is_err()
        );
        let dup_md_si = make_si(
            alg_sha256.clone(),
            Some(vec![
                attr_ct_ok.clone(),
                attr_md_ok.clone(),
                attr_md_ok.clone(),
            ]),
            None,
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![dup_md_si],
                None
            ))
            .is_err()
        );

        // Missing messageDigest rejected
        let no_md_si = make_si(alg_sha256.clone(), Some(vec![attr_ct_ok.clone()]), None);
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![no_md_si],
                None
            ))
            .is_err()
        );

        // Multi-signer: valid 1st signer + invalid 2nd signer MUST fail (never OR across signers)
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256.clone()],
                vec![good_si.clone(), no_attrs_si],
                None
            ))
            .is_err()
        );

        // SignerInfo.digestAlgorithm not declared in SignedData.digestAlgorithms rejected
        let undeclared_alg_si = make_si(alg_sha384, Some(vec![attr_ct_ok, attr_md_ok]), None);
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![alg_sha256],
                vec![undeclared_alg_si],
                None
            ))
            .is_err()
        );

        // Empty digestAlgorithms / zero SignerInfo / non-empty NULL params rejected
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(vec![], vec![good_si.clone()], None)).is_err()
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![der_sequence(&[
                    der_oid(OID_SHA256),
                    der_wrap(0x05, &[0x01])
                ])],
                vec![good_si],
                None
            ))
            .is_err()
        );
        assert!(
            verify_pkcs7_structure(&wrap_signed_data(
                vec![der_sequence(&[der_oid(OID_SHA256), der_null()])],
                vec![],
                None
            ))
            .is_err()
        );
    }

    #[test]
    fn key_rotation_preserves_supplemental_and_still_referenced_signers() {
        let mut policy = sample_policy(); // Has Option 17 (EnabledAllowSupplementalPolicies)!
        let old_s = lab_update_signer();
        let new_s = LabSoftwareSigner::new(
            "update-key-2",
            SignerRole::UpdatePolicySigner,
            SigningKeyAlgorithm::Rsa4096,
            "Palisade Lab Update Signer V2",
            "Palisade Lab CA",
            b"update-seed-2",
        )
        .unwrap();
        let supp_s = lab_supp_signer();

        prepare_policy_for_signing(
            &mut policy,
            &SigningPolicyConfig {
                update_signers: vec![old_s.metadata().clone()],
                supplemental_signers: vec![supp_s.metadata().clone()],
                ci_signers: vec![old_s.metadata().clone()], // old_s also referenced as CiSigner!
                previous_deployed_version: None,
            },
        )
        .unwrap();
        assert_eq!(policy.supplemental_policy_signers.len(), 1);
        assert_eq!(policy.ci_signers.len(), 1);
        let old_signer_id = policy.update_policy_signers[0].clone();

        let rot = KeyRotationPlan {
            old_signer: old_s.metadata().clone(),
            new_signer: new_s.metadata().clone(),
            phase1_version: VersionEx::new(10, 1, 0, 2),
            phase2_version: VersionEx::new(10, 1, 0, 3),
        };

        // Phase 1 succeeds even with Option 17 enabled and preserves supplemental_policy_signers
        let p1 = rot.build_phase1(&policy).unwrap();
        assert_eq!(p1.update_policy_signers.len(), 2);
        assert_eq!(
            p1.supplemental_policy_signers,
            policy.supplemental_policy_signers
        );

        // Phase 2 drops old_signer from update_policy_signers, preserves supplemental_policy_signers,
        // AND keeps old_signer in `signers` because `ci_signers` still references it!
        let p2 = rot.build_phase2(&p1, 0).unwrap();
        assert_eq!(p2.update_policy_signers.len(), 1);
        assert!(!p2.update_policy_signers.contains(&old_signer_id));
        assert_eq!(
            p2.supplemental_policy_signers,
            policy.supplemental_policy_signers
        );
        assert!(p2.ci_signers.contains(&old_signer_id));
        assert!(p2.signers.iter().any(|s| s.id == old_signer_id));
        let xml_errors: Vec<_> = crate::native::ci::xml::validate_xml_ir(&p2)
            .into_iter()
            .filter(|i| i.severity == crate::native::ci::xml::ValidationSeverity::Error)
            .collect();
        assert!(
            xml_errors.is_empty(),
            "dangling refs after rotation: {xml_errors:?}"
        );
    }
}
