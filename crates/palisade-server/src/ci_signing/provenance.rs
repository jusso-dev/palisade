//! Signed in-toto/SLSA-style build provenance, PE version-resource validation,
//! and reproducible artefact verification (`pal verify`) (#167).

#![forbid(unsafe_code)]

use std::fmt;

use base64::Engine as _;
use palisade_policy::build_trust::{
    BuildVersion, CertProfile, EmergencyRevocation, RingFloorComputation, TrustCheckOutcome,
    is_artefact_trusted_on_ring, is_valid_sha256_hex,
};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Canonical in-toto statement type URI.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Canonical SLSA provenance predicate type URI.
pub const SLSA_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Failure reasons for provenance validation, signing, or verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvenanceError {
    /// No artefacts were supplied for signing.
    EmptyArtefacts,
    /// Artefact SHA-256 digest is not 64 hex characters.
    InvalidDigest(String),
    /// PE version-resource `ProductName` or `FileVersion` did not match the
    /// declared release `--product` / `--version`.
    VersionResourceMismatch {
        /// Artefact name.
        artefact_name: String,
        /// Expected product name.
        expected_product: String,
        /// Observed PE `ProductName`.
        observed_product: String,
        /// Expected file version.
        expected_version: BuildVersion,
        /// Observed PE `FileVersion`.
        observed_version: BuildVersion,
    },
    /// Cryptographic signing or verification error.
    CryptoError(String),
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyArtefacts => write!(f, "at least one artefact must be supplied"),
            Self::InvalidDigest(d) => write!(f, "invalid SHA-256 digest `{d}`"),
            Self::VersionResourceMismatch {
                artefact_name,
                expected_product,
                observed_product,
                expected_version,
                observed_version,
            } => write!(
                f,
                "artefact `{artefact_name}` version resource mismatch: expected ProductName=`{expected_product}` FileVersion=`{expected_version}`, observed ProductName=`{observed_product}` FileVersion=`{observed_version}`"
            ),
            Self::CryptoError(m) => write!(f, "provenance cryptographic error: {m}"),
        }
    }
}

impl std::error::Error for ProvenanceError {}

/// Submitted artefact digest and extracted PE version-resource fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactVersionResource {
    /// Artefact file name (e.g. `dist/payroll.exe`).
    pub name: String,
    /// 64-character hex SHA-256 digest computed client-side (digest-only signing).
    pub sha256: String,
    /// PE version-resource `ProductName`.
    pub product_name: String,
    /// PE version-resource `FileVersion`.
    pub file_version: BuildVersion,
}

/// One build input recorded in the provenance statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceInput {
    /// Input URI (repository, dependency archive, or toolchain reference).
    pub uri: String,
    /// SHA-256 digest of the input.
    pub digest_sha256: String,
}

/// One signed artefact subject recorded in the provenance statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceSubject {
    /// Artefact name.
    pub name: String,
    /// Lowercase 64-hex SHA-256 digest.
    pub sha256: String,
    /// Verified PE `ProductName`.
    pub product_name: String,
    /// Verified PE `FileVersion`.
    pub file_version: BuildVersion,
}

/// Extensibility hook for optional internal transparency log anchoring (#167).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparencyLogHook {
    /// Transparency log URI (for future v2 internal log integration).
    pub log_uri: String,
    /// Optional log index once anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_index: Option<u64>,
    /// Optional inclusion proof digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_digest_sha256: Option<String>,
}

/// In-toto/SLSA-style provenance statement bound to a CI signing job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceStatement {
    /// Statement schema URI (`https://in-toto.io/Statement/v1`).
    pub statement_type: String,
    /// Predicate schema URI (`https://slsa.dev/provenance/v1`).
    pub predicate_type: String,
    /// Builder identity URI (derived from verified OIDC issuer + workflow).
    pub builder_id: String,
    /// Source repository (`org/repo`).
    pub source_repository: String,
    /// Source git ref (`refs/heads/main`, etc.).
    pub source_ref: String,
    /// Source commit SHA.
    pub commit_sha: String,
    /// CI workflow identifier.
    pub workflow: String,
    /// Optional CI run identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Optional triggering actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// Build inputs recorded by the pipeline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<ProvenanceInput>,
    /// Signed artefact subjects covered by this provenance statement.
    pub subjects: Vec<ProvenanceSubject>,
    /// UTC Unix seconds when the build was recorded.
    pub built_at_unix_secs: i64,
    /// Optional transparency-log hook for future internal log integration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transparency_log_hook: Option<TransparencyLogHook>,
}

/// Cryptographically signed provenance statement envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProvenance {
    /// Unique provenance record ID.
    pub id: String,
    /// The signed in-toto/SLSA statement.
    pub statement: ProvenanceStatement,
    /// Signing key fingerprint (first 16 hex chars of public-key SHA-256).
    pub key_id: String,
    /// Signature algorithm (`ES256`).
    pub signature_alg: String,
    /// Base64url-encoded ECDSA P-256 signature over canonical JSON of `statement`.
    pub signature_b64: String,
    /// UTC Unix seconds when the statement was signed by the service.
    pub signed_at_unix_secs: i64,
}

/// Service-side ECDSA P-256 signer and verifier for build provenance statements.
pub struct ProvenanceSigner {
    key_pair: EcdsaKeyPair,
    public_key_bytes: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for ProvenanceSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvenanceSigner")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl ProvenanceSigner {
    /// Generates a fresh ephemeral ECDSA P-256 signing key pair.
    pub fn generate() -> Result<Self, ProvenanceError> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| ProvenanceError::CryptoError("failed to generate P-256 key".to_owned()))?;
        Self::from_pkcs8(pkcs8.as_ref())
    }

    /// Loads an ECDSA P-256 signing key pair from PKCS#8 DER bytes.
    pub fn from_pkcs8(pkcs8_der: &[u8]) -> Result<Self, ProvenanceError> {
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
                .map_err(|_| ProvenanceError::CryptoError("invalid PKCS#8 P-256 key".to_owned()))?;
        let public_key_bytes = key_pair.public_key().as_ref().to_vec();
        let digest = Sha256::digest(&public_key_bytes);
        let key_id = hex_prefix(&digest, 8);
        Ok(Self {
            key_pair,
            public_key_bytes,
            key_id,
        })
    }

    /// Returns the public key ID fingerprint.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Signs a [`ProvenanceStatement`] and returns a [`SignedProvenance`] envelope.
    pub fn sign(
        &self,
        id: impl Into<String>,
        statement: ProvenanceStatement,
        now_secs: i64,
    ) -> Result<SignedProvenance, ProvenanceError> {
        let payload = serde_json::to_vec(&statement).map_err(|e| {
            ProvenanceError::CryptoError(format!("failed to serialise provenance: {e}"))
        })?;
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, &payload)
            .map_err(|_| ProvenanceError::CryptoError("ECDSA signing failed".to_owned()))?;
        Ok(SignedProvenance {
            id: id.into(),
            statement,
            key_id: self.key_id.clone(),
            signature_alg: "ES256".to_owned(),
            signature_b64: B64URL.encode(sig.as_ref()),
            signed_at_unix_secs: now_secs,
        })
    }

    /// Verifies a [`SignedProvenance`] envelope against this signer's public key.
    pub fn verify(&self, signed: &SignedProvenance) -> Result<(), ProvenanceError> {
        if signed.key_id != self.key_id {
            return Err(ProvenanceError::CryptoError(
                "provenance key_id does not match service public key".to_owned(),
            ));
        }
        if signed.signature_alg != "ES256" {
            return Err(ProvenanceError::CryptoError(format!(
                "unsupported provenance signature algorithm `{}`",
                signed.signature_alg
            )));
        }
        let payload = serde_json::to_vec(&signed.statement).map_err(|e| {
            ProvenanceError::CryptoError(format!("failed to serialise provenance: {e}"))
        })?;
        let sig_bytes = B64URL
            .decode(signed.signature_b64.as_bytes())
            .map_err(|_| {
                ProvenanceError::CryptoError("invalid base64url provenance signature".to_owned())
            })?;
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &self.public_key_bytes)
            .verify(&payload, &sig_bytes)
            .map_err(|_| {
                ProvenanceError::CryptoError("provenance signature verification failed".to_owned())
            })
    }
}

/// Validates that every submitted artefact carries a valid SHA-256 digest and
/// that its PE `ProductName` and `FileVersion` match `declared_product` and
/// `declared_version` (#167).
pub fn validate_version_resources(
    declared_product: &str,
    declared_version: BuildVersion,
    artefacts: &[ArtefactVersionResource],
) -> Result<Vec<ProvenanceSubject>, ProvenanceError> {
    if artefacts.is_empty() {
        return Err(ProvenanceError::EmptyArtefacts);
    }
    let mut subjects = Vec::with_capacity(artefacts.len());
    for art in artefacts {
        if !is_valid_sha256_hex(&art.sha256) {
            return Err(ProvenanceError::InvalidDigest(art.sha256.clone()));
        }
        let product_matches = art
            .product_name
            .trim()
            .eq_ignore_ascii_case(declared_product.trim());
        let version_matches = art.file_version == declared_version;
        if !product_matches || !version_matches {
            return Err(ProvenanceError::VersionResourceMismatch {
                artefact_name: art.name.clone(),
                expected_product: declared_product.to_owned(),
                observed_product: art.product_name.clone(),
                expected_version: declared_version,
                observed_version: art.file_version,
            });
        }
        subjects.push(ProvenanceSubject {
            name: art.name.clone(),
            sha256: art.sha256.to_ascii_lowercase(),
            product_name: art.product_name.trim().to_owned(),
            file_version: art.file_version,
        });
    }
    Ok(subjects)
}

/// Input to reproducible artefact verification (`pal verify <file>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyArtefactRequest {
    /// Observed SHA-256 digest of the file.
    pub artefact_sha256: String,
    /// Observed PE `ProductName`.
    pub product_name: String,
    /// Observed PE `FileVersion`.
    pub file_version: BuildVersion,
    /// Observed signing certificate ID from the file's Authenticode signature.
    pub cert_id: String,
    /// Whether the Authenticode signature cryptographically verified on the client.
    #[serde(default = "default_true")]
    pub signature_intact: bool,
    /// Whether the certificate chain verified to the internal code-signing CA.
    #[serde(default = "default_true")]
    pub chain_intact: bool,
}

const fn default_true() -> bool {
    true
}

/// Output of reproducible artefact verification (`pal verify <file>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyArtefactReport {
    /// Overall verification verdict (`true` only when signature, chain,
    /// non-revocation, and provenance checks all pass).
    pub verified: bool,
    /// Authenticode signature validity.
    pub signature_valid: bool,
    /// Certificate chain validity to internal CA.
    pub chain_valid: bool,
    /// Whether an emergency revocation blocks this artefact.
    pub revoked: bool,
    /// Reason for revocation when `revoked == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    /// Whether a signed provenance record matched and verified cryptographically.
    pub provenance_valid: bool,
    /// Matched provenance record ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_id: Option<String>,
    /// Matched certificate profile, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_profile: Option<CertProfile>,
    /// Rings on which this artefact is currently trusted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_rings: Vec<String>,
    /// Detailed failure reasons when `verified == false`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failure_reasons: Vec<String>,
}

/// Evaluates `pal verify` checks for a single artefact against the service's
/// provenance signer, stored provenance records, active revocations, and ring floors.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn verify_artefact(
    request: &VerifyArtefactRequest,
    cert_profile: Option<CertProfile>,
    signer: &ProvenanceSigner,
    provenance_records: &[&SignedProvenance],
    revocations: &[EmergencyRevocation],
    ring_floors: &[RingFloorComputation],
) -> VerifyArtefactReport {
    let mut failure_reasons = Vec::new();
    let hash_lower = request.artefact_sha256.trim().to_ascii_lowercase();

    let signature_valid = request.signature_intact && cert_profile.is_some();
    if !request.signature_intact {
        failure_reasons.push("artefact signature is missing or invalid".to_owned());
    }
    if cert_profile.is_none() {
        failure_reasons.push(format!(
            "signing certificate `{}` is not registered",
            request.cert_id
        ));
    }

    let chain_valid = request.chain_intact && cert_profile.is_some();
    if !request.chain_intact {
        failure_reasons.push("certificate chain failed validation".to_owned());
    }

    let mut revoked = false;
    let mut revocation_reason = None;
    for rev in revocations {
        if rev.matches_artefact(
            &request.product_name,
            request.file_version,
            Some(&hash_lower),
        ) {
            revoked = true;
            revocation_reason = Some(rev.reason.clone());
            failure_reasons.push(format!("artefact is revoked ({}): {}", rev.id, rev.reason));
            break;
        }
    }

    let mut provenance_valid = false;
    let mut provenance_id = None;
    for prov in provenance_records {
        let subject_matches = prov.statement.subjects.iter().any(|s| {
            s.sha256.eq_ignore_ascii_case(&hash_lower)
                && s.product_name
                    .trim()
                    .eq_ignore_ascii_case(request.product_name.trim())
                && s.file_version == request.file_version
        });
        if subject_matches {
            match signer.verify(prov) {
                Ok(()) => {
                    provenance_valid = true;
                    provenance_id = Some(prov.id.clone());
                    break;
                }
                Err(e) => {
                    failure_reasons.push(format!("provenance `{}` invalid: {e}", prov.id));
                }
            }
        }
    }
    if !provenance_valid && provenance_id.is_none() {
        failure_reasons.push(
            "no verified provenance record matches artefact digest, product, and version"
                .to_owned(),
        );
    }

    let mut trusted_rings = Vec::new();
    if !revoked && signature_valid && chain_valid {
        for floor in ring_floors {
            if !floor
                .product_name
                .trim()
                .eq_ignore_ascii_case(request.product_name.trim())
            {
                continue;
            }
            if cert_profile.is_some_and(CertProfile::is_dev_only)
                && !palisade_policy::build_trust::is_dev_ring_name(&floor.ring)
            {
                continue;
            }
            if matches!(
                is_artefact_trusted_on_ring(
                    floor,
                    request.file_version,
                    Some(&hash_lower),
                    revocations
                ),
                TrustCheckOutcome::Trusted { .. }
            ) {
                trusted_rings.push(floor.ring.clone());
            }
        }
    }

    let verified = signature_valid && chain_valid && !revoked && provenance_valid;
    VerifyArtefactReport {
        verified,
        signature_valid,
        chain_valid,
        revoked,
        revocation_reason,
        provenance_valid,
        provenance_id,
        cert_profile,
        trusted_rings,
        failure_reasons,
    }
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(count * 2);
    for &b in bytes.iter().take(count) {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}
