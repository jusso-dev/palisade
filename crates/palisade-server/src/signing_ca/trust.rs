//! Publisher+product trust rule generator for internal code-signing
//! certificates (#166).
//!
//! Generates:
//! 1. A Palisade `signer` rule pinned to the internal CA chain, leaf CN, EKU,
//!    optional product name, original filename, minimum version, and device
//!    group scopes (e.g. `ring:dev`, `ring:prod`).
//! 2. An OS-native RSA-only rule at file-publisher level (`OriginalFilename` +
//!    leaf CN + PCA + min version) or catalog-signer level.
//!
//! Strictly refuses bare "any file signed by the internal CA" rules unless the
//! tenant explicitly opts in with both `allow_bare_ca_rule: true` and an
//! `exception_id`, emitting a high-severity lint warning and exception marker.

#![forbid(unsafe_code)]

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ca::{CertificateProfile, CertificateRecord, OID_EKU_CATALOG_SIGNING, TenantCaState};
use super::kms::{KmsWarning, WARN_ECDSA_OS_CI_INCOMPATIBLE, WarningSeverity};

/// Lint warning code when an explicit bare internal-CA trust rule is requested.
pub const WARN_BARE_INTERNAL_CA_RULE: &str = "trust.bare_internal_ca_rule";

/// Lint warning code when OS root-store distribution is enabled.
pub const WARN_OS_ROOT_DISTRIBUTION_OPT_IN: &str = "trust.os_root_store_distribution_enabled";

/// Request to generate a publisher+product trust rule proposal from a signing cert.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TrustRuleRequest {
    /// Signing certificate ID to generate trust rules for.
    pub cert_id: String,
    /// Product name matcher (required unless `original_filename` is set, the
    /// cert is `catalog_signing`, or `allow_bare_ca_rule` + `exception_id` are provided).
    pub product_name: Option<String>,
    /// Original filename matcher (for file-publisher level OS-native rules).
    pub original_filename: Option<String>,
    /// Optional minimum file version (e.g. `"1.2.0.0"`).
    pub min_version: Option<String>,
    /// Optional device group scopes (e.g. `["ring:dev"]`, `["ring:prod"]`).
    pub scope_groups: Vec<String>,
    /// Whether to opt in to distributing the internal root/issuing CA into
    /// endpoint OS trust stores (default `false`: Palisade uses pinned anchors).
    pub distribute_root_to_os_store: bool,
    /// Optional timestamp lower-bound restriction on OS-native signer rules.
    pub timestamp_not_before_secs: Option<i64>,
    /// Explicit opt-in required to emit a bare "any file signed by internal CA"
    /// rule. Refused when `false`.
    pub allow_bare_ca_rule: bool,
    /// Required exception tracking reference (#172) whenever `allow_bare_ca_rule` is `true`.
    pub exception_id: Option<String>,
}

/// Palisade-native publisher+product signer trust rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PalisadeSignerRule {
    /// Proposed rule identifier.
    pub rule_id: String,
    /// Issuer CA certificate ID.
    pub issuer_ca_id: String,
    /// Issuer CA subject common name.
    pub issuer_cn: String,
    /// Issuer CA SPKI SHA-256 fingerprint (pinned anchor).
    pub issuer_spki_sha256: String,
    /// Root CA SPKI SHA-256 fingerprint, if present.
    pub root_spki_sha256: Option<String>,
    /// Stable leaf subject common name (`CN=<Org> <Product or Team>`).
    pub subject_cn: String,
    /// Leaf subject organisation (`O=<Org>`).
    pub subject_org: String,
    /// Required EKU OIDs.
    pub eku_oids: Vec<String>,
    /// Optional product name constraint (ISM-0955 / ISM-1471).
    pub product_name: Option<String>,
    /// Optional original filename constraint.
    pub original_filename: Option<String>,
    /// Optional minimum version constraint.
    pub min_version: Option<String>,
    /// Target device groups / rollout rings.
    pub scope_groups: Vec<String>,
    /// Whether the internal CA root/issuing cert should also be pushed to OS trust stores.
    pub distribute_root_to_os_store: bool,
    /// Responsible owner (ISM-1582).
    pub owner: String,
    /// Scheduled review date (ISM-1582).
    pub review_date: Option<String>,
    /// True only when created under an explicit bare-CA exception.
    pub is_exception: bool,
    /// Exception tracking ID when `is_exception` is true.
    pub exception_id: Option<String>,
}

/// Kind of OS-native code integrity signer rule emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OsNativeRuleKind {
    /// Narrowest recommended rule: `OriginalFilename` + leaf CN + PCA + min version.
    FilePublisher,
    /// Publisher-level rule: leaf CN + PCA + product scope.
    Publisher,
    /// Signed catalog (`.cat`) signer rule: leaf CN + PCA + catalog EKU.
    CatalogSigner,
}

/// OS-native code integrity signer rule (strictly RSA 2048-4096 only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OsNativeRule {
    /// Rule granularity (`file_publisher`, `publisher`, or `catalog_signer`).
    pub kind: OsNativeRuleKind,
    /// Highest CA in the embedded chain (PCA / issuing CA subject CN).
    pub pca_subject: String,
    /// PCA SPKI SHA-256 fingerprint.
    pub pca_spki_sha256: String,
    /// Leaf certificate common name.
    pub leaf_cn: String,
    /// Original filename attribute (populated for `file_publisher`).
    pub original_filename: Option<String>,
    /// Product name attribute.
    pub product_name: Option<String>,
    /// Minimum version constraint (e.g. `"1.0.0.0"`).
    pub min_version: Option<String>,
    /// Required EKU OID (for `catalog_signer`).
    pub eku_oid: Option<String>,
    /// Optional restriction to signatures timestamped at or after this Unix time.
    pub timestamp_not_before_secs: Option<i64>,
    /// RSA key length in bits (guaranteed `2048..=4096`).
    pub rsa_bits: usize,
}

/// Complete trust rule proposal generated for a code-signing certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TrustRuleProposal {
    /// Source signing certificate ID.
    pub cert_id: String,
    /// Palisade signer rule (uses pinned anchors unless OS-store distribution is opted in).
    pub palisade_rule: PalisadeSignerRule,
    /// OS-native RSA-only code integrity rule (`None` when the cert uses ECDSA
    /// or is a non-executable profile).
    pub os_native_rule: Option<OsNativeRule>,
    /// True if this proposal is a bare internal-CA exception.
    pub is_exception: bool,
    /// Exception identifier if `is_exception` is true.
    pub exception_id: Option<String>,
    /// Lint warnings (e.g., ECDSA OS-CI incompatibility or bare-CA exception).
    pub warnings: Vec<KmsWarning>,
}

/// Errors returned during trust rule generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustRuleError {
    /// Certificate was not found.
    CertificateNotFound(String),
    /// Issuing CA is not configured.
    CaNotConfigured,
    /// Certificate profile does not support trust rule generation (e.g. TSA).
    UnsupportedProfile(String),
    /// Refused bare "any file signed by internal CA" rule without explicit opt-in + exception ID.
    BareInternalCaRuleRefused,
    /// Explicit bare-CA opt-in was requested without an `exception_id`.
    MissingExceptionId,
    /// Product name is not permitted by the certificate's `allowed_products`.
    ProductNotAllowed {
        /// Requested product name.
        product: String,
    },
}

impl fmt::Display for TrustRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CertificateNotFound(id) => write!(f, "certificate not found: {id}"),
            Self::CaNotConfigured => f.write_str("issuing CA is not configured"),
            Self::UnsupportedProfile(msg) => write!(f, "unsupported certificate profile: {msg}"),
            Self::BareInternalCaRuleRefused => f.write_str(
                "refusing bare 'any file signed by internal CA' trust rule: specify product_name or original_filename, or explicitly set allow_bare_ca_rule=true with an exception_id",
            ),
            Self::MissingExceptionId => f.write_str(
                "allow_bare_ca_rule=true requires a non-empty exception_id reference",
            ),
            Self::ProductNotAllowed { product } => write!(
                f,
                "product '{product}' is not in the certificate's allowed_products list"
            ),
        }
    }
}

impl std::error::Error for TrustRuleError {}

/// Generates a publisher+product [`TrustRuleProposal`] for `req`.
pub fn generate_trust_rule(
    ca: &TenantCaState,
    req: &TrustRuleRequest,
) -> Result<TrustRuleProposal, TrustRuleError> {
    let issuing = ca
        .issuing_cert
        .as_ref()
        .ok_or(TrustRuleError::CaNotConfigured)?;
    let cert = ca
        .certs
        .get(&req.cert_id)
        .ok_or_else(|| TrustRuleError::CertificateNotFound(req.cert_id.clone()))?;

    let profile = cert.profile.ok_or_else(|| {
        TrustRuleError::UnsupportedProfile(
            "CA certificates cannot directly generate leaf rules".to_owned(),
        )
    })?;
    if profile == CertificateProfile::TimeStamping {
        return Err(TrustRuleError::UnsupportedProfile(
            "TSA certificates do not generate executable publisher trust rules".to_owned(),
        ));
    }

    let product_name = req
        .product_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let original_filename = req
        .original_filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let min_version = req
        .min_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    // If the certificate specifies allowed_products and a product_name is
    // provided, ensure it matches the cert's constraints.
    if let Some(ref prod) = product_name
        && !cert.signing_policy.allowed_products.is_empty()
        && !cert
            .signing_policy
            .allowed_products
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(prod))
    {
        return Err(TrustRuleError::ProductNotAllowed {
            product: prod.clone(),
        });
    }

    let is_catalog = profile == CertificateProfile::CatalogSigning;
    let is_bare_ca_rule = !is_catalog && product_name.is_none() && original_filename.is_none();

    let mut warnings = Vec::new();
    let mut is_exception = false;
    let mut exception_id = None;

    if is_bare_ca_rule {
        if !req.allow_bare_ca_rule {
            return Err(TrustRuleError::BareInternalCaRuleRefused);
        }
        let exc = req
            .exception_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(TrustRuleError::MissingExceptionId)?
            .to_owned();
        is_exception = true;
        exception_id = Some(exc.clone());
        warnings.push(KmsWarning {
            code: WARN_BARE_INTERNAL_CA_RULE.to_owned(),
            severity: WarningSeverity::Critical,
            message: format!(
                "Bare internal-CA trust rule enabled under explicit exception '{exc}'. Prefer scoping rules by product_name and original_filename (ISM-0955/1471)."
            ),
        });
    }

    if req.distribute_root_to_os_store {
        warnings.push(KmsWarning {
            code: WARN_OS_ROOT_DISTRIBUTION_OPT_IN.to_owned(),
            severity: WarningSeverity::Info,
            message: "Internal CA root/issuing certificate opted in for endpoint OS trusted root store distribution.".to_owned(),
        });
    }

    let os_native_rule = build_os_native_rule(
        cert,
        issuing,
        profile,
        original_filename.as_deref(),
        product_name.as_deref(),
        min_version.as_deref(),
        req.timestamp_not_before_secs,
        &mut warnings,
    );

    let rule_id = format!("trust-{}-{}", cert.id, &cert.spki_sha256[..8]);
    let palisade_rule = PalisadeSignerRule {
        rule_id,
        issuer_ca_id: issuing.id.clone(),
        issuer_cn: issuing.subject_cn.clone(),
        issuer_spki_sha256: issuing.spki_sha256.clone(),
        root_spki_sha256: ca.root_cert.as_ref().map(|r| r.spki_sha256.clone()),
        subject_cn: cert.subject_cn.clone(),
        subject_org: cert.subject_org.clone(),
        eku_oids: cert.eku_oids.clone(),
        product_name,
        original_filename,
        min_version,
        scope_groups: req.scope_groups.clone(),
        distribute_root_to_os_store: req.distribute_root_to_os_store,
        owner: cert.owner.clone(),
        review_date: cert.review_date.clone(),
        is_exception,
        exception_id: exception_id.clone(),
    };

    Ok(TrustRuleProposal {
        cert_id: cert.id.clone(),
        palisade_rule,
        os_native_rule,
        is_exception,
        exception_id,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_os_native_rule(
    cert: &CertificateRecord,
    issuing: &CertificateRecord,
    profile: CertificateProfile,
    original_filename: Option<&str>,
    product_name: Option<&str>,
    min_version: Option<&str>,
    timestamp_not_before_secs: Option<i64>,
    warnings: &mut Vec<KmsWarning>,
) -> Option<OsNativeRule> {
    if !cert.algorithm.is_rsa() || !issuing.algorithm.is_rsa() {
        warnings.push(KmsWarning {
            code: WARN_ECDSA_OS_CI_INCOMPATIBLE.to_owned(),
            severity: WarningSeverity::Warning,
            message: "OS-native code integrity signer rules require RSA (2048-4096 bit) keys across leaf and issuing CA; emitting Palisade-only trust rule.".to_owned(),
        });
        return None;
    }

    let rsa_bits = cert.algorithm.rsa_bits()?;
    if rsa_bits > 4096 {
        return None;
    }

    let (kind, eku_oid) = match profile {
        CertificateProfile::CatalogSigning => (
            OsNativeRuleKind::CatalogSigner,
            Some(OID_EKU_CATALOG_SIGNING.to_owned()),
        ),
        CertificateProfile::CodeSigning | CertificateProfile::PolicySigning => {
            if original_filename.is_some() {
                (OsNativeRuleKind::FilePublisher, None)
            } else {
                (OsNativeRuleKind::Publisher, None)
            }
        }
        CertificateProfile::TimeStamping => return None,
    };

    Some(OsNativeRule {
        kind,
        pca_subject: issuing.subject_cn.clone(),
        pca_spki_sha256: issuing.spki_sha256.clone(),
        leaf_cn: cert.subject_cn.clone(),
        original_filename: original_filename.map(str::to_owned),
        product_name: product_name.map(str::to_owned),
        min_version: min_version.map(str::to_owned),
        eku_oid,
        timestamp_not_before_secs,
        rsa_bits,
    })
}
