//! Signer trust evaluation, trust-aware primary selection, and publisher identity (#49).

#![forbid(unsafe_code)]

use serde::Serialize;

use super::chain::{ChainReport, MAX_FILE_SIGNATURE_CHECKS, TrustConfig, build_chain_within};
use super::signature::{
    DigestAlgorithm, KeyAlgorithm, SignatureInfo, SignatureReport, SignatureStatus,
};
use super::x509::{AttributeKind, Budget, CertSummary, CertificateError, KeyUsage};
use crate::pe::version::{FileVersionQuad, VersionField, VersionInfo};

/// Why a signature is not trusted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UntrustedReason {
    /// Signature is not [`SignatureStatus::Valid`].
    NotValid,
    /// Signer certificate could not be parsed.
    SignerCertificate(CertificateError),
    /// Chain reaches no configured trust anchor.
    NoTrustAnchor,
    /// A certificate in the chain restricts EKU away from code signing.
    CodeSigningNotPermitted,
    /// Signer certificate's key usage omits `digitalSignature`.
    SignerKeyUsage,
}

/// One signature's chain and trust verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerTrust {
    /// Index into [`SignatureReport::signatures`].
    pub signature: usize,
    /// Signer certificate chains, or `None` if invalid/unparseable.
    pub chain: Option<ChainReport>,
    /// Whether [`Self::untrusted`] is empty.
    pub trusted: bool,
    /// Reasons the signature is not trusted.
    pub untrusted: Vec<UntrustedReason>,
    /// Signature image digest algorithm.
    pub digest_alg: Option<DigestAlgorithm>,
    /// SignerInfo digest algorithm.
    pub signer_digest_alg: Option<DigestAlgorithm>,
    /// Whether an OS-native code integrity signer rule can use this signer.
    pub os_ci_compatible: bool,
}

impl SignerTrust {
    /// Whether every key in the full chain meets the given minimum bit lengths.
    #[must_use]
    pub fn meets_min_key_bits(&self, min_rsa_bits: u32, min_ec_bits: u32) -> bool {
        self.chain
            .as_ref()
            .is_some_and(|c| c.meets_min_key_bits(min_rsa_bits, min_ec_bits))
    }
}

/// How [`PublisherName`] was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NameSource {
    /// Leaf subject `CN`.
    CommonName,
    /// Leaf subject `O` (no `CN` present).
    Organization,
}

/// Publisher name rules match on.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct PublisherName {
    /// Name text.
    pub value: String,
    /// Attribute it came from.
    pub source: NameSource,
}

/// Root part of an OS-native Publisher rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OsRuleRoot {
    /// OS-vendor well-known root ID.
    WellKnown(u8),
    /// Lowercase hex TBS hash of the PCA certificate.
    PcaTbsHash(String),
}

/// OS "Publisher" rule level: root and leaf `CN`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct PublisherOsRule {
    /// Root identifier.
    pub root: OsRuleRoot,
    /// Leaf subject `CN`.
    pub leaf_cn: String,
}

/// OS "FilePublisher" rule level: publisher, file name, and minimum version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct FilePublisherOsRule {
    /// Publisher level.
    pub publisher: PublisherOsRule,
    /// File name from [`VersionInfo::effective_file_name`].
    pub file_name: String,
    /// Version field the file name came from.
    #[serde(serialize_with = "serialize_field")]
    pub file_name_field: VersionField,
    /// Minimum allowed file version.
    #[serde(serialize_with = "serialize_version")]
    pub min_version: FileVersionQuad,
}

fn serialize_field<S: serde::Serializer>(field: &VersionField, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(field.event_name())
}

fn serialize_version<S: serde::Serializer>(v: &FileVersionQuad, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(v)
}

/// Something limiting which publisher rules can be built for a signer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum IdentityIssue {
    /// Leaf `CN` (or fallback `O`) is lossy, blank, or contains control characters.
    UnusableName,
    /// Leaf subject has a lossy or control-character attribute.
    UnusableDn,
    /// Leaf subject has multiple `CN` attributes; the first is used.
    MultipleCommonNames,
    /// Leaf subject has neither `CN` nor `O`.
    NoName,
    /// Leaf subject has no usable `CN`, blocking OS Publisher/FilePublisher rules.
    NoCommonName,
    /// No intermediate PCA and root is not well-known.
    NoPca,
    /// PCA signature digest has no TBS hash form.
    NoPcaTbsHash,
    /// Version resource has no `ProductName`.
    NoProductName,
    /// Version resource has no usable file name or version.
    NoFileNameOrVersion,
    /// Signer is not OS code integrity compatible.
    NotOsCiCompatible,
}

/// Identity of a trusted signer for publisher rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignerIdentity {
    /// Signature index.
    pub signature: usize,
    /// Leaf `CN`, or `O` when absent.
    pub publisher_name: Option<PublisherName>,
    /// Canonical leaf subject DN, if exact and control-free.
    pub publisher_dn: Option<String>,
    /// `ProductName` from version resource.
    pub product_name: Option<String>,
    /// `(publisher_name, product_name)` when both are present.
    pub publisher_product: Option<(String, String)>,
    /// OS "Publisher" rule level, if OS CI compatible.
    pub publisher_os_rule: Option<PublisherOsRule>,
    /// OS "FilePublisher" rule level, if available.
    pub file_publisher_os_rule: Option<FilePublisherOsRule>,
    /// Issues limiting rule construction.
    pub issues: Vec<IdentityIssue>,
    /// Verified packaged-app `PublisherDisplayName` for display/grouping only.
    pub package_display_name: Option<String>,
}

/// Why [`SignerIdentity::attach_package_publisher`] refused a package publisher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PackagePublisherError {
    /// Signer has no usable DN to compare.
    NoSignerDn,
    /// Manifest `Identity@Publisher` does not match the signer DN.
    PublisherMismatch,
    /// Display name is empty, blank, or contains control characters.
    UnusableDisplayName,
}

crate::impl_display_error!(PackagePublisherError => {
    Self::NoSignerDn => "the signer has no usable DN to compare";
    Self::PublisherMismatch => "the manifest's publisher is not the signer";
    Self::UnusableDisplayName => "the display name is empty or holds control characters";
});

impl SignerIdentity {
    /// Attaches a packaged app's `display_name` when `manifest_publisher` matches [`Self::publisher_dn`].
    pub fn attach_package_publisher(
        &mut self,
        manifest_publisher: &str,
        display_name: &str,
    ) -> Result<(), PackagePublisherError> {
        let Some(dn) = self.publisher_dn.as_deref() else {
            return Err(PackagePublisherError::NoSignerDn);
        };
        if manifest_publisher.trim() != dn {
            return Err(PackagePublisherError::PublisherMismatch);
        }
        let name = display_name.trim();
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err(PackagePublisherError::UnusableDisplayName);
        }
        self.package_display_name = Some(name.to_owned());
        Ok(())
    }
}

/// Unverified vendor `CompanyName` from the version resource (never satisfies publisher rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VendorHint {
    /// Claimed company name as stored.
    pub company_name: String,
    /// Always `true`.
    pub unverified: bool,
}

/// Trust verdict on a file's signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustReport {
    /// One entry per signature in [`SignatureReport::signatures`] order.
    pub signers: Vec<SignerTrust>,
    /// First trusted signature with strongest digest, or `None`.
    pub primary: Option<usize>,
    /// Identity of the primary trusted signer.
    pub identity: Option<SignerIdentity>,
    /// Unverified `CompanyName` hint when no signature is trusted.
    pub vendor_hint: Option<VendorHint>,
}

impl TrustReport {
    /// Primary signer's trust entry.
    #[must_use]
    pub fn primary_signer(&self) -> Option<&SignerTrust> {
        self.primary.and_then(|i| self.signers.get(i))
    }
}

/// Builds chains for every valid signature in `report`, evaluates trust under `config`, and selects the primary signer.
#[must_use]
pub fn evaluate_trust(
    report: &SignatureReport,
    config: &TrustConfig,
    version: Option<&VersionInfo>,
) -> TrustReport {
    let mut budget = Budget::new(MAX_FILE_SIGNATURE_CHECKS);
    let signers: Vec<SignerTrust> = report
        .signatures
        .iter()
        .map(|s| signer_trust(s, config, &mut budget))
        .collect();
    let primary = select_primary(&signers);
    let identity = primary.and_then(|p| {
        let s = signers.get(p)?;
        Some(identity(
            s.signature,
            s.chain.as_ref()?,
            s.os_ci_compatible,
            version,
        ))
    });
    let vendor_hint = version
        .filter(|_| primary.is_none())
        .and_then(|v| v.get(VersionField::CompanyName))
        .filter(|name| !name.trim().is_empty())
        .map(|name| VendorHint {
            company_name: name.to_owned(),
            unverified: true,
        });
    TrustReport {
        signers,
        primary,
        identity,
        vendor_hint,
    }
}

fn signer_trust(sig: &SignatureInfo, config: &TrustConfig, budget: &mut Budget) -> SignerTrust {
    let mut untrusted = Vec::new();
    let signer = match (&sig.status, &sig.signer) {
        (SignatureStatus::Valid, Some(attrs)) if !sig.untrusted_signer_attrs => {
            Some(attrs.signer_cert)
        }
        _ => None,
    };
    let chain = match signer {
        Some(index) => match build_chain_within(&sig.certs_in_blob, index, config, budget) {
            Ok(chain) => Some(chain),
            Err(e) => {
                untrusted.push(UntrustedReason::SignerCertificate(e));
                None
            }
        },
        None => {
            untrusted.push(UntrustedReason::NotValid);
            None
        }
    };
    if let Some(chain) = &chain {
        if !chain.full_chain.anchored {
            untrusted.push(UntrustedReason::NoTrustAnchor);
        }
        if !chain.permits_code_signing() {
            untrusted.push(UntrustedReason::CodeSigningNotPermitted);
        }
        if chain
            .leaf_cert()
            .and_then(|c| c.key_usage)
            .is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE))
        {
            untrusted.push(UntrustedReason::SignerKeyUsage);
        }
    }
    let os_ci_compatible = sig.os_ci_compatible()
        && chain.as_ref().is_some_and(|c| {
            c.full_chain_certs().all(|cert| {
                matches!((&cert.public_key_alg, cert.key_bits), (KeyAlgorithm::Rsa, Some(bits)) if bits <= 4096)
            })
        });
    SignerTrust {
        signature: sig.index,
        trusted: untrusted.is_empty(),
        untrusted,
        chain,
        digest_alg: sig.digest_alg,
        signer_digest_alg: sig.signer_digest_alg,
        os_ci_compatible,
    }
}

pub(crate) const fn digest_rank(d: Option<DigestAlgorithm>) -> u8 {
    match d {
        Some(a) if a.is_sha2() => 2,
        Some(DigestAlgorithm::Sha1) => 1,
        _ => 0,
    }
}

pub(crate) fn best_by_digest(
    iter: impl Iterator<Item = (usize, Option<DigestAlgorithm>, Option<DigestAlgorithm>)>,
) -> Option<usize> {
    let mut best: Option<(usize, u8)> = None;
    for (idx, a, b) in iter {
        let rank = digest_rank(a).min(digest_rank(b));
        if best.is_none_or(|(_, r)| rank > r) {
            best = Some((idx, rank));
        }
    }
    best.map(|(i, _)| i)
}

fn select_primary(signers: &[SignerTrust]) -> Option<usize> {
    best_by_digest(
        signers
            .iter()
            .enumerate()
            .filter(|(_, s)| s.trusted)
            .map(|(i, s)| (i, s.digest_alg, s.signer_digest_alg)),
    )
}

pub(crate) fn identity(
    signature: usize,
    chain: &ChainReport,
    os_ci_compatible: bool,
    version: Option<&VersionInfo>,
) -> SignerIdentity {
    let mut issues = Vec::new();
    let leaf = chain.leaf_cert();
    let (publisher_name, leaf_cn) = leaf.map_or((None, None), |c| names(c, &mut issues));
    let publisher_dn = leaf
        .filter(|c| {
            !c.subject.rdns.is_empty()
                && c.subject
                    .attributes()
                    .all(|a| !a.lossy && !a.value.chars().any(char::is_control))
        })
        .map(|c| c.subject.canonical.clone());
    if leaf.is_some() && publisher_dn.is_none() {
        issues.push(IdentityIssue::UnusableDn);
    }

    let product_name = version
        .and_then(|v| v.get(VersionField::ProductName))
        .filter(|p| !p.trim().is_empty())
        .map(str::to_owned);
    if product_name.is_none() {
        issues.push(IdentityIssue::NoProductName);
    }
    let publisher_product = publisher_name
        .as_ref()
        .zip(product_name.as_ref())
        .map(|(n, p)| (n.value.clone(), p.clone()));

    let root = match (chain.well_known_root_id, chain.pca_cert()) {
        (Some(id), _) => Some(OsRuleRoot::WellKnown(id)),
        (None, Some(pca)) => {
            let hash = pca.tbs_hash.clone().map(OsRuleRoot::PcaTbsHash);
            if hash.is_none() {
                issues.push(IdentityIssue::NoPcaTbsHash);
            }
            hash
        }
        (None, None) => {
            issues.push(IdentityIssue::NoPca);
            None
        }
    };
    if !os_ci_compatible {
        issues.push(IdentityIssue::NotOsCiCompatible);
    }
    let publisher_os_rule = root
        .zip(leaf_cn)
        .filter(|_| os_ci_compatible)
        .map(|(root, leaf_cn)| PublisherOsRule { root, leaf_cn });

    let file = version.and_then(|v| {
        let name = v.effective_file_name(VersionField::OriginalFileName)?;
        Some((name.value.to_owned(), name.field, v.file_version()?))
    });
    if file.is_none() {
        issues.push(IdentityIssue::NoFileNameOrVersion);
    }
    let file_publisher_os_rule = publisher_os_rule.clone().zip(file).map(
        |(publisher, (file_name, file_name_field, min_version))| FilePublisherOsRule {
            publisher,
            file_name,
            file_name_field,
            min_version,
        },
    );

    SignerIdentity {
        signature,
        publisher_name,
        publisher_dn,
        product_name,
        publisher_product,
        publisher_os_rule,
        file_publisher_os_rule,
        issues,
        package_display_name: None,
    }
}

fn names(
    cert: &CertSummary,
    issues: &mut Vec<IdentityIssue>,
) -> (Option<PublisherName>, Option<String>) {
    let subject = &cert.subject;
    if subject.values(AttributeKind::CommonName).count() > 1 {
        issues.push(IdentityIssue::MultipleCommonNames);
    }
    let (attr, source) = match (
        subject.first(AttributeKind::CommonName),
        subject.first(AttributeKind::Organization),
    ) {
        (Some(cn), _) => (cn, NameSource::CommonName),
        (None, Some(o)) => (o, NameSource::Organization),
        (None, None) => {
            issues.push(IdentityIssue::NoName);
            return (None, None);
        }
    };
    if !attr.is_clean() {
        issues.push(IdentityIssue::UnusableName);
        return (None, None);
    }
    let leaf_cn = (source == NameSource::CommonName).then(|| attr.value.clone());
    if leaf_cn.is_none() {
        issues.push(IdentityIssue::NoCommonName);
    }
    (
        Some(PublisherName {
            value: attr.value.clone(),
            source,
        }),
        leaf_cn,
    )
}
