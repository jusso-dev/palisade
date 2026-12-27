//! Authenticode publisher SPKI pin verification for release packages (#226).

#![forbid(unsafe_code)]

use palisade_fileid::authenticode::{
    KeyUsage, SignatureReport, SignatureStatus, TrustConfig, VerifyOptions, build_chain, verify_pe,
};
use palisade_fileid::installer::{InstallerError, parse_installer};

use crate::events::Sha256Hex;

/// Which certificate in the verified Authenticode chain matched a pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PinMatchKind {
    /// The leaf code-signing certificate matched a pinned SPKI.
    Leaf,
    /// A verified intermediate certificate in the chain matched a pinned SPKI.
    Intermediate,
}

impl PinMatchKind {
    /// Lowercase text label for JSON and diagnostic output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Leaf => "leaf",
            Self::Intermediate => "intermediate",
        }
    }
}

/// Verified Authenticode publisher details for a release package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPublisher {
    /// The pinned SPKI SHA-256 that matched.
    pub matched_pin: Sha256Hex,
    /// Whether the matched pin was the leaf or an intermediate certificate.
    pub match_kind: PinMatchKind,
    /// The leaf signer certificate's SPKI SHA-256.
    pub leaf_spki_sha256: Sha256Hex,
    /// The verified intermediate certificates' SPKI SHA-256 digests, lowest first.
    pub intermediate_spki_sha256: Vec<Sha256Hex>,
    /// The signer certificate's canonical subject distinguished name.
    pub subject: String,
}

/// Extracted leaf and intermediate SPKI SHA-256 digests from a cryptographically valid Authenticode signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedPublisherSpkis {
    /// The leaf signer certificate's SPKI SHA-256.
    pub leaf_spki_sha256: Sha256Hex,
    /// The verified intermediate certificates' SPKI SHA-256 digests, lowest first.
    pub intermediate_spki_sha256: Vec<Sha256Hex>,
    /// The signer certificate's canonical subject distinguished name.
    pub subject: String,
}

/// Why Authenticode publisher SPKI pin verification failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublisherPinError {
    /// No publisher SPKI pins were configured (fail closed).
    NoPinsConfigured,
    /// The file is neither a valid Windows Installer package nor a PE image.
    UnsupportedPackage,
    /// The installer container could not be parsed cleanly.
    InvalidPackage,
    /// The package carries no Authenticode signature.
    Unsigned,
    /// The package's Authenticode signature did not cryptographically verify.
    InvalidSignature,
    /// The embedded signer certificate chain could not be parsed or built.
    InvalidChain,
    /// The Authenticode signature verified, but neither its leaf nor any verified intermediate certificate matched a pinned publisher SPKI.
    PinMismatch {
        /// The observed leaf certificate SPKI SHA-256.
        leaf_spki_sha256: Sha256Hex,
        /// The observed intermediate certificate SPKI SHA-256 digests.
        intermediate_spki_sha256: Vec<Sha256Hex>,
    },
}

crate::impl_display_error!(PublisherPinError {
    Self::NoPinsConfigured => "no Authenticode publisher SPKI pins are configured",
    Self::UnsupportedPackage => "package is neither a Windows Installer MSI nor a PE executable",
    Self::InvalidPackage => "package container failed integrity parsing",
    Self::Unsigned => "package carries no Authenticode signature",
    Self::InvalidSignature => "package Authenticode signature failed cryptographic verification",
    Self::InvalidChain => "package Authenticode certificate chain could not be verified",
    Self::PinMismatch { leaf_spki_sha256, .. } => "Authenticode publisher SPKI {leaf_spki_sha256} does not match any pinned leaf or intermediate SPKI",
});

fn signature_report(package_bytes: &[u8]) -> Result<SignatureReport, PublisherPinError> {
    match parse_installer(package_bytes) {
        Ok(installer) => installer.signature.ok_or(PublisherPinError::Unsigned),
        Err(InstallerError::NotInstaller) => verify_pe(package_bytes, &VerifyOptions::default())
            .map_err(|_| PublisherPinError::UnsupportedPackage),
        Err(_) => Err(PublisherPinError::InvalidPackage),
    }
}

/// Verifies the cryptographic Authenticode signature on `package_bytes` (MSI or PE) and returns its leaf and verified intermediate certificate SPKI SHA-256 digests.
pub fn extract_authenticode_spkis(
    package_bytes: &[u8],
) -> Result<ExtractedPublisherSpkis, PublisherPinError> {
    let report = signature_report(package_bytes)?;
    let sig = report
        .primary_signature()
        .ok_or(PublisherPinError::InvalidSignature)?;
    if sig.status != SignatureStatus::Valid || sig.untrusted_signer_attrs {
        return Err(PublisherPinError::InvalidSignature);
    }
    let attrs = sig
        .signer
        .as_ref()
        .ok_or(PublisherPinError::InvalidSignature)?;
    let chain = build_chain(&sig.certs_in_blob, attrs.signer_cert, &TrustConfig::new())
        .map_err(|_| PublisherPinError::InvalidChain)?;
    let leaf = chain
        .cert(chain.leaf)
        .ok_or(PublisherPinError::InvalidChain)?;
    if !chain.permits_code_signing()
        || leaf
            .key_usage
            .is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE))
    {
        return Err(PublisherPinError::InvalidChain);
    }
    let leaf_spki_sha256: Sha256Hex = leaf
        .spki_sha256
        .parse()
        .map_err(|_| PublisherPinError::InvalidChain)?;
    let mut intermediate_spki_sha256 = Vec::with_capacity(chain.intermediates.len());
    for &idx in &chain.intermediates {
        let cert = chain.cert(idx).ok_or(PublisherPinError::InvalidChain)?;
        let spki: Sha256Hex = cert
            .spki_sha256
            .parse()
            .map_err(|_| PublisherPinError::InvalidChain)?;
        intermediate_spki_sha256.push(spki);
    }
    Ok(ExtractedPublisherSpkis {
        leaf_spki_sha256,
        intermediate_spki_sha256,
        subject: leaf.subject.canonical.clone(),
    })
}

/// Verifies that `package_bytes` (MSI or PE) carries a cryptographically valid Authenticode signature whose leaf or verified intermediate certificate SPKI SHA-256 is in `pins`.
pub fn verify_authenticode_publisher_pins(
    package_bytes: &[u8],
    pins: &[Sha256Hex],
) -> Result<VerifiedPublisher, PublisherPinError> {
    if pins.is_empty() {
        return Err(PublisherPinError::NoPinsConfigured);
    }
    let extracted = extract_authenticode_spkis(package_bytes)?;
    if pins.contains(&extracted.leaf_spki_sha256) {
        return Ok(VerifiedPublisher {
            matched_pin: extracted.leaf_spki_sha256,
            match_kind: PinMatchKind::Leaf,
            leaf_spki_sha256: extracted.leaf_spki_sha256,
            intermediate_spki_sha256: extracted.intermediate_spki_sha256,
            subject: extracted.subject,
        });
    }
    if let Some(&matched_pin) = extracted
        .intermediate_spki_sha256
        .iter()
        .find(|spki| pins.contains(spki))
    {
        return Ok(VerifiedPublisher {
            matched_pin,
            match_kind: PinMatchKind::Intermediate,
            leaf_spki_sha256: extracted.leaf_spki_sha256,
            intermediate_spki_sha256: extracted.intermediate_spki_sha256,
            subject: extracted.subject,
        });
    }
    Err(PublisherPinError::PinMismatch {
        leaf_spki_sha256: extracted.leaf_spki_sha256,
        intermediate_spki_sha256: extracted.intermediate_spki_sha256,
    })
}
