//! Authenticode publisher SPKI pin verification for release packages (#226).

#![forbid(unsafe_code)]

use palisade_fileid::authenticode::{
    ChainReport, DigestAlgorithm, KeyUsage, SignatureAlgorithm, SignatureInfo, SignatureReport,
    SignatureStatus, TrustConfig, VerifyOptions, build_chain, eku, verify_pe, verify_timestamps,
};
use palisade_fileid::installer::{InstallerError, parse_installer};

use crate::events::Sha256Hex;
use crate::pki::{Clock as _, SystemClock};

const MIN_RSA_KEY_BITS: u32 = 2048;
const MIN_EC_KEY_BITS: u32 = 256;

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

fn now_unix_secs() -> i64 {
    SystemClock.now().unix_micros().div_euclid(1_000_000)
}

fn sig_alg_uses_sha2(alg: &SignatureAlgorithm) -> bool {
    match alg {
        SignatureAlgorithm::RsaPkcs1(d) | SignatureAlgorithm::Ecdsa(d) => d.is_sha2(),
        SignatureAlgorithm::RsaPss {
            digest,
            mgf1_digest,
            ..
        } => digest.is_sha2() && mgf1_digest.is_sha2(),
        _ => false,
    }
}

fn chain_sigs_use_sha2(chain: &ChainReport) -> bool {
    chain
        .full_chain_certs()
        .all(|cert| sig_alg_uses_sha2(&cert.sig_alg))
}

fn verified_timestamp_bounds(sig: &SignatureInfo, tsa_trust: &TrustConfig) -> Option<(i64, i64)> {
    if tsa_trust.anchors().is_empty() || sig.timestamp_tokens.is_empty() {
        return None;
    }
    verify_timestamps(sig, tsa_trust)
        .into_iter()
        .filter(|ts| {
            ts.valid
                && ts.digest_alg.is_some_and(DigestAlgorithm::is_sha2)
                && ts.signer_digest_alg.is_some_and(DigestAlgorithm::is_sha2)
                && ts.tsa_chain.as_ref().is_some_and(|chain| {
                    chain.meets_min_key_bits(MIN_RSA_KEY_BITS, MIN_EC_KEY_BITS)
                        && chain.basic_constraints_ignored.is_empty()
                        && chain
                            .full_chain_certs()
                            .all(|c| c.unhandled_critical_extensions.is_empty())
                        && chain_sigs_use_sha2(chain)
                })
        })
        .filter_map(|ts| ts.earliest().zip(ts.latest()))
        .min_by_key(|&(earliest, _)| earliest)
}

fn validate_chain(
    sig: &SignatureInfo,
    chain: &ChainReport,
    now_unix_secs: i64,
    tsa_trust: &TrustConfig,
) -> Result<ExtractedPublisherSpkis, PublisherPinError> {
    let leaf = chain
        .cert(chain.leaf)
        .ok_or(PublisherPinError::InvalidChain)?;
    if !chain.permits_code_signing()
        || leaf
            .key_usage
            .is_some_and(|ku| !ku.contains(KeyUsage::DIGITAL_SIGNATURE))
        || !chain.meets_min_key_bits(MIN_RSA_KEY_BITS, MIN_EC_KEY_BITS)
        || !chain_sigs_use_sha2(chain)
        || !chain.basic_constraints_ignored.is_empty()
        || chain
            .full_chain_certs()
            .any(|c| !c.unhandled_critical_extensions.is_empty())
    {
        return Err(PublisherPinError::InvalidChain);
    }

    let lifetime_signing = chain.leaf_has_eku(&eku::LIFETIME_SIGNING.id());
    let valid_time = if let Some((earliest, latest)) = verified_timestamp_bounds(sig, tsa_trust) {
        if lifetime_signing && now_unix_secs > leaf.not_after {
            false
        } else {
            chain
                .full_chain_certs()
                .all(|c| earliest >= c.not_before && latest <= c.not_after)
        }
    } else {
        chain
            .full_chain_certs()
            .all(|c| now_unix_secs >= c.not_before && now_unix_secs <= c.not_after)
    };
    if !valid_time {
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

/// Verifies the cryptographic Authenticode signature on `package_bytes` (MSI or PE) against the current system clock and returns its leaf and verified intermediate certificate SPKI SHA-256 digests.
pub fn extract_authenticode_spkis(
    package_bytes: &[u8],
) -> Result<ExtractedPublisherSpkis, PublisherPinError> {
    extract_authenticode_spkis_at(package_bytes, now_unix_secs(), &TrustConfig::new())
}

/// Verifies the cryptographic Authenticode signature on `package_bytes` (MSI or PE) at `now_unix_secs`, optionally trusting countersignature timestamps anchored in `tsa_trust`, and returns its leaf and verified intermediate certificate SPKI SHA-256 digests.
pub fn extract_authenticode_spkis_at(
    package_bytes: &[u8],
    now_unix_secs: i64,
    tsa_trust: &TrustConfig,
) -> Result<ExtractedPublisherSpkis, PublisherPinError> {
    let report = signature_report(package_bytes)?;
    let sig = report
        .primary_signature()
        .ok_or(PublisherPinError::InvalidSignature)?;
    if sig.status != SignatureStatus::Valid
        || sig.untrusted_signer_attrs
        || !sig.digest_alg.is_some_and(DigestAlgorithm::is_sha2)
        || !sig.signer_digest_alg.is_some_and(DigestAlgorithm::is_sha2)
        || !sig.sig_alg.as_ref().is_some_and(sig_alg_uses_sha2)
    {
        return Err(PublisherPinError::InvalidSignature);
    }
    let attrs = sig
        .signer
        .as_ref()
        .ok_or(PublisherPinError::InvalidSignature)?;
    let chain = build_chain(&sig.certs_in_blob, attrs.signer_cert, &TrustConfig::new())
        .map_err(|_| PublisherPinError::InvalidChain)?;
    validate_chain(sig, &chain, now_unix_secs, tsa_trust)
}

/// Verifies that `package_bytes` (MSI or PE) carries a cryptographically valid Authenticode signature whose leaf or verified intermediate certificate SPKI SHA-256 is in `pins`.
pub fn verify_authenticode_publisher_pins(
    package_bytes: &[u8],
    pins: &[Sha256Hex],
) -> Result<VerifiedPublisher, PublisherPinError> {
    verify_authenticode_publisher_pins_at(package_bytes, pins, now_unix_secs(), &TrustConfig::new())
}

/// Verifies that `package_bytes` (MSI or PE) carries a cryptographically valid Authenticode signature at `now_unix_secs` (optionally trusting countersignature timestamps anchored in `tsa_trust`) whose leaf or verified intermediate certificate SPKI SHA-256 is in `pins`.
pub fn verify_authenticode_publisher_pins_at(
    package_bytes: &[u8],
    pins: &[Sha256Hex],
    now_unix_secs: i64,
    tsa_trust: &TrustConfig,
) -> Result<VerifiedPublisher, PublisherPinError> {
    if pins.is_empty() {
        return Err(PublisherPinError::NoPinsConfigured);
    }
    let extracted = extract_authenticode_spkis_at(package_bytes, now_unix_secs, tsa_trust)?;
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use palisade_fileid::authenticode::{Curve, KeyAlgorithm};

    use super::*;

    const SIGNED_SHA256_MSI: &[u8] =
        include_bytes!("../../../palisade-fileid/tests/fixtures/installer/product-sha256.msi");
    const SIGNED_SHA1_MSI: &[u8] =
        include_bytes!("../../../palisade-fileid/tests/fixtures/installer/product-sha1.msi");
    const UNSIGNED_MSI: &[u8] =
        include_bytes!("../../../palisade-fileid/tests/fixtures/installer/product.msi");

    fn parsed_sha256_msi() -> (SignatureInfo, ChainReport) {
        let report = signature_report(SIGNED_SHA256_MSI).unwrap();
        let sig = report.primary_signature().unwrap().clone();
        let attrs = sig.signer.as_ref().unwrap();
        let chain =
            build_chain(&sig.certs_in_blob, attrs.signer_cert, &TrustConfig::new()).unwrap();
        (sig, chain)
    }

    #[test]
    fn sha256_msi_verifies_and_sha1_or_unsigned_are_rejected() {
        let extracted = extract_authenticode_spkis(SIGNED_SHA256_MSI).unwrap();
        assert_eq!(
            verify_authenticode_publisher_pins(SIGNED_SHA256_MSI, &[extracted.leaf_spki_sha256])
                .unwrap()
                .match_kind,
            PinMatchKind::Leaf
        );
        assert_eq!(
            verify_authenticode_publisher_pins(SIGNED_SHA256_MSI, &[]),
            Err(PublisherPinError::NoPinsConfigured)
        );
        assert!(matches!(
            verify_authenticode_publisher_pins(
                SIGNED_SHA256_MSI,
                &[Sha256Hex::from_bytes([0; 32])]
            ),
            Err(PublisherPinError::PinMismatch { .. })
        ));

        // SHA-1 signed installer must be rejected.
        assert_eq!(
            extract_authenticode_spkis(SIGNED_SHA1_MSI),
            Err(PublisherPinError::InvalidSignature)
        );

        // Unsigned installer must be rejected.
        assert_eq!(
            extract_authenticode_spkis(UNSIGNED_MSI),
            Err(PublisherPinError::Unsigned)
        );
    }

    #[test]
    fn validity_windows_enforce_not_before_and_not_after() {
        let (_sig, chain) = parsed_sha256_msi();
        let leaf = chain.leaf_cert().unwrap();
        let empty_tsa = TrustConfig::new();

        // Exact inclusive bounds succeed.
        assert!(
            extract_authenticode_spkis_at(SIGNED_SHA256_MSI, leaf.not_before, &empty_tsa).is_ok()
        );
        assert!(
            extract_authenticode_spkis_at(SIGNED_SHA256_MSI, leaf.not_after, &empty_tsa).is_ok()
        );

        // Before notBefore or after notAfter without a trusted timestamp fails.
        assert_eq!(
            extract_authenticode_spkis_at(SIGNED_SHA256_MSI, leaf.not_before - 1, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );
        assert_eq!(
            extract_authenticode_spkis_at(SIGNED_SHA256_MSI, leaf.not_after + 1, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );
    }

    #[test]
    fn chain_hardening_rejects_weak_keys_weak_sigs_critical_exts_and_relaxed_bc() {
        let (sig, base_chain) = parsed_sha256_msi();
        let mid_time = {
            let leaf = base_chain.leaf_cert().unwrap();
            leaf.not_before + (leaf.not_after - leaf.not_before) / 2
        };
        let empty_tsa = TrustConfig::new();

        assert!(validate_chain(&sig, &base_chain, mid_time, &empty_tsa).is_ok());

        // RSA < 2048 bits rejected.
        let mut weak_rsa = base_chain.clone();
        weak_rsa.certificates[weak_rsa.leaf].cert.key_bits = Some(1024);
        assert_eq!(
            validate_chain(&sig, &weak_rsa, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );

        // EC < 256 bits rejected; EC 256 bits accepted.
        let mut weak_ec = base_chain.clone();
        weak_ec.certificates[weak_ec.leaf].cert.public_key_alg = KeyAlgorithm::Ec(Curve::P256);
        weak_ec.certificates[weak_ec.leaf].cert.key_bits = Some(192);
        assert_eq!(
            validate_chain(&sig, &weak_ec, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );
        weak_ec.certificates[weak_ec.leaf].cert.key_bits = Some(256);
        assert!(validate_chain(&sig, &weak_ec, mid_time, &empty_tsa).is_ok());

        // Weak SHA-1 certificate signature anywhere in chain rejected.
        let mut sha1_leaf_sig = base_chain.clone();
        sha1_leaf_sig.certificates[sha1_leaf_sig.leaf].cert.sig_alg =
            SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1);
        assert_eq!(
            validate_chain(&sig, &sha1_leaf_sig, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );
        let mut sha1_ca_sig = base_chain.clone();
        let last_idx = *sha1_ca_sig.full_chain.certs.last().unwrap();
        sha1_ca_sig.certificates[last_idx].cert.sig_alg =
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha1);
        assert_eq!(
            validate_chain(&sig, &sha1_ca_sig, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );

        // Unhandled critical extensions rejected.
        let mut crit_ext = base_chain.clone();
        crit_ext.certificates[crit_ext.leaf]
            .cert
            .unhandled_critical_extensions
            .push(eku::CODE_SIGNING.id());
        assert_eq!(
            validate_chain(&sig, &crit_ext, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );

        // Relaxed basicConstraints rejected.
        let mut bc_ignored = base_chain.clone();
        bc_ignored.basic_constraints_ignored.push(1);
        assert_eq!(
            validate_chain(&sig, &bc_ignored, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );

        // Missing digitalSignature key usage rejected.
        let mut bad_ku = base_chain.clone();
        bad_ku.certificates[bad_ku.leaf].cert.key_usage = Some(KeyUsage(KeyUsage::KEY_CERT_SIGN));
        assert_eq!(
            validate_chain(&sig, &bad_ku, mid_time, &empty_tsa),
            Err(PublisherPinError::InvalidChain)
        );

        // Direct sig_alg_uses_sha2 coverage.
        assert!(sig_alg_uses_sha2(&SignatureAlgorithm::RsaPkcs1(
            DigestAlgorithm::Sha256
        )));
        assert!(sig_alg_uses_sha2(&SignatureAlgorithm::Ecdsa(
            DigestAlgorithm::Sha384
        )));
        assert!(sig_alg_uses_sha2(&SignatureAlgorithm::RsaPss {
            digest: DigestAlgorithm::Sha512,
            mgf1_digest: DigestAlgorithm::Sha512,
            salt_len: 64,
        }));
        assert!(!sig_alg_uses_sha2(&SignatureAlgorithm::RsaPss {
            digest: DigestAlgorithm::Sha256,
            mgf1_digest: DigestAlgorithm::Sha1,
            salt_len: 32,
        }));
        assert!(!sig_alg_uses_sha2(&SignatureAlgorithm::RsaPkcs1(
            DigestAlgorithm::Sha1
        )));
        assert!(!sig_alg_uses_sha2(&SignatureAlgorithm::Ed25519));
    }
}
