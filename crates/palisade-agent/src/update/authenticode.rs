//! MSI Authenticode signature and pinned-publisher verification prior to install (#66).
//!
//! Verification runs through [`palisade_fileid::installer::parse_installer`] on every platform
//! (checking the MSI `\u{5}DigitalSignature` stream, SHA-256+ algorithms per ADR 0008,
//! signer certificate Common Name, and signer SPKI SHA-256) and adds an OS
//! `WinVerifyTrust` cross-check on Windows via `palisade_fileid::win::trust::verify_file`.
//!
//! Fails closed: an unconfigured [`PublisherPin`] (neither CN nor SPKI pin set),
//! an unsigned MSI, a SHA-1 signature, or a mismatched signer is always refused.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::Read as _;
use std::path::Path;

use palisade_fileid::authenticode::{AttributeKind, CertSummary};
use palisade_fileid::installer::{InstallerKind, parse_installer};
use palisade_proto::update::{AgentVersion, Arch, MAX_PACKAGE};

/// Expected Authenticode publisher pin for Palisade update MSI packages.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublisherPin {
    /// Expected signer certificate Common Name (`CN`), if pinned.
    pub publisher_cn: Option<String>,
    /// Expected lowercase hex SHA-256 of the signer certificate's SubjectPublicKeyInfo DER, if pinned.
    pub signer_spki_sha256: Option<String>,
    /// Require SHA-256 or stronger for both content and signer digests (ADR 0008).
    pub require_sha2: bool,
}

impl PublisherPin {
    /// Creates a pin matching the signer certificate's Common Name.
    #[must_use]
    pub fn by_cn(cn: impl Into<String>) -> Self {
        Self {
            publisher_cn: Some(cn.into()),
            signer_spki_sha256: None,
            require_sha2: true,
        }
    }

    /// Creates a pin matching both Common Name and signer SPKI SHA-256.
    #[must_use]
    pub fn by_cn_and_spki(cn: impl Into<String>, spki_sha256: impl Into<String>) -> Self {
        Self {
            publisher_cn: Some(cn.into()),
            signer_spki_sha256: Some(spki_sha256.into()),
            require_sha2: true,
        }
    }

    /// Whether at least one publisher pin attribute is configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.publisher_cn.as_deref().is_some_and(|s| !s.is_empty())
            || self
                .signer_spki_sha256
                .as_deref()
                .is_some_and(|s| !s.is_empty())
    }
}

/// Verified Authenticode identity extracted from an MSI package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPackage {
    /// Trusted package metadata for the installed recovery protocol, when supported.
    pub recovery_msi: Option<RecoveryMsi>,
    /// Common Name of the verified signer certificate.
    pub publisher_cn: String,
    /// Lowercase hex SHA-256 of the signer certificate's SubjectPublicKeyInfo DER.
    pub signer_spki_sha256: String,
    /// Whether the Windows OS trust API also verified the package.
    pub os_verified: bool,
}

/// Identity of an MSI carrying the checked recovery custom action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMsi {
    /// Windows Installer product registration.
    pub product_code: String,
    /// Unique build identity within this product.
    pub package_code: String,
    /// Version in the MSI database.
    pub version: AgentVersion,
    /// Platform from the MSI summary information.
    pub arch: Arch,
}

impl RecoveryMsi {
    fn from_installer(
        msi: &palisade_fileid::installer::InstallerIdentity,
        bytes: &[u8],
    ) -> Option<Self> {
        // The release signature covers both the action and its script. Legacy
        // packages expose only the v1 operator-token action.
        if !msi.embedded.custom_actions.iter().any(|a| {
            a.action == "AuthorizeRecoveryV2"
                && a.raw_type == 0x1005 // synchronous checked 64-bit JScript from Binary
                && a.source.as_deref() == Some("KeepTransport")
                && a.target.as_deref() == Some("authorizeRecoveryV2")
        }) {
            return None;
        }
        if !msi
            .embedded
            .binaries
            .iter()
            .any(|b| b.name == "KeepTransport" && b.size.is_some_and(|s| s > 0))
            || !palisade_fileid::installer::action_scheduled_before(
                bytes,
                "AuthorizeRecoveryV2",
                "PALISADE_RECOVERY",
                "InstallInitialize",
            )
        {
            return None;
        }
        let platform = msi.summary.platform()?;
        let arch = if platform.eq_ignore_ascii_case("x64") {
            Arch::X86_64
        } else if platform.eq_ignore_ascii_case("Arm64") {
            Arch::Aarch64
        } else {
            return None;
        };
        Some(Self {
            arch,
            product_code: msi.properties.product_code.as_ref()?.canonical()?,
            package_code: msi.package_code.as_ref()?.canonical()?,
            version: msi.properties.product_version_text.as_ref()?.parse().ok()?,
        })
    }
}

impl VerifiedPackage {
    pub(super) fn recovery_msi(
        &self,
        version: AgentVersion,
        arch: Arch,
    ) -> Result<&RecoveryMsi, String> {
        self.recovery_msi.as_ref().filter(|msi| msi.version == version && msi.arch == arch)
            .ok_or_else(|| format!("unsupported recovery for MSI {version}: missing trusted verification path or release identity mismatch"))
    }
}

/// Why an MSI package failed Authenticode or publisher-pin verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageSignatureError {
    /// No publisher pin was configured (fail closed).
    PinNotConfigured,
    /// The package file could not be opened or read.
    Io(String),
    /// The file is not a valid Windows Installer (`.msi`) compound file.
    NotMsi(String),
    /// The MSI carries no embedded Authenticode signature.
    Unsigned,
    /// The MSI's Authenticode signature did not verify cryptographically.
    InvalidSignature(String),
    /// The signature relies on a weak hash algorithm (such as SHA-1).
    WeakHashAlgorithm,
    /// The signer's Common Name did not match the pinned publisher.
    PublisherMismatch {
        /// Expected Common Name.
        expected: String,
        /// Actual Common Name on the signer certificate.
        actual: String,
    },
    /// The signer's SPKI SHA-256 did not match the pinned fingerprint.
    SpkiMismatch {
        /// Expected SPKI SHA-256.
        expected: String,
        /// Actual SPKI SHA-256 on the signer certificate.
        actual: String,
    },
    /// Windows OS trust verification rejected the package.
    OsVerificationFailed(String),
}

impl fmt::Display for PackageSignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PinNotConfigured => {
                f.write_str("no Authenticode publisher pin is configured for updates")
            }
            Self::Io(e) => write!(f, "cannot read package for signature verification: {e}"),
            Self::NotMsi(e) => write!(f, "package is not a valid MSI: {e}"),
            Self::Unsigned => f.write_str("update MSI has no Authenticode signature"),
            Self::InvalidSignature(e) => {
                write!(f, "update MSI Authenticode signature invalid: {e}")
            }
            Self::WeakHashAlgorithm => {
                f.write_str("update MSI signature uses a disallowed weak hash algorithm")
            }
            Self::PublisherMismatch { expected, actual } => write!(
                f,
                "update MSI publisher `{actual}` does not match pinned `{expected}`"
            ),
            Self::SpkiMismatch { expected, actual } => write!(
                f,
                "update MSI signer key `{actual}` does not match pinned `{expected}`"
            ),
            Self::OsVerificationFailed(e) => {
                write!(f, "OS Authenticode trust check rejected update MSI: {e}")
            }
        }
    }
}

impl std::error::Error for PackageSignatureError {}

/// Checks an MSI package's Authenticode signature and publisher pin prior to install.
pub trait PackageVerifier: Send + Sync {
    /// Verifies `path` against `pin`.
    ///
    /// # Errors
    ///
    /// Returns [`PackageSignatureError`] if the package is unsigned, corrupt,
    /// signed with a weak hash, or does not match `pin`.
    fn verify_package(
        &self,
        path: &Path,
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError>;
}

/// Verifies MSI Authenticode signatures via `palisade_fileid`, plus `WinVerifyTrust` on Windows.
#[derive(Clone, Copy, Debug, Default)]
pub struct FileidMsiVerifier;

impl FileidMsiVerifier {
    /// Verifies raw MSI bytes against `pin` without OS calls.
    ///
    /// # Errors
    ///
    /// Returns [`PackageSignatureError`] if `bytes` is not a valid signed MSI matching `pin`.
    pub fn verify_bytes(
        bytes: &[u8],
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError> {
        if !pin.is_configured() {
            return Err(PackageSignatureError::PinNotConfigured);
        }
        let identity =
            parse_installer(bytes).map_err(|e| PackageSignatureError::NotMsi(e.to_string()))?;
        if identity.kind != InstallerKind::Msi {
            return Err(PackageSignatureError::NotMsi(format!(
                "expected MSI database, found {:?}",
                identity.kind
            )));
        }
        let report = identity
            .signature
            .as_ref()
            .ok_or(PackageSignatureError::Unsigned)?;
        let sig = report.primary_signature().ok_or_else(|| {
            PackageSignatureError::InvalidSignature("no valid primary signature".into())
        })?;
        if pin.require_sha2 {
            let content_ok = sig.digest_alg.is_some_and(|a| a.is_sha2());
            let signer_ok = sig.signer_digest_alg.is_some_and(|a| a.is_sha2());
            if !content_ok || !signer_ok {
                return Err(PackageSignatureError::WeakHashAlgorithm);
            }
        }
        let signer_idx = sig
            .signer
            .as_ref()
            .ok_or_else(|| PackageSignatureError::InvalidSignature("missing signer info".into()))?
            .signer_cert;
        let cert_der = sig.certs_in_blob.get(signer_idx).ok_or_else(|| {
            PackageSignatureError::InvalidSignature("signer certificate missing from blob".into())
        })?;
        let cert = CertSummary::from_der(cert_der).map_err(|e| {
            PackageSignatureError::InvalidSignature(format!("signer certificate unreadable: {e}"))
        })?;
        let mut cns = cert.subject.values(AttributeKind::CommonName);
        let cn = cns.next().ok_or_else(|| {
            PackageSignatureError::InvalidSignature("signer certificate has no Common Name".into())
        })?;
        if cn.lossy || cns.next().is_some() {
            return Err(PackageSignatureError::InvalidSignature(
                "signer certificate Common Name is ambiguous or lossy".into(),
            ));
        }
        if let Some(expected) = pin.publisher_cn.as_deref()
            && cn.value != expected
        {
            return Err(PackageSignatureError::PublisherMismatch {
                expected: expected.to_owned(),
                actual: cn.value.clone(),
            });
        }
        if let Some(expected) = pin.signer_spki_sha256.as_deref()
            && !cert.spki_sha256.eq_ignore_ascii_case(expected)
        {
            return Err(PackageSignatureError::SpkiMismatch {
                expected: expected.to_owned(),
                actual: cert.spki_sha256.clone(),
            });
        }
        Ok(VerifiedPackage {
            recovery_msi: RecoveryMsi::from_installer(&identity, bytes),
            publisher_cn: cn.value.clone(),
            signer_spki_sha256: cert.spki_sha256,
            os_verified: false,
        })
    }
}

impl PackageVerifier for FileidMsiVerifier {
    fn verify_package(
        &self,
        path: &Path,
        pin: &PublisherPin,
    ) -> Result<VerifiedPackage, PackageSignatureError> {
        if !pin.is_configured() {
            return Err(PackageSignatureError::PinNotConfigured);
        }
        let file =
            std::fs::File::open(path).map_err(|e| PackageSignatureError::Io(e.to_string()))?;
        let meta = file
            .metadata()
            .map_err(|e| PackageSignatureError::Io(e.to_string()))?;
        if meta.len() > MAX_PACKAGE {
            return Err(PackageSignatureError::Io(format!(
                "package exceeds maximum allowed size of {MAX_PACKAGE} bytes"
            )));
        }
        let mut bytes = Vec::new();
        file.try_clone()
            .map_err(|e| PackageSignatureError::Io(e.to_string()))?
            .take(MAX_PACKAGE.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| PackageSignatureError::Io(e.to_string()))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PACKAGE {
            return Err(PackageSignatureError::Io(format!(
                "package exceeds maximum allowed size of {MAX_PACKAGE} bytes"
            )));
        }
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut verified = Self::verify_bytes(&bytes, pin)?;

        #[cfg(windows)]
        {
            use palisade_fileid::authenticode::{OsVerdict, code};
            let os = palisade_fileid::win::trust::verify_file(&file, path)
                .map_err(|e| PackageSignatureError::OsVerificationFailed(e.to_string()))?;
            let primary = os.signatures.first().ok_or_else(|| {
                PackageSignatureError::OsVerificationFailed("no OS signature verdict".into())
            })?;
            if primary.verdict() != OsVerdict::Trusted || primary.code != code::S_OK {
                return Err(PackageSignatureError::OsVerificationFailed(format!(
                    "WinVerifyTrust returned 0x{:08x} ({:?})",
                    primary.code,
                    primary.verdict()
                )));
            }
            verified.os_verified = true;
        }

        Ok(verified)
    }
}
