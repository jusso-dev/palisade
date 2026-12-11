//! Optional Early-Launch Antimalware (ELAM) driver metadata, certificate-hash
//! resource encoding, report-only boot-driver classification, and PPL opt-out
//! / handle-callback fallback (#112, ADR 0021).
//!
//! Because production ELAM signing requires membership in the OS vendor's
//! antimalware partner programme, ELAM support is strictly optional and off by
//! default. When disabled, unsigned, or opted out via
//! `PALISADE_ENABLE_SERVICE_PROTECTION=0`, service protection falls back to
//! the E18 handle-callback protection implemented in [`crate::handle`] (#111).

#![forbid(unsafe_code)]

use core::fmt;

use crate::release::hvci::CODE_SIGNING_EKU_OID;

/// MSI / installer opt-out property controlling PPL service protection (#112).
///
/// Setting `PALISADE_ENABLE_SERVICE_PROTECTION=0` disables PPL registration
/// even on builds with the optional ELAM component enabled.
pub const SERVICE_PROTECTION_PROPERTY: &str = "PALISADE_ENABLE_SERVICE_PROTECTION";

/// Fixed OS-lookup resource name for the ELAM certificate-info table.
pub const ELAM_RESOURCE_NAME: &str = "MicrosoftElamCertificateInfo";

/// Fixed OS-lookup resource type identifier for the ELAM certificate-info table.
pub const ELAM_RESOURCE_TYPE: &str = "MSElamCertInfoID";

/// Maximum EKU OIDs permitted per ELAM certificate entry by Windows Code Integrity.
pub const MAX_ELAM_EKUS_PER_ENTRY: usize = 3;

/// Maximum character length of one EKU OID string in the ELAM resource.
pub const MAX_ELAM_EKU_OID_LEN: usize = 63;

/// Maximum boot-driver observations retained in the report-only ELAM ring.
pub const MAX_BOOT_DRIVER_OBSERVATIONS: usize = 64;

/// `wincrypt.h` `CALG_*` hash algorithm identifiers accepted by the OS ELAM
/// certificate-info resource parser.
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ElamHashAlgorithm {
    /// `CALG_SHA1` (`0x8004`, 40 hex chars).
    Sha1 = 0x8004,
    /// `CALG_SHA_256` (`0x800C`, 64 hex chars — recommended).
    Sha256 = 0x800C,
    /// `CALG_SHA_384` (`0x800D`, 96 hex chars).
    Sha384 = 0x800D,
    /// `CALG_SHA_512` (`0x800E`, 128 hex chars).
    Sha512 = 0x800E,
}

impl ElamHashAlgorithm {
    /// Numeric `CALG_*` constant emitted into the `.rc` resource.
    #[must_use]
    pub const fn calg_id(self) -> u16 {
        self as u16
    }

    /// Exact expected hexadecimal length of a TBS certificate hash for this algorithm.
    #[must_use]
    pub const fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
            Self::Sha384 => 96,
            Self::Sha512 => 128,
        }
    }
}

/// One signer certificate entry encoded in the ELAM driver's resource section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElamCertEntry<'a> {
    /// Uppercase or lowercase hexadecimal TBS certificate hash of the Palisade
    /// agent signer certificate.
    pub tbs_hash_hex: &'a str,
    /// Digest algorithm matching the TBS hash.
    pub algorithm: ElamHashAlgorithm,
    /// Up to 3 additional EKU OIDs (AND-ed) that the signer must carry.
    /// Must NOT include the standard code-signing EKU (`1.3.6.1.5.5.7.3.3`).
    pub eku_oids: &'a [&'a str],
}

/// Validation or formatting errors for ELAM certificate-info resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElamResourceError {
    /// At least one certificate entry is required.
    EmptyEntries,
    /// Hex digest length did not match the algorithm or contained non-hex bytes.
    InvalidHashHex,
    /// Entry declared more than [`MAX_ELAM_EKUS_PER_ENTRY`] EKUs.
    TooManyEkus,
    /// An EKU string is not a valid dotted numeric OID or exceeds [`MAX_ELAM_EKU_OID_LEN`].
    InvalidEkuOid,
    /// The standard code-signing EKU (`1.3.6.1.5.5.7.3.3`) must be on the chain,
    /// never listed inside the ELAM resource.
    CodeSigningEkuForbiddenInResource,
    /// Output writer failed.
    FormatFailed,
}

impl From<fmt::Error> for ElamResourceError {
    fn from(_: fmt::Error) -> Self {
        Self::FormatFailed
    }
}

impl ElamCertEntry<'_> {
    /// Validates one ELAM signer certificate entry against OS Code Integrity rules.
    ///
    /// # Errors
    ///
    /// Returns [`ElamResourceError`] if the hash or any EKU OID is invalid.
    pub fn validate(&self) -> Result<(), ElamResourceError> {
        if self.tbs_hash_hex.len() != self.algorithm.hex_len()
            || !self.tbs_hash_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ElamResourceError::InvalidHashHex);
        }
        if self.eku_oids.len() > MAX_ELAM_EKUS_PER_ENTRY {
            return Err(ElamResourceError::TooManyEkus);
        }
        for &oid in self.eku_oids {
            if oid == CODE_SIGNING_EKU_OID {
                return Err(ElamResourceError::CodeSigningEkuForbiddenInResource);
            }
            if !is_valid_dotted_oid(oid) || oid.len() > MAX_ELAM_EKU_OID_LEN {
                return Err(ElamResourceError::InvalidEkuOid);
            }
        }
        Ok(())
    }
}

/// Renders a deterministic Windows `.rc` resource script encoding the Palisade
/// agent signer certificate hashes for PPL antimalware signer level.
///
/// # Errors
///
/// Returns [`ElamResourceError`] if `entries` is empty, any entry fails
/// validation, or `out` cannot accept the formatted script.
pub fn render_elam_resource_rc(
    entries: &[ElamCertEntry<'_>],
    out: &mut impl fmt::Write,
) -> Result<(), ElamResourceError> {
    if entries.is_empty() {
        return Err(ElamResourceError::EmptyEntries);
    }
    for entry in entries {
        entry.validate()?;
    }

    writeln!(
        out,
        "// Deterministic ELAM certificate-info resource generated by palisade-driver (#112)"
    )?;
    writeln!(out, "{ELAM_RESOURCE_NAME} {ELAM_RESOURCE_TYPE}")?;
    writeln!(out, "{{")?;
    writeln!(out, "    {},", entries.len())?;
    for (idx, entry) in entries.iter().enumerate() {
        write!(out, "    L\"")?;
        for b in entry.tbs_hash_hex.bytes() {
            out.write_char(b.to_ascii_uppercase() as char)?;
        }
        writeln!(out, "\\0\",")?;
        writeln!(out, "    0x{:04X},", entry.algorithm.calg_id())?;
        write!(out, "    L\"")?;
        for (eku_idx, oid) in entry.eku_oids.iter().enumerate() {
            if eku_idx > 0 {
                out.write_char(';')?;
            }
            out.write_str(oid)?;
        }
        if idx + 1 < entries.len() {
            writeln!(out, "\\0\",")?;
        } else {
            writeln!(out, "\\0\"")?;
        }
    }
    writeln!(out, "}}")?;
    Ok(())
}

/// Optional ELAM build and install configuration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ElamConfig {
    /// Whether the optional `elam` build feature/component is compiled in.
    pub elam_feature_enabled: bool,
    /// Whether the ELAM driver carries a valid partner-programme ELAM signature
    /// (never true for test-signed lab builds in production).
    pub elam_signature_valid: bool,
    /// Whether at least one valid agent signer certificate hash is embedded.
    pub has_signer_hashes: bool,
}

/// Parsed value of the `PALISADE_ENABLE_SERVICE_PROTECTION` installer property.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceProtectionProperty {
    /// Property omitted or `"1"`: allow ELAM/PPL protection when available.
    #[default]
    Enabled,
    /// `PALISADE_ENABLE_SERVICE_PROTECTION=0`: explicit install-time opt-out.
    OptedOut,
}

/// Error when `PALISADE_ENABLE_SERVICE_PROTECTION` has a value other than `"0"` or `"1"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidServiceProtectionProperty;

impl ServiceProtectionProperty {
    /// Parses the optional property string.
    ///
    /// - `None` or `Some("1")` -> [`Self::Enabled`]
    /// - `Some("0")` -> [`Self::OptedOut`]
    /// - Anything else -> `Err(InvalidServiceProtectionProperty)`
    ///
    /// # Errors
    ///
    /// Returns [`InvalidServiceProtectionProperty`] for unrecognised strings.
    pub fn parse(raw: Option<&str>) -> Result<Self, InvalidServiceProtectionProperty> {
        match raw {
            None | Some("1") => Ok(Self::Enabled),
            Some("0") => Ok(Self::OptedOut),
            Some(_) => Err(InvalidServiceProtectionProperty),
        }
    }
}

/// Why service protection fell back from ELAM/PPL to handle-callback protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElamFallbackReason {
    /// The optional `elam` component is not enabled in this build.
    ElamFeatureDisabled,
    /// The installer passed `PALISADE_ENABLE_SERVICE_PROTECTION=0`.
    InstallOptOut,
    /// The installer passed an invalid value for `PALISADE_ENABLE_SERVICE_PROTECTION`.
    InvalidPropertyValue,
    /// No valid partner-programme ELAM signature is present.
    ElamNotSigned,
    /// No valid agent signer certificate hash entries were configured.
    MissingSignerHashes,
}

/// Resolved service-protection mechanism for `palisade-agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceProtectionResolution {
    /// Agent service runs as a Protected Process Light (`SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`)
    /// backed by the ELAM driver resource, with handle callbacks as defence in depth.
    PplAntimalwareLight,
    /// Falls back to E18 `ObRegisterCallbacks` handle-callback protection (#111).
    HandleCallbackFallback {
        /// Reason ELAM/PPL was not activated.
        reason: ElamFallbackReason,
    },
}

impl ServiceProtectionResolution {
    /// Returns `true` if PPL antimalware light is active.
    #[must_use]
    pub const fn uses_ppl(self) -> bool {
        matches!(self, Self::PplAntimalwareLight)
    }

    /// Returns `true` when E18 handle-callback protection is active (always true
    /// as either the fallback or defence in depth).
    #[must_use]
    pub const fn uses_handle_callbacks(self) -> bool {
        true
    }
}

/// Resolves whether the agent service runs under ELAM-backed PPL or falls back
/// to handle-callback protection (#111, #112, ADR 0021).
#[must_use]
pub fn resolve_service_protection(
    config: &ElamConfig,
    install_property_raw: Option<&str>,
) -> ServiceProtectionResolution {
    let property = match ServiceProtectionProperty::parse(install_property_raw) {
        Ok(prop) => prop,
        Err(InvalidServiceProtectionProperty) => {
            return ServiceProtectionResolution::HandleCallbackFallback {
                reason: ElamFallbackReason::InvalidPropertyValue,
            };
        }
    };

    if property == ServiceProtectionProperty::OptedOut {
        return ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::InstallOptOut,
        };
    }
    if !config.elam_feature_enabled {
        return ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::ElamFeatureDisabled,
        };
    }
    if !config.elam_signature_valid {
        return ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::ElamNotSigned,
        };
    }
    if !config.has_signer_hashes {
        return ServiceProtectionResolution::HandleCallbackFallback {
            reason: ElamFallbackReason::MissingSignerHashes,
        };
    }
    ServiceProtectionResolution::PplAntimalwareLight
}

/// Windows `BDCB_CLASSIFICATION` values returned from a boot-driver callback.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootDriverClassification {
    /// `BdCbClassificationUnknown` — OS proceeds normally without blocking.
    Unknown = 0,
    /// `BdCbClassificationKnownGood` — driver is explicitly known good.
    KnownGood = 1,
    /// `BdCbClassificationKnownBad` — OS blocks non-critical boot driver (NEVER emitted by Palisade).
    KnownBad = 2,
    /// `BdCbClassificationKnownBadImage` — OS blocks even critical boot driver (NEVER emitted by Palisade).
    KnownBadCritical = 3,
}

impl BootDriverClassification {
    /// Returns `true` if this classification would instruct the OS to block a boot driver.
    #[must_use]
    pub const fn blocks_boot_driver(self) -> bool {
        matches!(self, Self::KnownBad | Self::KnownBadCritical)
    }
}

/// Boot-start driver metadata passed to the ELAM boot-driver callback
/// (`BDCB_IMAGE_INFORMATION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootDriverInfo<'a> {
    /// Image file name (e.g. `\SystemRoot\System32\drivers\disk.sys`).
    pub image_name: &'a str,
    /// Service registry path.
    pub registry_path: &'a str,
    /// SHA-256 (or zero-padded) image hash reported by the boot loader.
    pub image_hash: [u8; 32],
    /// Algorithm used for `image_hash`.
    pub hash_algorithm: ElamHashAlgorithm,
    /// Whether the boot loader reported the driver as unsigned or anomalous.
    pub flagged_anomalous: bool,
}

/// Compact fixed-size boot-driver observation recorded during early boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootDriverObservation {
    /// Hash reported by the boot loader.
    pub image_hash: [u8; 32],
    /// Algorithm of `image_hash`.
    pub hash_algorithm: ElamHashAlgorithm,
    /// Whether the image was flagged anomalous for post-boot reporting.
    pub flagged_anomalous: bool,
    /// Classification returned to the OS (always [`BootDriverClassification::Unknown`]).
    pub returned_classification: BootDriverClassification,
}

/// Report-only ELAM boot-driver classification callback (#112).
///
/// Records every boot-start driver for post-boot telemetry and **never blocks**
/// any driver from loading.
#[derive(Clone, Copy, Debug)]
pub struct ReportOnlyBootClassifier {
    observations: [Option<BootDriverObservation>; MAX_BOOT_DRIVER_OBSERVATIONS],
    len: usize,
    total_observed: u64,
    anomalous_observed: u64,
}

impl Default for ReportOnlyBootClassifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ReportOnlyBootClassifier {
    /// Creates an empty boot-driver observation collector.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            observations: [None; MAX_BOOT_DRIVER_OBSERVATIONS],
            len: 0,
            total_observed: 0,
            anomalous_observed: 0,
        }
    }

    /// Processes one boot-driver callback notification.
    ///
    /// Always returns [`BootDriverClassification::Unknown`] so boot is never
    /// blocked, while recording the observation for post-boot agent telemetry.
    pub fn classify(&mut self, info: &BootDriverInfo<'_>) -> BootDriverClassification {
        let classification = BootDriverClassification::Unknown;
        self.total_observed = self.total_observed.saturating_add(1);
        if info.flagged_anomalous {
            self.anomalous_observed = self.anomalous_observed.saturating_add(1);
        }
        if let Some(slot) = self.observations.get_mut(self.len) {
            *slot = Some(BootDriverObservation {
                image_hash: info.image_hash,
                hash_algorithm: info.hash_algorithm,
                flagged_anomalous: info.flagged_anomalous,
                returned_classification: classification,
            });
            self.len += 1;
        }
        classification
    }

    /// Total number of boot-start drivers observed.
    #[must_use]
    pub const fn total_observed(&self) -> u64 {
        self.total_observed
    }

    /// Total number of anomalous boot-start drivers observed (reported, never blocked).
    #[must_use]
    pub const fn anomalous_observed(&self) -> u64 {
        self.anomalous_observed
    }

    /// Iterates over buffered boot-driver observations.
    pub fn observations(&self) -> impl Iterator<Item = BootDriverObservation> + '_ {
        self.observations.iter().take(self.len).filter_map(|o| *o)
    }
}

fn is_valid_dotted_oid(oid: &str) -> bool {
    let mut arcs = oid.split('.');
    let Some(first) = arcs.next() else {
        return false;
    };
    if !matches!(first, "0" | "1" | "2") {
        return false;
    }
    let mut count = 1usize;
    for arc in arcs {
        if arc.is_empty() || !arc.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if arc.len() > 1 && arc.starts_with('0') {
            return false;
        }
        count += 1;
    }
    count >= 2
}
