//! Static Memory Integrity (HVCI) readiness verifier and signing-chain / EKU
//! validator (#112).
//!
//! Checks the invariants Windows Hypervisor-Enforced Code Integrity and
//! kernel callback registration require before a driver image is shipped:
//!
//! - No writable + executable (RWX) PE sections.
//! - Page-aligned section alignment (`>= 0x1000`, power of two) and aligned
//!   section virtual addresses so code and writable data never share a page.
//! - NX-pool-only kernel allocations (rejecting executable `ExAllocatePool`
//!   imports and executable pool types).
//! - Mandatory linker security flags: `/INTEGRITYCHECK` (`FORCE_INTEGRITY`),
//!   `NX_COMPAT`, `/guard:cf` (`GUARD_CF`), and `/CETCOMPAT` (on x64).
//! - Signing chain and EKU verification across all four supported signing
//!   routes (`LabTestSigned`, `ReleaseAttestation`, `HlkCertified`,
//!   `CustomKernelSigner`).

#![forbid(unsafe_code)]

use crate::release::inf::TargetArch;

/// Minimum HVCI section alignment (4 KiB page).
pub const HVCI_MIN_SECTION_ALIGNMENT: u32 = 0x1000;

/// Minimum valid PE file alignment (512 bytes).
pub const PE_MIN_FILE_ALIGNMENT: u32 = 0x0200;

/// PE section characteristic: section contains executable code (`IMAGE_SCN_MEM_EXECUTE`).
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// PE section characteristic: section can be read (`IMAGE_SCN_MEM_READ`).
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
/// PE section characteristic: section can be written (`IMAGE_SCN_MEM_WRITE`).
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
/// PE section characteristic: section is discardable (`IMAGE_SCN_MEM_DISCARDABLE`).
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
/// PE section characteristic: section is non-paged (`IMAGE_SCN_MEM_NOT_PAGED`).
pub const IMAGE_SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;

/// PE DLL characteristic: `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`).
pub const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;
/// PE DLL characteristic: image is NX compatible (`IMAGE_DLLCHARACTERISTICS_NX_COMPAT`).
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
/// PE DLL characteristic: `/guard:cf` (`IMAGE_DLLCHARACTERISTICS_GUARD_CF`).
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

/// Extended DLL characteristics flag: `/CETCOMPAT` (`IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`).
pub const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 0x0001;

/// Standard RFC 5280 code-signing EKU OID.
pub const CODE_SIGNING_EKU_OID: &str = "1.3.6.1.5.5.7.3.3";
/// Hardware-certification driver EKU OID (required for Server SKUs and `RequireCertifiedDrivers`).
pub const CERTIFIED_DRIVER_EKU_OID: &str = "1.3.6.1.4.1.311.10.3.5";
/// Attestation-signed kernel driver EKU OID.
pub const ATTESTATION_SIGNED_EKU_OID: &str = "1.3.6.1.4.1.311.10.3.5.1";
/// Early-launch antimalware signer EKU OID.
pub const ELAM_SIGNER_EKU_OID: &str = "1.3.6.1.4.1.311.61.4.1";
/// Lifetime-signing EKU OID.
pub const LIFETIME_SIGNING_EKU_OID: &str = "1.3.6.1.4.1.311.10.3.13";

/// Maximum number of HVCI findings recorded in one [`HvciReport`].
pub const MAX_HVCI_FINDINGS: usize = 32;

/// Legacy kernel pool allocator imports banned under HVCI because they allocate
/// executable non-paged memory by default.
pub const BANNED_EXECUTABLE_POOL_IMPORTS: &[&str] = &[
    "ExAllocatePool",
    "ExAllocatePoolWithTag",
    "ExAllocatePoolWithQuota",
    "ExAllocatePoolWithQuotaTag",
    "ExAllocatePoolWithTagPriority",
];

/// Summary of one PE section header inspected for HVCI compliance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeSectionInfo<'a> {
    /// Section name (e.g. `.text`, `.rdata`, `.data`, `PAGE`).
    pub name: &'a str,
    /// Relative virtual address (`VirtualAddress`).
    pub virtual_address: u32,
    /// Virtual size in bytes.
    pub virtual_size: u32,
    /// Raw on-disk size in bytes.
    pub raw_size: u32,
    /// PE `Characteristics` bitmask.
    pub characteristics: u32,
}

impl PeSectionInfo<'_> {
    /// Returns `true` if the section is both writable and executable (RWX).
    #[must_use]
    pub const fn is_rwx(&self) -> bool {
        (self.characteristics & IMAGE_SCN_MEM_WRITE != 0)
            && (self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0)
    }

    /// Returns `true` if the section is marked executable.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }
}

/// Pool allocation kind observed by static import / call-site inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolTypeKind {
    /// Executable `NonPagedPool` (`0`) — forbidden under HVCI.
    NonPagedExecutable,
    /// Non-executable `NonPagedPoolNx` (`512`) or `POOL_FLAG_NON_PAGED`.
    NonPagedNx,
    /// Non-executable `PagedPool` or `POOL_FLAG_PAGED`.
    PagedNx,
    /// `NonPagedPoolNxCacheAligned` (`516`).
    NonPagedNxCacheAligned,
}

impl PoolTypeKind {
    /// Returns `true` when the pool type is non-executable (HVCI-safe).
    #[must_use]
    pub const fn is_nx(self) -> bool {
        !matches!(self, Self::NonPagedExecutable)
    }
}

/// Static summary of a driver PE binary inspected for HVCI readiness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeImageSummary<'a> {
    /// Target architecture of the binary.
    pub arch: TargetArch,
    /// PE `SectionAlignment` value.
    pub section_alignment: u32,
    /// PE `FileAlignment` value.
    pub file_alignment: u32,
    /// PE `DllCharacteristics` bitmask.
    pub dll_characteristics: u16,
    /// PE extended DLL characteristics debug directory bitmask (`IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`).
    pub extended_dll_characteristics: u32,
    /// Sections in the PE image.
    pub sections: &'a [PeSectionInfo<'a>],
    /// Kernel import symbols referenced by the image.
    pub imports: &'a [&'a str],
    /// Pool types observed in allocator calls.
    pub pool_types: &'a [PoolTypeKind],
}

/// One HVCI readiness violation found by [`verify_hvci_readiness`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HvciViolation<'a> {
    /// A section has both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE`.
    WritableExecutableSection {
        /// Offending section name.
        section: &'a str,
    },
    /// `SectionAlignment` is below 4 KiB or not a power of two.
    InvalidSectionAlignment {
        /// Observed `SectionAlignment`.
        alignment: u32,
    },
    /// `FileAlignment` is not a valid power of two or exceeds `SectionAlignment`.
    InvalidFileAlignment {
        /// Observed `FileAlignment`.
        alignment: u32,
    },
    /// A section's `VirtualAddress` is not aligned to `SectionAlignment`.
    UnalignedSectionAddress {
        /// Offending section name.
        section: &'a str,
        /// Observed virtual address.
        virtual_address: u32,
    },
    /// A section's `VirtualAddress` is zero (overlaps PE headers).
    ZeroSectionAddress {
        /// Offending section name.
        section: &'a str,
    },
    /// A section's page-rounded virtual range overflows 32-bit RVA space.
    SectionAddressOverflow {
        /// Offending section name.
        section: &'a str,
    },
    /// Two sections overlap on one or more virtual pages (violating HVCI W^X
    /// page separation).
    OverlappingSections {
        /// First overlapping section name.
        first: &'a str,
        /// Second overlapping section name.
        second: &'a str,
    },
    /// Image has no PE sections.
    NoSections,
    /// Missing `/INTEGRITYCHECK` (`IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`).
    MissingIntegrityCheck,
    /// Missing `IMAGE_DLLCHARACTERISTICS_NX_COMPAT`.
    MissingNxCompat,
    /// Missing `/guard:cf` (`IMAGE_DLLCHARACTERISTICS_GUARD_CF`).
    MissingControlFlowGuard,
    /// Missing `/CETCOMPAT` on x64 (`IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT`).
    MissingCetCompat,
    /// Image imports a deprecated executable-pool allocator.
    BannedExecutablePoolImport {
        /// Offending kernel import name.
        symbol: &'a str,
    },
    /// Image passes an executable pool type to an allocator.
    ExecutablePoolTypeUsed,
}

/// Result of running static HVCI readiness checks on a driver binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvciReport<'a> {
    violations: [Option<HvciViolation<'a>>; MAX_HVCI_FINDINGS],
    len: usize,
    total_violations: usize,
}

impl<'a> HvciReport<'a> {
    /// Returns `true` when the driver satisfies every static HVCI check.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.total_violations == 0
    }

    /// Total number of violations detected.
    #[must_use]
    pub const fn violation_count(&self) -> usize {
        self.total_violations
    }

    /// Iterates over recorded violations.
    pub fn violations(&self) -> impl Iterator<Item = HvciViolation<'a>> + '_ {
        self.violations.iter().take(self.len).filter_map(|v| *v)
    }

    fn push(&mut self, violation: HvciViolation<'a>) {
        self.total_violations += 1;
        if let Some(slot) = self.violations.get_mut(self.len) {
            *slot = Some(violation);
            self.len += 1;
        }
    }
}

/// Runs static Memory Integrity (HVCI) readiness checks on a PE image summary.
#[must_use]
pub fn verify_hvci_readiness<'a>(image: &'a PeImageSummary<'a>) -> HvciReport<'a> {
    let mut report = HvciReport {
        violations: [None; MAX_HVCI_FINDINGS],
        len: 0,
        total_violations: 0,
    };

    let section_align_ok = image.section_alignment >= HVCI_MIN_SECTION_ALIGNMENT
        && image.section_alignment.is_power_of_two();
    if !section_align_ok {
        report.push(HvciViolation::InvalidSectionAlignment {
            alignment: image.section_alignment,
        });
    }

    let file_align_ok = image.file_alignment >= PE_MIN_FILE_ALIGNMENT
        && image.file_alignment.is_power_of_two()
        && image.file_alignment <= image.section_alignment;
    if !file_align_ok {
        report.push(HvciViolation::InvalidFileAlignment {
            alignment: image.file_alignment,
        });
    }

    if image.sections.is_empty() {
        report.push(HvciViolation::NoSections);
    }

    let page_align = if section_align_ok {
        u64::from(image.section_alignment)
    } else {
        u64::from(HVCI_MIN_SECTION_ALIGNMENT)
    };

    for section in image.sections {
        if section.is_rwx() {
            report.push(HvciViolation::WritableExecutableSection {
                section: section.name,
            });
        }
        if section.virtual_address == 0 {
            report.push(HvciViolation::ZeroSectionAddress {
                section: section.name,
            });
        } else if section_align_ok && section.virtual_address % image.section_alignment != 0 {
            report.push(HvciViolation::UnalignedSectionAddress {
                section: section.name,
                virtual_address: section.virtual_address,
            });
        }
        if section.virtual_address != 0 && section_page_interval(section, page_align).is_none() {
            report.push(HvciViolation::SectionAddressOverflow {
                section: section.name,
            });
        }
    }

    for (i, first) in image.sections.iter().enumerate() {
        if first.virtual_address == 0 {
            continue;
        }
        let Some((first_start, first_end)) = section_page_interval(first, page_align) else {
            continue;
        };
        for second in &image.sections[i + 1..] {
            if second.virtual_address == 0 {
                continue;
            }
            let Some((second_start, second_end)) = section_page_interval(second, page_align) else {
                continue;
            };
            if first_start < second_end && second_start < first_end {
                report.push(HvciViolation::OverlappingSections {
                    first: first.name,
                    second: second.name,
                });
            }
        }
    }

    if image.dll_characteristics & IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY == 0 {
        report.push(HvciViolation::MissingIntegrityCheck);
    }
    if image.dll_characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT == 0 {
        report.push(HvciViolation::MissingNxCompat);
    }
    if image.dll_characteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF == 0 {
        report.push(HvciViolation::MissingControlFlowGuard);
    }
    if image.arch == TargetArch::X64
        && (image.extended_dll_characteristics & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT == 0)
    {
        report.push(HvciViolation::MissingCetCompat);
    }

    for &symbol in image.imports {
        if BANNED_EXECUTABLE_POOL_IMPORTS
            .iter()
            .any(|banned| banned.eq_ignore_ascii_case(symbol))
        {
            report.push(HvciViolation::BannedExecutablePoolImport { symbol });
        }
    }

    if image.pool_types.iter().any(|kind| !kind.is_nx()) {
        report.push(HvciViolation::ExecutablePoolTypeUsed);
    }

    report
}

/// Computes the page-rounded half-open virtual address interval `[start, end)`
/// for `section` under a power-of-two `page_align >= 0x1000`, returning `None`
/// if the range overflows 32-bit PE RVA space.
fn section_page_interval(section: &PeSectionInfo<'_>, page_align: u64) -> Option<(u64, u64)> {
    let start = u64::from(section.virtual_address);
    let span = u64::from(section.virtual_size.max(section.raw_size));
    let mask = page_align - 1;
    let page_start = start & !mask;
    let raw_end = if span == 0 {
        start.checked_add(page_align)?
    } else {
        start.checked_add(span)?
    };
    let page_end = raw_end.checked_add(mask)? & !mask;
    if page_end > u64::from(u32::MAX) + 1 {
        return None;
    }
    Some((page_start, page_end))
}

/// Signing route used to sign a `palisade-driver` binary (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigningRoute {
    /// Self-signed certificate for throwaway `testsigning on` lab VMs only.
    LabTestSigned,
    /// EV HSM CAB submitted to the OS vendor's hardware developer portal for
    /// attestation signing (client SKUs, Secure Boot + HVCI on).
    ReleaseAttestation,
    /// Hardware Lab Kit (HLK) certified submission carrying the certification
    /// EKU (`1.3.6.1.4.1.311.10.3.5`), required for Server SKUs and strict
    /// certified-driver policies.
    HlkCertified,
    /// Organisation-owned custom kernel signer enrolled via a signed code
    /// integrity policy on supported builds (#85).
    CustomKernelSigner,
}

/// Target deployment SKU / policy environment for signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetSku {
    /// Throwaway lab VM with Secure Boot off and `testsigning on`.
    LabVm,
    /// Production Windows client SKU (e.g. Windows 11 24H2 with Secure Boot + HVCI).
    ProductionClient,
    /// Production Windows Server SKU (requires HLK certification EKU or custom kernel signer).
    ProductionServer,
    /// Endpoint enforcing `RequireCertifiedDrivers` (native policy option 7).
    StrictCertifiedOnly,
}

/// Observed Authenticode signature metadata dumped post-build (e.g. via `palisade-fileid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningChainInfo<'a> {
    /// Intended signing route.
    pub route: SigningRoute,
    /// Target environment where the driver must load.
    pub target_sku: TargetSku,
    /// Whether the certificate chain validated to the expected trust anchor.
    pub chain_valid: bool,
    /// Whether the signature includes a SHA-256 Authenticode file digest.
    pub sha256_file_hash: bool,
    /// Whether the signature includes SHA-256 page hashes (`/ph`, required for HVCI & PPL).
    pub sha256_page_hash: bool,
    /// Whether a valid RFC 3161 timestamp countersignature is present.
    pub rfc3161_timestamped: bool,
    /// Whether the signature relies on a deprecated legacy cross-signed root.
    pub cross_signed: bool,
    /// EKU OIDs present on the leaf/countersigner chain.
    pub ekus: &'a [&'a str],
}

/// One signing-chain or EKU verification failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningViolation {
    /// Certificate chain did not validate to a trusted root.
    UntrustedChain,
    /// Legacy cross-signed certificates are rejected for new drivers (post mid-2021).
    LegacyCrossSignedRejected,
    /// SHA-256 Authenticode file hash is missing.
    MissingSha256FileHash,
    /// SHA-256 page hashes (`/ph`) are missing (required for HVCI / PPL).
    MissingSha256PageHash,
    /// RFC 3161 timestamp is required for release / certified / custom-signer builds.
    MissingTimestamp,
    /// Standard code-signing EKU (`1.3.6.1.5.5.7.3.3`) is missing.
    MissingCodeSigningEku,
    /// Attestation signing EKU (`1.3.6.1.4.1.311.10.3.5.1`) is missing.
    MissingAttestationEku,
    /// Hardware-certification EKU (`1.3.6.1.4.1.311.10.3.5`) is missing.
    MissingCertificationEku,
    /// Test-signed drivers may never be deployed outside throwaway lab VMs.
    LabSignatureNotAllowedInProduction,
    /// Attestation-signed drivers are not certified for Server SKUs or `RequireCertifiedDrivers`.
    AttestationNotSufficientForSku,
    /// Custom kernel signer requires a certified-driver policy exception and cannot
    /// satisfy `StrictCertifiedOnly` without the hardware-certification EKU.
    CustomSignerRequiresPolicyAllowlist,
}

/// Result of validating a driver's signing chain and EKUs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigningReport {
    violations: [Option<SigningViolation>; 16],
    len: usize,
    total_violations: usize,
}

impl SigningReport {
    /// Returns `true` when the signature meets all requirements for its route and SKU.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.total_violations == 0
    }

    /// Total number of violations detected.
    #[must_use]
    pub const fn violation_count(&self) -> usize {
        self.total_violations
    }

    /// Iterates over recorded violations.
    pub fn violations(&self) -> impl Iterator<Item = SigningViolation> + '_ {
        self.violations.iter().take(self.len).filter_map(|v| *v)
    }

    fn push(&mut self, violation: SigningViolation) {
        self.total_violations += 1;
        if let Some(slot) = self.violations.get_mut(self.len) {
            *slot = Some(violation);
            self.len += 1;
        }
    }
}

/// Validates a driver's signing chain, digest algorithms, timestamp, and EKUs
/// against its [`SigningRoute`] and [`TargetSku`].
#[must_use]
pub fn verify_signing_chain(info: &SigningChainInfo<'_>) -> SigningReport {
    let mut report = SigningReport {
        violations: [None; 16],
        len: 0,
        total_violations: 0,
    };

    if !info.chain_valid {
        report.push(SigningViolation::UntrustedChain);
    }
    if info.cross_signed {
        report.push(SigningViolation::LegacyCrossSignedRejected);
    }
    if !info.sha256_file_hash {
        report.push(SigningViolation::MissingSha256FileHash);
    }
    if !info.sha256_page_hash {
        report.push(SigningViolation::MissingSha256PageHash);
    }

    let has_eku = |oid: &str| info.ekus.contains(&oid);

    if !has_eku(CODE_SIGNING_EKU_OID) {
        report.push(SigningViolation::MissingCodeSigningEku);
    }

    match info.route {
        SigningRoute::LabTestSigned => {
            if info.target_sku != TargetSku::LabVm {
                report.push(SigningViolation::LabSignatureNotAllowedInProduction);
            }
        }
        SigningRoute::ReleaseAttestation => {
            if !info.rfc3161_timestamped {
                report.push(SigningViolation::MissingTimestamp);
            }
            if !has_eku(ATTESTATION_SIGNED_EKU_OID) && !has_eku(CERTIFIED_DRIVER_EKU_OID) {
                report.push(SigningViolation::MissingAttestationEku);
            }
            if matches!(
                info.target_sku,
                TargetSku::ProductionServer | TargetSku::StrictCertifiedOnly
            ) && !has_eku(CERTIFIED_DRIVER_EKU_OID)
            {
                report.push(SigningViolation::AttestationNotSufficientForSku);
            }
        }
        SigningRoute::HlkCertified => {
            if !info.rfc3161_timestamped {
                report.push(SigningViolation::MissingTimestamp);
            }
            if !has_eku(CERTIFIED_DRIVER_EKU_OID) {
                report.push(SigningViolation::MissingCertificationEku);
            }
        }
        SigningRoute::CustomKernelSigner => {
            if !info.rfc3161_timestamped {
                report.push(SigningViolation::MissingTimestamp);
            }
            if info.target_sku == TargetSku::StrictCertifiedOnly
                && !has_eku(CERTIFIED_DRIVER_EKU_OID)
            {
                report.push(SigningViolation::CustomSignerRequiresPolicyAllowlist);
            }
        }
    }

    report
}
