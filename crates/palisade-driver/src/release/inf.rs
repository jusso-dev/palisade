//! Deterministic minifilter and ELAM INF generation, reproducible build
//! specifications, SBOM/hash manifests, and reproducibility diffing (#112).

#![forbid(unsafe_code)]

use core::fmt;

use crate::registration::OBJECT_CALLBACK_ALTITUDE;
use crate::release::{DriverVersion, write_hex_lower};

/// Default minifilter altitude assigned to Palisade (#110, #111).
pub const DEFAULT_MINIFILTER_ALTITUDE: &str = OBJECT_CALLBACK_ALTITUDE;

/// Minimum valid Windows filesystem minifilter altitude.
pub const MIN_MINIFILTER_ALTITUDE: u32 = 40_000;

/// Maximum valid Windows filesystem minifilter altitude.
pub const MAX_MINIFILTER_ALTITUDE: u32 = 429_999;

/// Required linker flags for reproducible, HVCI- and callback-compatible driver builds.
pub const REQUIRED_LINKER_FLAGS: &[&str] = &[
    "/INTEGRITYCHECK",
    "/guard:cf",
    "/CETCOMPAT",
    "/Brepro",
    "/PDBALTPATH:%_PDB%",
];

/// Supported Windows driver target architectures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64-pc-windows-msvc`, `NTamd64`).
    X64,
    /// 64-bit ARM (`aarch64-pc-windows-msvc`, `NTarm64`).
    Arm64,
}

impl TargetArch {
    /// INF platform decoration suffix (`NTamd64` or `NTarm64`).
    #[must_use]
    pub const fn inf_decoration(self) -> &'static str {
        match self {
            Self::X64 => "NTamd64",
            Self::Arm64 => "NTarm64",
        }
    }

    /// Rust MSVC target triple.
    #[must_use]
    pub const fn rust_target(self) -> &'static str {
        match self {
            Self::X64 => "x86_64-pc-windows-msvc",
            Self::Arm64 => "aarch64-pc-windows-msvc",
        }
    }

    /// Canonical short name used in manifests and directory layouts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }

    /// PE COFF `Machine` header constant.
    #[must_use]
    pub const fn pe_machine(self) -> u16 {
        match self {
            Self::X64 => 0x8664,
            Self::Arm64 => 0xAA64,
        }
    }
}

/// Minifilter setup class and load-order group (#110, #112).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MinifilterClass {
    /// `ActivityMonitor` (`FSFilter Activity Monitor`), recommended default.
    #[default]
    ActivityMonitor,
    /// `AntiVirus` (`FSFilter Anti-Virus`), alternate group.
    AntiVirus,
}

impl MinifilterClass {
    /// INF `Class` value.
    #[must_use]
    pub const fn class_name(self) -> &'static str {
        match self {
            Self::ActivityMonitor => "ActivityMonitor",
            Self::AntiVirus => "AntiVirus",
        }
    }

    /// INF `ClassGuid` value.
    #[must_use]
    pub const fn class_guid(self) -> &'static str {
        match self {
            Self::ActivityMonitor => "{b86dff51-a31e-4bac-b3cf-e8cfe75c9fc2}",
            Self::AntiVirus => "{b1d1a169-c54f-4379-81db-bee7d88d7454}",
        }
    }

    /// INF `LoadOrderGroup` value.
    #[must_use]
    pub const fn load_order_group(self) -> &'static str {
        match self {
            Self::ActivityMonitor => "FSFilter Activity Monitor",
            Self::AntiVirus => "FSFilter Anti-Virus",
        }
    }
}

/// Windows service `StartType` value for the driver service.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ServiceStartType {
    /// `SERVICE_BOOT_START` (`Start=0`): loads at boot, including Safe Mode.
    Boot = 0,
    /// `SERVICE_SYSTEM_START` (`Start=1`): system-start default.
    #[default]
    System = 1,
    /// `SERVICE_DEMAND_START` (`Start=3`): manual/lab start only.
    Demand = 3,
}

impl ServiceStartType {
    /// Numeric value written into the INF `StartType` directive.
    #[must_use]
    pub const fn inf_value(self) -> u8 {
        self as u8
    }

    /// Whether the driver is configured to load in Windows Safe Mode.
    #[must_use]
    pub const fn loads_in_safe_mode(self) -> bool {
        matches!(self, Self::Boot)
    }
}

/// Errors produced while validating INF or build inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfError {
    /// A required identifier or string is empty or contains invalid characters.
    InvalidIdentifier,
    /// The configured minifilter altitude is malformed or outside the valid range.
    InvalidAltitude,
    /// At least one target architecture must be enabled.
    NoTargetArchitectures,
    /// Duplicate architecture entry in the configuration slice.
    DuplicateArchitecture,
    /// Underlying text writer ran out of space or returned an error.
    FormatFailed,
}

impl fmt::Display for InfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier => {
                f.write_str("INF identifier is empty or contains invalid characters")
            }
            Self::InvalidAltitude => {
                f.write_str("minifilter altitude is malformed or out of range")
            }
            Self::NoTargetArchitectures => {
                f.write_str("at least one target architecture is required")
            }
            Self::DuplicateArchitecture => {
                f.write_str("duplicate target architecture in INF configuration")
            }
            Self::FormatFailed => {
                f.write_str("failed to format INF output into destination buffer")
            }
        }
    }
}

impl From<fmt::Error> for InfError {
    fn from(_: fmt::Error) -> Self {
        Self::FormatFailed
    }
}

/// Configuration for generating the deterministic Palisade minifilter INF.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinifilterInfConfig<'a> {
    /// Service name registered in the Service Control Manager.
    pub service_name: &'a str,
    /// Driver image file name (e.g. `palisade.sys`).
    pub binary_name: &'a str,
    /// Signed catalog file name (e.g. `palisade.cat`).
    pub catalog_file: &'a str,
    /// Provider string written to `[Strings]`.
    pub provider: &'a str,
    /// Minifilter setup class and load-order group.
    pub class: MinifilterClass,
    /// Default minifilter instance name.
    pub default_instance: &'a str,
    /// Minifilter altitude string (numeric, optional `.fraction`).
    pub altitude: &'a str,
    /// Service start type (`System` by default, `Boot` for Safe Mode).
    pub start_type: ServiceStartType,
    /// Driver version embedded in `DriverVer`.
    pub version: DriverVersion,
    /// Deterministic `SOURCE_DATE_EPOCH` Unix timestamp (seconds) used for `DriverVer`.
    pub source_date_epoch: u64,
    /// Target architectures to emit (canonical x64 + ARM64 by default).
    pub architectures: &'a [TargetArch],
}

impl Default for MinifilterInfConfig<'static> {
    fn default() -> Self {
        Self {
            service_name: "PalisadeDriver",
            binary_name: "palisade.sys",
            catalog_file: "palisade.cat",
            provider: "Palisade Project",
            class: MinifilterClass::ActivityMonitor,
            default_instance: "Palisade Instance",
            altitude: DEFAULT_MINIFILTER_ALTITUDE,
            start_type: ServiceStartType::System,
            version: DriverVersion::new(0, 1, 0, 0),
            source_date_epoch: 1_735_689_600, // 2025-01-01T00:00:00Z
            architectures: &[TargetArch::X64, TargetArch::Arm64],
        }
    }
}

impl MinifilterInfConfig<'_> {
    /// Validates every field before rendering.
    ///
    /// # Errors
    ///
    /// Returns [`InfError`] if an identifier, altitude, or architecture list is invalid.
    pub fn validate(&self) -> Result<(), InfError> {
        validate_filename_or_service_name(self.service_name)?;
        validate_filename_or_service_name(self.binary_name)?;
        validate_filename_or_service_name(self.catalog_file)?;
        validate_display_string(self.provider)?;
        validate_display_string(self.default_instance)?;
        validate_altitude(self.altitude)?;
        validate_arches(self.architectures)?;
        Ok(())
    }

    /// Renders a deterministic Windows minifilter INF into `out`.
    ///
    /// Output uses LF line endings and deterministic section ordering so two
    /// builds with the same `source_date_epoch` and config emit identical bytes.
    ///
    /// # Errors
    ///
    /// Returns [`InfError`] on invalid configuration or write failure.
    pub fn render(&self, out: &mut impl fmt::Write) -> Result<(), InfError> {
        self.validate()?;
        let (year, month, day) = unix_secs_to_ymd(self.source_date_epoch);

        writeln!(
            out,
            "; Deterministic minifilter INF generated by palisade-driver (#112)"
        )?;
        writeln!(out, "[Version]")?;
        writeln!(out, "Signature   = \"$Windows NT$\"")?;
        writeln!(out, "Class       = {}", self.class.class_name())?;
        writeln!(out, "ClassGuid   = {}", self.class.class_guid())?;
        writeln!(out, "Provider    = %ProviderName%")?;
        writeln!(out, "CatalogFile = {}", self.catalog_file)?;
        writeln!(
            out,
            "DriverVer   = {month:02}/{day:02}/{year:04},{}",
            self.version
        )?;
        writeln!(out, "PnpLockdown = 1")?;
        writeln!(out)?;

        writeln!(out, "[SourceDisksNames]")?;
        writeln!(out, "1 = %DiskName%,,,")?;
        writeln!(out)?;

        writeln!(out, "[SourceDisksFiles]")?;
        writeln!(out, "{} = 1,,", self.binary_name)?;
        writeln!(out)?;

        writeln!(out, "[DestinationDirs]")?;
        writeln!(out, "DefaultDestDir     = 13")?;
        writeln!(out, "Palisade.CopyFiles = 13")?;
        writeln!(out)?;

        for &arch in self.architectures {
            let dec = arch.inf_decoration();
            writeln!(out, "[DefaultInstall.{dec}]")?;
            writeln!(out, "OptionDesc = %ServiceDesc%")?;
            writeln!(out, "CopyFiles  = Palisade.CopyFiles")?;
            writeln!(out)?;

            writeln!(out, "[DefaultInstall.{dec}.Services]")?;
            writeln!(out, "AddService = %ServiceName%,,Palisade.Service")?;
            writeln!(out)?;

            writeln!(out, "[DefaultUninstall.{dec}]")?;
            writeln!(out, "LegacyUninstall = 1")?;
            writeln!(out, "DelFiles        = Palisade.CopyFiles")?;
            writeln!(out)?;

            writeln!(out, "[DefaultUninstall.{dec}.Services]")?;
            writeln!(out, "DelService = %ServiceName%,0x200")?;
            writeln!(out)?;
        }

        writeln!(out, "[Palisade.CopyFiles]")?;
        writeln!(out, "{}", self.binary_name)?;
        writeln!(out)?;

        writeln!(out, "[Palisade.Service]")?;
        writeln!(out, "DisplayName      = %ServiceName%")?;
        writeln!(out, "Description      = %ServiceDesc%")?;
        writeln!(out, "ServiceBinary    = %13%\\{}", self.binary_name)?;
        writeln!(out, "Dependencies     = FltMgr")?;
        writeln!(out, "ServiceType      = 2")?;
        writeln!(out, "StartType        = {}", self.start_type.inf_value())?;
        writeln!(out, "ErrorControl     = 1")?;
        writeln!(
            out,
            "LoadOrderGroup   = \"{}\"",
            self.class.load_order_group()
        )?;
        writeln!(out, "AddReg           = Palisade.AddRegistry")?;
        writeln!(out)?;

        writeln!(out, "[Palisade.AddRegistry]")?;
        writeln!(
            out,
            "HKR,\"Parameters\",\"SupportedFeatures\",0x00010001,0x3"
        )?;
        writeln!(out, "HKR,\"Parameters\",\"Disabled\",0x00010001,0x0")?;
        writeln!(
            out,
            "HKR,\"Instances\",\"DefaultInstance\",0x00000000,%DefaultInstance%"
        )?;
        writeln!(
            out,
            "HKR,\"Instances\\\"%DefaultInstance%,\"Altitude\",0x00000000,%InstanceAltitude%"
        )?;
        writeln!(
            out,
            "HKR,\"Instances\\\"%DefaultInstance%,\"Flags\",0x00010001,0x0"
        )?;
        if self.start_type.loads_in_safe_mode() {
            writeln!(
                out,
                "HKLM,\"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Minimal\\%ServiceName%\",,0x00000000,\"Driver\""
            )?;
            writeln!(
                out,
                "HKLM,\"SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\%ServiceName%\",,0x00000000,\"Driver\""
            )?;
        }
        writeln!(out)?;

        writeln!(out, "[Strings]")?;
        writeln!(out, "ProviderName     = \"{}\"", self.provider)?;
        writeln!(out, "ServiceName      = \"{}\"", self.service_name)?;
        writeln!(
            out,
            "ServiceDesc      = \"Palisade Enforcement Minifilter\""
        )?;
        writeln!(
            out,
            "DiskName         = \"Palisade Driver Installation Disk\""
        )?;
        writeln!(out, "DefaultInstance  = \"{}\"", self.default_instance)?;
        writeln!(out, "InstanceAltitude = \"{}\"", self.altitude)?;
        Ok(())
    }
}

/// Configuration for the optional ELAM boot-start driver INF (#112, ADR 0021).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElamInfConfig<'a> {
    /// Service name of the ELAM driver (e.g. `PalisadeElam`).
    pub service_name: &'a str,
    /// ELAM driver binary name (e.g. `palisade_elam.sys`).
    pub binary_name: &'a str,
    /// ELAM catalog file name (e.g. `palisade_elam.cat`).
    pub catalog_file: &'a str,
    /// Provider string written to `[Strings]`.
    pub provider: &'a str,
    /// Driver version.
    pub version: DriverVersion,
    /// Deterministic `SOURCE_DATE_EPOCH` Unix timestamp.
    pub source_date_epoch: u64,
    /// Target architectures (x64, ARM64).
    pub architectures: &'a [TargetArch],
}

impl Default for ElamInfConfig<'static> {
    fn default() -> Self {
        Self {
            service_name: "PalisadeElam",
            binary_name: "palisade_elam.sys",
            catalog_file: "palisade_elam.cat",
            provider: "Palisade Project",
            version: DriverVersion::new(0, 1, 0, 0),
            source_date_epoch: 1_735_689_600,
            architectures: &[TargetArch::X64, TargetArch::Arm64],
        }
    }
}

impl ElamInfConfig<'_> {
    /// Validates every field before rendering.
    ///
    /// # Errors
    ///
    /// Returns [`InfError`] if an identifier or architecture list is invalid.
    pub fn validate(&self) -> Result<(), InfError> {
        validate_filename_or_service_name(self.service_name)?;
        validate_filename_or_service_name(self.binary_name)?;
        validate_filename_or_service_name(self.catalog_file)?;
        validate_display_string(self.provider)?;
        validate_arches(self.architectures)?;
        Ok(())
    }

    /// Renders a deterministic INF for the optional ELAM component.
    ///
    /// ELAM drivers always use `StartType = 0` (`SERVICE_BOOT_START`) and
    /// `LoadOrderGroup = "Early-Launch"`.
    ///
    /// # Errors
    ///
    /// Returns [`InfError`] on invalid configuration or write failure.
    pub fn render(&self, out: &mut impl fmt::Write) -> Result<(), InfError> {
        self.validate()?;

        let (year, month, day) = unix_secs_to_ymd(self.source_date_epoch);
        writeln!(
            out,
            "; Deterministic ELAM driver INF generated by palisade-driver (#112)"
        )?;
        writeln!(out, "[Version]")?;
        writeln!(out, "Signature   = \"$Windows NT$\"")?;
        writeln!(out, "Class       = EarlyLaunchAntimalware")?;
        writeln!(
            out,
            "ClassGuid   = {{a93a67c5-670e-4f16-a0e5-04f3d673b0bd}}"
        )?;
        writeln!(out, "Provider    = %ProviderName%")?;
        writeln!(out, "CatalogFile = {}", self.catalog_file)?;
        writeln!(
            out,
            "DriverVer   = {month:02}/{day:02}/{year:04},{}",
            self.version
        )?;
        writeln!(out, "PnpLockdown = 1")?;
        writeln!(out)?;

        writeln!(out, "[DestinationDirs]")?;
        writeln!(out, "DefaultDestDir       = 12")?;
        writeln!(out, "PalisadeElam.Files   = 12")?;
        writeln!(out)?;

        for &arch in self.architectures {
            let dec = arch.inf_decoration();
            writeln!(out, "[DefaultInstall.{dec}]")?;
            writeln!(out, "CopyFiles = PalisadeElam.Files")?;
            writeln!(out)?;
            writeln!(out, "[DefaultInstall.{dec}.Services]")?;
            writeln!(
                out,
                "AddService = %ServiceName%,0x00000800,PalisadeElam.Service"
            )?;
            writeln!(out)?;
        }

        writeln!(out, "[PalisadeElam.Files]")?;
        writeln!(out, "{}", self.binary_name)?;
        writeln!(out)?;

        writeln!(out, "[PalisadeElam.Service]")?;
        writeln!(out, "DisplayName    = %ServiceName%")?;
        writeln!(out, "ServiceBinary  = %12%\\{}", self.binary_name)?;
        writeln!(out, "ServiceType    = 1")?;
        writeln!(out, "StartType      = 0")?;
        writeln!(out, "ErrorControl   = 1")?;
        writeln!(out, "LoadOrderGroup = \"Early-Launch\"")?;
        writeln!(out)?;

        writeln!(out, "[Strings]")?;
        writeln!(out, "ProviderName = \"{}\"", self.provider)?;
        writeln!(out, "ServiceName  = \"{}\"", self.service_name)?;
        Ok(())
    }
}

/// Symbol publishing configuration (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolDistribution<'a> {
    /// Private symbol store URI receiving full private PDBs.
    pub private_symbol_store: &'a str,
    /// Public symbol store URI receiving stripped public PDBs for crash triage.
    pub public_stripped_store: &'a str,
    /// Whether PDBs are stripped before public publication.
    pub strip_public_pdbs: bool,
}

/// Pinned, reproducible driver build specification (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReproducibleBuildSpec<'a> {
    /// `SOURCE_DATE_EPOCH` timestamp in Unix seconds.
    pub source_date_epoch: u64,
    /// Pinned WDK / EWDK version string (e.g. `10.0.26100.2454`).
    pub wdk_version: &'a str,
    /// Pinned Rust toolchain version (e.g. `1.94.0`).
    pub rust_toolchain: &'a str,
    /// Pinned `wdk` crate version (or `hand-bound` when using zero-dep kernel bindings).
    pub wdk_crates_pin: &'a str,
    /// Target architectures built by the pipeline.
    pub architectures: &'a [TargetArch],
    /// Linker flags passed to `link.exe` / `lld-link`.
    pub linker_flags: &'a [&'a str],
    /// Symbol store routing for private vs stripped public PDBs.
    pub symbols: SymbolDistribution<'a>,
}

/// Validation errors for [`ReproducibleBuildSpec`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildSpecError {
    /// `source_date_epoch` was zero (unset).
    MissingSourceDateEpoch,
    /// A pinned toolchain or WDK version string was empty.
    UnpinnedToolchain,
    /// Required architecture (`X64` or `Arm64`) is missing.
    MissingArchitecture(TargetArch),
    /// A mandatory linker hardening/reproducibility flag is missing.
    MissingLinkerFlag(&'static str),
    /// Public symbol publication was configured without stripping private symbols.
    UnstrippedPublicSymbols,
    /// A symbol store URI was empty.
    MissingSymbolStore,
}

impl ReproducibleBuildSpec<'_> {
    /// Validates that the build spec enforces pinned toolchains, dual-arch builds,
    /// deterministic timestamps, required linker mitigations, and symbol stripping.
    ///
    /// # Errors
    ///
    /// Returns the first [`BuildSpecError`] violation encountered.
    pub fn validate(&self) -> Result<(), BuildSpecError> {
        if self.source_date_epoch == 0 {
            return Err(BuildSpecError::MissingSourceDateEpoch);
        }
        if self.wdk_version.is_empty()
            || self.rust_toolchain.is_empty()
            || self.wdk_crates_pin.is_empty()
        {
            return Err(BuildSpecError::UnpinnedToolchain);
        }
        if !self.architectures.contains(&TargetArch::X64) {
            return Err(BuildSpecError::MissingArchitecture(TargetArch::X64));
        }
        if !self.architectures.contains(&TargetArch::Arm64) {
            return Err(BuildSpecError::MissingArchitecture(TargetArch::Arm64));
        }
        for &required in REQUIRED_LINKER_FLAGS {
            let present = self
                .linker_flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case(required));
            if !present {
                return Err(BuildSpecError::MissingLinkerFlag(required));
            }
        }
        if self.symbols.private_symbol_store.is_empty()
            || self.symbols.public_stripped_store.is_empty()
        {
            return Err(BuildSpecError::MissingSymbolStore);
        }
        if !self.symbols.strip_public_pdbs {
            return Err(BuildSpecError::UnstrippedPublicSymbols);
        }
        Ok(())
    }
}

/// Kind of build output listed in a driver release SBOM / hash manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ArtifactKind {
    /// Main minifilter `.sys` binary.
    DriverSys,
    /// Optional ELAM `.sys` binary.
    ElamSys,
    /// Driver installation `.inf` script.
    Inf,
    /// Authenticode `.cat` catalog.
    Catalog,
    /// Full private `.pdb` symbols (private symbol store only).
    PrivatePdb,
    /// Stripped public `.pdb` symbols (published for community triage).
    PublicStrippedPdb,
    /// Attestation or HLK submission `.cab` archive.
    SubmissionCab,
}

impl ArtifactKind {
    /// Canonical `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DriverSys => "driver_sys",
            Self::ElamSys => "elam_sys",
            Self::Inf => "inf",
            Self::Catalog => "catalog",
            Self::PrivatePdb => "private_pdb",
            Self::PublicStrippedPdb => "public_stripped_pdb",
            Self::SubmissionCab => "submission_cab",
        }
    }
}

/// One artefact recorded in a release SBOM / SHA-256 hash manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildArtifact<'a> {
    /// Relative path inside the release bundle (POSIX `/` separators).
    pub path: &'a str,
    /// Architecture, or `None` for architecture-neutral files (e.g. unified INF).
    pub arch: Option<TargetArch>,
    /// Artefact category.
    pub kind: ArtifactKind,
    /// Exact byte length.
    pub size_bytes: u64,
    /// SHA-256 digest of the file contents.
    pub sha256: [u8; 32],
}

/// SBOM and SHA-256 hash manifest for a reproducible driver build (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbomManifest<'a> {
    /// Product name (`palisade-driver`).
    pub product: &'a str,
    /// Four-part driver version.
    pub version: DriverVersion,
    /// `SOURCE_DATE_EPOCH` timestamp used during the build.
    pub source_date_epoch: u64,
    /// Pinned WDK version.
    pub wdk_version: &'a str,
    /// Pinned Rust toolchain.
    pub rust_toolchain: &'a str,
    /// Artefacts included in the build.
    pub artifacts: &'a [BuildArtifact<'a>],
}

impl SbomManifest<'_> {
    /// Renders a deterministic manifest sorted by artefact path (using index
    /// selection without heap allocation).
    ///
    /// # Errors
    ///
    /// Returns [`fmt::Error`] if writing to `out` fails.
    pub fn render(&self, out: &mut impl fmt::Write) -> fmt::Result {
        if !is_valid_sbom_field(self.product)
            || !is_valid_sbom_field(self.wdk_version)
            || !is_valid_sbom_field(self.rust_toolchain)
            || self
                .artifacts
                .iter()
                .any(|item| !is_valid_sbom_field(item.path))
        {
            return Err(fmt::Error);
        }

        writeln!(out, "format=palisade-driver-sbom-v1")?;
        writeln!(out, "product={}", self.product)?;
        writeln!(out, "version={}", self.version)?;
        writeln!(out, "source_date_epoch={}", self.source_date_epoch)?;
        writeln!(out, "wdk_version={}", self.wdk_version)?;
        writeln!(out, "rust_toolchain={}", self.rust_toolchain)?;
        writeln!(out, "artifact_count={}", self.artifacts.len())?;

        // Emit artefacts in deterministic lexicographic order by `path` without allocating.
        let mut emitted = 0usize;
        let mut prev_path: Option<&str> = None;
        while emitted < self.artifacts.len() {
            let mut next_idx: Option<usize> = None;
            for (i, item) in self.artifacts.iter().enumerate() {
                let after_prev = prev_path.is_none_or(|p| item.path > p);
                if !after_prev {
                    continue;
                }
                if next_idx.is_none_or(|best| item.path < self.artifacts[best].path) {
                    next_idx = Some(i);
                }
            }
            let Some(idx) = next_idx else {
                // Handle duplicate paths deterministically by index order if any exist.
                break;
            };
            let target_path = self.artifacts[idx].path;
            for item in self.artifacts.iter().filter(|a| a.path == target_path) {
                write!(out, "artifact ")?;
                write_hex_lower(&item.sha256, out)?;
                writeln!(
                    out,
                    " {} {} {} {}",
                    item.size_bytes,
                    item.kind.as_str(),
                    item.arch.map_or("any", TargetArch::as_str),
                    item.path
                )?;
                emitted += 1;
            }
            prev_path = Some(target_path);
        }
        Ok(())
    }
}

/// Maximum number of reproducibility discrepancies captured in one [`ReproducibilityDiff`].
pub const MAX_DIFF_FINDINGS: usize = 32;

/// One discrepancy found when comparing two independent driver builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReproducibilityIssue<'a> {
    /// Artefact exists in both builds with the same size, but SHA-256 differs.
    HashMismatch {
        /// Artefact path.
        path: &'a str,
    },
    /// Artefact byte lengths differ between builds.
    SizeMismatch {
        /// Artefact path.
        path: &'a str,
        /// Size in build A.
        first_size: u64,
        /// Size in build B.
        second_size: u64,
    },
    /// Artefact architecture or kind metadata differs between builds.
    MetadataMismatch {
        /// Artefact path.
        path: &'a str,
    },
    /// Artefact was present in build A but missing in build B.
    MissingInSecond {
        /// Artefact path.
        path: &'a str,
    },
    /// Artefact was absent in build A but unexpectedly appeared in build B.
    UnexpectedInSecond {
        /// Artefact path.
        path: &'a str,
    },
    /// Artefact path appeared more than once within the same build artefact list.
    DuplicatePath {
        /// Duplicated artefact path.
        path: &'a str,
    },
}

/// Result of diffing two independent builds for bit-for-bit reproducibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReproducibilityDiff<'a> {
    issues: [Option<ReproducibilityIssue<'a>>; MAX_DIFF_FINDINGS],
    len: usize,
    total_issues: usize,
}

impl<'a> ReproducibilityDiff<'a> {
    /// Returns `true` when both builds produced identical artefacts bit-for-bit.
    #[must_use]
    pub const fn is_reproducible(&self) -> bool {
        self.total_issues == 0
    }

    /// Total number of discrepancies observed (may exceed [`MAX_DIFF_FINDINGS`]).
    #[must_use]
    pub const fn total_issues(&self) -> usize {
        self.total_issues
    }

    /// Iterates over recorded discrepancies.
    pub fn issues(&self) -> impl Iterator<Item = ReproducibilityIssue<'a>> + '_ {
        self.issues.iter().take(self.len).filter_map(|i| *i)
    }

    fn push(&mut self, issue: ReproducibilityIssue<'a>) {
        self.total_issues += 1;
        if let Some(slot) = self.issues.get_mut(self.len) {
            *slot = Some(issue);
            self.len += 1;
        }
    }
}

/// Compares two independent build artefact sets for bit-for-bit reproducibility.
#[must_use]
pub fn diff_builds<'a>(
    first: &'a [BuildArtifact<'a>],
    second: &'a [BuildArtifact<'a>],
) -> ReproducibilityDiff<'a> {
    let mut diff = ReproducibilityDiff {
        issues: [None; MAX_DIFF_FINDINGS],
        len: 0,
        total_issues: 0,
    };

    for (i, a) in first.iter().enumerate() {
        let prior_count = first
            .get(..i)
            .map_or(0, |prev| prev.iter().filter(|p| p.path == a.path).count());
        if prior_count > 0 {
            if prior_count == 1 {
                diff.push(ReproducibilityIssue::DuplicatePath { path: a.path });
            }
            continue;
        }
        let mut matched_any = false;
        for b in second.iter().filter(|b| b.path == a.path) {
            matched_any = true;
            if a.arch != b.arch || a.kind != b.kind {
                diff.push(ReproducibilityIssue::MetadataMismatch { path: a.path });
            } else if a.size_bytes != b.size_bytes {
                diff.push(ReproducibilityIssue::SizeMismatch {
                    path: a.path,
                    first_size: a.size_bytes,
                    second_size: b.size_bytes,
                });
            } else if a.sha256 != b.sha256 {
                diff.push(ReproducibilityIssue::HashMismatch { path: a.path });
            }
        }
        if !matched_any {
            diff.push(ReproducibilityIssue::MissingInSecond { path: a.path });
        }
    }

    for (j, b) in second.iter().enumerate() {
        let prior_count = second
            .get(..j)
            .map_or(0, |prev| prev.iter().filter(|p| p.path == b.path).count());
        if prior_count > 0 {
            if prior_count == 1 {
                diff.push(ReproducibilityIssue::DuplicatePath { path: b.path });
            }
            continue;
        }
        if !first.iter().any(|a| a.path == b.path) {
            diff.push(ReproducibilityIssue::UnexpectedInSecond { path: b.path });
        }
    }

    diff
}

fn validate_filename_or_service_name(s: &str) -> Result<(), InfError> {
    if s.is_empty()
        || s.starts_with('.')
        || s.starts_with('-')
        || s.contains("..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(InfError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_display_string(s: &str) -> Result<(), InfError> {
    if s.is_empty()
        || s.contains("..")
        || s.bytes().any(|b| {
            b < 0x20
                || b == 0x7F
                || matches!(
                    b,
                    b'"' | b';' | b'[' | b']' | b',' | b'=' | b'%' | b'\\' | b'/'
                )
        })
    {
        return Err(InfError::InvalidIdentifier);
    }
    Ok(())
}

fn is_valid_sbom_field(s: &str) -> bool {
    !s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn validate_altitude(altitude: &str) -> Result<(), InfError> {
    if altitude.is_empty() {
        return Err(InfError::InvalidAltitude);
    }
    let mut parts = altitude.split('.');
    let Some(whole_str) = parts.next() else {
        return Err(InfError::InvalidAltitude);
    };
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(InfError::InvalidAltitude);
    }
    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InfError::InvalidAltitude);
    }
    if let Some(frac) = frac_str
        && (frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(InfError::InvalidAltitude);
    }
    let whole: u32 = whole_str.parse().map_err(|_| InfError::InvalidAltitude)?;
    if !(MIN_MINIFILTER_ALTITUDE..=MAX_MINIFILTER_ALTITUDE).contains(&whole) {
        return Err(InfError::InvalidAltitude);
    }
    Ok(())
}

fn validate_arches(arches: &[TargetArch]) -> Result<(), InfError> {
    if arches.is_empty() {
        return Err(InfError::NoTargetArchitectures);
    }
    for (i, &a) in arches.iter().enumerate() {
        if arches[i + 1..].contains(&a) {
            return Err(InfError::DuplicateArchitecture);
        }
    }
    Ok(())
}

/// Converts Unix epoch seconds to proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's civil-from-days algorithm in pure `no_std` unsigned
/// integer arithmetic.
#[must_use]
pub fn unix_secs_to_ymd(secs: u64) -> (u64, u32, u32) {
    let days = secs / 86_400;
    let z = days.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}
