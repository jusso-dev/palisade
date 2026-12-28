//! Decoder tables and authoritative metadata for OS code integrity (#58, #80).
//!
//! This module is the single source of truth for:
//! - signing levels, signature types and NTSTATUS names (#58),
//! - the authoritative code integrity policy rule option table (`RuleOption` /
//!   `OptionSpec`, #80), mapping option numbers, XML literals and binary/event
//!   header bits without drift,
//! - memory integrity (`HvciOptions`) bitflags,
//! - four-part policy version numbers (`VersionEx`), and
//! - reserved inbox, legacy and MDM policy GUIDs.

pub mod os_ids;

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use core::str::FromStr;

use crate::{Guid, ParseError};

pub use os_ids::{POLICY_XML_NS, POLICY_XML_OPTIONS};

/// A signing level, as the OS reports it in `RequestedSigningLevel`,
/// `ValidatedSigningLevel` and the per-signature `SignatureLevel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningLevel {
    /// 0: not checked.
    Unchecked,
    /// 1: unsigned.
    Unsigned,
    /// 2: signed by a policy-trusted signer (an enterprise signer).
    PolicySigned,
    /// 3: a developer or test signature.
    Developer,
    /// 4: an Authenticode signature that chains to a trusted root.
    Authenticode,
    /// 5: a store signature valid for a protected process light.
    StorePpl,
    /// 6: a store signature.
    Store,
    /// 7: an antimalware signature valid for a protected process light.
    AntimalwarePpl,
    /// 8: signed by the OS vendor's code-signing hierarchy.
    OsVendor,
    /// 11: a native image generated on the device.
    Ngen,
    /// 12: an OS component.
    Windows,
    /// 14: an OS component in the trusted computing base.
    WindowsTcb,
}

impl SigningLevel {
    /// Every level, in code order.
    pub const ALL: [Self; 12] = [
        Self::Unchecked,
        Self::Unsigned,
        Self::PolicySigned,
        Self::Developer,
        Self::Authenticode,
        Self::StorePpl,
        Self::Store,
        Self::AntimalwarePpl,
        Self::OsVendor,
        Self::Ngen,
        Self::Windows,
        Self::WindowsTcb,
    ];

    /// The OS code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Unchecked => 0,
            Self::Unsigned => 1,
            Self::PolicySigned => 2,
            Self::Developer => 3,
            Self::Authenticode => 4,
            Self::StorePpl => 5,
            Self::Store => 6,
            Self::AntimalwarePpl => 7,
            Self::OsVendor => 8,
            Self::Ngen => 11,
            Self::Windows => 12,
            Self::WindowsTcb => 14,
        }
    }

    /// The level with code `code`, or `None` for a code this table does
    /// not know (9, 10, 13 and anything above 14).
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.code() == code)
    }

    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchecked => "unchecked",
            Self::Unsigned => "unsigned",
            Self::PolicySigned => "policy_signed",
            Self::Developer => "developer",
            Self::Authenticode => "authenticode",
            Self::StorePpl => "store_ppl",
            Self::Store => "store",
            Self::AntimalwarePpl => "antimalware_ppl",
            Self::OsVendor => "os_vendor",
            Self::Ngen => "ngen",
            Self::Windows => "windows",
            Self::WindowsTcb => "windows_tcb",
        }
    }
}

impl fmt::Display for SigningLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a signature was found, from the per-signature `SignatureType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureType {
    /// 0: no signature.
    Unsigned,
    /// 1: embedded in the file.
    Embedded,
    /// 2: a cached result.
    Cached,
    /// 3: a cached catalog result.
    CachedCatalog,
    /// 4: a catalog, not cached.
    UncachedCatalog,
    /// 5: a catalog found through a hint.
    CatalogHint,
    /// 6: a package catalog.
    PackageCatalog,
    /// 7: the file was verified directly.
    FileVerified,
}

impl SignatureType {
    /// Every type, in code order.
    pub const ALL: [Self; 8] = [
        Self::Unsigned,
        Self::Embedded,
        Self::Cached,
        Self::CachedCatalog,
        Self::UncachedCatalog,
        Self::CatalogHint,
        Self::PackageCatalog,
        Self::FileVerified,
    ];

    /// The OS code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Unsigned => 0,
            Self::Embedded => 1,
            Self::Cached => 2,
            Self::CachedCatalog => 3,
            Self::UncachedCatalog => 4,
            Self::CatalogHint => 5,
            Self::PackageCatalog => 6,
            Self::FileVerified => 7,
        }
    }

    /// The type with code `code`, or `None` for an unknown code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }

    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::Embedded => "embedded",
            Self::Cached => "cached",
            Self::CachedCatalog => "cached_catalog",
            Self::UncachedCatalog => "uncached_catalog",
            Self::CatalogHint => "catalog_hint",
            Self::PackageCatalog => "package_catalog",
            Self::FileVerified => "file_verified",
        }
    }
}

impl fmt::Display for SignatureType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The policy option bits a policy activation event (3099) reports, by bit
/// number, with their names.
pub const POLICY_OPTIONS: &[(u8, &str)] = &[
    (2, "UMCI"),
    (3, "BootMenuProtection"),
    (4, "Reputation"),
    (5, "InvalidateEAs"),
    (7, "RequireCertifiedDrivers"),
    (10, "AllowSupplemental"),
    (11, "DisabledRuntimeFilePath"),
    (13, "RevokedExpiredAsUnsigned"),
    (16, "Audit"),
    (17, "DisabledFlightSigning"),
    (18, "InheritDefault"),
    (19, "UnsignedSIP"),
    (20, "DynamicCodeSecurity"),
    (21, "RequiredEV"),
    (22, "BootAuditOnFailure"),
    (23, "AdvancedBootMenu"),
    (24, "DisabledScriptEnforcement"),
    (25, "EnforceStoreApps"),
    (27, "ManagedInstaller"),
    (28, "UpdatePolicyNoReboot"),
];

/// The policy option bits, split into names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyOptions(pub u32);

impl PolicyOptions {
    /// The bit `bit` of the options.
    #[must_use]
    pub const fn has(self, bit: u8) -> bool {
        bit < 32 && self.0 & (1 << bit) != 0
    }

    /// The names of the set bits that [`POLICY_OPTIONS`] lists, in bit
    /// order.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        POLICY_OPTIONS
            .iter()
            .filter(move |(bit, _)| self.has(*bit))
            .map(|(_, name)| *name)
    }

    /// The set bits that [`POLICY_OPTIONS`] does not list: reported as
    /// unknown, not dropped.
    #[must_use]
    pub fn unknown_bits(self) -> u32 {
        let known = POLICY_OPTIONS
            .iter()
            .fold(0_u32, |acc, (bit, _)| acc | (1 << bit));
        self.0 & !known
    }

    /// Whether the policy is in audit mode (bit 16).
    #[must_use]
    pub const fn is_audit(self) -> bool {
        self.has(16)
    }

    /// Whether the policy covers user-mode code (bit 2).
    #[must_use]
    pub const fn is_user_mode(self) -> bool {
        self.has(2)
    }
}

// ---------------------------------------------------------------------------
// #80: Authoritative RuleOption table, VersionEx, HvciOptions, reserved GUIDs
// ---------------------------------------------------------------------------

/// Header flag bit 31: always set in a valid binary policy header.
pub const HEADER_FLAG_VALID: u32 = 1 << 31;

/// Header flag bit 30: set when the effective policy was built from
/// supplemental policies (`0x40000000`).
pub const HEADER_FLAG_FROM_SUPPLEMENTALS: u32 = 1 << 30;

/// Support status of a code integrity policy rule option (#80).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum OptionStatus {
    /// Supported for normal generation.
    Supported,
    /// Unsupported by Palisade; rejected unless `--allow-unsupported-options`.
    Unsupported,
    /// Reserved by the OS; never emitted unless `--allow-unsupported-options`.
    Reserved,
}

/// A code integrity policy rule option (#80).
///
/// Unknown bits encountered when decoding binary headers or activation events
/// are preserved as [`RuleOption::Unknown`] so nothing is silently dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum RuleOption {
    /// Option 0 (bit 2): enforce user-mode code integrity.
    EnabledUmci,
    /// Option 1 (bit 3): boot menu protection (unsupported).
    EnabledBootMenuProtection,
    /// Option 2 (bit 7): require hardware-certification-program-signed drivers.
    RequiredCertifiedDrivers,
    /// Option 3 (bit 16): audit mode (log, do not block).
    EnabledAuditMode,
    /// Option 4 (bit 17): disable pre-release (flight) signing trust.
    DisabledFlightSigning,
    /// Option 5 (bit 18): inherit default policy (reserved).
    EnabledInheritDefaultPolicy,
    /// Option 6 (bit 19): allow unsigned policy.
    EnabledUnsignedPolicy,
    /// Option 7: debug policy augmented (unsupported).
    EnabledDebugPolicyAugmented,
    /// Option 8 (bit 21): require extended-validation signers (unsupported).
    RequiredEvSigners,
    /// Option 9 (bit 23): advanced boot options menu (F8).
    EnabledAdvancedBootOptionsMenu,
    /// Option 10 (bit 22): boot audit on failure.
    EnabledBootAuditOnFailure,
    /// Option 11 (bit 24): disable script enforcement.
    DisabledScriptEnforcement,
    /// Option 12 (bit 25): enforce store (packaged) applications.
    RequiredEnforceStoreApplications,
    /// Option 13 (bit 27): managed installer trust.
    EnabledManagedInstaller,
    /// Option 14 (bit 4): cloud reputation authorization.
    EnabledReputationAuthorization,
    /// Option 15 (bit 5): invalidate origin/reputation extended attributes on reboot.
    EnabledInvalidateEasOnReboot,
    /// Option 16 (bit 28): update policy without reboot (build 1709+).
    EnabledUpdatePolicyNoReboot,
    /// Option 17 (bit 10): allow supplemental policies (build 1903+).
    EnabledAllowSupplementalPolicies,
    /// Option 18 (bit 11): disable runtime file-path rule user-writeability protection.
    DisabledRuntimeFilePathRuleProtection,
    /// Option 19 (bit 20): dynamic code security (.NET dynamically loaded/emitted code).
    EnabledDynamicCodeSecurity,
    /// Option 20 (bit 13): treat revoked and expired-lifetime-signed code as unsigned.
    EnabledRevokedExpiredAsUnsigned,
    /// Unnumbered: developer-mode dynamic code trust.
    EnabledDeveloperModeDynamicCodeTrust,
    /// Unnumbered: conditional lockdown policy (unsupported).
    EnabledConditionalLockdown,
    /// Unnumbered: trial lockdown mode (unsupported).
    EnabledTrialLockdown,
    /// Unnumbered: secure setting policy (unsupported).
    EnabledSecureSettingPolicy,
    /// An unrecognised bit index decoded from a binary header or activation event.
    Unknown(u8),
}

/// One row of the authoritative code integrity option table (#80).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionSpec {
    /// The typed enum variant.
    pub option: RuleOption,
    /// Option number in OS tooling (`0..=20`), or `None` for unnumbered options.
    pub number: Option<u8>,
    /// Short neutral summary of the option's function.
    pub function: &'static str,
    /// Exact XML `<Option>` literal from `cipolicy.xsd`.
    pub xml_literal: &'static str,
    /// Bit index in the `.cip` binary header `OptionFlags`.
    pub binary_bit: Option<u8>,
    /// Bit index in event 3099 `Options`.
    pub event_bit: Option<u8>,
    /// Whether this option is permitted in a supplemental policy.
    pub allowed_in_supplemental: bool,
    /// Minimum Windows build number required, if newer than initial support.
    pub min_os_build: Option<u32>,
    /// Whether Palisade supports emitting this option.
    pub status: OptionStatus,
    /// Whether OS vendor templates include this option by default.
    pub default_in_templates: bool,
    /// Optional operator warning emitted when the option is enabled.
    pub warning: Option<&'static str>,
    /// Neutral operator help text describing the option.
    pub help: &'static str,
}

/// The single authoritative option table covering options 0–20 and the
/// unnumbered schema options (#80).
pub const OPTION_SPECS: &[OptionSpec] = &[
    OptionSpec {
        option: RuleOption::EnabledUmci,
        number: Some(0),
        function: "Enforce user-mode code integrity",
        xml_literal: os_ids::OPT_0_UMCI,
        binary_bit: Some(2),
        event_bit: Some(2),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Enforces code integrity for user-mode executables, libraries and enlightened script hosts; without it only kernel-mode drivers are controlled.",
    },
    OptionSpec {
        option: RuleOption::EnabledBootMenuProtection,
        number: Some(1),
        function: "Boot menu protection",
        xml_literal: os_ids::OPT_1_BOOT_MENU_PROTECTION,
        binary_bit: Some(3),
        event_bit: Some(3),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Boot menu protection is unsupported and never emitted by default."),
        help: "Disables boot menu options that could bypass code integrity during startup; unsupported in current OS builds.",
    },
    OptionSpec {
        option: RuleOption::RequiredCertifiedDrivers,
        number: Some(2),
        function: "Require hardware-certification-program-signed drivers",
        xml_literal: os_ids::OPT_2_CERTIFIED_DRIVERS,
        binary_bit: Some(7),
        event_bit: Some(7),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: Some(
            "Requiring hardware-certified drivers blocks legitimate non-certified kernel drivers; test thoroughly before enforcing.",
        ),
        help: "Requires all kernel-mode drivers to carry a hardware certification signature in addition to policy rules.",
    },
    OptionSpec {
        option: RuleOption::EnabledAuditMode,
        number: Some(3),
        function: "Audit mode: log without blocking",
        xml_literal: os_ids::OPT_3_AUDIT_MODE,
        binary_bit: Some(16),
        event_bit: Some(16),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: true,
        warning: None,
        help: "Logs code integrity violations as audit events without blocking execution; note that memory integrity settings remain enforced even in audit mode.",
    },
    OptionSpec {
        option: RuleOption::DisabledFlightSigning,
        number: Some(4),
        function: "Disable pre-release (flight) signing trust",
        xml_literal: os_ids::OPT_4_DISABLE_FLIGHT_SIGNING,
        binary_bit: Some(17),
        event_bit: Some(17),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Disables trust in OS pre-release (insider/flight) signing roots.",
    },
    OptionSpec {
        option: RuleOption::EnabledInheritDefaultPolicy,
        number: Some(5),
        function: "Inherit default policy",
        xml_literal: os_ids::OPT_5_INHERIT_DEFAULT,
        binary_bit: Some(18),
        event_bit: Some(18),
        allowed_in_supplemental: true,
        min_os_build: None,
        status: OptionStatus::Reserved,
        default_in_templates: false,
        warning: Some("Inherit default policy is reserved and must not be emitted."),
        help: "Reserved internal option for inheriting the default policy; never emit.",
    },
    OptionSpec {
        option: RuleOption::EnabledUnsignedPolicy,
        number: Some(6),
        function: "Unsigned policy allowed",
        xml_literal: os_ids::OPT_6_UNSIGNED_POLICY,
        binary_bit: Some(19),
        event_bit: Some(19),
        allowed_in_supplemental: true,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: true,
        warning: None,
        help: "Allows the policy binary to load without a cryptographic signature; remove this option to enforce signed tamper-resistant policies (ISM-0846).",
    },
    OptionSpec {
        option: RuleOption::EnabledDebugPolicyAugmented,
        number: Some(7),
        function: "Debug policy augmented",
        xml_literal: os_ids::OPT_7_DEBUG_POLICY_AUGMENTED,
        binary_bit: None,
        event_bit: None,
        allowed_in_supplemental: true,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Debug policy augmented is unsupported and must not be emitted."),
        help: "Unsupported debug augmentation option; never emit.",
    },
    OptionSpec {
        option: RuleOption::RequiredEvSigners,
        number: Some(8),
        function: "Require extended-validation signers",
        xml_literal: os_ids::OPT_8_REQUIRED_EV_SIGNERS,
        binary_bit: Some(21),
        event_bit: Some(21),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Required EV signers is unsupported and must not be emitted."),
        help: "Unsupported option requiring extended-validation certificates for kernel drivers; never emit.",
    },
    OptionSpec {
        option: RuleOption::EnabledAdvancedBootOptionsMenu,
        number: Some(9),
        function: "Advanced boot options menu (F8)",
        xml_literal: os_ids::OPT_9_ADVANCED_BOOT_MENU,
        binary_bit: Some(23),
        event_bit: Some(23),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Enables the pre-boot advanced recovery menu (F8) for disabling driver signature enforcement during initial rollout rings.",
    },
    OptionSpec {
        option: RuleOption::EnabledBootAuditOnFailure,
        number: Some(10),
        function: "Boot audit on failure",
        xml_literal: os_ids::OPT_10_BOOT_AUDIT_ON_FAILURE,
        binary_bit: Some(22),
        event_bit: Some(22),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Falls back to audit mode for the boot session if a boot-critical driver would be blocked; recommended for initial enforcement rings.",
    },
    OptionSpec {
        option: RuleOption::DisabledScriptEnforcement,
        number: Some(11),
        function: "Disable script enforcement",
        xml_literal: os_ids::OPT_11_DISABLE_SCRIPT_ENFORCEMENT,
        binary_bit: Some(24),
        event_bit: Some(24),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: Some(
            "Disabling script enforcement weakens Essential Eight script control and is incompatible with Server 2016 / Windows 10 1607.",
        ),
        help: "Disables script and MSI enforcement by enlightened hosts; avoid in Essential Eight profiles.",
    },
    OptionSpec {
        option: RuleOption::RequiredEnforceStoreApplications,
        number: Some(12),
        function: "Enforce store (packaged) applications",
        xml_literal: os_ids::OPT_12_ENFORCE_STORE_APPS,
        binary_bit: Some(25),
        event_bit: Some(25),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Applies the code integrity policy to packaged (store/MSIX) applications in addition to desktop binaries.",
    },
    OptionSpec {
        option: RuleOption::EnabledManagedInstaller,
        number: Some(13),
        function: "Managed installer trust",
        xml_literal: os_ids::OPT_13_MANAGED_INSTALLER,
        binary_bit: Some(27),
        event_bit: Some(27),
        allowed_in_supplemental: true,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Trusts files written by a configured managed installer process and tagged with the origin extended attribute.",
    },
    OptionSpec {
        option: RuleOption::EnabledReputationAuthorization,
        number: Some(14),
        function: "Cloud reputation authorization",
        xml_literal: os_ids::OPT_14_REPUTATION_AUTH,
        binary_bit: Some(4),
        event_bit: Some(4),
        allowed_in_supplemental: true,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: Some(
            "Cloud reputation authorization is opt-in only and does not satisfy Essential Eight application control requirements.",
        ),
        help: "Allows files with positive cloud reputation claims; opt-in only and not sufficient for Essential Eight compliance.",
    },
    OptionSpec {
        option: RuleOption::EnabledInvalidateEasOnReboot,
        number: Some(15),
        function: "Invalidate origin/reputation extended attributes on reboot",
        xml_literal: os_ids::OPT_15_INVALIDATE_EAS,
        binary_bit: Some(5),
        event_bit: Some(5),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Invalidates cached managed-installer and reputation extended attributes upon system reboot.",
    },
    OptionSpec {
        option: RuleOption::EnabledUpdatePolicyNoReboot,
        number: Some(16),
        function: "Update policy without reboot",
        xml_literal: os_ids::OPT_16_UPDATE_NO_REBOOT,
        binary_bit: Some(28),
        event_bit: Some(28),
        allowed_in_supplemental: false,
        min_os_build: Some(16299),
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Allows policy updates to take effect immediately without rebooting (Windows 10 1709 / build 16299+).",
    },
    OptionSpec {
        option: RuleOption::EnabledAllowSupplementalPolicies,
        number: Some(17),
        function: "Allow supplemental policies",
        xml_literal: os_ids::OPT_17_ALLOW_SUPPLEMENTAL,
        binary_bit: Some(10),
        event_bit: Some(10),
        allowed_in_supplemental: false,
        min_os_build: Some(18362),
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Allows supplemental policies to expand this base policy (Windows 10 1903 / build 18362+).",
    },
    OptionSpec {
        option: RuleOption::DisabledRuntimeFilePathRuleProtection,
        number: Some(18),
        function: "Disable runtime file-path rule protection",
        xml_literal: os_ids::OPT_18_DISABLE_RUNTIME_FILEPATH,
        binary_bit: Some(11),
        event_bit: Some(11),
        allowed_in_supplemental: true,
        min_os_build: Some(18362),
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: Some(
            "Disabling runtime file-path rule protection turns off the OS user-writeability ACL check and violates ISM-1392 / ISM-1746.",
        ),
        help: "Disables runtime verification that FilePath rule targets are writable only by administrators; strongly discouraged (ISM-1392).",
    },
    OptionSpec {
        option: RuleOption::EnabledDynamicCodeSecurity,
        number: Some(19),
        function: "Dynamic code security (.NET dynamically loaded / emitted code)",
        xml_literal: os_ids::OPT_19_DYNAMIC_CODE_SECURITY,
        binary_bit: Some(20),
        event_bit: Some(20),
        allowed_in_supplemental: false,
        min_os_build: Some(17134),
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Enforces code integrity on .NET dynamically loaded and emitted assemblies (build 1803+; audit honouring requires 24H2 / Server 2025+).",
    },
    OptionSpec {
        option: RuleOption::EnabledRevokedExpiredAsUnsigned,
        number: Some(20),
        function: "Treat revoked and expired-lifetime-signed code as unsigned",
        xml_literal: os_ids::OPT_20_REVOKED_EXPIRED_AS_UNSIGNED,
        binary_bit: Some(13),
        event_bit: Some(13),
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Treats files with revoked or expired lifetime-signing certificates as unsigned so hash or other fallback rules may be evaluated.",
    },
    OptionSpec {
        option: RuleOption::EnabledDeveloperModeDynamicCodeTrust,
        number: None,
        function: "Developer-mode dynamic code trust",
        xml_literal: os_ids::OPT_DEV_MODE_DYNAMIC_CODE_TRUST,
        binary_bit: None,
        event_bit: None,
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Supported,
        default_in_templates: false,
        warning: None,
        help: "Permits sideloading and dynamic code trust for packaged applications when OS developer mode is enabled.",
    },
    OptionSpec {
        option: RuleOption::EnabledConditionalLockdown,
        number: None,
        function: "Conditional lockdown policy",
        xml_literal: os_ids::OPT_CONDITIONAL_LOCKDOWN,
        binary_bit: None,
        event_bit: None,
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Conditional lockdown is reserved for OS consumer reputation mode."),
        help: "Internal conditional lockdown option used by consumer reputation mode; preserved on import only.",
    },
    OptionSpec {
        option: RuleOption::EnabledTrialLockdown,
        number: None,
        function: "Trial lockdown mode",
        xml_literal: os_ids::OPT_TRIAL_LOCKDOWN,
        binary_bit: None,
        event_bit: None,
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Trial lockdown mode is reserved for OS consumer reputation mode."),
        help: "Internal trial lockdown option used by consumer reputation mode; preserved on import only.",
    },
    OptionSpec {
        option: RuleOption::EnabledSecureSettingPolicy,
        number: None,
        function: "Secure setting policy",
        xml_literal: os_ids::OPT_SECURE_SETTING_POLICY,
        binary_bit: None,
        event_bit: None,
        allowed_in_supplemental: false,
        min_os_build: None,
        status: OptionStatus::Unsupported,
        default_in_templates: false,
        warning: Some("Secure setting policy is an internal OS schema option."),
        help: "Internal secure setting policy schema option; preserved on import only.",
    },
];

impl RuleOption {
    /// Looks up a rule option by its OS tooling number (`0..=20`).
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        OPTION_SPECS
            .iter()
            .find(|s| s.number == Some(number))
            .map(|s| s.option)
    }

    /// Looks up a rule option by its exact XML `<Option>` literal.
    #[must_use]
    pub fn from_xml(literal: &str) -> Option<Self> {
        OPTION_SPECS
            .iter()
            .find(|s| s.xml_literal == literal)
            .map(|s| s.option)
    }

    /// Looks up a rule option by its binary header / event 3099 bit index.
    #[must_use]
    pub fn from_bit(bit: u8) -> Option<Self> {
        OPTION_SPECS
            .iter()
            .find(|s| s.binary_bit == Some(bit))
            .map(|s| s.option)
    }

    /// Returns the authoritative specification row, or `None` for
    /// [`RuleOption::Unknown`].
    #[must_use]
    pub fn spec(self) -> Option<&'static OptionSpec> {
        OPTION_SPECS.iter().find(|s| s.option == self)
    }

    /// Returns the OS tooling option number (`0..=20`), if numbered.
    #[must_use]
    pub fn number(self) -> Option<u8> {
        self.spec().and_then(|s| s.number)
    }

    /// Returns the exact XML `<Option>` literal, if known.
    #[must_use]
    pub fn xml_literal(self) -> Option<&'static str> {
        self.spec().map(|s| s.xml_literal)
    }

    /// Returns the binary header bit index, if mapped.
    #[must_use]
    pub fn binary_bit(self) -> Option<u8> {
        match self {
            Self::Unknown(bit) => Some(bit),
            other => other.spec().and_then(|s| s.binary_bit),
        }
    }

    /// Returns whether this option is allowed in a supplemental policy.
    #[must_use]
    pub fn allowed_in_supplemental(self) -> bool {
        self.spec().is_some_and(|s| s.allowed_in_supplemental)
    }

    /// Returns the support status of this option.
    #[must_use]
    pub fn status(self) -> OptionStatus {
        self.spec().map_or(OptionStatus::Unsupported, |s| s.status)
    }

    /// Returns the minimum OS build number required by this option, if any.
    #[must_use]
    pub fn min_os_build(self) -> Option<u32> {
        self.spec().and_then(|s| s.min_os_build)
    }

    /// Returns an operator warning associated with this option, if any.
    #[must_use]
    pub fn warning(self) -> Option<&'static str> {
        self.spec().and_then(|s| s.warning)
    }

    /// Returns neutral help text mirroring OS tooling guidance.
    #[must_use]
    pub fn help(self) -> &'static str {
        self.spec()
            .map_or("Unrecognised binary policy option bit.", |s| s.help)
    }
}

/// Encodes a set of [`RuleOption`] values into the 32-bit binary header
/// `OptionFlags` word. Always sets bit 31 (`0x80000000`) and never sets
/// structural bit 30 (`HEADER_FLAG_FROM_SUPPLEMENTALS`).
#[must_use]
pub fn options_to_header_flags(options: &BTreeSet<RuleOption>) -> u32 {
    let mut flags = HEADER_FLAG_VALID;
    for opt in options {
        if let Some(bit) = opt.binary_bit()
            && bit < 30
        {
            flags |= 1_u32 << bit;
        }
    }
    flags
}

/// Decodes a 32-bit binary header or event 3099 `Options` word into its
/// [`RuleOption`] values in ascending bit order.
///
/// Structural bits 30 (`0x40000000`, from supplementals) and 31 (`0x80000000`,
/// valid header marker) are not rule options and are excluded; any other set
/// bit not listed in [`OPTION_SPECS`] is preserved as [`RuleOption::Unknown`].
#[must_use]
pub fn decode_header_flags(flags: u32) -> Vec<RuleOption> {
    let mut out = Vec::new();
    for bit in 0_u8..30_u8 {
        if (flags & (1_u32 << bit)) != 0 {
            out.push(RuleOption::from_bit(bit).unwrap_or(RuleOption::Unknown(bit)));
        }
    }
    out
}

/// Returns whether the binary/event option flags indicate the effective policy
/// includes supplemental policies (`0x40000000`).
#[must_use]
pub const fn header_flags_from_supplementals(flags: u32) -> bool {
    (flags & HEADER_FLAG_FROM_SUPPLEMENTALS) != 0
}

/// Memory integrity (hypervisor-protected code integrity) option bitflags (#80).
///
/// Note: setting memory integrity turns it on **even when the policy is in
/// audit mode** (option 3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct HvciOptions(u32);

impl HvciOptions {
    /// Memory integrity not configured (`0`).
    pub const NONE: Self = Self(0);
    /// Enable memory integrity (`1`).
    pub const ENABLED: Self = Self(1);
    /// Enable strict memory integrity (`2`).
    pub const STRICT: Self = Self(2);
    /// Enable debug mode (`4`).
    pub const DEBUG_MODE: Self = Self(4);
    /// Allow disabling memory integrity (`8`).
    pub const DISABLE_ALLOWED: Self = Self(8);
    /// Mask of all documented bits (`15`).
    pub const ALL_KNOWN: Self = Self(15);

    /// Wraps raw bits if they contain only documented flags (`<= 15`).
    #[must_use]
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits <= Self::ALL_KNOWN.0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Wraps raw bits, retaining any undocumented high bits.
    #[must_use]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bit mask.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` if no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if `self` only uses documented bits (`<= 15`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 <= Self::ALL_KNOWN.0
    }
}

impl BitOr for HvciOptions {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for HvciOptions {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for HvciOptions {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for HvciOptions {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Four-part `major.minor.build.revision` version number used in code
/// integrity policies (`VersionEx`, `MinimumFileVersion`, `MaximumFileVersion`,
/// `PackageVersion`; #80).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionEx {
    /// Major version component.
    pub major: u16,
    /// Minor version component.
    pub minor: u16,
    /// Build version component.
    pub build: u16,
    /// Revision version component.
    pub revision: u16,
}

impl VersionEx {
    /// `0.0.0.0`.
    pub const ZERO: Self = Self::new(0, 0, 0, 0);
    /// The default policy version (`10.0.0.0`).
    pub const DEFAULT_POLICY: Self = Self::new(10, 0, 0, 0);
    /// The maximum four-part version (`65535.65535.65535.65535`), used for
    /// unversioned deny rules.
    pub const MAX: Self = Self::new(u16::MAX, u16::MAX, u16::MAX, u16::MAX);

    /// Constructs a `VersionEx`.
    #[must_use]
    pub const fn new(major: u16, minor: u16, build: u16, revision: u16) -> Self {
        Self {
            major,
            minor,
            build,
            revision,
        }
    }

    /// Packs the four parts into a single `u64` matching MDM and OS tooling
    /// output (`10.0.0.0 == 2814749767106560`).
    #[must_use]
    pub const fn to_u64(self) -> u64 {
        ((self.major as u64) << 48)
            | ((self.minor as u64) << 32)
            | ((self.build as u64) << 16)
            | (self.revision as u64)
    }

    /// Unpacks a `u64` packed version back into four `u16` parts.
    #[must_use]
    pub const fn from_u64(v: u64) -> Self {
        Self {
            major: ((v >> 48) & 0xffff) as u16,
            minor: ((v >> 32) & 0xffff) as u16,
            build: ((v >> 16) & 0xffff) as u16,
            revision: (v & 0xffff) as u16,
        }
    }

    /// Encodes in `.cip` binary order: four little-endian `u16` values in the
    /// order `revision, build, minor, major`.
    #[must_use]
    pub const fn to_cip_bytes(self) -> [u8; 8] {
        self.to_u64().to_le_bytes()
    }

    /// Decodes from `.cip` binary order (`revision, build, minor, major` LE).
    #[must_use]
    pub const fn from_cip_bytes(bytes: [u8; 8]) -> Self {
        Self::from_u64(u64::from_le_bytes(bytes))
    }

    /// Returns the immediate successor version, or `None` if already `MAX`.
    #[must_use]
    pub const fn checked_next(self) -> Option<Self> {
        match self.to_u64().checked_add(1) {
            Some(v) => Some(Self::from_u64(v)),
            None => None,
        }
    }

    /// Returns the immediate predecessor version, or `None` if already `ZERO`.
    #[must_use]
    pub const fn checked_prev(self) -> Option<Self> {
        match self.to_u64().checked_sub(1) {
            Some(v) => Some(Self::from_u64(v)),
            None => None,
        }
    }
}

impl Default for VersionEx {
    fn default() -> Self {
        Self::DEFAULT_POLICY
    }
}

impl fmt::Display for VersionEx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.build, self.revision
        )
    }
}

impl FromStr for VersionEx {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const ERR: ParseError = ParseError("expected a four-part version number such as 10.0.0.0");
        let parse_part = |part: Option<&str>| -> Result<u16, ParseError> {
            let part = part.ok_or(ERR)?;
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ERR);
            }
            part.parse::<u16>().map_err(|_| ERR)
        };
        let mut parts = s.split('.');
        let major = parse_part(parts.next())?;
        let minor = parse_part(parts.next())?;
        let build = parse_part(parts.next())?;
        let revision = parse_part(parts.next())?;
        if parts.next().is_some() {
            return Err(ERR);
        }
        Ok(Self {
            major,
            minor,
            build,
            revision,
        })
    }
}

crate::string_serde!(VersionEx, "a four-part version number such as 10.0.0.0");

/// Fixed OS PlatformID GUID (`{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}`).
pub const PLATFORM_ID: Guid = Guid::parse_const("{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}");

/// Default legacy single-format enterprise PolicyTypeID GUID
/// (`{A244370E-44C9-4C06-B551-F6016E563076}`).
pub const LEGACY_ENTERPRISE_POLICY_TYPE_ID: Guid =
    Guid::parse_const("{A244370E-44C9-4C06-B551-F6016E563076}");

/// OS inbox (platform) policy GUIDs that Palisade must never emit, overwrite
/// or remove (#80).
pub const INBOX_POLICY_GUIDS: &[(Guid, &str)] = &[
    (
        Guid::parse_const("{8F9CB695-5D48-48D6-A329-7202B44607E3}"),
        "inbox OS platform policy",
    ),
    (
        Guid::parse_const("{784C4414-79F4-4C32-A6A5-F0FB42A51D0D}"),
        "inbox OS platform policy",
    ),
    (
        Guid::parse_const("{976D12C8-CB9F-4730-BE52-54600843238E}"),
        "inbox SKU policy",
    ),
    (
        Guid::parse_const("{A072029F-588B-4B5E-B7F9-05AAD67DF687}"),
        "inbox OS platform policy",
    ),
    (
        Guid::parse_const("{60FD87F8-4593-44A0-91B0-2E0DA022F248}"),
        "inbox OS platform policy",
    ),
    (
        Guid::parse_const("{D2BDA982-CCF6-4344-AC5B-0B44427B6816}"),
        "inbox OS vulnerable driver blocklist",
    ),
    (
        Guid::parse_const("{5951A96A-E0B5-4D3D-8FB8-3E5B61030784}"),
        "inbox S-mode policy",
    ),
    (
        Guid::parse_const("{82443E1E-8A39-4B4A-96A8-F40DDC00B9F3}"),
        "inbox education SKU policy",
    ),
    (
        Guid::parse_const("{0283AC0F-FFF1-49AE-ADA1-8A933130CAD6}"),
        "inbox consumer reputation enforce policy",
    ),
    (
        Guid::parse_const("{1283AC0F-FFF1-49AE-ADA1-8A933130CAD6}"),
        "inbox consumer reputation evaluation policy",
    ),
];

/// Legacy single-policy PolicyTypeID GUIDs, kept for recognition (#80).
pub const LEGACY_POLICY_TYPE_GUIDS: &[(Guid, &str)] = &[
    (LEGACY_ENTERPRISE_POLICY_TYPE_ID, "legacy enterprise"),
    (
        Guid::parse_const("{2A5A0136-F09F-498E-99CC-51099011157C}"),
        "revocation",
    ),
    (
        Guid::parse_const("{976D12C8-CB9F-4730-BE52-54600843238E}"),
        "sku",
    ),
    (
        Guid::parse_const("{5951A96A-E0B5-4D3D-8FB8-3E5B61030784}"),
        "s_mode",
    ),
    (
        Guid::parse_const("{4E61C68C-97F6-430B-9CD7-9B1004706770}"),
        "endpoint_protection",
    ),
    (
        Guid::parse_const("{D2BDA982-CCF6-4344-AC5B-0B44427B6816}"),
        "driver",
    ),
];

/// Fixed PolicyIDs known to be used by built-in MDM controls (#80). Palisade
/// never generates these and warns if they are observed on an endpoint.
pub const MDM_RESERVED_GUIDS: &[(Guid, &str)] = &[
    (
        Guid::parse_const("{A8012CFC-D8AE-493C-B2EA-510F035F1250}"),
        "MDM built-in control policy",
    ),
    (
        Guid::parse_const("{D6D6C2D6-E8B6-4D8F-8223-14BE1DE562FF}"),
        "MDM built-in control policy",
    ),
    (
        Guid::parse_const("{63D1178A-816A-4AB6-8ECD-127F2DF0CE47}"),
        "MDM built-in control policy",
    ),
    (
        Guid::parse_const("{2DA0F72D-1688-4097-847D-C42C39E631BC}"),
        "MDM built-in control policy",
    ),
];

/// Returns `true` if `guid` is a protected OS inbox policy GUID.
#[must_use]
pub fn is_inbox_policy_guid(guid: Guid) -> bool {
    INBOX_POLICY_GUIDS.iter().any(|(g, _)| *g == guid)
}

/// Returns `true` if `guid` is a reserved built-in MDM control policy GUID.
#[must_use]
pub fn is_mdm_reserved_guid(guid: Guid) -> bool {
    MDM_RESERVED_GUIDS.iter().any(|(g, _)| *g == guid)
}

/// Returns `true` if `guid` is either an OS inbox GUID or an MDM reserved GUID
/// that Palisade must never emit as a policy ID.
#[must_use]
pub fn is_reserved_policy_guid(guid: Guid) -> bool {
    is_inbox_policy_guid(guid) || is_mdm_reserved_guid(guid)
}

/// Explains why `guid` is reserved, if it is in [`INBOX_POLICY_GUIDS`] or
/// [`MDM_RESERVED_GUIDS`].
#[must_use]
pub fn reserved_guid_reason(guid: Guid) -> Option<&'static str> {
    INBOX_POLICY_GUIDS
        .iter()
        .chain(MDM_RESERVED_GUIDS.iter())
        .find(|(g, _)| *g == guid)
        .map(|(_, reason)| *reason)
}

/// Recognises a legacy single-format PolicyTypeID GUID.
#[must_use]
pub fn legacy_policy_type_name(guid: Guid) -> Option<&'static str> {
    LEGACY_POLICY_TYPE_GUIDS
        .iter()
        .find(|(g, _)| *g == guid)
        .map(|(_, name)| *name)
}

/// The names of the status codes (NTSTATUS values) code integrity events
/// carry most often. The table is for display; an unlisted status is shown
/// as its hex value.
pub const NTSTATUS_NAMES: &[(u32, &str)] = &[
    (0x0000_0000, "STATUS_SUCCESS"),
    (0x4000_0003, "STATUS_IMAGE_NOT_AT_BASE"),
    (0xC000_0001, "STATUS_UNSUCCESSFUL"),
    (0xC000_000D, "STATUS_INVALID_PARAMETER"),
    (0xC000_000F, "STATUS_NO_SUCH_FILE"),
    (0xC000_0022, "STATUS_ACCESS_DENIED"),
    (0xC000_0034, "STATUS_OBJECT_NAME_NOT_FOUND"),
    (0xC000_007B, "STATUS_INVALID_IMAGE_FORMAT"),
    (0xC000_00BB, "STATUS_NOT_SUPPORTED"),
    (0xC000_011B, "STATUS_INVALID_IMAGE_NE_FORMAT"),
    (0xC000_012F, "STATUS_INVALID_IMAGE_NOT_MZ"),
    (0xC000_0130, "STATUS_INVALID_IMAGE_PROTECT"),
    (0xC000_0225, "STATUS_NOT_FOUND"),
    (0xC000_0249, "STATUS_IMAGE_MP_UP_MISMATCH"),
    (0xC000_026C, "STATUS_DRIVER_UNABLE_TO_LOAD"),
    (0xC000_035A, "STATUS_INVALID_IMAGE_WIN_64"),
    (0xC000_036B, "STATUS_DRIVER_BLOCKED_CRITICAL"),
    (0xC000_036C, "STATUS_DRIVER_BLOCKED"),
    (0xC000_0428, "STATUS_INVALID_IMAGE_HASH"),
    (0xC000_0603, "STATUS_IMAGE_CERT_REVOKED"),
    (0xC000_0605, "STATUS_IMAGE_CERT_EXPIRED"),
    (0xC000_A000, "STATUS_INVALID_SIGNATURE"),
    (0xC0E9_0001, "STATUS_SYSTEM_INTEGRITY_ROLLBACK_DETECTED"),
    (0xC0E9_0002, "STATUS_SYSTEM_INTEGRITY_POLICY_VIOLATION"),
    (0xC0E9_0003, "STATUS_SYSTEM_INTEGRITY_INVALID_POLICY"),
    (0xC0E9_0004, "STATUS_SYSTEM_INTEGRITY_POLICY_NOT_SIGNED"),
    (0xC0E9_0005, "STATUS_SYSTEM_INTEGRITY_TOO_MANY_POLICIES"),
    (
        0xC0E9_0006,
        "STATUS_SYSTEM_INTEGRITY_SUPPLEMENTAL_POLICY_NOT_AUTHORIZED",
    ),
    (0xC0E9_0007, "STATUS_SYSTEM_INTEGRITY_REPUTATION_MALICIOUS"),
    (0xC0E9_0008, "STATUS_SYSTEM_INTEGRITY_REPUTATION_PUA"),
    (
        0xC0E9_0009,
        "STATUS_SYSTEM_INTEGRITY_REPUTATION_DANGEROUS_EXT",
    ),
    (0xC0E9_000A, "STATUS_SYSTEM_INTEGRITY_REPUTATION_OFFLINE"),
    (
        0xC0E9_000B,
        "STATUS_SYSTEM_INTEGRITY_REPUTATION_UNFRIENDLY_FILE",
    ),
    (
        0xC0E9_000C,
        "STATUS_SYSTEM_INTEGRITY_REPUTATION_UNATTAINABLE",
    ),
    (
        0xC0E9_000D,
        "STATUS_SYSTEM_INTEGRITY_REPUTATION_EXPLICIT_DENY_FILE",
    ),
];

/// The name of status code `status`, if [`NTSTATUS_NAMES`] lists it.
#[must_use]
pub fn ntstatus_name(status: u32) -> Option<&'static str> {
    NTSTATUS_NAMES
        .binary_search_by_key(&status, |(code, _)| *code)
        .ok()
        .and_then(|i| NTSTATUS_NAMES.get(i))
        .map(|(_, name)| *name)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;
    use alloc::vec::Vec;
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn signing_levels_round_trip_and_gaps_are_unknown() {
        for level in SigningLevel::ALL {
            assert_eq!(SigningLevel::from_code(level.code()), Some(level));
            assert_eq!(level.to_string(), level.as_str());
        }
        for gap in [9, 10, 13, 15, 255] {
            assert_eq!(SigningLevel::from_code(gap), None);
        }
        assert!(SigningLevel::Unsigned < SigningLevel::WindowsTcb);
    }

    #[test]
    fn signature_types_round_trip() {
        for t in SignatureType::ALL {
            assert_eq!(SignatureType::from_code(t.code()), Some(t));
            assert_eq!(t.to_string(), t.as_str());
        }
        assert_eq!(SignatureType::from_code(8), None);
    }

    #[test]
    fn policy_options_decode_by_name() {
        let bits = (1 << 2) | (1 << 16) | (1 << 27) | (1 << 31) | (1 << 0);
        let o = PolicyOptions(bits);
        assert_eq!(
            o.names().collect::<Vec<_>>(),
            ["UMCI", "Audit", "ManagedInstaller"]
        );
        assert_eq!(o.unknown_bits(), (1 << 31) | 1);
        assert!(o.is_audit() && o.is_user_mode());
        assert!(!PolicyOptions(0).is_audit());
        assert!(!o.has(40));
        // The table is sorted and has no repeats.
        assert!(POLICY_OPTIONS.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn option_table_matches_policy_options_and_lookups() {
        // Every numbered option 0..=20 exists and resolves cleanly.
        for n in 0_u8..=20 {
            let opt = RuleOption::from_number(n).expect("numbered option exists");
            let spec = opt.spec().expect("spec exists");
            assert_eq!(spec.number, Some(n));
            assert_eq!(RuleOption::from_xml(spec.xml_literal), Some(opt));
            if let Some(bit) = spec.binary_bit {
                assert_eq!(RuleOption::from_bit(bit), Some(opt));
                assert_eq!(spec.event_bit, Some(bit));
            }
            assert!(!opt.help().is_empty());
        }

        // POLICY_OPTIONS and POLICY_XML_OPTIONS agree bit-for-bit with OPTION_SPECS.
        assert_eq!(POLICY_OPTIONS.len(), POLICY_XML_OPTIONS.len());
        for ((bit, _), (xml_bit, xml_lit)) in POLICY_OPTIONS.iter().zip(POLICY_XML_OPTIONS.iter()) {
            assert_eq!(bit, xml_bit);
            let by_bit = RuleOption::from_bit(*bit).expect("known bit");
            let by_xml = RuleOption::from_xml(xml_lit).expect("known xml");
            assert_eq!(by_bit, by_xml);
        }

        // Supplemental allowed set is exactly {5, 6, 7, 13, 14, 18}.
        let allowed_numbers: Vec<u8> = OPTION_SPECS
            .iter()
            .filter(|s| s.allowed_in_supplemental)
            .filter_map(|s| s.number)
            .collect();
        assert_eq!(allowed_numbers, [5, 6, 7, 13, 14, 18]);
    }

    #[test]
    fn unknown_option_bits_are_preserved() {
        let flags = HEADER_FLAG_VALID | HEADER_FLAG_FROM_SUPPLEMENTALS | (1 << 2) | (1 << 1);
        assert!(header_flags_from_supplementals(flags));
        let decoded = decode_header_flags(flags);
        assert_eq!(decoded, [RuleOption::Unknown(1), RuleOption::EnabledUmci]);

        // Structural bits 30 and 31 must never be forgeable via RuleOption::Unknown.
        let forged = BTreeSet::from([
            RuleOption::Unknown(1),
            RuleOption::Unknown(30),
            RuleOption::Unknown(31),
        ]);
        let encoded = options_to_header_flags(&forged);
        assert_eq!(encoded & HEADER_FLAG_VALID, HEADER_FLAG_VALID);
        assert!(!header_flags_from_supplementals(encoded));
        assert_eq!(decode_header_flags(encoded), [RuleOption::Unknown(1)]);
    }

    #[test]
    fn version_ex_known_vectors_and_cip_layout() {
        assert_eq!(VersionEx::DEFAULT_POLICY.to_string(), "10.0.0.0");
        assert_eq!(VersionEx::DEFAULT_POLICY.to_u64(), 2_814_749_767_106_560);
        assert_eq!(
            VersionEx::from_u64(2_814_749_767_106_560),
            VersionEx::new(10, 0, 0, 0)
        );
        let v = VersionEx::new(10, 1, 20348, 7);
        assert_eq!(v.to_string().parse::<VersionEx>().unwrap(), v);
        assert!("+10.0.0.0".parse::<VersionEx>().is_err());
        assert!("10.+1.0.0".parse::<VersionEx>().is_err());
        assert!("10.0.0.-1".parse::<VersionEx>().is_err());
        let cip = v.to_cip_bytes();
        // Order: revision (7), build (20348), minor (1), major (10) LE
        assert_eq!(&cip[0..2], &7_u16.to_le_bytes());
        assert_eq!(&cip[2..4], &20348_u16.to_le_bytes());
        assert_eq!(&cip[4..6], &1_u16.to_le_bytes());
        assert_eq!(&cip[6..8], &10_u16.to_le_bytes());
        assert_eq!(VersionEx::from_cip_bytes(cip), v);
    }

    #[test]
    fn hvci_options_bitflags() {
        let h = HvciOptions::ENABLED | HvciOptions::STRICT;
        assert_eq!(h.bits(), 3);
        assert!(h.contains(HvciOptions::ENABLED));
        assert!(h.contains(HvciOptions::STRICT));
        assert!(!h.contains(HvciOptions::DEBUG_MODE));
        assert!(h.is_valid());
        assert!(HvciOptions::from_bits(15).is_some());
        assert!(HvciOptions::from_bits(16).is_none());
        assert!(!HvciOptions::from_bits_retain(16).is_valid());
    }

    #[test]
    fn reserved_and_inbox_guids_are_detected() {
        for (g, _) in INBOX_POLICY_GUIDS {
            assert!(is_inbox_policy_guid(*g));
            assert!(is_reserved_policy_guid(*g));
            assert!(reserved_guid_reason(*g).is_some());
        }
        for (g, _) in MDM_RESERVED_GUIDS {
            assert!(is_mdm_reserved_guid(*g));
            assert!(is_reserved_policy_guid(*g));
            assert!(reserved_guid_reason(*g).is_some());
        }
        assert_eq!(
            legacy_policy_type_name(LEGACY_ENTERPRISE_POLICY_TYPE_ID),
            Some("legacy enterprise")
        );
        let custom = Guid::parse_const("{11111111-2222-4333-8444-555555555555}");
        assert!(!is_reserved_policy_guid(custom));
    }

    #[test]
    fn status_names_are_sorted_and_found() {
        assert!(NTSTATUS_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
        assert_eq!(
            ntstatus_name(0xC0E9_0002),
            Some("STATUS_SYSTEM_INTEGRITY_POLICY_VIOLATION")
        );
        assert_eq!(ntstatus_name(0), Some("STATUS_SUCCESS"));
        assert_eq!(ntstatus_name(0xDEAD_BEEF), None);
    }

    proptest! {
        #[test]
        fn proptest_option_flags_round_trip(mask in any::<u32>()) {
            let bit_options: Vec<RuleOption> = OPTION_SPECS
                .iter()
                .filter(|s| s.binary_bit.is_some())
                .map(|s| s.option)
                .collect();
            let mut chosen = BTreeSet::new();
            for (i, opt) in bit_options.iter().enumerate() {
                if ((mask >> (i % 32)) & 1) != 0 {
                    chosen.insert(*opt);
                }
            }
            let encoded = options_to_header_flags(&chosen);
            prop_assert_ne!(encoded & HEADER_FLAG_VALID, 0);
            let decoded: BTreeSet<RuleOption> = decode_header_flags(encoded).into_iter().collect();
            prop_assert_eq!(decoded, chosen);
        }

        #[test]
        fn proptest_version_ex_pack_unpack(major in any::<u16>(), minor in any::<u16>(), build in any::<u16>(), revision in any::<u16>()) {
            let v = VersionEx::new(major, minor, build, revision);
            prop_assert_eq!(VersionEx::from_u64(v.to_u64()), v);
            prop_assert_eq!(VersionEx::from_cip_bytes(v.to_cip_bytes()), v);
            prop_assert_eq!(v.to_string().parse::<VersionEx>().unwrap(), v);
        }
    }
}
