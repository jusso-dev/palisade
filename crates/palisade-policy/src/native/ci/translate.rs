//! Rule-level translation from Palisade policy rules and file identities into
//! OS-native code integrity IR (`CiPolicy`) with ordered fallback chains (#81).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::codeintegrity::{LEGACY_ENTERPRISE_POLICY_TYPE_ID, RuleOption, VersionEx};
use palisade_core::{Guid, Mode, ObjectType, RuleId};
use serde::{Deserialize, Serialize};

use crate::model::{Action, Criterion, Field, Match, Operator, PolicyDocument, Rule, RuleSet};
use crate::native::ci::ir::{
    AllowedSigner, CertRoot, CiPolicy, DeniedSigner, Eku, FileRule, FileRuleKind, IdGenerator,
    Macro, Origin, PolicyType, RuleBackref, SCENARIO_KERNEL, SCENARIO_USER, Signer,
    deterministic_guid,
};
use crate::native::os_ids::{CERTIFIED_DRIVER_EKU_HEX, CERTIFIED_DRIVER_EKU_OID};

/// Admin-equivalent SIDs the OS code integrity engine accepts when verifying
/// runtime `FilePath` rule writeability (#81, #91).
pub const ADMIN_EQUIVALENT_SIDS: &[&str] = &[
    "S-1-3-0",
    "S-1-5-18",
    "S-1-5-19",
    "S-1-5-20",
    "S-1-5-32-544",
    "S-1-5-32-549",
    "S-1-5-32-550",
    "S-1-5-32-551",
    "S-1-5-32-559",
    "S-1-5-32-568",
    "S-1-5-32-577",
    "S-1-15-2-1",
    "S-1-15-2-2",
];

/// OS-vendor well-known root certificate IDs (`0x01..=0x16`) usable in
/// `<CertRoot Type="Wellknown" Value="..."/>` (#81).
pub const WELLKNOWN_ROOT_IDS: &[(u8, &str)] = &[
    (0x01, "os_root_01"),
    (0x02, "os_root_02"),
    (0x03, "os_root_03"),
    (0x04, "os_root_04"),
    (0x05, "os_root_05"),
    (0x06, "os_root_06"),
    (0x07, "os_root_07"),
    (0x08, "os_root_08"),
    (0x09, "os_root_09"),
    (0x0A, "os_root_0a"),
    (0x0B, "os_root_0b"),
    (0x0C, "os_root_0c"),
    (0x0D, "os_root_0d"),
    (0x0E, "os_root_0e"),
    (0x0F, "os_root_0f"),
    (0x10, "os_root_10"),
    (0x11, "os_root_11"),
    (0x12, "os_root_12"),
    (0x13, "os_root_13"),
    (0x14, "os_root_14"),
    (0x15, "os_root_15"),
    (0x16, "os_root_16"),
];

/// Native path macros supported by OS code integrity `FilePath` rules (#81).
pub const NATIVE_PATH_MACROS: &[&str] = &["%OSDRIVE%", "%WINDIR%", "%SYSTEM32%"];

/// Default threshold above which hash rule counts emit a performance warning.
pub const DEFAULT_HASH_WARNING_THRESHOLD: usize = 10_000;

/// Supported native code integrity rule granularity levels (#81).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeLevel {
    /// Authenticode / page / flat / SIP cryptographic hashes.
    Hash,
    /// Mutable version-resource attribute only (discouraged for Essential Eight).
    FileName,
    /// User-mode path rule (never emitted into the kernel scenario).
    FilePath,
    /// Intermediate certificate + leaf CN + minimum version.
    SignedVersion,
    /// Intermediate (highest-provided-in-file) certificate TBS hash + leaf CN.
    Publisher,
    /// File attribute + Publisher + minimum version (recommended default).
    FilePublisher,
    /// Leaf certificate TBS hash only.
    LeafCertificate,
    /// Highest certificate in the embedded chain below the root (PCA).
    PcaCertificate,
    /// Well-known OS root certificate ID (`0x01..=0x16`) only; other roots rejected.
    RootCertificate,
    /// Hardware-certification EKU only (kernel drivers).
    CertifiedDriver,
    /// Hardware-certification EKU + leaf CN.
    CertifiedDriverPublisher,
    /// Hardware-certification EKU + leaf CN + file attribute + minimum version.
    CertifiedDriverFilePublisher,
    /// Packaged application PackageFamilyName + minimum PackageVersion.
    PackageFamilyName,
}

impl NativeLevel {
    /// Whether this level is forbidden inside signer exception rules
    /// (`ExceptDenyRule` / `ExceptAllowRule`; #81).
    #[must_use]
    pub const fn forbidden_in_exception(self) -> bool {
        matches!(
            self,
            Self::PcaCertificate | Self::Publisher | Self::SignedVersion | Self::FilePublisher
        )
    }
}

/// Which version-resource or path attribute a `FileName` / `FilePublisher`
/// rule targets (#81).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SpecificFileNameLevel {
    /// `OriginalFileName` (default).
    #[default]
    OriginalFileName,
    /// `InternalName`.
    InternalName,
    /// `FileDescription`.
    FileDescription,
    /// `ProductName`.
    ProductName,
    /// `PackageFamilyName`.
    PackageFamilyName,
    /// `FilePath`.
    FilePath,
}

/// Ordered rule-level translation profile with fallback ladder (#81).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslationProfile {
    /// Primary desired rule level.
    pub primary: NativeLevel,
    /// Ordered fallback levels tried when a file cannot satisfy `primary`.
    pub fallbacks: Vec<NativeLevel>,
    /// Attribute selected for `FileName` / `FilePublisher` rules.
    #[serde(default)]
    pub specific_file_name_level: SpecificFileNameLevel,
    /// Whether missing `OriginalFileName` falls back through
    /// `InternalName -> FileDescription -> ProductName`.
    #[serde(default = "default_true")]
    pub allow_file_name_fallbacks: bool,
    /// Emit a performance warning when emitted hash rules exceed this count.
    #[serde(default = "default_hash_threshold")]
    pub hash_warning_threshold: usize,
}

const fn default_true() -> bool {
    true
}

const fn default_hash_threshold() -> usize {
    DEFAULT_HASH_WARNING_THRESHOLD
}

impl TranslationProfile {
    /// Default standard profile: `FilePublisher -> Publisher -> Hash`.
    #[must_use]
    pub fn default_standard() -> Self {
        Self {
            primary: NativeLevel::FilePublisher,
            fallbacks: vec![NativeLevel::Publisher, NativeLevel::Hash],
            specific_file_name_level: SpecificFileNameLevel::OriginalFileName,
            allow_file_name_fallbacks: true,
            hash_warning_threshold: DEFAULT_HASH_WARNING_THRESHOLD,
        }
    }

    /// Kernel driver profile: `CertifiedDriverFilePublisher -> FilePublisher -> Hash`.
    #[must_use]
    pub fn drivers() -> Self {
        Self {
            primary: NativeLevel::CertifiedDriverFilePublisher,
            fallbacks: vec![NativeLevel::FilePublisher, NativeLevel::Hash],
            specific_file_name_level: SpecificFileNameLevel::OriginalFileName,
            allow_file_name_fallbacks: true,
            hash_warning_threshold: DEFAULT_HASH_WARNING_THRESHOLD,
        }
    }

    /// Strict Essential Eight profile: `FilePublisher -> Hash` (never falls
    /// back to mutable `FileName` or `FilePath`).
    #[must_use]
    pub fn strict_essential_eight() -> Self {
        Self {
            primary: NativeLevel::FilePublisher,
            fallbacks: vec![NativeLevel::Hash],
            specific_file_name_level: SpecificFileNameLevel::OriginalFileName,
            allow_file_name_fallbacks: true,
            hash_warning_threshold: DEFAULT_HASH_WARNING_THRESHOLD,
        }
    }

    /// Full ordered ladder starting with `primary` followed by `fallbacks`.
    pub fn ladder(&self) -> impl Iterator<Item = NativeLevel> + '_ {
        std::iter::once(self.primary).chain(self.fallbacks.iter().copied())
    }
}

impl Default for TranslationProfile {
    fn default() -> Self {
        Self::default_standard()
    }
}

/// Target operating system capability profile controlling wildcard, macro and
/// policy-format support (#81, #83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetProfile {
    /// Human-readable profile name.
    pub name: String,
    /// Target Windows OS build number floor (for example `26100` for Win11 24H2).
    pub os_build: u32,
    /// Whether this target is a Windows Server edition.
    pub is_server: bool,
    /// Whether this target requires legacy single-policy format (`SiPolicy.p7b`).
    pub single_legacy: bool,
    /// Whether mid-path `*` wildcards are supported (Windows 11+).
    pub supports_mid_path_wildcards: bool,
    /// Whether `?` wildcards are supported in `FilePath` rules (Win11 / Server 2025+).
    pub supports_question_wildcard: bool,
    /// Whether `*`/`?` wildcards are supported in `PackageFamilyName` rules (Win11+).
    pub supports_pfn_wildcards: bool,
    /// Whether per-app `AppIDs` macros are supported (Win10 / Server 2019+).
    pub supports_app_ids: bool,
    /// Whether the 32-active-policy cap has been lifted.
    pub supports_unlimited_policies: bool,
}

impl TargetProfile {
    /// Windows 11 24H2 workstation target.
    #[must_use]
    pub fn win11_24h2() -> Self {
        Self {
            name: "win11-24h2".to_owned(),
            os_build: 26100,
            is_server: false,
            single_legacy: false,
            supports_mid_path_wildcards: true,
            supports_question_wildcard: true,
            supports_pfn_wildcards: true,
            supports_app_ids: true,
            supports_unlimited_policies: true,
        }
    }

    /// Windows 10 22H2 workstation target.
    #[must_use]
    pub fn win10_22h2() -> Self {
        Self {
            name: "win10-22h2".to_owned(),
            os_build: 19045,
            is_server: false,
            single_legacy: false,
            supports_mid_path_wildcards: false,
            supports_question_wildcard: false,
            supports_pfn_wildcards: false,
            supports_app_ids: true,
            supports_unlimited_policies: false,
        }
    }

    /// Windows Server 2022 target.
    #[must_use]
    pub fn server_2022() -> Self {
        Self {
            name: "server-2022".to_owned(),
            os_build: 20348,
            is_server: true,
            single_legacy: false,
            supports_mid_path_wildcards: false,
            supports_question_wildcard: false,
            supports_pfn_wildcards: false,
            supports_app_ids: true,
            supports_unlimited_policies: false,
        }
    }

    /// Windows Server 2025 target.
    #[must_use]
    pub fn server_2025() -> Self {
        Self {
            name: "server-2025".to_owned(),
            os_build: 26100,
            is_server: true,
            single_legacy: false,
            supports_mid_path_wildcards: true,
            supports_question_wildcard: true,
            supports_pfn_wildcards: true,
            supports_app_ids: true,
            supports_unlimited_policies: true,
        }
    }

    /// Windows Server 2019 / 1809 LTSC single-policy target.
    #[must_use]
    pub fn server_2019_legacy() -> Self {
        Self {
            name: "server-2019".to_owned(),
            os_build: 17763,
            is_server: true,
            single_legacy: true,
            supports_mid_path_wildcards: false,
            supports_question_wildcard: false,
            supports_pfn_wildcards: false,
            supports_app_ids: true,
            supports_unlimited_policies: false,
        }
    }

    /// Looks up a named target profile for CLI `--target`.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "win11" | "win11-24h2" | "windows11" => Some(Self::win11_24h2()),
            "win10" | "win10-22h2" | "windows10" => Some(Self::win10_22h2()),
            "server2022" | "server-2022" => Some(Self::server_2022()),
            "server2025" | "server-2025" => Some(Self::server_2025()),
            "server2019" | "server-2019" | "legacy" => Some(Self::server_2019_legacy()),
            _ => None,
        }
    }
}

impl Default for TargetProfile {
    fn default() -> Self {
        Self::win11_24h2()
    }
}

/// How to handle Palisade rules that have no native code integrity equivalent (#81).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnUntranslatable {
    /// Fail compilation with an error.
    Error,
    /// Skip the rule and record it in `CompileReport::untranslatable` with a warning.
    #[default]
    SkipAndWarn,
    /// Skip from native policy and flag the deployment as requiring the Palisade agent/driver.
    RequireAgentEnforcement,
}

/// How to handle path exclusions, which OS code integrity `FilePath` rules do
/// not support natively (#81).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnUnsupportedExclusion {
    /// Reject the rule (default).
    #[default]
    Reject,
    /// Expand the remaining allowed files into hash rules via `FileIdentityStore`.
    ExpandToHashes,
    /// Drop the exclusion and emit a loud warning (widens scope — opt-in only).
    DropExclusionAndWarn,
}

/// Public-key algorithm of an embedded or catalog signature (#81).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureKeyAlgorithm {
    /// RSA (supported natively up to 4096 bits).
    Rsa {
        /// Key modulus length in bits.
        bits: u32,
    },
    /// Elliptic-curve / ECDSA (unsupported for native signer rules; must fall back to hash).
    Ecc,
    /// Other/unknown algorithm.
    Other,
}

/// Digest algorithm used by a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureDigestAlgorithm {
    /// SHA-1 (weak; produces a warning).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384 or stronger.
    Sha384,
}

/// Pure, portable file identity summary supplied to the translator without
/// coupling `palisade-policy` to `palisade-fileid` (#81, ADR 0003).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIdentityRecord {
    /// Logical path or display label.
    pub path: Option<String>,
    /// Flat-file SHA-256 digest (hex).
    pub flat_sha256: Option<String>,
    /// Authenticode SHA-256 image digest (hex).
    pub authenticode_sha256: Option<String>,
    /// Authenticode SHA-1 image digest (hex).
    pub authenticode_sha1: Option<String>,
    /// First-page SHA-256 digest (hex).
    pub page_sha256: Option<String>,
    /// First-page SHA-1 digest (hex).
    pub page_sha1: Option<String>,
    /// Subject Interface Package (SIP) SHA-256 digest for scripts/non-PEs (hex).
    pub sip_sha256: Option<String>,
    /// Whether this file is a script or non-PE (uses SIP hash instead of PE hash).
    pub is_script_or_non_pe: bool,
    /// Whether this file failed Authenticode conformance (falls back to flat SHA-256).
    pub non_conformant_pe: bool,
    /// Whether the file can load in kernel mode.
    pub is_kernel_mode: bool,
    /// Whether the file can load in user mode.
    pub is_user_mode: bool,
    /// Whether the file is a packaged (MSIX/AppX) application.
    pub is_packaged_app: bool,
    /// Whether the signature comes from a catalog rather than embedded.
    pub is_catalog_signed: bool,
    /// Signature key algorithm (`None` means unsigned).
    pub key_algorithm: Option<SignatureKeyAlgorithm>,
    /// Signature digest algorithm.
    pub digest_algorithm: Option<SignatureDigestAlgorithm>,
    /// Leaf certificate subject CN (`CertPublisher`).
    pub leaf_cn: Option<String>,
    /// Leaf certificate TBS hash (hex).
    pub leaf_tbs_hash: Option<String>,
    /// Issuer certificate CN (`Signer/@Name`).
    pub issuer_cn: Option<String>,
    /// Highest provided intermediate (PCA) certificate TBS hash (hex).
    pub pca_tbs_hash: Option<String>,
    /// Optional OS well-known root ID (`0x01..=0x16`) if the chain ends at one.
    pub wellknown_root_id: Option<u8>,
    /// Leaf certificate EKU OIDs.
    pub eku_oids: Vec<String>,
    /// Optional RFC 3339 UTC timestamp string for `SignTimeAfter`.
    pub sign_time_after: Option<String>,
    /// Version-resource `OriginalFileName`.
    pub original_filename: Option<String>,
    /// Version-resource `InternalName`.
    pub internal_name: Option<String>,
    /// Version-resource `FileDescription`.
    pub file_description: Option<String>,
    /// Version-resource `ProductName`.
    pub product_name: Option<String>,
    /// Four-part `FileVersion`.
    pub file_version: Option<VersionEx>,
    /// Packaged app `PackageFamilyName`.
    pub package_family_name: Option<String>,
    /// Packaged app `PackageVersion`.
    pub package_version: Option<VersionEx>,
}

/// Pure lookup trait providing file identity records to the translator (#81).
pub trait FileIdentityStore {
    /// Looks up a file identity record by its SHA-256 digest (flat or Authenticode).
    fn lookup_by_sha256(&self, sha256_lower: &str) -> Option<&FileIdentityRecord>;

    /// Looks up file identity records associated with a Palisade rule ID.
    fn lookup_by_rule_id(&self, rule_id: RuleId) -> Vec<&FileIdentityRecord> {
        let _ = rule_id;
        Vec::new()
    }

    /// Looks up file identity records under a given path prefix (used for
    /// `OnUnsupportedExclusion::ExpandToHashes`).
    fn lookup_by_path_prefix(&self, path_prefix: &str) -> Vec<&FileIdentityRecord> {
        let _ = path_prefix;
        Vec::new()
    }
}

/// Empty identity store used when translating purely from policy rule criteria.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmptyFileIdentityStore;

impl FileIdentityStore for EmptyFileIdentityStore {
    fn lookup_by_sha256(&self, _sha256_lower: &str) -> Option<&FileIdentityRecord> {
        None
    }
}

/// In-memory [`FileIdentityStore`] backed by maps of hashes and rule IDs.
#[derive(Clone, Debug, Default)]
pub struct InMemoryFileIdentityStore {
    by_sha256: BTreeMap<String, FileIdentityRecord>,
    by_rule: BTreeMap<RuleId, Vec<FileIdentityRecord>>,
}

impl InMemoryFileIdentityStore {
    /// Registers a file identity record indexed by its SHA-256 hashes.
    pub fn insert(&mut self, record: FileIdentityRecord) {
        if let Some(h) = &record.flat_sha256 {
            self.by_sha256
                .insert(h.to_ascii_lowercase(), record.clone());
        }
        if let Some(h) = &record.authenticode_sha256 {
            self.by_sha256
                .insert(h.to_ascii_lowercase(), record.clone());
        }
    }

    /// Associates a file identity record with a specific Palisade rule ID.
    pub fn insert_for_rule(&mut self, rule_id: RuleId, record: FileIdentityRecord) {
        self.insert(record.clone());
        self.by_rule.entry(rule_id).or_default().push(record);
    }
}

impl FileIdentityStore for InMemoryFileIdentityStore {
    fn lookup_by_sha256(&self, sha256_lower: &str) -> Option<&FileIdentityRecord> {
        self.by_sha256.get(&sha256_lower.to_ascii_lowercase())
    }

    fn lookup_by_rule_id(&self, rule_id: RuleId) -> Vec<&FileIdentityRecord> {
        self.by_rule
            .get(&rule_id)
            .map(|v| v.iter().collect())
            .unwrap_or_default()
    }

    fn lookup_by_path_prefix(&self, path_prefix: &str) -> Vec<&FileIdentityRecord> {
        let prefix = path_prefix.trim_end_matches('*').to_ascii_lowercase();
        self.by_sha256
            .values()
            .filter(|rec| {
                rec.path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().starts_with(&prefix))
            })
            .collect()
    }
}

/// Records one step down a fallback ladder during translation (#81).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackRecord {
    /// Optional producing Palisade rule ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palisade_rule_id: Option<RuleId>,
    /// File path or label if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Level that could not be satisfied.
    pub from: NativeLevel,
    /// Level that was ultimately selected (or next attempted).
    pub to: NativeLevel,
    /// Why the fallback was taken (e.g. `unsigned`, `ECC signature`, `missing OriginalFileName`).
    pub reason: String,
}

/// A Palisade rule that cannot be faithfully represented in native code
/// integrity policy (#81).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntranslatableRule {
    /// The Palisade rule ID.
    pub palisade_rule_id: RuleId,
    /// Why the rule cannot be translated natively.
    pub reason: String,
    /// Actionable suggestion for the operator.
    pub suggestion: String,
}

/// Summary report emitted alongside every compiled [`CiPolicy`] (#81, #84).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompileReport {
    /// Number of Palisade rules successfully translated.
    pub translated_rules: usize,
    /// Ordered record of every fallback step taken.
    pub fallbacks: Vec<FallbackRecord>,
    /// Rules that could not be translated natively.
    pub untranslatable: Vec<UntranslatableRule>,
    /// Non-fatal lint and compatibility warnings.
    pub warnings: Vec<String>,
    /// True when `OnUntranslatable::RequireAgentEnforcement` left rules for
    /// the Palisade agent/driver to enforce.
    pub requires_agent_enforcement: bool,
    /// Reminder of fields dropped during lossy binary compilation (#84).
    pub lossy_fields_dropped: Vec<String>,
}

/// Configuration for [`translate_policy`].
#[derive(Clone, Debug)]
pub struct TranslateOptions {
    /// Desired enforcement mode (`Audit` sets option 3; `Enforce` omits it).
    pub mode: Mode,
    /// Level and fallback chain profile.
    pub profile: TranslationProfile,
    /// Target OS capability profile.
    pub target: TargetProfile,
    /// Behaviour when encountering an untranslatable rule.
    pub on_untranslatable: OnUntranslatable,
    /// Behaviour when encountering a path rule with unsupported exclusions.
    pub on_unsupported_exclusion: OnUnsupportedExclusion,
    /// Explicit policy GUID (otherwise derived deterministically from policy ID + mode).
    pub policy_id: Option<Guid>,
    /// Explicit base policy GUID (for supplementals).
    pub base_policy_id: Option<Guid>,
    /// Policy type (`Base`, `Supplemental`, `AppIdTagging`).
    pub policy_type: PolicyType,
    /// Whether to emit user-mode code integrity (option 0, default `true`).
    pub enable_umci: bool,
    /// Whether to allow unsigned policies (option 6, default `true`).
    pub unsigned_policy: bool,
    /// Whether to allow supplemental policies (option 17, default `false`).
    pub allow_supplemental: bool,
    /// Whether to enable update-without-reboot (option 16, default `true` on 1709+).
    pub update_no_reboot: bool,
    /// Whether to allow unsupported/reserved options.
    pub allow_unsupported_options: bool,
}

impl Default for TranslateOptions {
    fn default() -> Self {
        Self {
            mode: Mode::Audit,
            profile: TranslationProfile::default_standard(),
            target: TargetProfile::default(),
            on_untranslatable: OnUntranslatable::SkipAndWarn,
            on_unsupported_exclusion: OnUnsupportedExclusion::Reject,
            policy_id: None,
            base_policy_id: None,
            policy_type: PolicyType::Base,
            enable_umci: true,
            unsigned_policy: true,
            allow_supplemental: false,
            update_no_reboot: true,
            allow_unsupported_options: false,
        }
    }
}

/// Error returned when translation fails closed (#81).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranslateError {
    /// Metadata or option validation error.
    InvalidMetadata(Vec<String>),
    /// One or more untranslatable rules with `OnUntranslatable::Error`.
    Untranslatable(Vec<UntranslatableRule>),
    /// Mixing PFN rules with packaged-app signer rules under one base (#81).
    PfnExclusivityViolation(String),
    /// User-mode rules were emitted without option 0 (`EnabledUmci`).
    UserModeWithoutUmci,
    /// Unsupported root certificate level (non-well-known root).
    UnsupportedRootCertificate(String),
    /// Invalid version operator or range.
    InvalidVersion(String),
    /// Unsupported path exclusion with `OnUnsupportedExclusion::Reject`.
    UnsupportedExclusion {
        /// Rule ID.
        rule_id: RuleId,
        /// Explanation.
        detail: String,
    },
}

impl fmt::Display for TranslateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMetadata(errs) => write!(f, "invalid policy metadata: {}", errs.join("; ")),
            Self::Untranslatable(items) => {
                write!(f, "{} untranslatable rule(s): ", items.len())?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{} ({})", item.palisade_rule_id, item.reason)?;
                }
                Ok(())
            }
            Self::PfnExclusivityViolation(msg) => write!(f, "PFN exclusivity violation: {msg}"),
            Self::UserModeWithoutUmci => f.write_str(
                "user-mode rules were emitted without option 0 (Enabled:UMCI); enable UMCI or restrict to kernel rules",
            ),
            Self::UnsupportedRootCertificate(msg) => {
                write!(f, "unsupported RootCertificate level: {msg}")
            }
            Self::InvalidVersion(msg) => write!(f, "invalid version constraint: {msg}"),
            Self::UnsupportedExclusion { rule_id, detail } => {
                write!(f, "rule {rule_id}: unsupported path exclusion ({detail})")
            }
        }
    }
}

impl std::error::Error for TranslateError {}

/// Native version bounds `(minimum_file_version, maximum_file_version)` encoding
/// the exact OS code integrity allow/deny asymmetry (#81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeVersionRange {
    /// `@MinimumFileVersion`.
    pub min: Option<VersionEx>,
    /// `@MaximumFileVersion`.
    pub max: Option<VersionEx>,
}

/// Maps a Palisade version operator and operands onto native `MinimumFileVersion`
/// and `MaximumFileVersion` attributes, preserving exact OS asymmetry (#81):
///
/// - Allow with both min and max: inclusive `[min, max]`.
/// - Allow with min only: `>= min`.
/// - Allow with max only: `<= max`.
/// - Deny with no version: `min = Some(65535.65535.65535.65535)` (`<= MAX`).
/// - Deny with min only: `<= min`.
/// - Deny with max only: `>= max` (or equivalent inclusive `[min, MAX]` pair).
/// - Deny with both min and max: inclusive `[min, max]`.
pub fn map_version_constraint(
    operator: Option<Operator>,
    values: &[String],
    is_deny: bool,
) -> Result<NativeVersionRange, TranslateError> {
    let parse_ver = |s: &str| -> Result<VersionEx, TranslateError> {
        parse_flexible_version(s).ok_or_else(|| {
            TranslateError::InvalidVersion(format!("cannot parse `{s}` as a four-part version"))
        })
    };

    let Some(op) = operator else {
        return Ok(if is_deny {
            NativeVersionRange {
                min: Some(VersionEx::MAX),
                max: None,
            }
        } else {
            NativeVersionRange {
                min: None,
                max: None,
            }
        });
    };

    match op {
        Operator::VersionEq | Operator::Equals => {
            let v =
                parse_ver(values.first().ok_or_else(|| {
                    TranslateError::InvalidVersion("missing version value".into())
                })?)?;
            Ok(NativeVersionRange {
                min: Some(v),
                max: Some(v),
            })
        }
        Operator::VersionGe => {
            let v =
                parse_ver(values.first().ok_or_else(|| {
                    TranslateError::InvalidVersion("missing version value".into())
                })?)?;
            if is_deny {
                // Deny >= v: emit inclusive [v, 65535.65535.65535.65535] pair.
                Ok(NativeVersionRange {
                    min: Some(v),
                    max: Some(VersionEx::MAX),
                })
            } else {
                Ok(NativeVersionRange {
                    min: Some(v),
                    max: None,
                })
            }
        }
        Operator::VersionGt => {
            let v =
                parse_ver(values.first().ok_or_else(|| {
                    TranslateError::InvalidVersion("missing version value".into())
                })?)?;
            let next = v.checked_next().ok_or_else(|| {
                TranslateError::InvalidVersion(
                    "version_gt 65535.65535.65535.65535 is unsatisfiable".into(),
                )
            })?;
            if is_deny {
                Ok(NativeVersionRange {
                    min: Some(next),
                    max: Some(VersionEx::MAX),
                })
            } else {
                Ok(NativeVersionRange {
                    min: Some(next),
                    max: None,
                })
            }
        }
        Operator::VersionLe => {
            let v =
                parse_ver(values.first().ok_or_else(|| {
                    TranslateError::InvalidVersion("missing version value".into())
                })?)?;
            if is_deny {
                // Deny with min-only means `<= min` natively!
                Ok(NativeVersionRange {
                    min: Some(v),
                    max: None,
                })
            } else {
                Ok(NativeVersionRange {
                    min: None,
                    max: Some(v),
                })
            }
        }
        Operator::VersionLt => {
            let v =
                parse_ver(values.first().ok_or_else(|| {
                    TranslateError::InvalidVersion("missing version value".into())
                })?)?;
            let prev = v.checked_prev().ok_or_else(|| {
                TranslateError::InvalidVersion("version_lt 0.0.0.0 is unsatisfiable".into())
            })?;
            if is_deny {
                Ok(NativeVersionRange {
                    min: Some(prev),
                    max: None,
                })
            } else {
                Ok(NativeVersionRange {
                    min: None,
                    max: Some(prev),
                })
            }
        }
        Operator::VersionBetween => {
            if values.len() != 2 {
                return Err(TranslateError::InvalidVersion(
                    "version_between requires exactly 2 values".into(),
                ));
            }
            let lo = parse_ver(&values[0])?;
            let hi = parse_ver(&values[1])?;
            if lo > hi {
                return Err(TranslateError::InvalidVersion(format!(
                    "version_between lower bound {lo} exceeds upper bound {hi}"
                )));
            }
            Ok(NativeVersionRange {
                min: Some(lo),
                max: Some(hi),
            })
        }
        other => Err(TranslateError::InvalidVersion(format!(
            "unsupported version operator `{other:?}`"
        ))),
    }
}

/// Evaluates whether `actual` matches a native code integrity version range,
/// modeling the exact native allow/deny asymmetry for tests and verification.
#[must_use]
pub fn native_version_matches(range: NativeVersionRange, is_deny: bool, actual: VersionEx) -> bool {
    match (range.min, range.max) {
        (Some(lo), Some(hi)) => actual >= lo && actual <= hi,
        (Some(bound), None) => {
            if is_deny {
                actual <= bound
            } else {
                actual >= bound
            }
        }
        (None, Some(bound)) => {
            if is_deny {
                actual >= bound
            } else {
                actual <= bound
            }
        }
        (None, None) => true,
    }
}

/// Parses 1-to-4-part dotted version strings (`1.2` -> `1.2.0.0`).
#[must_use]
pub fn parse_flexible_version(s: &str) -> Option<VersionEx> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = [0_u16; 4];
    for (slot, part) in nums.iter_mut().zip(parts) {
        *slot = part.parse::<u16>().ok()?;
    }
    Some(VersionEx::new(nums[0], nums[1], nums[2], nums[3]))
}

/// Validates a `FilePath` pattern against the target OS profile's wildcard and
/// macro rules (#81).
pub fn validate_native_file_path(path: &str, target: &TargetProfile) -> Result<(), String> {
    // Reject unsupported %VAR% macros.
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(end_rel) = path[i + 1..].find('%')
        {
            let macro_token = &path[i..=i + 1 + end_rel];
            let upper = macro_token.to_ascii_uppercase();
            if !NATIVE_PATH_MACROS.contains(&upper.as_str()) {
                return Err(format!(
                    "path variable `{macro_token}` has no native code integrity equivalent (supported: %OSDRIVE%, %WINDIR%, %SYSTEM32%)"
                ));
            }
            i += end_rel + 2;
            continue;
        }
        i += 1;
    }

    if path.contains('?') && !target.supports_question_wildcard {
        return Err(format!(
            "`?` wildcard in FilePath `{path}` requires Windows 11 / Server 2025+ (target `{}` is build {})",
            target.name, target.os_build
        ));
    }

    let star_positions: Vec<usize> = path.match_indices('*').map(|(idx, _)| idx).collect();
    if !star_positions.is_empty() && !target.supports_mid_path_wildcards {
        if star_positions.len() > 1 {
            return Err(format!(
                "multiple `*` wildcards in `{path}` require Windows 11+ (target `{}` allows a single leading or trailing wildcard)",
                target.name
            ));
        }
        let pos = star_positions[0];
        let at_start = pos == 0;
        let at_end = pos + 1 == path.len();
        if !at_start && !at_end {
            return Err(format!(
                "mid-path wildcard in `{path}` requires Windows 11+ (target `{}` only supports leading or trailing `*`)",
                target.name
            ));
        }
    }
    Ok(())
}

/// Validates a `PackageFamilyName` value against target wildcard rules (#81).
pub fn validate_pfn_pattern(pfn: &str, target: &TargetProfile) -> Result<(), String> {
    if (pfn.contains('*') || pfn.contains('?')) && !target.supports_pfn_wildcards {
        return Err(format!(
            "wildcards in PackageFamilyName `{pfn}` require Windows 11+ (target `{}`)",
            target.name
        ));
    }
    Ok(())
}

/// Result of attempting to translate one [`FileIdentityRecord`] through a
/// [`TranslationProfile`] fallback chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileTranslationOutcome {
    /// Selected native level that succeeded.
    pub selected_level: NativeLevel,
    /// Fallback steps recorded while walking the ladder.
    pub fallbacks: Vec<FallbackRecord>,
    /// Warnings generated (for example weak SHA-1, FileName-only, LeafCertificate).
    pub warnings: Vec<String>,
}

/// Translates a [`FileIdentityRecord`] into rules/signers inside `policy` using
/// the ordered fallback chain in `profile` (#81).
pub fn translate_file_record(
    policy: &mut CiPolicy,
    ids: &mut IdGenerator,
    record: &FileIdentityRecord,
    is_deny: bool,
    profile: &TranslationProfile,
    target: &TargetProfile,
    backref: Option<RuleBackref>,
) -> Result<FileTranslationOutcome, TranslateError> {
    let mut fallbacks = Vec::new();
    let mut warnings = Vec::new();
    let mut pending_reasons: Vec<(NativeLevel, String)> = Vec::new();

    if record.digest_algorithm == Some(SignatureDigestAlgorithm::Sha1) {
        warnings.push(format!(
            "file {} uses a weak SHA-1 signature",
            record.path.as_deref().unwrap_or("<unknown>")
        ));
    }

    let levels: Vec<NativeLevel> = profile.ladder().collect();
    for level in levels {
        match try_emit_level(
            policy,
            ids,
            record,
            is_deny,
            level,
            profile,
            target,
            backref.clone(),
            &mut warnings,
        )? {
            Ok(()) => {
                for (from, reason) in pending_reasons {
                    fallbacks.push(FallbackRecord {
                        palisade_rule_id: backref.as_ref().map(|b| b.palisade_rule_id),
                        subject: record.path.clone(),
                        from,
                        to: level,
                        reason,
                    });
                }
                return Ok(FileTranslationOutcome {
                    selected_level: level,
                    fallbacks,
                    warnings,
                });
            }
            Err(reason) => {
                pending_reasons.push((level, reason));
            }
        }
    }

    let last_reason = pending_reasons.last().map_or_else(
        || "no fallback level satisfied".to_owned(),
        |(_, r)| r.clone(),
    );
    Err(TranslateError::InvalidMetadata(vec![format!(
        "no level in translation profile succeeded for {}: {last_reason}",
        record.path.as_deref().unwrap_or("<unknown>")
    )]))
}

#[allow(clippy::too_many_arguments)]
fn try_emit_level(
    policy: &mut CiPolicy,
    ids: &mut IdGenerator,
    rec: &FileIdentityRecord,
    is_deny: bool,
    level: NativeLevel,
    profile: &TranslationProfile,
    target: &TargetProfile,
    backref: Option<RuleBackref>,
    warnings: &mut Vec<String>,
) -> Result<Result<(), String>, TranslateError> {
    let scenarios = target_scenarios_for_record(rec, is_deny);
    match level {
        NativeLevel::Hash => {
            let emitted = emit_hashes_for_record(policy, ids, rec, is_deny, &scenarios, backref);
            if emitted == 0 {
                return Ok(Err("no cryptographic hash available".to_owned()));
            }
            Ok(Ok(()))
        }
        NativeLevel::FileName => {
            let Some((attr_field, attr_val)) = select_file_name_attr(rec, profile) else {
                return Ok(Err("no version-resource file name attribute".to_owned()));
            };
            warnings.push(
                "FileName-only rule is mutable and not suitable for Essential Eight compliance (ISM-1471)."
                    .to_owned(),
            );
            let kind = if is_deny {
                FileRuleKind::Deny
            } else {
                FileRuleKind::Allow
            };
            let key = format!("filename:{}:{attr_field:?}:{attr_val}", kind.xml_tag());
            let rule_id = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rule_id.clone(), kind);
            apply_specific_name(&mut fr, attr_field, attr_val);
            if is_deny {
                fr.minimum_file_version = Some(VersionEx::MAX);
            }
            fr.backref = backref;
            policy.file_rules.push(fr);
            for sc in scenarios {
                add_file_rule_ref(policy, sc, &rule_id);
            }
            Ok(Ok(()))
        }
        NativeLevel::FilePath => {
            if rec.is_kernel_mode && !rec.is_user_mode {
                return Ok(Err(
                    "FilePath rules are user-mode only and never emitted into kernel scenario"
                        .to_owned(),
                ));
            }
            let Some(path) = rec.path.as_deref() else {
                return Ok(Err("missing file path".to_owned()));
            };
            if let Err(reason) = validate_native_file_path(path, target) {
                return Ok(Err(reason));
            }
            let kind = if is_deny {
                FileRuleKind::Deny
            } else {
                FileRuleKind::Allow
            };
            let key = format!("filepath:{}:{path}", kind.xml_tag());
            let rule_id = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rule_id.clone(), kind);
            fr.file_path = Some(path.to_owned());
            fr.backref = backref;
            policy.file_rules.push(fr);
            add_file_rule_ref(policy, SCENARIO_USER, &rule_id);
            Ok(Ok(()))
        }
        NativeLevel::PackageFamilyName => {
            let Some(pfn) = rec.package_family_name.as_deref() else {
                return Ok(Err("missing PackageFamilyName".to_owned()));
            };
            if let Err(reason) = validate_pfn_pattern(pfn, target) {
                return Ok(Err(reason));
            }
            let kind = if is_deny {
                FileRuleKind::Deny
            } else {
                FileRuleKind::Allow
            };
            let key = format!("pfn:{}:{pfn}", kind.xml_tag());
            let rule_id = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rule_id.clone(), kind);
            fr.package_family_name = Some(pfn.to_owned());
            fr.package_version = Some(rec.package_version.unwrap_or(VersionEx::ZERO));
            fr.backref = backref;
            policy.file_rules.push(fr);
            add_file_rule_ref(policy, SCENARIO_USER, &rule_id);
            Ok(Ok(()))
        }
        NativeLevel::RootCertificate => {
            if let Err(reason) = check_crypto_limits(rec) {
                return Ok(Err(reason));
            }
            let Some(root_id) = rec.wellknown_root_id else {
                return Err(TranslateError::UnsupportedRootCertificate(
                    "RootCertificate level is only supported for OS well-known roots (0x01-0x16); use PcaCertificate instead"
                        .to_owned(),
                ));
            };
            if !WELLKNOWN_ROOT_IDS.iter().any(|(id, _)| *id == root_id) {
                return Err(TranslateError::UnsupportedRootCertificate(format!(
                    "well-known root ID 0x{root_id:02X} is outside 0x01..=0x16; use PcaCertificate instead"
                )));
            }
            let signer = Signer {
                id: String::new(),
                name: rec
                    .issuer_cn
                    .clone()
                    .unwrap_or_else(|| format!("WellknownRoot_{root_id:02X}")),
                sign_time_after: rec.sign_time_after.clone(),
                cert_root: CertRoot::Wellknown(root_id),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: None,
                cert_oem_id: None,
                file_attrib_refs: Vec::new(),
                comment: None,
                origin: Origin::Palisade,
                backref,
            };
            let sid = upsert_signer(policy, ids, signer);
            attach_signer_to_scenarios(policy, &sid, is_deny, &scenarios);
            Ok(Ok(()))
        }
        NativeLevel::LeafCertificate => {
            if let Err(reason) = check_crypto_limits(rec) {
                return Ok(Err(reason));
            }
            let Some(leaf_tbs) = rec.leaf_tbs_hash.as_deref() else {
                return Ok(Err("missing leaf certificate TBS hash".to_owned()));
            };
            warnings.push(
                "LeafCertificate rules break whenever the leaf certificate expires or rotates."
                    .to_owned(),
            );
            let signer = Signer {
                id: String::new(),
                name: rec
                    .leaf_cn
                    .clone()
                    .or_else(|| rec.issuer_cn.clone())
                    .unwrap_or_else(|| "LeafCertificate".to_owned()),
                sign_time_after: rec.sign_time_after.clone(),
                cert_root: CertRoot::Tbs(leaf_tbs.to_ascii_uppercase()),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: None,
                cert_oem_id: None,
                file_attrib_refs: Vec::new(),
                comment: None,
                origin: Origin::Palisade,
                backref,
            };
            let sid = upsert_signer(policy, ids, signer);
            attach_signer_to_scenarios(policy, &sid, is_deny, &scenarios);
            Ok(Ok(()))
        }
        NativeLevel::PcaCertificate => {
            if let Err(reason) = check_crypto_limits(rec) {
                return Ok(Err(reason));
            }
            let Some(pca_tbs) = rec.pca_tbs_hash.as_deref() else {
                return Ok(Err("missing PCA intermediate TBS hash".to_owned()));
            };
            let signer = Signer {
                id: String::new(),
                name: rec
                    .issuer_cn
                    .clone()
                    .unwrap_or_else(|| "PcaCertificate".to_owned()),
                sign_time_after: rec.sign_time_after.clone(),
                cert_root: CertRoot::Tbs(pca_tbs.to_ascii_uppercase()),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: None,
                cert_oem_id: None,
                file_attrib_refs: Vec::new(),
                comment: None,
                origin: Origin::Palisade,
                backref,
            };
            let sid = upsert_signer(policy, ids, signer);
            attach_signer_to_scenarios(policy, &sid, is_deny, &scenarios);
            Ok(Ok(()))
        }
        NativeLevel::Publisher | NativeLevel::SignedVersion | NativeLevel::FilePublisher => {
            if let Err(reason) = check_crypto_limits(rec) {
                return Ok(Err(reason));
            }
            let Some(pca_tbs) = rec.pca_tbs_hash.as_deref() else {
                return Ok(Err("missing PCA intermediate TBS hash".to_owned()));
            };
            let Some(leaf_cn) = rec.leaf_cn.as_deref() else {
                return Ok(Err("missing leaf publisher CN".to_owned()));
            };

            let mut attrib_refs = Vec::new();
            if matches!(
                level,
                NativeLevel::SignedVersion | NativeLevel::FilePublisher
            ) {
                let Some(ver) = rec.file_version else {
                    return Ok(Err("no version resource".to_owned()));
                };
                let (attr_field, attr_val) = if level == NativeLevel::FilePublisher {
                    let Some(sel) = select_file_name_attr(rec, profile) else {
                        return Ok(Err("missing OriginalFileName".to_owned()));
                    };
                    (Some(sel.0), Some(sel.1))
                } else {
                    (None, None)
                };
                let key = format!(
                    "fa:{pca_tbs}:{leaf_cn}:{:?}:{:?}:{ver}",
                    attr_field, attr_val
                );
                let fa_id = ids.file_attrib_id(&key);
                let mut fa = FileRule::new(fa_id.clone(), FileRuleKind::FileAttrib);
                if let (Some(field), Some(val)) = (attr_field, attr_val) {
                    apply_specific_name(&mut fa, field, val);
                }
                fa.minimum_file_version = Some(ver);
                fa.backref = backref.clone();
                policy.file_rules.push(fa);
                attrib_refs.push(fa_id);
            }

            let signer = Signer {
                id: String::new(),
                name: rec.issuer_cn.clone().unwrap_or_else(|| leaf_cn.to_owned()),
                sign_time_after: rec.sign_time_after.clone(),
                cert_root: CertRoot::Tbs(pca_tbs.to_ascii_uppercase()),
                cert_ekus: Vec::new(),
                cert_issuer: None,
                cert_publisher: Some(leaf_cn.to_owned()),
                cert_oem_id: None,
                file_attrib_refs: attrib_refs,
                comment: None,
                origin: Origin::Palisade,
                backref,
            };
            let sid = upsert_signer(policy, ids, signer);
            attach_signer_to_scenarios(policy, &sid, is_deny, &scenarios);
            Ok(Ok(()))
        }
        NativeLevel::CertifiedDriver
        | NativeLevel::CertifiedDriverPublisher
        | NativeLevel::CertifiedDriverFilePublisher => {
            if let Err(reason) = check_crypto_limits(rec) {
                return Ok(Err(reason));
            }
            if !rec.eku_oids.iter().any(|o| o == CERTIFIED_DRIVER_EKU_OID) {
                return Ok(Err("missing hardware-certification EKU".to_owned()));
            }
            let Some(pca_tbs) = rec.pca_tbs_hash.as_deref() else {
                return Ok(Err("missing PCA intermediate TBS hash".to_owned()));
            };
            let leaf_cn = if level != NativeLevel::CertifiedDriver {
                let Some(cn) = rec.leaf_cn.as_deref() else {
                    return Ok(Err("missing leaf publisher CN".to_owned()));
                };
                Some(cn.to_owned())
            } else {
                None
            };
            let mut attrib_refs = Vec::new();
            if level == NativeLevel::CertifiedDriverFilePublisher {
                let Some(ver) = rec.file_version else {
                    return Ok(Err("no version resource".to_owned()));
                };
                let Some((attr_field, attr_val)) = select_file_name_attr(rec, profile) else {
                    return Ok(Err("missing OriginalFileName".to_owned()));
                };
                let key = format!("fa:certdrv:{pca_tbs}:{attr_val}:{ver}");
                let fa_id = ids.file_attrib_id(&key);
                let mut fa = FileRule::new(fa_id.clone(), FileRuleKind::FileAttrib);
                apply_specific_name(&mut fa, attr_field, attr_val);
                fa.minimum_file_version = Some(ver);
                fa.backref = backref.clone();
                policy.file_rules.push(fa);
                attrib_refs.push(fa_id);
            }

            let eku_id = ensure_certified_driver_eku(policy, ids);
            let signer = Signer {
                id: String::new(),
                name: rec
                    .issuer_cn
                    .clone()
                    .or_else(|| leaf_cn.clone())
                    .unwrap_or_else(|| "CertifiedDriver".to_owned()),
                sign_time_after: rec.sign_time_after.clone(),
                cert_root: CertRoot::Tbs(pca_tbs.to_ascii_uppercase()),
                cert_ekus: vec![eku_id],
                cert_issuer: None,
                cert_publisher: leaf_cn,
                cert_oem_id: None,
                file_attrib_refs: attrib_refs,
                comment: None,
                origin: Origin::Palisade,
                backref,
            };
            let sid = upsert_signer(policy, ids, signer);
            let drv_scenarios = if rec.is_user_mode {
                vec![SCENARIO_KERNEL, SCENARIO_USER]
            } else {
                vec![SCENARIO_KERNEL]
            };
            attach_signer_to_scenarios(policy, &sid, is_deny, &drv_scenarios);
            Ok(Ok(()))
        }
    }
}

fn check_crypto_limits(rec: &FileIdentityRecord) -> Result<(), String> {
    match rec.key_algorithm {
        None => Err("unsigned".to_owned()),
        Some(SignatureKeyAlgorithm::Ecc) => Err("ECC signature".to_owned()),
        Some(SignatureKeyAlgorithm::Other) => Err("unsupported signature key algorithm".to_owned()),
        Some(SignatureKeyAlgorithm::Rsa { bits }) if bits > 4096 => {
            Err(format!("RSA key size {bits} exceeds 4096-bit native limit"))
        }
        Some(SignatureKeyAlgorithm::Rsa { .. }) => Ok(()),
    }
}

fn select_file_name_attr(
    rec: &FileIdentityRecord,
    profile: &TranslationProfile,
) -> Option<(SpecificFileNameLevel, String)> {
    let pick = |lvl: SpecificFileNameLevel| -> Option<(SpecificFileNameLevel, String)> {
        match lvl {
            SpecificFileNameLevel::OriginalFileName => rec
                .original_filename
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
            SpecificFileNameLevel::InternalName => rec
                .internal_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
            SpecificFileNameLevel::FileDescription => rec
                .file_description
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
            SpecificFileNameLevel::ProductName => rec
                .product_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
            SpecificFileNameLevel::PackageFamilyName => rec
                .package_family_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
            SpecificFileNameLevel::FilePath => rec
                .path
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| (lvl, s.to_owned())),
        }
    };

    if let Some(found) = pick(profile.specific_file_name_level) {
        return Some(found);
    }
    if profile.allow_file_name_fallbacks {
        for lvl in [
            SpecificFileNameLevel::OriginalFileName,
            SpecificFileNameLevel::InternalName,
            SpecificFileNameLevel::FileDescription,
            SpecificFileNameLevel::ProductName,
        ] {
            if let Some(found) = pick(lvl) {
                return Some(found);
            }
        }
    }
    None
}

fn apply_specific_name(fr: &mut FileRule, level: SpecificFileNameLevel, val: String) {
    match level {
        SpecificFileNameLevel::OriginalFileName => fr.file_name = Some(val),
        SpecificFileNameLevel::InternalName => fr.internal_name = Some(val),
        SpecificFileNameLevel::FileDescription => fr.file_description = Some(val),
        SpecificFileNameLevel::ProductName => fr.product_name = Some(val),
        SpecificFileNameLevel::PackageFamilyName => fr.package_family_name = Some(val),
        SpecificFileNameLevel::FilePath => fr.file_path = Some(val),
    }
}

fn target_scenarios_for_record(rec: &FileIdentityRecord, is_deny: bool) -> Vec<u32> {
    if is_deny {
        if rec.is_user_mode && !rec.is_kernel_mode {
            vec![SCENARIO_USER]
        } else {
            vec![SCENARIO_KERNEL, SCENARIO_USER]
        }
    } else if rec.is_kernel_mode && rec.is_user_mode {
        vec![SCENARIO_KERNEL, SCENARIO_USER]
    } else if rec.is_kernel_mode {
        vec![SCENARIO_KERNEL]
    } else if rec.is_user_mode {
        vec![SCENARIO_USER]
    } else {
        // Unknown load context: emit separate kernel and user copies (#81).
        vec![SCENARIO_KERNEL, SCENARIO_USER]
    }
}

fn emit_hashes_for_record(
    policy: &mut CiPolicy,
    ids: &mut IdGenerator,
    rec: &FileIdentityRecord,
    is_deny: bool,
    scenarios: &[u32],
    backref: Option<RuleBackref>,
) -> usize {
    let mut hashes: Vec<(&'static str, String)> = Vec::new();
    if rec.is_script_or_non_pe {
        if let Some(h) = &rec.sip_sha256 {
            hashes.push(("sip_sha256", h.to_ascii_uppercase()));
        } else if let Some(h) = &rec.flat_sha256 {
            hashes.push(("flat_sha256", h.to_ascii_uppercase()));
        }
    } else if rec.non_conformant_pe {
        if let Some(h) = &rec.flat_sha256 {
            hashes.push(("flat_sha256", h.to_ascii_uppercase()));
        }
    } else {
        if let Some(h) = &rec.authenticode_sha256 {
            hashes.push(("auth_sha256", h.to_ascii_uppercase()));
        }
        if let Some(h) = &rec.authenticode_sha1 {
            hashes.push(("auth_sha1", h.to_ascii_uppercase()));
        }
        if let Some(h) = &rec.page_sha256 {
            hashes.push(("page_sha256", h.to_ascii_uppercase()));
        }
        if let Some(h) = &rec.page_sha1 {
            hashes.push(("page_sha1", h.to_ascii_uppercase()));
        }
        if hashes.is_empty()
            && let Some(h) = &rec.flat_sha256
        {
            hashes.push(("flat_sha256", h.to_ascii_uppercase()));
        }
    }

    let kind = if is_deny {
        FileRuleKind::Deny
    } else {
        FileRuleKind::Allow
    };
    let mut count = 0;
    for &sc in scenarios {
        for (tag, hex_val) in &hashes {
            let key = format!("hash:{}:{sc}:{tag}:{hex_val}", kind.xml_tag());
            let rule_id = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rule_id.clone(), kind);
            fr.friendly_name = Some(format!(
                "{} ({tag})",
                rec.path.as_deref().unwrap_or("Hash rule")
            ));
            fr.hash = Some(hex_val.clone());
            fr.backref = backref.clone();
            policy.file_rules.push(fr);
            add_file_rule_ref(policy, sc, &rule_id);
            count += 1;
        }
    }
    count
}

fn ensure_certified_driver_eku(policy: &mut CiPolicy, ids: &mut IdGenerator) -> String {
    if let Some(existing) = policy
        .ekus
        .iter()
        .find(|e| e.value_hex.eq_ignore_ascii_case(CERTIFIED_DRIVER_EKU_HEX))
    {
        return existing.id.clone();
    }
    let id = ids.eku_id(CERTIFIED_DRIVER_EKU_HEX);
    policy.ekus.push(Eku {
        id: id.clone(),
        friendly_name: Some("Hardware Certified Driver EKU".to_owned()),
        value_hex: CERTIFIED_DRIVER_EKU_HEX.to_owned(),
        comment: None,
        origin: Origin::Palisade,
        backref: None,
    });
    id
}

/// Inserts a signer into `policy.signers`, deduplicating identical signers and
/// merging their `FileAttribRef` lists (#81).
fn upsert_signer(policy: &mut CiPolicy, ids: &mut IdGenerator, mut signer: Signer) -> String {
    if let Some(existing) = policy.signers.iter_mut().find(|s| s.same_identity(&signer)) {
        for fa in signer.file_attrib_refs {
            if !existing.file_attrib_refs.contains(&fa) {
                existing.file_attrib_refs.push(fa);
            }
        }
        return existing.id.clone();
    }
    let key = format!(
        "signer:{:?}:{:?}:{:?}:{:?}:{:?}",
        signer.cert_root,
        signer.cert_ekus,
        signer.cert_issuer,
        signer.cert_publisher,
        signer.sign_time_after
    );
    signer.id = ids.signer_id(&key);
    let id = signer.id.clone();
    policy.signers.push(signer);
    id
}

fn attach_signer_to_scenarios(
    policy: &mut CiPolicy,
    signer_id: &str,
    is_deny: bool,
    scenarios: &[u32],
) {
    for &sc in scenarios {
        if let Some(scenario) = policy.scenarios.iter_mut().find(|s| s.value == sc) {
            if is_deny {
                if !scenario
                    .product_signers
                    .denied_signers
                    .iter()
                    .any(|d| d.signer_id == signer_id)
                {
                    scenario.product_signers.denied_signers.push(DeniedSigner {
                        signer_id: signer_id.to_owned(),
                        except_allow_rules: Vec::new(),
                    });
                }
            } else if !scenario
                .product_signers
                .allowed_signers
                .iter()
                .any(|a| a.signer_id == signer_id)
            {
                scenario
                    .product_signers
                    .allowed_signers
                    .push(AllowedSigner {
                        signer_id: signer_id.to_owned(),
                        except_deny_rules: Vec::new(),
                    });
            }
        }
    }
}

fn add_file_rule_ref(policy: &mut CiPolicy, scenario_value: u32, rule_id: &str) {
    if let Some(scenario) = policy
        .scenarios
        .iter_mut()
        .find(|s| s.value == scenario_value)
        && !scenario
            .product_signers
            .file_rules_ref
            .iter()
            .any(|r| r == rule_id)
    {
        scenario
            .product_signers
            .file_rules_ref
            .push(rule_id.to_owned());
    }
}

fn ensure_macro(policy: &mut CiPolicy, value: &str) -> String {
    if let Some(m) = policy.macros.iter().find(|m| m.value == value) {
        return m.id.clone();
    }
    let idx = policy.macros.len() + 1;
    let id = format!("AppId{idx}");
    policy.macros.push(Macro {
        id: id.clone(),
        value: value.to_owned(),
    });
    id
}

/// Translates a Palisade [`PolicyDocument`] into a [`CiPolicy`] IR plus
/// [`CompileReport`] (#81).
pub fn translate_policy(
    doc: &PolicyDocument,
    store: &dyn FileIdentityStore,
    opts: &TranslateOptions,
) -> Result<(CiPolicy, CompileReport), TranslateError> {
    let mode_tag = match opts.mode {
        Mode::Enforce => "enforce",
        _ => "audit",
    };
    let policy_id = opts.policy_id.unwrap_or_else(|| {
        deterministic_guid(&format!("palisade:ci:{}:{mode_tag}", doc.policy.id))
    });
    let base_policy_id = match opts.policy_type {
        PolicyType::Supplemental => opts.base_policy_id.unwrap_or_else(|| {
            deterministic_guid(&format!("palisade:ci:base:{}:{mode_tag}", doc.policy.id))
        }),
        PolicyType::Base | PolicyType::AppIdTagging => policy_id,
    };

    let mut policy = match (opts.target.single_legacy, opts.policy_type) {
        (true, _) => {
            let mut p = CiPolicy::new_single_legacy(&doc.policy.name);
            p.legacy_policy_type_id = Some(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
            p
        }
        (false, PolicyType::Supplemental) => {
            CiPolicy::new_supplemental(policy_id, base_policy_id, &doc.policy.name)
        }
        (false, PolicyType::Base) => CiPolicy::new_base(policy_id, &doc.policy.name),
        (false, PolicyType::AppIdTagging) => {
            let mut p = CiPolicy::new_base(policy_id, &doc.policy.name);
            p.policy_type = PolicyType::AppIdTagging;
            p
        }
    };

    // Map policy revision monotonically onto 10.0.<hi>.<lo>.
    let rev = doc.policy.revision;
    let hi = u16::try_from((rev >> 16) & 0xffff).unwrap_or(u16::MAX);
    let lo = u16::try_from(rev & 0xffff).unwrap_or(u16::MAX);
    policy.version = VersionEx::new(10, 0, hi, lo);

    if opts.policy_type != PolicyType::Supplemental {
        if opts.enable_umci {
            policy.options.insert(RuleOption::EnabledUmci);
        }
        if opts.mode != Mode::Enforce {
            policy.options.insert(RuleOption::EnabledAuditMode);
        }
        if opts.allow_supplemental {
            policy
                .options
                .insert(RuleOption::EnabledAllowSupplementalPolicies);
        }
        if opts.update_no_reboot && opts.target.os_build >= 16299 {
            policy
                .options
                .insert(RuleOption::EnabledUpdatePolicyNoReboot);
        }
    }
    if opts.unsigned_policy {
        policy.options.insert(RuleOption::EnabledUnsignedPolicy);
    }

    let mut report = CompileReport {
        lossy_fields_dropped: vec![
            "symbolic IDs".to_owned(),
            "friendly names".to_owned(),
            "macro names".to_owned(),
            "XML comments".to_owned(),
        ],
        ..CompileReport::default()
    };

    match policy
        .validate_metadata_and_options(Some(opts.target.os_build), opts.allow_unsupported_options)
    {
        Ok(warnings) => report.warnings.extend(warnings),
        Err(errs) => return Err(TranslateError::InvalidMetadata(errs)),
    }

    let mut ids = IdGenerator::new();
    let rule_sets_by_id: BTreeMap<_, &RuleSet> =
        doc.rule_sets.iter().map(|rs| (rs.id, rs)).collect();

    let source_label = format!("{}@{}", doc.policy.name, doc.policy.revision);
    let mut has_pfn_rules = false;
    let mut has_packaged_signer_rules = false;
    let mut emitted_user_rules = false;

    for rs_id in &doc.policy.rule_sets {
        let Some(rs) = rule_sets_by_id.get(rs_id) else {
            continue;
        };
        for rule in &rs.rules {
            if !rule.enabled {
                continue;
            }
            let backref = RuleBackref {
                palisade_rule_id: rule.id,
                source_policy: Some(source_label.clone()),
            };
            translate_single_rule(
                &mut policy,
                &mut ids,
                rule,
                store,
                opts,
                backref,
                &mut report,
                &mut has_pfn_rules,
                &mut has_packaged_signer_rules,
                &mut emitted_user_rules,
            )?;
        }
    }

    if has_pfn_rules && has_packaged_signer_rules {
        return Err(TranslateError::PfnExclusivityViolation(
            "cannot mix PackageFamilyName rules with packaged-app signer rules under the same base policy"
                .to_owned(),
        ));
    }

    if emitted_user_rules
        && opts.policy_type != PolicyType::Supplemental
        && !policy.options.contains(&RuleOption::EnabledUmci)
    {
        return Err(TranslateError::UserModeWithoutUmci);
    }

    let hash_count = policy
        .file_rules
        .iter()
        .filter(|r| r.hash.is_some())
        .count();
    if hash_count > opts.profile.hash_warning_threshold {
        report.warnings.push(format!(
            "policy contains {hash_count} hash rules (threshold {}); consider publisher or FilePublisher rules",
            opts.profile.hash_warning_threshold
        ));
    }

    if !report.untranslatable.is_empty() && opts.on_untranslatable == OnUntranslatable::Error {
        return Err(TranslateError::Untranslatable(report.untranslatable));
    }

    policy.sort_settings();
    Ok((policy, report))
}

#[allow(clippy::too_many_arguments)]
fn translate_single_rule(
    policy: &mut CiPolicy,
    ids: &mut IdGenerator,
    rule: &Rule,
    store: &dyn FileIdentityStore,
    opts: &TranslateOptions,
    backref: RuleBackref,
    report: &mut CompileReport,
    has_pfn_rules: &mut bool,
    has_packaged_signer_rules: &mut bool,
    emitted_user_rules: &mut bool,
) -> Result<(), TranslateError> {
    let is_deny = match &rule.action {
        Action::Allow {} => false,
        Action::Deny(_) => true,
        other => {
            record_untranslatable(
                rule.id,
                format!(
                    "action `{:?}` has no native code integrity equivalent",
                    other.kind()
                ),
                "enforce this action via the Palisade agent or driver",
                opts.on_untranslatable,
                report,
            );
            return Ok(());
        }
    };

    if rule.scope.is_some() {
        record_untranslatable(
            rule.id,
            "rule has a user/device/time scope which code integrity policies cannot express"
                .to_owned(),
            "use the legacy rule-collection target (#86) for user/group scoping or enforce via the Palisade agent",
            opts.on_untranslatable,
            report,
        );
        return Ok(());
    }

    // Collect flat criteria and negated exclusions from the match tree.
    let mut positive: Vec<&Criterion> = Vec::new();
    let mut negated: Vec<&Criterion> = Vec::new();
    if let Err((reason, suggestion)) =
        extract_criteria(&rule.match_, false, &mut positive, &mut negated)
    {
        record_untranslatable(rule.id, reason, &suggestion, opts.on_untranslatable, report);
        return Ok(());
    }

    // Check for untranslatable context fields (user, command-line, time, network, probes, parent chains).
    let is_dll_rule = rule.object_types.contains(&ObjectType::Library);
    let mut host_app_id: Option<String> = None;
    for c in positive.iter().chain(negated.iter()) {
        if let Some((reason, suggestion)) = check_untranslatable_field(c, is_dll_rule) {
            record_untranslatable(rule.id, reason, &suggestion, opts.on_untranslatable, report);
            return Ok(());
        }
        if is_dll_rule && matches!(c.field, Field::ParentFileName | Field::ParentPath) {
            if !opts.target.supports_app_ids {
                record_untranslatable(
                    rule.id,
                    format!(
                        "per-app AppIDs require Windows 10 / Server 2019+ (target `{}`)",
                        opts.target.name
                    ),
                    "upgrade target OS or enforce via the Palisade agent",
                    opts.on_untranslatable,
                    report,
                );
                return Ok(());
            }
            if let Some(v) = c.values.first() {
                host_app_id = Some(v.clone());
            }
        }
    }

    // Check if the identity store has concrete file records for this rule.
    let store_records = store.lookup_by_rule_id(rule.id);
    if !store_records.is_empty() {
        for rec in store_records {
            let outcome = translate_file_record(
                policy,
                ids,
                rec,
                is_deny,
                &opts.profile,
                &opts.target,
                Some(backref.clone()),
            )?;
            if outcome.selected_level == NativeLevel::PackageFamilyName {
                *has_pfn_rules = true;
            } else if rec.is_packaged_app {
                *has_packaged_signer_rules = true;
            }
            if rec.is_user_mode || !rec.is_kernel_mode {
                *emitted_user_rules = true;
            }
            report.fallbacks.extend(outcome.fallbacks);
            report.warnings.extend(outcome.warnings);
        }
        report.translated_rules += 1;
        return Ok(());
    }

    let scenarios = scenarios_for_object_types(&rule.object_types, is_deny);
    if scenarios.contains(&SCENARIO_USER) {
        *emitted_user_rules = true;
    }

    let app_ids_attr = host_app_id.as_deref().map(|host| {
        let macro_id = ensure_macro(policy, host);
        format!("$({macro_id})")
    });

    // Check PFN criteria.
    if let Some(pfn_c) = positive
        .iter()
        .find(|c| c.field == Field::PackageFamilyName)
    {
        for pfn in &pfn_c.values {
            if let Err(reason) = validate_pfn_pattern(pfn, &opts.target) {
                record_untranslatable(
                    rule.id,
                    reason,
                    "target Windows 11+ or remove wildcards from PackageFamilyName",
                    opts.on_untranslatable,
                    report,
                );
                return Ok(());
            }
            let kind = if is_deny {
                FileRuleKind::Deny
            } else {
                FileRuleKind::Allow
            };
            let key = format!("pfn:{}:{pfn}", kind.xml_tag());
            let rid = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rid.clone(), kind);
            fr.friendly_name = Some(rule.name.clone());
            fr.package_family_name = Some(pfn.clone());
            fr.package_version = Some(VersionEx::ZERO);
            fr.backref = Some(backref.clone());
            policy.file_rules.push(fr);
            add_file_rule_ref(policy, SCENARIO_USER, &rid);
            *has_pfn_rules = true;
            *emitted_user_rules = true;
        }
        report.translated_rules += 1;
        return Ok(());
    }

    // Check Hash criteria.
    let hash_criteria: Vec<&&Criterion> = positive
        .iter()
        .filter(|c| {
            matches!(
                c.field,
                Field::HashSha256
                    | Field::HashAuthenticodeSha256
                    | Field::HashAuthenticodeSha1
                    | Field::HashPageSha256
                    | Field::HashPageSha1
                    | Field::HashSha1
            )
        })
        .collect();
    if !hash_criteria.is_empty() {
        let kind = if is_deny {
            FileRuleKind::Deny
        } else {
            FileRuleKind::Allow
        };
        for hc in hash_criteria {
            for val in &hc.values {
                // If identity store knows this hash, run through the fallback chain.
                if matches!(hc.field, Field::HashSha256 | Field::HashAuthenticodeSha256)
                    && let Some(rec) = store.lookup_by_sha256(val)
                {
                    let outcome = translate_file_record(
                        policy,
                        ids,
                        rec,
                        is_deny,
                        &opts.profile,
                        &opts.target,
                        Some(backref.clone()),
                    )?;
                    if outcome.selected_level == NativeLevel::PackageFamilyName {
                        *has_pfn_rules = true;
                    } else if rec.is_packaged_app {
                        *has_packaged_signer_rules = true;
                    }
                    report.fallbacks.extend(outcome.fallbacks);
                    report.warnings.extend(outcome.warnings);
                    continue;
                }
                let upper = val.to_ascii_uppercase();
                for &sc in &scenarios {
                    let key = format!("hash:{}:{sc}:{upper}", kind.xml_tag());
                    let rid = if is_deny {
                        ids.deny_id(&key)
                    } else {
                        ids.allow_id(&key)
                    };
                    let mut fr = FileRule::new(rid.clone(), kind);
                    fr.friendly_name = Some(rule.name.clone());
                    fr.hash = Some(upper.clone());
                    fr.app_ids.clone_from(&app_ids_attr);
                    fr.backref = Some(backref.clone());
                    policy.file_rules.push(fr);
                    add_file_rule_ref(policy, sc, &rid);
                }
            }
        }
        report.translated_rules += 1;
        return Ok(());
    }

    // Check Signer criteria (TBS hash + optional publisher/issuer/EKU/version/filename).
    let tbs_c = positive.iter().find(|c| c.field == Field::SignerTbsHash);
    let pub_c = positive.iter().find(|c| c.field == Field::SignerPublisher);
    let issuer_c = positive.iter().find(|c| c.field == Field::SignerIssuer);
    let eku_c = positive.iter().find(|c| c.field == Field::SignerEku);
    if tbs_c.is_some() || pub_c.is_some() {
        let Some(tbs) = tbs_c.and_then(|c| c.values.first()) else {
            record_untranslatable(
                rule.id,
                "signer rule without signer.tbs_hash cannot construct a native CertRoot without a FileIdentityStore entry"
                    .to_owned(),
                "supply signer.tbs_hash or populate FileIdentityStore",
                opts.on_untranslatable,
                report,
            );
            return Ok(());
        };

        let mut cert_ekus = Vec::new();
        if let Some(ec) = eku_c
            && ec.values.iter().any(|v| v == CERTIFIED_DRIVER_EKU_OID)
        {
            cert_ekus.push(ensure_certified_driver_eku(policy, ids));
        }

        let ver_c = positive.iter().find(|c| c.field == Field::MetaFileVersion);
        let ver_range = if let Some(vc) = ver_c {
            Some(map_version_constraint(
                Some(vc.operator),
                &vc.values,
                is_deny,
            )?)
        } else {
            None
        };

        let meta_name = extract_meta_filename(&positive);
        let mut file_attrib_refs = Vec::new();
        if meta_name.is_some() || ver_range.is_some() || app_ids_attr.is_some() {
            let key = format!("fa:{}:{:?}:{:?}", rule.id, meta_name, ver_range);
            let fa_id = ids.file_attrib_id(&key);
            let mut fa = FileRule::new(fa_id.clone(), FileRuleKind::FileAttrib);
            fa.friendly_name = Some(rule.name.clone());
            if let Some((lvl, val)) = meta_name {
                apply_specific_name(&mut fa, lvl, val);
            }
            if let Some(vr) = ver_range {
                fa.minimum_file_version = vr.min;
                fa.maximum_file_version = vr.max;
            }
            fa.app_ids.clone_from(&app_ids_attr);
            fa.backref = Some(backref.clone());
            policy.file_rules.push(fa);
            file_attrib_refs.push(fa_id);
        }

        let sign_time_after = tbs_c
            .or(pub_c)
            .and_then(|c| c.signer.as_ref())
            .and_then(|s| s.signed_after.clone());

        let signer = Signer {
            id: String::new(),
            name: issuer_c
                .and_then(|c| c.values.first().cloned())
                .or_else(|| pub_c.and_then(|c| c.values.first().cloned()))
                .unwrap_or_else(|| rule.name.clone()),
            sign_time_after,
            cert_root: CertRoot::Tbs(tbs.to_ascii_uppercase()),
            cert_ekus,
            cert_issuer: issuer_c.and_then(|c| c.values.first().cloned()),
            cert_publisher: pub_c.and_then(|c| c.values.first().cloned()),
            cert_oem_id: None,
            file_attrib_refs,
            comment: None,
            origin: Origin::Palisade,
            backref: Some(backref),
        };
        let sid = upsert_signer(policy, ids, signer);
        attach_signer_to_scenarios(policy, &sid, is_deny, &scenarios);
        if rule.object_types.contains(&ObjectType::PackagedApp) {
            *has_packaged_signer_rules = true;
        }
        report.translated_rules += 1;
        return Ok(());
    }

    // Check FilePath criteria.
    if let Some(path_c) = positive
        .iter()
        .find(|c| matches!(c.field, Field::PathFull | Field::PathDirectory))
    {
        if rule.object_types == [ObjectType::Driver] {
            record_untranslatable(
                rule.id,
                "FilePath rules cannot be emitted into the kernel driver scenario".to_owned(),
                "use CertifiedDriverFilePublisher, FilePublisher, or Hash rules for kernel drivers",
                opts.on_untranslatable,
                report,
            );
            return Ok(());
        }
        // Check for path exclusions (negated path criteria).
        let has_path_exclusion = !negated.is_empty();
        if has_path_exclusion {
            match opts.on_unsupported_exclusion {
                OnUnsupportedExclusion::Reject => {
                    return Err(TranslateError::UnsupportedExclusion {
                        rule_id: rule.id,
                        detail: "native code integrity FilePath rules do not support exclusions"
                            .to_owned(),
                    });
                }
                OnUnsupportedExclusion::ExpandToHashes => {
                    let mut expanded = 0;
                    for p in &path_c.values {
                        for rec in store.lookup_by_path_prefix(p) {
                            expanded += emit_hashes_for_record(
                                policy,
                                ids,
                                rec,
                                is_deny,
                                &[SCENARIO_USER],
                                Some(backref.clone()),
                            );
                        }
                    }
                    report.warnings.push(format!(
                        "rule {}: expanded path rule with exclusions into {expanded} hash rule(s)",
                        rule.id
                    ));
                    report.translated_rules += 1;
                    return Ok(());
                }
                OnUnsupportedExclusion::DropExclusionAndWarn => {
                    report.warnings.push(format!(
                        "rule {}: dropped unsupported path exclusion on FilePath rule (scope widened)",
                        rule.id
                    ));
                }
            }
        }
        let kind = if is_deny {
            FileRuleKind::Deny
        } else {
            FileRuleKind::Allow
        };
        for raw_path in &path_c.values {
            let native_path = if path_c.field == Field::PathDirectory && !raw_path.ends_with('*') {
                if raw_path.ends_with('\\') {
                    format!("{raw_path}*")
                } else {
                    format!("{raw_path}\\*")
                }
            } else {
                raw_path.clone()
            };
            if let Err(reason) = validate_native_file_path(&native_path, &opts.target) {
                record_untranslatable(
                    rule.id,
                    reason,
                    "use %OSDRIVE%, %WINDIR%, or %SYSTEM32% and wildcards supported by the target OS",
                    opts.on_untranslatable,
                    report,
                );
                return Ok(());
            }
            let key = format!("filepath:{}:{native_path}", kind.xml_tag());
            let rid = if is_deny {
                ids.deny_id(&key)
            } else {
                ids.allow_id(&key)
            };
            let mut fr = FileRule::new(rid.clone(), kind);
            fr.friendly_name = Some(rule.name.clone());
            fr.file_path = Some(native_path);
            fr.app_ids.clone_from(&app_ids_attr);
            fr.backref = Some(backref.clone());
            policy.file_rules.push(fr);
            add_file_rule_ref(policy, SCENARIO_USER, &rid);
            *emitted_user_rules = true;
        }
        report.translated_rules += 1;
        return Ok(());
    }

    // Check FileName-only metadata rules.
    if let Some((lvl, val)) = extract_meta_filename(&positive) {
        report.warnings.push(format!(
            "rule {}: FileName-only rule (`{val}`) uses a mutable attribute and is not suitable for Essential Eight (ISM-1471)",
            rule.id
        ));
        let ver_c = positive.iter().find(|c| c.field == Field::MetaFileVersion);
        let ver_range = map_version_constraint(
            ver_c.map(|c| c.operator),
            ver_c.map_or(&[], |c| c.values.as_slice()),
            is_deny,
        )?;
        let kind = if is_deny {
            FileRuleKind::Deny
        } else {
            FileRuleKind::Allow
        };
        let key = format!("filename:{}:{lvl:?}:{val}", kind.xml_tag());
        let rid = if is_deny {
            ids.deny_id(&key)
        } else {
            ids.allow_id(&key)
        };
        let mut fr = FileRule::new(rid.clone(), kind);
        fr.friendly_name = Some(rule.name.clone());
        apply_specific_name(&mut fr, lvl, val);
        fr.minimum_file_version = ver_range.min;
        fr.maximum_file_version = ver_range.max;
        fr.app_ids.clone_from(&app_ids_attr);
        fr.backref = Some(backref);
        policy.file_rules.push(fr);
        for sc in scenarios {
            add_file_rule_ref(policy, sc, &rid);
        }
        report.translated_rules += 1;
        return Ok(());
    }

    record_untranslatable(
        rule.id,
        "rule criteria have no direct OS-native code integrity mapping".to_owned(),
        "enforce via the Palisade agent or supply file identities in FileIdentityStore",
        opts.on_untranslatable,
        report,
    );
    Ok(())
}

fn extract_criteria<'a>(
    node: &'a Match,
    negated: bool,
    pos_out: &mut Vec<&'a Criterion>,
    neg_out: &mut Vec<&'a Criterion>,
) -> Result<(), (String, String)> {
    match node {
        Match::All(children) => {
            if negated {
                return Err((
                    "negated `all` group cannot be flattened into native rules".to_owned(),
                    "rewrite using explicit allow/deny rules or enforce via the Palisade agent"
                        .to_owned(),
                ));
            }
            for child in children {
                extract_criteria(child, false, pos_out, neg_out)?;
            }
            Ok(())
        }
        Match::Any(children) => {
            if children.len() == 1 {
                extract_criteria(&children[0], negated, pos_out, neg_out)
            } else {
                Err((
                    "disjunctive `any` match tree has no single native rule representation"
                        .to_owned(),
                    "split into separate rules per branch".to_owned(),
                ))
            }
        }
        Match::Not(inner) => extract_criteria(inner, !negated, pos_out, neg_out),
        Match::Criterion(c) => {
            if negated || !c.operator.is_positive() {
                neg_out.push(c);
            } else {
                pos_out.push(c);
            }
            Ok(())
        }
        Match::Ref(_) => Err((
            "unresolved library reference in match tree".to_owned(),
            "resolve hierarchy/library references before native compilation".to_owned(),
        )),
    }
}

fn check_untranslatable_field(c: &Criterion, is_dll_rule: bool) -> Option<(String, String)> {
    match c.field {
        Field::UserSid
        | Field::UserName
        | Field::UserGroups
        | Field::UserPrimaryGroup
        | Field::UserIsAdmin
        | Field::UserIsElevated
        | Field::UserIsServiceAccount
        | Field::UserIsSystem
        | Field::UserIntegrityLevel
        | Field::UserOu => Some((
            format!(
                "user/group scoping (`{:?}`) is not supported by code integrity policies",
                c.field
            ),
            "use the legacy rule-collection target (#86) for per-user/per-group scoping".to_owned(),
        )),
        Field::ProcessCommandLine | Field::ProcessArgv => Some((
            "command-line / argument conditions have no native code integrity equivalent"
                .to_owned(),
            "enforce via the Palisade agent or driver (E07/E08)".to_owned(),
        )),
        Field::ParentPath
        | Field::ParentFileName
        | Field::ParentHashSha256
        | Field::ParentPublisher
        | Field::GrandparentPath
        | Field::GrandparentFileName
        | Field::GrandparentHashSha256
        | Field::GrandparentPublisher => {
            if is_dll_rule && matches!(c.field, Field::ParentFileName | Field::ParentPath) {
                None
            } else {
                Some((
                    "parent-process allow chains (outside per-app DLL host rules) cannot be expressed natively"
                        .to_owned(),
                    "enforce via the Palisade agent or driver (E08/E09)".to_owned(),
                ))
            }
        }
        Field::TimeWeekday | Field::TimeLocalTime | Field::TimeDate => Some((
            "time-window conditions have no native code integrity equivalent".to_owned(),
            "enforce time-boxed rules via the Palisade agent (E09)".to_owned(),
        )),
        Field::NetIp
        | Field::NetMac
        | Field::NetDnsSuffix
        | Field::NetConnectedToServer
        | Field::NetLocation => Some((
            "network location conditions have no native code integrity equivalent".to_owned(),
            "enforce via the Palisade agent (E14)".to_owned(),
        )),
        Field::EnvVar | Field::RegKey | Field::RegValue | Field::FsFile | Field::FsFolder => {
            Some((
                "environment, registry or filesystem probe conditions cannot be expressed natively"
                    .to_owned(),
                "enforce via the Palisade agent".to_owned(),
            ))
        }
        _ => None,
    }
}

fn extract_meta_filename(criteria: &[&Criterion]) -> Option<(SpecificFileNameLevel, String)> {
    for c in criteria {
        let Some(v) = c.values.first() else {
            continue;
        };
        match c.field {
            Field::MetaOriginalFilename => {
                return Some((SpecificFileNameLevel::OriginalFileName, v.clone()));
            }
            Field::MetaInternalName => {
                return Some((SpecificFileNameLevel::InternalName, v.clone()));
            }
            Field::MetaFileDescription => {
                return Some((SpecificFileNameLevel::FileDescription, v.clone()));
            }
            Field::MetaProductName => {
                return Some((SpecificFileNameLevel::ProductName, v.clone()));
            }
            _ => {}
        }
    }
    None
}

fn scenarios_for_object_types(types: &[ObjectType], is_deny: bool) -> Vec<u32> {
    if types.is_empty() {
        return if is_deny {
            vec![SCENARIO_KERNEL, SCENARIO_USER]
        } else {
            vec![SCENARIO_USER]
        };
    }
    let mut set = BTreeSet::new();
    for t in types {
        match t {
            ObjectType::Driver => {
                set.insert(SCENARIO_KERNEL);
                if is_deny {
                    set.insert(SCENARIO_USER);
                }
            }
            _ => {
                set.insert(SCENARIO_USER);
            }
        }
    }
    set.into_iter().collect()
}

fn record_untranslatable(
    rule_id: RuleId,
    reason: String,
    suggestion: &str,
    mode: OnUntranslatable,
    report: &mut CompileReport,
) {
    if mode == OnUntranslatable::RequireAgentEnforcement {
        report.requires_agent_enforcement = true;
    }
    report.warnings.push(format!(
        "untranslatable rule {rule_id}: {reason} ({suggestion})"
    ));
    report.untranslatable.push(UntranslatableRule {
        palisade_rule_id: rule_id,
        reason,
        suggestion: suggestion.to_owned(),
    });
}

#[cfg(test)]
mod tests {
    use palisade_core::{PolicyId, RuleSetId, SchemaVersion, Uuid7};
    use proptest::prelude::*;

    use crate::model::{Policy, RuleSetKind};

    use super::*;

    fn id(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        Uuid7::from_bytes(b).unwrap()
    }

    fn base_doc(rules: Vec<Rule>) -> PolicyDocument {
        let rsid = RuleSetId(id(2));
        PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(id(1)),
                name: "Test Policy".to_owned(),
                description: None,
                revision: 5,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Audit,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rsid],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rsid,
                name: "Main".to_owned(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Default::default(),
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules,
                metadata: Default::default(),
            }],
        }
    }

    fn make_rule(n: u8, action: Action, match_: Match, object_types: Vec<ObjectType>) -> Rule {
        Rule {
            id: RuleId(id(n)),
            display_id: None,
            name: format!("Rule {n}"),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: Default::default(),
            object_types,
            match_,
            catch_all: false,
            attribute: false,
            enforcement_override: Default::default(),
            action,
            order: None,
            priority: None,
            scope: None,
            effects: Default::default(),
            metadata: Default::default(),
        }
    }

    #[test]
    fn fallback_chain_handles_rsa_ecc_unsigned_catalog_missing_version_and_pfn() {
        let profile = TranslationProfile::default_standard();
        let target = TargetProfile::win11_24h2();
        let mut policy = CiPolicy::new_base(deterministic_guid("fb-test"), "FB");
        let mut ids = IdGenerator::new();

        // 1. RSA signed with version -> FilePublisher
        let rsa_rec = FileIdentityRecord {
            path: Some("C:\\App\\tool.exe".into()),
            authenticode_sha256: Some("aa".repeat(32)),
            is_user_mode: true,
            key_algorithm: Some(SignatureKeyAlgorithm::Rsa { bits: 2048 }),
            digest_algorithm: Some(SignatureDigestAlgorithm::Sha256),
            leaf_cn: Some("Acme Corp".into()),
            issuer_cn: Some("Acme PCA".into()),
            pca_tbs_hash: Some("bb".repeat(32)),
            original_filename: Some("tool.exe".into()),
            file_version: Some(VersionEx::new(2, 1, 0, 0)),
            ..Default::default()
        };
        let r1 = translate_file_record(
            &mut policy,
            &mut ids,
            &rsa_rec,
            false,
            &profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r1.selected_level, NativeLevel::FilePublisher);
        assert!(r1.fallbacks.is_empty());

        // 2. ECC signed -> falls back to Hash with reason "ECC signature"
        let mut ecc_rec = rsa_rec.clone();
        ecc_rec.key_algorithm = Some(SignatureKeyAlgorithm::Ecc);
        let r2 = translate_file_record(
            &mut policy,
            &mut ids,
            &ecc_rec,
            false,
            &profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r2.selected_level, NativeLevel::Hash);
        assert!(r2.fallbacks.iter().any(|f| f.reason == "ECC signature"));

        // 3. Unsigned -> falls back to Hash with reason "unsigned"
        let mut unsigned_rec = rsa_rec.clone();
        unsigned_rec.key_algorithm = None;
        let r3 = translate_file_record(
            &mut policy,
            &mut ids,
            &unsigned_rec,
            false,
            &profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r3.selected_level, NativeLevel::Hash);
        assert!(r3.fallbacks.iter().any(|f| f.reason == "unsigned"));

        // 4. Missing version info -> falls back FilePublisher -> Publisher
        let mut no_ver = rsa_rec.clone();
        no_ver.file_version = None;
        let r4 = translate_file_record(
            &mut policy,
            &mut ids,
            &no_ver,
            false,
            &profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r4.selected_level, NativeLevel::Publisher);
        assert!(
            r4.fallbacks
                .iter()
                .any(|f| f.reason == "no version resource")
        );

        // 5. Catalog-signed with version -> FilePublisher
        let mut cat_rec = rsa_rec.clone();
        cat_rec.is_catalog_signed = true;
        let r5 = translate_file_record(
            &mut policy,
            &mut ids,
            &cat_rec,
            false,
            &profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r5.selected_level, NativeLevel::FilePublisher);

        // 6. Packaged app with PFN profile -> PackageFamilyName
        let pfn_profile = TranslationProfile {
            primary: NativeLevel::PackageFamilyName,
            fallbacks: vec![NativeLevel::Hash],
            ..Default::default()
        };
        let pfn_rec = FileIdentityRecord {
            is_user_mode: true,
            is_packaged_app: true,
            package_family_name: Some("Contoso.App_8wekyb3d8bbwe".into()),
            package_version: Some(VersionEx::new(1, 0, 0, 0)),
            ..Default::default()
        };
        let r6 = translate_file_record(
            &mut policy,
            &mut ids,
            &pfn_rec,
            false,
            &pfn_profile,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(r6.selected_level, NativeLevel::PackageFamilyName);
    }

    #[test]
    fn pfn_exclusivity_rejects_mixing_pfn_and_packaged_signer() {
        let pfn_rule = make_rule(
            10,
            Action::Allow {},
            Match::Criterion(Criterion::new(
                Field::PackageFamilyName,
                Operator::Equals,
                ["Acme.App_12345"],
            )),
            vec![ObjectType::PackagedApp],
        );
        let signer_rule = make_rule(
            11,
            Action::Allow {},
            Match::All(vec![
                Match::Criterion(Criterion::new(
                    Field::SignerTbsHash,
                    Operator::Equals,
                    ["cc".repeat(32)],
                )),
                Match::Criterion(Criterion::new(
                    Field::SignerPublisher,
                    Operator::Equals,
                    ["Acme Corp"],
                )),
            ]),
            vec![ObjectType::PackagedApp],
        );
        let doc = base_doc(vec![pfn_rule, signer_rule]);
        let err = translate_policy(&doc, &EmptyFileIdentityStore, &TranslateOptions::default())
            .unwrap_err();
        assert!(matches!(err, TranslateError::PfnExclusivityViolation(_)));
    }

    #[test]
    fn untranslatable_user_and_cmdline_rules_reported_not_widened() {
        let user_rule = make_rule(
            20,
            Action::Allow {},
            Match::All(vec![
                Match::Criterion(Criterion::new(
                    Field::HashSha256,
                    Operator::Equals,
                    ["aa".repeat(32)],
                )),
                Match::Criterion(Criterion::new(
                    Field::UserSid,
                    Operator::Equals,
                    ["S-1-5-21-1-2-3-1001"],
                )),
            ]),
            vec![ObjectType::Executable],
        );
        let doc = base_doc(vec![user_rule]);
        let opts = TranslateOptions {
            on_untranslatable: OnUntranslatable::RequireAgentEnforcement,
            ..Default::default()
        };
        let (policy, report) = translate_policy(&doc, &EmptyFileIdentityStore, &opts).unwrap();
        assert!(policy.file_rules.is_empty());
        assert_eq!(report.untranslatable.len(), 1);
        assert!(report.requires_agent_enforcement);

        let err_opts = TranslateOptions {
            on_untranslatable: OnUntranslatable::Error,
            ..Default::default()
        };
        assert!(matches!(
            translate_policy(&doc, &EmptyFileIdentityStore, &err_opts),
            Err(TranslateError::Untranslatable(_))
        ));
    }

    #[test]
    fn version_range_asymmetry_for_allow_and_deny() {
        let unversioned_deny = map_version_constraint(None, &[], true).unwrap();
        assert_eq!(unversioned_deny.min, Some(VersionEx::MAX));
        assert_eq!(unversioned_deny.max, None);
        assert!(native_version_matches(
            unversioned_deny,
            true,
            VersionEx::new(10, 0, 0, 0)
        ));

        let deny_ge =
            map_version_constraint(Some(Operator::VersionGe), &["2.0.0.0".to_owned()], true)
                .unwrap();
        assert!(!native_version_matches(
            deny_ge,
            true,
            VersionEx::new(1, 9, 9, 9)
        ));
        assert!(native_version_matches(
            deny_ge,
            true,
            VersionEx::new(2, 0, 0, 0)
        ));
        assert!(native_version_matches(
            deny_ge,
            true,
            VersionEx::new(9, 0, 0, 0)
        ));

        let deny_le =
            map_version_constraint(Some(Operator::VersionLe), &["2.0.0.0".to_owned()], true)
                .unwrap();
        assert_eq!(deny_le.min, Some(VersionEx::new(2, 0, 0, 0)));
        assert_eq!(deny_le.max, None);
        assert!(native_version_matches(
            deny_le,
            true,
            VersionEx::new(1, 0, 0, 0)
        ));
        assert!(native_version_matches(
            deny_le,
            true,
            VersionEx::new(2, 0, 0, 0)
        ));
        assert!(!native_version_matches(
            deny_le,
            true,
            VersionEx::new(2, 0, 0, 1)
        ));
    }

    fn rsa_record(path: &str, orig_name: &str) -> FileIdentityRecord {
        FileIdentityRecord {
            path: Some(path.into()),
            authenticode_sha256: Some("aa".repeat(32)),
            is_user_mode: true,
            key_algorithm: Some(SignatureKeyAlgorithm::Rsa { bits: 2048 }),
            digest_algorithm: Some(SignatureDigestAlgorithm::Sha256),
            leaf_cn: Some("Acme Corp".into()),
            issuer_cn: Some("Acme PCA".into()),
            pca_tbs_hash: Some("bb".repeat(32)),
            original_filename: (!orig_name.is_empty()).then(|| orig_name.into()),
            file_version: Some(VersionEx::new(2, 1, 0, 0)),
            ..Default::default()
        }
    }

    fn crit(field: Field, op: Operator, vals: &[&str]) -> Match {
        Match::Criterion(Criterion::new(
            field,
            op,
            vals.iter().map(|s| (*s).to_owned()),
        ))
    }

    #[test]
    fn profiles_targets_store_validators_version_edges_and_errors() {
        assert!(NativeLevel::FilePublisher.forbidden_in_exception());
        assert!(NativeLevel::Publisher.forbidden_in_exception());
        assert!(NativeLevel::SignedVersion.forbidden_in_exception());
        assert!(NativeLevel::PcaCertificate.forbidden_in_exception());
        assert!(!NativeLevel::Hash.forbidden_in_exception());

        assert_eq!(
            TranslationProfile::drivers().primary,
            NativeLevel::CertifiedDriverFilePublisher
        );
        assert_eq!(
            TranslationProfile::strict_essential_eight().fallbacks,
            vec![NativeLevel::Hash]
        );

        for name in [
            "win11-24h2",
            "win10-22h2",
            "server-2022",
            "server-2025",
            "server-2019",
        ] {
            assert!(TargetProfile::from_name(name).is_some(), "missing {name}");
        }
        assert!(TargetProfile::from_name("unknown-os").is_none());

        let empty = EmptyFileIdentityStore;
        assert!(empty.lookup_by_sha256("aa").is_none());
        assert!(empty.lookup_by_rule_id(RuleId(id(1))).is_empty());
        assert!(empty.lookup_by_path_prefix("C:\\").is_empty());

        let mut mem = InMemoryFileIdentityStore::default();
        let mut rec = rsa_record("C:\\Corp\\app.exe", "app.exe");
        rec.flat_sha256 = Some("55".repeat(32));
        let rid = RuleId(id(5));
        mem.insert_for_rule(rid, rec);
        assert!(mem.lookup_by_sha256(&"55".repeat(32)).is_some());
        assert_eq!(mem.lookup_by_rule_id(rid).len(), 1);
        assert!(!mem.lookup_by_path_prefix("C:\\Corp\\*").is_empty());

        assert_eq!(
            parse_flexible_version("10"),
            Some(VersionEx::new(10, 0, 0, 0))
        );
        assert_eq!(
            parse_flexible_version("10.2"),
            Some(VersionEx::new(10, 2, 0, 0))
        );
        assert_eq!(
            parse_flexible_version("10.2.3"),
            Some(VersionEx::new(10, 2, 3, 0))
        );
        assert_eq!(
            parse_flexible_version("10.2.3.4"),
            Some(VersionEx::new(10, 2, 3, 4))
        );
        assert_eq!(parse_flexible_version("1.2.3.4.5"), None);
        assert_eq!(parse_flexible_version("nope"), None);

        assert_eq!(map_version_constraint(None, &[], false).unwrap().min, None);
        assert_eq!(
            map_version_constraint(None, &[], true).unwrap().min,
            Some(VersionEx::MAX)
        );
        assert!(map_version_constraint(Some(Operator::VersionEq), &["bad".into()], false).is_err());
        assert!(
            map_version_constraint(
                Some(Operator::VersionGt),
                &[VersionEx::MAX.to_string()],
                false
            )
            .is_err()
        );
        assert!(
            map_version_constraint(
                Some(Operator::VersionLt),
                &[VersionEx::ZERO.to_string()],
                false
            )
            .is_err()
        );
        let between = map_version_constraint(
            Some(Operator::VersionBetween),
            &["1.0.0.0".into(), "2.0.0.0".into()],
            false,
        )
        .unwrap();
        assert_eq!(between.min, Some(VersionEx::new(1, 0, 0, 0)));
        assert_eq!(between.max, Some(VersionEx::new(2, 0, 0, 0)));
        assert!(
            map_version_constraint(Some(Operator::VersionBetween), &["1.0.0.0".into()], false)
                .is_err()
        );
        assert!(
            map_version_constraint(Some(Operator::Contains), &["1.0.0.0".into()], false).is_err()
        );

        let w10 = TargetProfile::win10_22h2();
        let w11 = TargetProfile::win11_24h2();
        assert!(validate_native_file_path("%WINDIR%\\System32\\*", &w10).is_ok());
        assert!(validate_native_file_path("%APPDATA%\\foo.exe", &w11).is_err());
        assert!(validate_native_file_path("%WINDIR%\\foo?.exe", &w10).is_err());
        assert!(validate_native_file_path("%WINDIR%\\foo?.exe", &w11).is_ok());
        assert!(validate_native_file_path("%OSDRIVE%\\Apps\\*\\bin.exe", &w10).is_err());
        assert!(validate_native_file_path("%OSDRIVE%\\Apps\\*\\bin.exe", &w11).is_ok());
        assert!(validate_native_file_path("%OSDRIVE%\\*\\*\\bin.exe", &w11).is_ok());
        assert!(validate_pfn_pattern("Contoso.*_8wekyb3d8bbwe", &w10).is_err());
        assert!(validate_pfn_pattern("Contoso.*_8wekyb3d8bbwe", &w11).is_ok());

        for err in [
            TranslateError::Untranslatable(vec![UntranslatableRule {
                palisade_rule_id: rid,
                reason: "r".into(),
                suggestion: "s".into(),
            }]),
            TranslateError::UnsupportedExclusion {
                rule_id: rid,
                detail: "d".into(),
            },
            TranslateError::UnsupportedRootCertificate("rc".into()),
            TranslateError::InvalidVersion("v".into()),
            TranslateError::PfnExclusivityViolation("pfn".into()),
            TranslateError::UserModeWithoutUmci,
            TranslateError::InvalidMetadata(vec!["m".into()]),
        ] {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn translate_file_record_covers_all_native_levels_and_fallbacks() {
        let target = TargetProfile::win11_24h2();
        let mut policy = CiPolicy::new_base(deterministic_guid("levels-test"), "Levels");
        let mut ids = IdGenerator::new();

        for (lvl, is_deny) in [
            (SpecificFileNameLevel::InternalName, true),
            (SpecificFileNameLevel::FileDescription, false),
            (SpecificFileNameLevel::ProductName, false),
            (SpecificFileNameLevel::PackageFamilyName, false),
            (SpecificFileNameLevel::FilePath, false),
        ] {
            let mut rec = rsa_record("%OSDRIVE%\\Corp\\t.exe", "");
            rec.original_filename = None;
            rec.internal_name = Some("t_int".into());
            rec.file_description = Some("t_desc".into());
            rec.product_name = Some("t_prod".into());
            rec.package_family_name = Some("Contoso.Pkg_8wekyb3d8bbwe".into());
            let prof = TranslationProfile {
                primary: NativeLevel::FileName,
                fallbacks: vec![],
                specific_file_name_level: lvl,
                allow_file_name_fallbacks: false,
                hash_warning_threshold: 100,
            };
            let out =
                translate_file_record(&mut policy, &mut ids, &rec, is_deny, &prof, &target, None)
                    .unwrap();
            assert_eq!(out.selected_level, NativeLevel::FileName);
            assert!(!out.warnings.is_empty());
        }

        let mut rec_fb = rsa_record("%WINDIR%\\fb.exe", "");
        rec_fb.original_filename = None;
        rec_fb.product_name = Some("FallbackProd".into());
        let fn_prof = TranslationProfile {
            primary: NativeLevel::FileName,
            fallbacks: vec![NativeLevel::Hash],
            specific_file_name_level: SpecificFileNameLevel::OriginalFileName,
            allow_file_name_fallbacks: true,
            hash_warning_threshold: 100,
        };
        let out_fb = translate_file_record(
            &mut policy,
            &mut ids,
            &rec_fb,
            false,
            &fn_prof,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(out_fb.selected_level, NativeLevel::FileName);

        rec_fb.product_name = None;
        let out_fb2 = translate_file_record(
            &mut policy,
            &mut ids,
            &rec_fb,
            false,
            &fn_prof,
            &target,
            None,
        )
        .unwrap();
        assert_eq!(out_fb2.selected_level, NativeLevel::Hash);

        let fp_prof = TranslationProfile {
            primary: NativeLevel::FilePath,
            fallbacks: vec![NativeLevel::Hash],
            ..Default::default()
        };
        let mut fp_rec = rsa_record("%WINDIR%\\System32\\ok.exe", "ok.exe");
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &fp_rec,
                false,
                &fp_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::FilePath
        );
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &fp_rec,
                true,
                &fp_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::FilePath
        );
        fp_rec.is_kernel_mode = true;
        fp_rec.is_user_mode = false;
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &fp_rec,
                false,
                &fp_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::Hash
        );
        fp_rec.is_kernel_mode = false;
        fp_rec.is_user_mode = true;
        fp_rec.path = None;
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &fp_rec,
                false,
                &fp_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::Hash
        );
        fp_rec.path = Some("%APPDATA%\\bad.exe".into());
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &fp_rec,
                false,
                &fp_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::Hash
        );

        let root_prof = TranslationProfile {
            primary: NativeLevel::RootCertificate,
            fallbacks: vec![],
            ..Default::default()
        };
        let mut root_rec = rsa_record("%WINDIR%\\r.exe", "r.exe");
        root_rec.wellknown_root_id = Some(0x03);
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &root_rec,
                false,
                &root_prof,
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::RootCertificate
        );
        root_rec.wellknown_root_id = None;
        assert!(matches!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &root_rec,
                false,
                &root_prof,
                &target,
                None
            ),
            Err(TranslateError::UnsupportedRootCertificate(_))
        ));
        root_rec.wellknown_root_id = Some(0x99);
        assert!(matches!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &root_rec,
                false,
                &root_prof,
                &target,
                None
            ),
            Err(TranslateError::UnsupportedRootCertificate(_))
        ));

        let mut cert_rec = rsa_record("%WINDIR%\\c.exe", "c.exe");
        cert_rec.leaf_tbs_hash = Some("AA".repeat(32));
        cert_rec.digest_algorithm = Some(SignatureDigestAlgorithm::Sha1);
        for lvl in [
            NativeLevel::LeafCertificate,
            NativeLevel::PcaCertificate,
            NativeLevel::SignedVersion,
        ] {
            let prof = TranslationProfile {
                primary: lvl,
                fallbacks: vec![],
                ..Default::default()
            };
            let out = translate_file_record(
                &mut policy,
                &mut ids,
                &cert_rec,
                lvl == NativeLevel::PcaCertificate,
                &prof,
                &target,
                None,
            )
            .unwrap();
            assert_eq!(out.selected_level, lvl);
            assert!(out.warnings.iter().any(|w| w.contains("SHA-1")));
        }

        let mut big_rsa = rsa_record("%WINDIR%\\big.exe", "big.exe");
        big_rsa.key_algorithm = Some(SignatureKeyAlgorithm::Rsa { bits: 8192 });
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &big_rsa,
                false,
                &TranslationProfile::strict_essential_eight(),
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::Hash
        );
        big_rsa.key_algorithm = Some(SignatureKeyAlgorithm::Other);
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &big_rsa,
                false,
                &TranslationProfile::strict_essential_eight(),
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::Hash
        );

        let mut drv = rsa_record("%SYSTEM32%\\drivers\\my.sys", "my.sys");
        drv.is_kernel_mode = true;
        drv.is_user_mode = false;
        drv.eku_oids.push(CERTIFIED_DRIVER_EKU_OID.to_owned());
        for lvl in [
            NativeLevel::CertifiedDriverFilePublisher,
            NativeLevel::CertifiedDriverPublisher,
            NativeLevel::CertifiedDriver,
        ] {
            let prof = TranslationProfile {
                primary: lvl,
                fallbacks: vec![],
                ..Default::default()
            };
            assert_eq!(
                translate_file_record(&mut policy, &mut ids, &drv, false, &prof, &target, None)
                    .unwrap()
                    .selected_level,
                lvl
            );
        }
        drv.eku_oids.clear();
        drv.is_user_mode = true;
        assert_eq!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &drv,
                false,
                &TranslationProfile::drivers(),
                &target,
                None
            )
            .unwrap()
            .selected_level,
            NativeLevel::FilePublisher
        );

        let hash_prof = TranslationProfile {
            primary: NativeLevel::Hash,
            fallbacks: vec![],
            ..Default::default()
        };
        let mut script_rec = FileIdentityRecord {
            is_script_or_non_pe: true,
            sip_sha256: Some("11".repeat(32)),
            flat_sha256: Some("22".repeat(32)),
            is_user_mode: true,
            ..Default::default()
        };
        assert!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &script_rec,
                false,
                &hash_prof,
                &target,
                None
            )
            .is_ok()
        );
        script_rec.sip_sha256 = None;
        assert!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &script_rec,
                false,
                &hash_prof,
                &target,
                None
            )
            .is_ok()
        );

        let nonconf = FileIdentityRecord {
            non_conformant_pe: true,
            flat_sha256: Some("33".repeat(32)),
            ..Default::default()
        };
        assert!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &nonconf,
                false,
                &hash_prof,
                &target,
                None
            )
            .is_ok()
        );

        let full_pe_hashes = FileIdentityRecord {
            authenticode_sha256: Some("44".repeat(32)),
            authenticode_sha1: Some("55".repeat(20)),
            page_sha256: Some("66".repeat(32)),
            page_sha1: Some("77".repeat(20)),
            is_user_mode: true,
            ..Default::default()
        };
        assert!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &full_pe_hashes,
                true,
                &hash_prof,
                &target,
                None
            )
            .is_ok()
        );

        let flat_only = FileIdentityRecord {
            flat_sha256: Some("88".repeat(32)),
            is_kernel_mode: true,
            is_user_mode: true,
            ..Default::default()
        };
        assert!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &flat_only,
                false,
                &hash_prof,
                &target,
                None
            )
            .is_ok()
        );

        let empty_rec = FileIdentityRecord::default();
        assert!(matches!(
            translate_file_record(
                &mut policy,
                &mut ids,
                &empty_rec,
                false,
                &hash_prof,
                &target,
                None
            ),
            Err(TranslateError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn translate_policy_covers_all_rule_kinds_modes_exclusions_and_errors() {
        use crate::model::DenyOptions;
        use crate::scope::{Scope, SetRef};

        let mut store = InMemoryFileIdentityStore::default();
        let store_rid = RuleId(id(30));
        let mut store_rec = rsa_record("%OSDRIVE%\\Corp\\from_store.exe", "from_store.exe");
        store_rec.flat_sha256 = Some("a1".repeat(32));
        store_rec.authenticode_sha256 = Some("a2".repeat(32));
        store.insert_for_rule(store_rid, store_rec);

        let expand_rec = FileIdentityRecord {
            path: Some("%OSDRIVE%\\Tools\\good.exe".into()),
            flat_sha256: Some("b1".repeat(32)),
            authenticode_sha256: Some("b2".repeat(32)),
            is_user_mode: true,
            ..Default::default()
        };
        store.insert(expand_rec);

        let mut disabled = make_rule(
            1,
            Action::Allow {},
            crit(Field::HashSha256, Operator::Equals, &[&"00".repeat(32)]),
            vec![ObjectType::Executable],
        );
        disabled.enabled = false;

        let mut scoped = make_rule(
            2,
            Action::Allow {},
            crit(Field::HashSha256, Operator::Equals, &[&"01".repeat(32)]),
            vec![ObjectType::Executable],
        );
        scoped.scope = Some(Box::new(Scope::default()));

        let rules = vec![
            disabled,
            scoped,
            make_rule(
                3,
                Action::Audit {},
                crit(Field::HashSha256, Operator::Equals, &[&"02".repeat(32)]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                4,
                Action::Allow {},
                Match::Not(Box::new(Match::All(vec![crit(
                    Field::PathFull,
                    Operator::Equals,
                    &["%WINDIR%\\a.exe"],
                )]))),
                vec![ObjectType::Executable],
            ),
            make_rule(
                5,
                Action::Allow {},
                Match::Any(vec![
                    crit(Field::HashSha256, Operator::Equals, &[&"03".repeat(32)]),
                    crit(Field::HashSha256, Operator::Equals, &[&"04".repeat(32)]),
                ]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                6,
                Action::Allow {},
                Match::Ref(SetRef {
                    id: crate::library::LibraryId(id(99)),
                    pin: Default::default(),
                }),
                vec![ObjectType::Executable],
            ),
            make_rule(
                7,
                Action::Allow {},
                Match::Any(vec![crit(Field::TimeWeekday, Operator::Equals, &["Mon"])]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                8,
                Action::Allow {},
                crit(Field::NetIp, Operator::Equals, &["10.0.0.1"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                9,
                Action::Allow {},
                crit(Field::RegKey, Operator::Equals, &["HKLM\\Software\\Test"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                10,
                Action::Allow {},
                crit(Field::ParentFileName, Operator::Equals, &["cmd.exe"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                30,
                Action::Allow {},
                crit(
                    Field::PathFull,
                    Operator::Equals,
                    &["%OSDRIVE%\\Corp\\from_store.exe"],
                ),
                vec![ObjectType::Executable],
            ),
            make_rule(
                31,
                Action::Allow {},
                crit(Field::HashSha256, Operator::Equals, &[&"a1".repeat(32)]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                32,
                Action::Deny(DenyOptions::default()),
                Match::All(vec![
                    crit(Field::HashSha256, Operator::Equals, &[&"c1".repeat(32)]),
                    crit(Field::ParentFileName, Operator::Equals, &["host.exe"]),
                ]),
                vec![ObjectType::Library],
            ),
            make_rule(
                33,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::SignerTbsHash, Operator::Equals, &[&"d1".repeat(32)]),
                    crit(Field::SignerPublisher, Operator::Equals, &["Driver Corp"]),
                    crit(Field::SignerIssuer, Operator::Equals, &["Driver CA"]),
                    crit(
                        Field::SignerEku,
                        Operator::Equals,
                        &[CERTIFIED_DRIVER_EKU_OID],
                    ),
                    crit(Field::MetaFileVersion, Operator::VersionGe, &["1.0.0.0"]),
                    crit(Field::MetaOriginalFilename, Operator::Equals, &["drv.sys"]),
                ]),
                vec![ObjectType::Driver],
            ),
            make_rule(
                34,
                Action::Allow {},
                crit(Field::SignerPublisher, Operator::Equals, &["NoTbs Corp"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                35,
                Action::Allow {},
                crit(
                    Field::PathFull,
                    Operator::Equals,
                    &["%SYSTEM32%\\drivers\\a.sys"],
                ),
                vec![ObjectType::Driver],
            ),
            make_rule(
                36,
                Action::Allow {},
                crit(
                    Field::PathDirectory,
                    Operator::Equals,
                    &["%OSDRIVE%\\Dir1", "%OSDRIVE%\\Dir2\\"],
                ),
                vec![ObjectType::Executable],
            ),
            make_rule(
                37,
                Action::Deny(DenyOptions::default()),
                crit(Field::PathFull, Operator::Equals, &["%APPDATA%\\bad.exe"]),
                vec![],
            ),
            make_rule(
                38,
                Action::Allow {},
                crit(Field::MetaInternalName, Operator::Equals, &["tool_int"]),
                vec![],
            ),
            make_rule(
                39,
                Action::Deny(DenyOptions::default()),
                crit(Field::MetaFileDescription, Operator::Equals, &["BadTool"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                40,
                Action::Allow {},
                crit(Field::MetaProductName, Operator::Equals, &["SomeProd"]),
                vec![ObjectType::Executable],
            ),
            make_rule(
                41,
                Action::Allow {},
                crit(Field::MetaCompanyName, Operator::Equals, &["OnlyCompany"]),
                vec![ObjectType::Executable],
            ),
        ];

        let doc = base_doc(rules);
        let opts = TranslateOptions {
            mode: Mode::Enforce,
            allow_supplemental: true,
            update_no_reboot: true,
            unsigned_policy: true,
            on_untranslatable: OnUntranslatable::RequireAgentEnforcement,
            profile: TranslationProfile {
                hash_warning_threshold: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let (ci, report) = translate_policy(&doc, &store, &opts).unwrap();
        assert!(report.requires_agent_enforcement);
        assert!(report.translated_rules >= 7);
        assert!(!report.untranslatable.is_empty());
        assert!(report.warnings.iter().any(|w| w.contains("hash rules")));
        assert!(ci.options.contains(&RuleOption::EnabledUnsignedPolicy));
        assert!(
            ci.options
                .contains(&RuleOption::EnabledAllowSupplementalPolicies)
        );
        assert!(!ci.macros.is_empty());

        let err_opts = TranslateOptions {
            on_untranslatable: OnUntranslatable::Error,
            ..Default::default()
        };
        assert!(matches!(
            translate_policy(&doc, &store, &err_opts),
            Err(TranslateError::Untranslatable(_))
        ));

        let excl_doc = base_doc(vec![make_rule(
            50,
            Action::Allow {},
            Match::All(vec![
                crit(
                    Field::PathDirectory,
                    Operator::Equals,
                    &["%OSDRIVE%\\Tools"],
                ),
                Match::Not(Box::new(crit(
                    Field::PathFull,
                    Operator::Equals,
                    &["%OSDRIVE%\\Tools\\bad.exe"],
                ))),
            ]),
            vec![ObjectType::Executable],
        )]);
        assert!(matches!(
            translate_policy(&excl_doc, &store, &TranslateOptions::default()),
            Err(TranslateError::UnsupportedExclusion { .. })
        ));
        let (_, rep_exp) = translate_policy(
            &excl_doc,
            &store,
            &TranslateOptions {
                on_unsupported_exclusion: OnUnsupportedExclusion::ExpandToHashes,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            rep_exp
                .warnings
                .iter()
                .any(|w| w.contains("expanded path rule"))
        );
        let (_, rep_drop) = translate_policy(
            &excl_doc,
            &store,
            &TranslateOptions {
                on_unsupported_exclusion: OnUnsupportedExclusion::DropExclusionAndWarn,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            rep_drop
                .warnings
                .iter()
                .any(|w| w.contains("dropped unsupported path exclusion"))
        );

        let simple_doc = base_doc(vec![make_rule(
            60,
            Action::Deny(DenyOptions::default()),
            crit(
                Field::PackageFamilyName,
                Operator::Equals,
                &["Contoso.Bad_8wekyb3d8bbwe"],
            ),
            vec![ObjectType::PackagedApp],
        )]);
        let (supp, _) = translate_policy(
            &simple_doc,
            &EmptyFileIdentityStore,
            &TranslateOptions {
                policy_type: PolicyType::Supplemental,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(supp.policy_type, PolicyType::Supplemental);

        let (app_tag, _) = translate_policy(
            &simple_doc,
            &EmptyFileIdentityStore,
            &TranslateOptions {
                policy_type: PolicyType::AppIdTagging,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(app_tag.policy_type, PolicyType::AppIdTagging);

        let (legacy, _) = translate_policy(
            &simple_doc,
            &EmptyFileIdentityStore,
            &TranslateOptions {
                target: TargetProfile::server_2019_legacy(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            legacy.format,
            crate::native::ci::ir::PolicyFormat::SingleLegacy
        );

        assert!(matches!(
            translate_policy(
                &simple_doc,
                &EmptyFileIdentityStore,
                &TranslateOptions {
                    enable_umci: false,
                    ..Default::default()
                },
            ),
            Err(TranslateError::UserModeWithoutUmci)
        ));

        let wild_pfn = base_doc(vec![make_rule(
            61,
            Action::Allow {},
            crit(
                Field::PackageFamilyName,
                Operator::Equals,
                &["Contoso.*_8wekyb3d8bbwe"],
            ),
            vec![ObjectType::PackagedApp],
        )]);
        let (_, rep_pfn) = translate_policy(
            &wild_pfn,
            &EmptyFileIdentityStore,
            &TranslateOptions {
                target: TargetProfile::win10_22h2(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(rep_pfn.untranslatable.len(), 1);
    }

    proptest! {
        #[test]
        fn proptest_version_operator_semantics_match_palisade(
            target_v in 1_u64..=100_000_u64,
            actual_v in 0_u64..=100_001_u64,
            is_deny in any::<bool>(),
        ) {
            let bound = VersionEx::from_u64(target_v);
            let actual = VersionEx::from_u64(actual_v);
            let s = bound.to_string();

            let r_eq = map_version_constraint(Some(Operator::VersionEq), std::slice::from_ref(&s), is_deny).unwrap();
            prop_assert_eq!(native_version_matches(r_eq, is_deny, actual), actual == bound);

            let r_ge = map_version_constraint(Some(Operator::VersionGe), std::slice::from_ref(&s), is_deny).unwrap();
            prop_assert_eq!(native_version_matches(r_ge, is_deny, actual), actual >= bound);

            let r_gt = map_version_constraint(Some(Operator::VersionGt), std::slice::from_ref(&s), is_deny).unwrap();
            prop_assert_eq!(native_version_matches(r_gt, is_deny, actual), actual > bound);

            let r_le = map_version_constraint(Some(Operator::VersionLe), std::slice::from_ref(&s), is_deny).unwrap();
            prop_assert_eq!(native_version_matches(r_le, is_deny, actual), actual <= bound);

            let r_lt = map_version_constraint(Some(Operator::VersionLt), std::slice::from_ref(&s), is_deny).unwrap();
            prop_assert_eq!(native_version_matches(r_lt, is_deny, actual), actual < bound);
        }
    }
}
