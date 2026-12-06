//! Code integrity policy Intermediate Representation (IR) and metadata (#80).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::codeintegrity::{
    HvciOptions, LEGACY_ENTERPRISE_POLICY_TYPE_ID, OptionStatus, PLATFORM_ID, RuleOption,
    VersionEx, reserved_guid_reason,
};
use palisade_core::{Guid, RuleId};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::native::hex_encode_upper;

/// Kernel-mode signing scenario value (`131`).
pub const SCENARIO_KERNEL: u32 = 131;
/// User-mode signing scenario value (`12`).
pub const SCENARIO_USER: u32 = 12;
/// Binary encoding for an unset `MinimumHashAlgorithm` (`0x800C`).
pub const MIN_HASH_ALG_NONE: u32 = 0x800C;

/// Role of a code integrity policy document.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PolicyType {
    /// Standalone or layered base policy (`Base Policy`).
    #[default]
    Base,
    /// Supplemental policy extending a base policy (`Supplemental Policy`).
    Supplemental,
    /// AppID tagging policy (`AppID Tagging Policy`).
    AppIdTagging,
}

impl PolicyType {
    /// The exact XML `@PolicyType` attribute literal.
    #[must_use]
    pub const fn as_xml_attr(self) -> &'static str {
        match self {
            Self::Base => "Base Policy",
            Self::Supplemental => "Supplemental Policy",
            Self::AppIdTagging => "AppID Tagging Policy",
        }
    }

    /// Parses the XML `@PolicyType` attribute literal.
    #[must_use]
    pub fn from_xml_attr(s: &str) -> Option<Self> {
        match s {
            "Base Policy" => Some(Self::Base),
            "Supplemental Policy" => Some(Self::Supplemental),
            "AppID Tagging Policy" => Some(Self::AppIdTagging),
            _ => None,
        }
    }
}

/// Multiple-policy format (Windows 10 1903+) vs single legacy format.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFormat {
    /// Modern multi-policy format carrying `PolicyID` and `BasePolicyID`.
    #[default]
    Multiple,
    /// Legacy single-policy format carrying `PolicyTypeID` (`SiPolicy.p7b`).
    SingleLegacy,
}

/// Provenance of an IR element (#80).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Generated from a Palisade policy rule.
    #[default]
    Palisade,
    /// Imported from a managed blocklist (for example recommended driver or LOLBin blocks).
    ImportedBlocklist,
    /// Imported from an upstream OS template.
    UpstreamTemplate,
    /// Hand-authored or manually edited.
    Manual,
}

/// Back-reference linking a compiled native rule/signer to its producing
/// Palisade rule (#80, #90).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuleBackref {
    /// The producing Palisade rule ID.
    pub palisade_rule_id: RuleId,
    /// Optional source policy label (`<policy>@<version>`), emitted in `--annotate` comments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_policy: Option<String>,
}

/// An Extended Key Usage (EKU) entry in `<EKUs>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eku {
    /// Symbolic ID (`ID_EKU_E_<n>`).
    pub id: String,
    /// Human-readable friendly name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Uppercase hex DER OID body with tag byte `0x06` replaced by `0x01`.
    pub value_hex: String,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
    /// Optional Palisade back-reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backref: Option<RuleBackref>,
}

/// Kind of a `<FileRules>` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileRuleKind {
    /// `<Deny .../>` (binary type 0).
    Deny,
    /// `<Allow .../>` (binary type 1).
    Allow,
    /// `<FileAttrib .../>` (binary type 2).
    FileAttrib,
}

impl FileRuleKind {
    /// XML element name.
    #[must_use]
    pub const fn xml_tag(self) -> &'static str {
        match self {
            Self::Deny => "Deny",
            Self::Allow => "Allow",
            Self::FileAttrib => "FileAttrib",
        }
    }

    /// Binary `.cip` type discriminant.
    #[must_use]
    pub const fn binary_type(self) -> i32 {
        match self {
            Self::Deny => 0,
            Self::Allow => 1,
            Self::FileAttrib => 2,
        }
    }

    /// Parses a binary `.cip` type discriminant.
    #[must_use]
    pub const fn from_binary_type(v: i32) -> Option<Self> {
        match v {
            0 => Some(Self::Deny),
            1 => Some(Self::Allow),
            2 => Some(Self::FileAttrib),
            _ => None,
        }
    }
}

/// One `<Allow>`, `<Deny>`, or `<FileAttrib>` rule inside `<FileRules>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRule {
    /// Symbolic ID (`ID_ALLOW_A_*`, `ID_DENY_D_*`, `ID_FILEATTRIB_F_*`).
    pub id: String,
    /// Rule kind.
    pub kind: FileRuleKind,
    /// Optional `@FriendlyName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Optional `@FileName` (usually OriginalFileName or `*`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Optional `@InternalName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_name: Option<String>,
    /// Optional `@FileDescription`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    /// Optional `@ProductName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Optional `@PackageFamilyName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    /// Optional `@PackageVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<VersionEx>,
    /// Optional `@MinimumFileVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_file_version: Option<VersionEx>,
    /// Optional `@MaximumFileVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_file_version: Option<VersionEx>,
    /// Optional `@Hash` (uppercase hex, 20/32/48 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Optional `@AppIDs` (comma-separated or macro references such as `$(App1)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_ids: Option<String>,
    /// Optional `@FilePath`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
    /// Optional Palisade back-reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backref: Option<RuleBackref>,
    /// Unknown/undocumented XML attributes preserved on import (e.g. `Workaround`, `Type`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_attrs: BTreeMap<String, String>,
}

impl FileRule {
    /// Creates an empty `FileRule` with the given `id` and `kind`.
    #[must_use]
    pub fn new(id: impl Into<String>, kind: FileRuleKind) -> Self {
        Self {
            id: id.into(),
            kind,
            friendly_name: None,
            file_name: None,
            internal_name: None,
            file_description: None,
            product_name: None,
            package_family_name: None,
            package_version: None,
            minimum_file_version: None,
            maximum_file_version: None,
            hash: None,
            app_ids: None,
            file_path: None,
            comment: None,
            origin: Origin::Palisade,
            backref: None,
            extra_attrs: BTreeMap::new(),
        }
    }

    /// Compares semantic content (excluding symbolic `id`, `comment`, `origin`,
    /// `backref`) for deduplication during merge.
    #[must_use]
    pub fn semantically_eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.file_name == other.file_name
            && self.internal_name == other.internal_name
            && self.file_description == other.file_description
            && self.product_name == other.product_name
            && self.package_family_name == other.package_family_name
            && self.package_version == other.package_version
            && self.minimum_file_version == other.minimum_file_version
            && self.maximum_file_version == other.maximum_file_version
            && self.hash == other.hash
            && self.app_ids == other.app_ids
            && self.file_path == other.file_path
            && self.extra_attrs == other.extra_attrs
    }
}

/// Root certificate anchor inside `<Signer><CertRoot .../>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum CertRoot {
    /// Certificate TBS hash (uppercase hex, 20 or 32 bytes).
    Tbs(String),
    /// OS-vendor well-known root ID (`0x01..=0x16`).
    Wellknown(u8),
}

/// One `<Signer>` entry inside `<Signers>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signer {
    /// Symbolic ID (`ID_SIGNER_S_<n>`).
    pub id: String,
    /// `@Name` (typically issuer CN or descriptive label).
    pub name: String,
    /// Optional `@SignTimeAfter` in UTC RFC 3339 / `xs:dateTime` format (`YYYY-MM-DDTHH:MM:SSZ`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_time_after: Option<String>,
    /// Required `<CertRoot>`.
    pub cert_root: CertRoot,
    /// Zero or more `<CertEKU ID="..."/>` references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cert_ekus: Vec<String>,
    /// Optional `<CertIssuer Value="..."/>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_issuer: Option<String>,
    /// Optional `<CertPublisher Value="..."/>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_publisher: Option<String>,
    /// Optional `<CertOemID Value="..."/>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_oem_id: Option<String>,
    /// Zero or more `<FileAttribRef RuleID="..."/>` references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_attrib_refs: Vec<String>,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
    /// Optional Palisade back-reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backref: Option<RuleBackref>,
}

impl Signer {
    /// Returns whether two signers match the same cryptographic signer
    /// identity (excluding `id`, `name`, `file_attrib_refs`, `comment`,
    /// `origin`, `backref`) so `FileAttribRef` lists can be merged (#81).
    #[must_use]
    pub fn same_identity(&self, other: &Self) -> bool {
        self.cert_root == other.cert_root
            && self.cert_ekus == other.cert_ekus
            && self.cert_issuer == other.cert_issuer
            && self.cert_publisher == other.cert_publisher
            && self.cert_oem_id == other.cert_oem_id
            && self.sign_time_after == other.sign_time_after
    }
}

/// Allowed signer reference inside a scenario's signer set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedSigner {
    /// Referenced `<Signer ID="..."/>`.
    pub signer_id: String,
    /// Zero or more `<ExceptDenyRule DenyRuleID="..."/>` references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_deny_rules: Vec<String>,
}

/// Denied signer reference inside a scenario's signer set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeniedSigner {
    /// Referenced `<Signer ID="..."/>`.
    pub signer_id: String,
    /// Zero or more `<ExceptAllowRule AllowRuleID="..."/>` references.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except_allow_rules: Vec<String>,
}

/// A set of allowed signers, denied signers and file rule references
/// (`ProductSigners`, `TestSigners`, or `TestSigningSigners`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerSet {
    /// `<AllowedSigners>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_signers: Vec<AllowedSigner>,
    /// `<DeniedSigners>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_signers: Vec<DeniedSigner>,
    /// `<FileRulesRef><FileRuleRef RuleID="..."/>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_rules_ref: Vec<String>,
}

impl SignerSet {
    /// Returns `true` if the set contains no signers or file rule references.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allowed_signers.is_empty()
            && self.denied_signers.is_empty()
            && self.file_rules_ref.is_empty()
    }
}

/// One `<AppIDTag Key="..." Value="..."/>` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdTag {
    /// Tag key.
    pub key: String,
    /// Tag value.
    pub value: String,
}

/// `<AppIDTags EnforceDLL="..."/>` block (for AppID Tagging policies only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIdTags {
    /// Whether DLL enforcement is enabled for tagged apps.
    #[serde(default)]
    pub enforce_dll: bool,
    /// Key/value tag entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<AppIdTag>,
}

/// One `<SigningScenario>` (`Value="131"` kernel or `Value="12"` user).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningScenario {
    /// Scenario numeric value (`131` = kernel, `12` = user).
    pub value: u32,
    /// Symbolic scenario ID (for example `ID_SIGNINGSCENARIO_DRIVERS_1` or `ID_SIGNINGSCENARIO_WINDOWS`).
    pub id: String,
    /// Optional `@FriendlyName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub friendly_name: Option<String>,
    /// Optional `@MinimumHashAlgorithm` (`ALG_ID`; `None` encodes as `0x800C` in binary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_hash_algorithm: Option<u32>,
    /// Optional `@InheritedScenarios` (comma-separated scenario IDs; preserved on import).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherited_scenarios: Vec<String>,
    /// `<ProductSigners>`.
    #[serde(default)]
    pub product_signers: SignerSet,
    /// Optional `<TestSigners>` (only populated for test-signing lab profiles or imports).
    #[serde(default, skip_serializing_if = "SignerSet::is_empty")]
    pub test_signers: SignerSet,
    /// Optional `<TestSigningSigners>` (only populated for test-signing lab profiles or imports).
    #[serde(default, skip_serializing_if = "SignerSet::is_empty")]
    pub test_signing_signers: SignerSet,
    /// Optional `<AppIDTags>` block (AppID Tagging policies only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id_tags: Option<AppIdTags>,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
}

impl SigningScenario {
    /// Creates an empty kernel-mode (`131`) signing scenario.
    #[must_use]
    pub fn kernel_default() -> Self {
        Self {
            value: SCENARIO_KERNEL,
            id: "ID_SIGNINGSCENARIO_DRIVERS_1".to_owned(),
            friendly_name: Some("Kernel Mode Code Integrity".to_owned()),
            minimum_hash_algorithm: None,
            inherited_scenarios: Vec::new(),
            product_signers: SignerSet::default(),
            test_signers: SignerSet::default(),
            test_signing_signers: SignerSet::default(),
            app_id_tags: None,
            comment: None,
            origin: Origin::Palisade,
        }
    }

    /// Creates an empty user-mode (`12`) signing scenario.
    #[must_use]
    pub fn user_default() -> Self {
        Self {
            value: SCENARIO_USER,
            id: "ID_SIGNINGSCENARIO_USER".to_owned(),
            friendly_name: Some("User Mode Code Integrity".to_owned()),
            minimum_hash_algorithm: None,
            inherited_scenarios: Vec::new(),
            product_signers: SignerSet::default(),
            test_signers: SignerSet::default(),
            test_signing_signers: SignerSet::default(),
            app_id_tags: None,
            comment: None,
            origin: Origin::Palisade,
        }
    }
}

/// Typed value inside `<Settings><Setting><Value>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum SettingValue {
    /// `<Boolean>true|false</Boolean>` (binary type 0).
    Boolean(bool),
    /// `<DWord>...</DWord>` (binary type 1).
    DWord(u32),
    /// `<Binary>HEX</Binary>` (binary type 2).
    Binary(Vec<u8>),
    /// `<String>...</String>` (binary type 3).
    String(String),
}

/// One `<Setting Provider="..." Key="..." ValueName="...">` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Setting {
    /// Provider name (for example `PolicyInfo`, `AllHostIds`).
    pub provider: String,
    /// Setting key (for example `Information`, `AllKeys`).
    pub key: String,
    /// Value name (for example `Name`, `Id`).
    pub value_name: String,
    /// Setting value.
    pub value: SettingValue,
    /// Optional comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
}

impl Setting {
    /// ASCII ordering key `(provider, key, value_name)` required by the OS (#82).
    #[must_use]
    pub fn sort_key(&self) -> (&str, &str, &str) {
        (&self.provider, &self.key, &self.value_name)
    }
}

/// One `<Macro Id="..." Value="..."/>` entry inside `<Macros>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Macro {
    /// Macro identifier (referenced as `$(id)` in `AppIDs`).
    pub id: String,
    /// Macro expansion value.
    pub value: String,
}

/// One `<AppSetting>` entry inside `<AppSettings>` (for example PowerShell
/// host settings such as `BlockScriptOnPolicyFailure` and `FileOnlyEntry`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSetting {
    /// Application manifest identifier (e.g. `os_ids::POWERSHELL_APP_MANIFEST`).
    pub app_manifest: String,
    /// Setting name.
    pub name: String,
    /// Setting values (XML `<Value>` children).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

/// Reference to a signer ID (`UpdatePolicySigners`, `SupplementalPolicySigners`, `CiSigners`).
pub type SignerRef = String;

/// Preserved unknown XML fragment for lossless round-tripping (#82).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueXmlElement {
    /// Element local name.
    pub name: String,
    /// Raw XML markup.
    pub raw_xml: String,
}

/// Preserved unknown binary tagged extension section for lossless decompilation (#84).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueBinarySection {
    /// Tagged extension section number (`u32`).
    pub tag: u32,
    /// Raw section bytes.
    pub bytes: Vec<u8>,
}

/// Root Intermediate Representation of an OS-native code integrity policy (#80).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiPolicy {
    /// Base, Supplemental or AppID Tagging.
    pub policy_type: PolicyType,
    /// Multiple-policy format or legacy single-policy format.
    pub format: PolicyFormat,
    /// Friendly display name.
    pub friendly_name: String,
    /// Policy GUID (`PolicyID`).
    pub policy_id: Guid,
    /// Base policy GUID (`BasePolicyID`; equals `policy_id` for base policies).
    pub base_policy_id: Guid,
    /// Legacy single-format `PolicyTypeID` (only for `PolicyFormat::SingleLegacy`;
    /// defaults to [`LEGACY_ENTERPRISE_POLICY_TYPE_ID`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_policy_type_id: Option<Guid>,
    /// Fixed platform GUID (`PLATFORM_ID`).
    pub platform_id: Guid,
    /// Four-part `VersionEx` (`10.0.0.0` default).
    pub version: VersionEx,
    /// Enabled rule options (sorted, deduplicated).
    #[serde(default)]
    pub options: BTreeSet<RuleOption>,
    /// `<EKUs>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ekus: Vec<Eku>,
    /// `<FileRules>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_rules: Vec<FileRule>,
    /// `<Signers>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<Signer>,
    /// `<SigningScenarios>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scenarios: Vec<SigningScenario>,
    /// `<UpdatePolicySigners>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub update_policy_signers: Vec<SignerRef>,
    /// `<SupplementalPolicySigners>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supplemental_policy_signers: Vec<SignerRef>,
    /// `<CiSigners>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ci_signers: Vec<SignerRef>,
    /// `<HvciOptions>` memory integrity flags.
    #[serde(default)]
    pub hvci_options: HvciOptions,
    /// `<Settings>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub settings: Vec<Setting>,
    /// `<Macros>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macros: Vec<Macro>,
    /// `<AppSettings>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_settings: Vec<AppSetting>,
    /// Optional header-level comment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Provenance.
    #[serde(default)]
    pub origin: Origin,
    /// Unknown top-level XML elements preserved on import (#82).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<OpaqueXmlElement>,
    /// Unknown binary tagged sections preserved on decompile (#84).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub opaque_bin_sections: Vec<OpaqueBinarySection>,
}

impl CiPolicy {
    /// Creates a new modern multi-policy base `CiPolicy` with default metadata.
    #[must_use]
    pub fn new_base(policy_id: Guid, friendly_name: impl Into<String>) -> Self {
        let friendly_name = friendly_name.into();
        let mut policy = Self {
            policy_type: PolicyType::Base,
            format: PolicyFormat::Multiple,
            friendly_name: friendly_name.clone(),
            policy_id,
            base_policy_id: policy_id,
            legacy_policy_type_id: None,
            platform_id: PLATFORM_ID,
            version: VersionEx::DEFAULT_POLICY,
            options: BTreeSet::new(),
            ekus: Vec::new(),
            file_rules: Vec::new(),
            signers: Vec::new(),
            scenarios: vec![
                SigningScenario::kernel_default(),
                SigningScenario::user_default(),
            ],
            update_policy_signers: Vec::new(),
            supplemental_policy_signers: Vec::new(),
            ci_signers: Vec::new(),
            hvci_options: HvciOptions::NONE,
            settings: Vec::new(),
            macros: Vec::new(),
            app_settings: Vec::new(),
            comment: None,
            origin: Origin::Palisade,
            extensions: Vec::new(),
            opaque_bin_sections: Vec::new(),
        };
        policy.set_policy_info(&friendly_name, &policy_id.to_braced_upper());
        policy
    }

    /// Creates a new supplemental `CiPolicy` targeting `base_policy_id`.
    #[must_use]
    pub fn new_supplemental(
        policy_id: Guid,
        base_policy_id: Guid,
        friendly_name: impl Into<String>,
    ) -> Self {
        let mut policy = Self::new_base(policy_id, friendly_name);
        policy.policy_type = PolicyType::Supplemental;
        policy.base_policy_id = base_policy_id;
        policy
    }

    /// Creates a new legacy single-policy `CiPolicy` (`SiPolicy.p7b`).
    #[must_use]
    pub fn new_single_legacy(friendly_name: impl Into<String>) -> Self {
        let mut policy = Self::new_base(LEGACY_ENTERPRISE_POLICY_TYPE_ID, friendly_name);
        policy.format = PolicyFormat::SingleLegacy;
        policy.legacy_policy_type_id = Some(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
        policy
    }

    /// Sets or updates `PolicyInfo/Information/Name` and `PolicyInfo/Information/Id`
    /// settings and maintains ASCII sort order (#80, #82).
    pub fn set_policy_info(&mut self, name: &str, id: &str) {
        self.upsert_setting(Setting {
            provider: "PolicyInfo".to_owned(),
            key: "Information".to_owned(),
            value_name: "Name".to_owned(),
            value: SettingValue::String(name.to_owned()),
            comment: None,
            origin: Origin::Palisade,
        });
        self.upsert_setting(Setting {
            provider: "PolicyInfo".to_owned(),
            key: "Information".to_owned(),
            value_name: "Id".to_owned(),
            value: SettingValue::String(id.to_owned()),
            comment: None,
            origin: Origin::Palisade,
        });
    }

    /// Inserts or replaces a `<Setting>` matched by `(provider, key, value_name)`
    /// and re-sorts `self.settings` in ASCII order.
    pub fn upsert_setting(&mut self, setting: Setting) {
        if let Some(existing) = self
            .settings
            .iter_mut()
            .find(|s| s.sort_key() == setting.sort_key())
        {
            *existing = setting;
        } else {
            self.settings.push(setting);
        }
        self.sort_settings();
    }

    /// Sorts `self.settings` in strict ASCII order by `(provider, key, value_name)`.
    pub fn sort_settings(&mut self) {
        self.settings
            .sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    }

    /// Returns the effective `PolicyTypeID` used in the `.cip` binary header.
    #[must_use]
    pub fn effective_policy_type_id(&self) -> Guid {
        match self.format {
            PolicyFormat::SingleLegacy => self
                .legacy_policy_type_id
                .unwrap_or(LEGACY_ENTERPRISE_POLICY_TYPE_ID),
            PolicyFormat::Multiple => self.policy_id,
        }
    }

    /// Validates options and policy GUIDs against the `#80` rules.
    ///
    /// Returns `Ok(warnings)` on success or `Err(errors)` if any hard rule is
    /// violated (reserved/inbox GUIDs, disallowed options on a supplemental,
    /// unsupported/reserved options without `allow_unsupported_options`).
    pub fn validate_metadata_and_options(
        &self,
        target_os_build: Option<u32>,
        allow_unsupported_options: bool,
    ) -> Result<Vec<String>, Vec<String>> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        if self.format == PolicyFormat::Multiple {
            if let Some(reason) = reserved_guid_reason(self.policy_id) {
                errors.push(format!(
                    "policy_id {} is reserved ({reason}) and must never be emitted",
                    self.policy_id.to_braced_upper()
                ));
            }
            if self.policy_type == PolicyType::Base && self.base_policy_id != self.policy_id {
                errors.push(format!(
                    "base policy base_policy_id ({}) must equal policy_id ({})",
                    self.base_policy_id.to_braced_upper(),
                    self.policy_id.to_braced_upper()
                ));
            }
            if self.policy_type == PolicyType::Supplemental && self.base_policy_id == self.policy_id
            {
                errors.push(
                    "supplemental policy base_policy_id must differ from its own policy_id"
                        .to_owned(),
                );
            }
        }

        if !self.hvci_options.is_valid() {
            errors.push(format!(
                "HvciOptions value {} exceeds maximum valid bitmask (15)",
                self.hvci_options.bits()
            ));
        }
        if !self.hvci_options.is_empty() && self.options.contains(&RuleOption::EnabledAuditMode) {
            warnings.push(
                "HvciOptions is set alongside Audit Mode: memory integrity is enforced even when the policy is in audit mode."
                    .to_owned(),
            );
        }

        for &opt in &self.options {
            if self.policy_type == PolicyType::Supplemental && !opt.allowed_in_supplemental() {
                errors.push(format!(
                    "option {:?} is not allowed in a supplemental policy",
                    opt
                ));
            }
            match opt.status() {
                OptionStatus::Supported => {}
                OptionStatus::Unsupported | OptionStatus::Reserved => {
                    if !allow_unsupported_options {
                        errors.push(format!(
                            "option {:?} has status {:?} and cannot be emitted without --allow-unsupported-options",
                            opt,
                            opt.status()
                        ));
                    }
                }
            }
            if let Some(w) = opt.warning() {
                warnings.push(format!("{opt:?}: {w}"));
            }
            if let (Some(min_build), Some(floor)) = (opt.min_os_build(), target_os_build)
                && min_build > floor
            {
                warnings.push(format!(
                    "option {:?} requires OS build {}+, which exceeds target floor {}",
                    opt, min_build, floor
                ));
            }
        }

        if errors.is_empty() {
            Ok(warnings)
        } else {
            Err(errors)
        }
    }
}

/// Deterministic content-hashed symbolic ID generator (#80).
///
/// Recompiling the same logical input always yields identical symbolic IDs:
/// `ID_ALLOW_A_<HEX>`, `ID_DENY_D_<HEX>`, `ID_FILEATTRIB_F_<HEX>`,
/// `ID_SIGNER_S_<HEX>`, `ID_EKU_E_<HEX>`.
#[derive(Clone, Debug, Default)]
pub struct IdGenerator {
    used: BTreeSet<String>,
}

impl IdGenerator {
    /// Creates a new empty ID generator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generates a deterministic `ID_ALLOW_A_<HEX>` ID from `content_key`.
    pub fn allow_id(&mut self, content_key: &str) -> String {
        self.next_id("ID_ALLOW_A_", content_key)
    }

    /// Generates a deterministic `ID_DENY_D_<HEX>` ID from `content_key`.
    pub fn deny_id(&mut self, content_key: &str) -> String {
        self.next_id("ID_DENY_D_", content_key)
    }

    /// Generates a deterministic `ID_FILEATTRIB_F_<HEX>` ID from `content_key`.
    pub fn file_attrib_id(&mut self, content_key: &str) -> String {
        self.next_id("ID_FILEATTRIB_F_", content_key)
    }

    /// Generates a deterministic `ID_SIGNER_S_<HEX>` ID from `content_key`.
    pub fn signer_id(&mut self, content_key: &str) -> String {
        self.next_id("ID_SIGNER_S_", content_key)
    }

    /// Generates a deterministic `ID_EKU_E_<HEX>` ID from `content_key`.
    pub fn eku_id(&mut self, content_key: &str) -> String {
        self.next_id("ID_EKU_E_", content_key)
    }

    /// Reserves an existing ID so subsequent generated IDs never collide with it.
    pub fn reserve(&mut self, id: &str) {
        self.used.insert(id.to_owned());
    }

    fn next_id(&mut self, prefix: &str, content_key: &str) -> String {
        let digest = Sha256::digest(content_key.as_bytes());
        let short = hex_encode_upper(&digest[..4]);
        let base = format!("{prefix}{short}");
        if self.used.insert(base.clone()) {
            return base;
        }
        let mut suffix = 0_u32;
        loop {
            let candidate = format!("{base}_{suffix}");
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
            suffix = suffix.saturating_add(1);
        }
    }
}

/// Derives a deterministic v4-formatted GUID from a domain seed string.
#[must_use]
pub fn deterministic_guid(seed: &str) -> Guid {
    let digest = Sha256::digest(seed.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Guid::from_v4_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use palisade_core::codeintegrity::{INBOX_POLICY_GUIDS, MDM_RESERVED_GUIDS};

    use super::*;

    #[test]
    fn deterministic_ids_are_stable_and_collision_free() {
        let mut g1 = IdGenerator::new();
        let mut g2 = IdGenerator::new();
        let a1 = g1.allow_id("hash:abcd");
        let a2 = g2.allow_id("hash:abcd");
        assert_eq!(a1, a2);
        assert!(a1.starts_with("ID_ALLOW_A_"));

        let a1_dup = g1.allow_id("hash:abcd");
        assert_eq!(a1_dup, format!("{a1}_0"));
        assert!(g1.deny_id("d").starts_with("ID_DENY_D_"));
        assert!(g1.file_attrib_id("f").starts_with("ID_FILEATTRIB_F_"));
        assert!(g1.signer_id("s").starts_with("ID_SIGNER_S_"));
        assert!(g1.eku_id("e").starts_with("ID_EKU_E_"));
    }

    #[test]
    fn metadata_validation_rejects_inbox_and_mdm_guids_and_bad_supplemental_options() {
        let inbox = CiPolicy::new_base(INBOX_POLICY_GUIDS[0].0, "Bad inbox");
        assert!(inbox.validate_metadata_and_options(None, false).is_err());

        let mdm = CiPolicy::new_base(MDM_RESERVED_GUIDS[0].0, "Bad mdm");
        assert!(mdm.validate_metadata_and_options(None, false).is_err());

        let base_id = deterministic_guid("base-1");
        let supp_id = deterministic_guid("supp-1");
        let mut supp = CiPolicy::new_supplemental(supp_id, base_id, "Supp");
        supp.options.insert(RuleOption::EnabledUnsignedPolicy);
        assert!(supp.validate_metadata_and_options(None, false).is_ok());

        supp.options.insert(RuleOption::EnabledUmci);
        assert!(supp.validate_metadata_and_options(None, false).is_err());

        let mut base = CiPolicy::new_base(base_id, "Base");
        base.options.insert(RuleOption::EnabledInheritDefaultPolicy);
        assert!(base.validate_metadata_and_options(None, false).is_err());
        assert!(base.validate_metadata_and_options(None, true).is_ok());
    }

    #[test]
    fn min_os_build_warning_and_hvci_audit_warning() {
        let base_id = deterministic_guid("base-warn");
        let mut base = CiPolicy::new_base(base_id, "Base");
        base.options
            .insert(RuleOption::EnabledAllowSupplementalPolicies);
        base.options.insert(RuleOption::EnabledAuditMode);
        base.hvci_options = HvciOptions::ENABLED;
        let warnings = base
            .validate_metadata_and_options(Some(17763), false)
            .unwrap();
        assert!(warnings.iter().any(|w| w.contains("18362")));
        assert!(warnings.iter().any(|w| w.contains("memory integrity")));
    }

    #[test]
    fn ir_serialises_deterministically_to_json() {
        let id = deterministic_guid("json-test");
        let p1 = CiPolicy::new_base(id, "Det");
        let p2 = CiPolicy::new_base(id, "Det");
        assert_eq!(
            serde_json::to_string_pretty(&p1).unwrap(),
            serde_json::to_string_pretty(&p2).unwrap()
        );
    }

    #[test]
    fn ir_helpers_legacy_single_and_validation_edges() {
        assert_eq!(PolicyType::Base.as_xml_attr(), "Base Policy");
        assert_eq!(
            PolicyType::Supplemental.as_xml_attr(),
            "Supplemental Policy"
        );
        assert_eq!(
            PolicyType::AppIdTagging.as_xml_attr(),
            "AppID Tagging Policy"
        );
        assert_eq!(
            PolicyType::from_xml_attr("Base Policy"),
            Some(PolicyType::Base)
        );
        assert_eq!(
            PolicyType::from_xml_attr("Supplemental Policy"),
            Some(PolicyType::Supplemental)
        );
        assert_eq!(
            PolicyType::from_xml_attr("AppID Tagging Policy"),
            Some(PolicyType::AppIdTagging)
        );
        assert_eq!(PolicyType::from_xml_attr("Unknown"), None);

        let mut legacy = CiPolicy::new_single_legacy("Legacy");
        assert_eq!(legacy.format, PolicyFormat::SingleLegacy);
        assert_eq!(
            legacy.effective_policy_type_id(),
            LEGACY_ENTERPRISE_POLICY_TYPE_ID
        );
        legacy.set_policy_info("Updated", "id-2");
        legacy.set_policy_info("UpdatedAgain", "id-3");
        assert!(legacy.settings.iter().any(|s| s.value_name == "Name"));

        let mut bad_base = CiPolicy::new_base(deterministic_guid("ir-b1"), "BadBase");
        bad_base.base_policy_id = deterministic_guid("ir-b2");
        bad_base.hvci_options = HvciOptions::from_bits_retain(0xFF);
        let errs = bad_base
            .validate_metadata_and_options(None, false)
            .unwrap_err();
        assert!(errs.iter().any(|e| e.contains("base_policy_id")));
        assert!(errs.iter().any(|e| e.contains("HvciOptions")));

        let mut bad_supp = CiPolicy::new_supplemental(
            deterministic_guid("ir-s1"),
            deterministic_guid("ir-s1"),
            "BadSupp",
        );
        let errs2 = bad_supp
            .validate_metadata_and_options(None, false)
            .unwrap_err();
        assert!(errs2.iter().any(|e| e.contains("must differ")));

        bad_supp.base_policy_id = deterministic_guid("ir-s2");
        assert_eq!(bad_supp.effective_policy_type_id(), bad_supp.policy_id);

        let mut ids = IdGenerator::new();
        let a1 = ids.allow_id("k1");
        ids.reserve(&a1);
        assert!(a1.starts_with("ID_ALLOW_A_"));
        assert!(ids.allow_id("k1").ends_with("_0"));
        assert!(ids.deny_id("k2").starts_with("ID_DENY_D_"));
        assert!(ids.file_attrib_id("k3").starts_with("ID_FILEATTRIB_F_"));
        assert!(ids.signer_id("k4").starts_with("ID_SIGNER_S_"));
        assert!(ids.eku_id("k5").starts_with("ID_EKU_E_"));
        assert_eq!(FileRuleKind::Allow.xml_tag(), "Allow");
        assert_eq!(FileRuleKind::Deny.xml_tag(), "Deny");
        assert_eq!(FileRuleKind::FileAttrib.xml_tag(), "FileAttrib");
        assert_eq!(FileRuleKind::from_binary_type(99), None);
    }
}
