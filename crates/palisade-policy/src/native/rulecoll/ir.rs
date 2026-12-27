//! Legacy rule-collection policy Intermediate Representation, hardened OS
//! baseline, Palisade translator and GPO/local merge simulator (#86).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::{Guid, Mode, ObjectType, RuleId};
use serde::{Deserialize, Serialize};

use crate::model::{Action, Criterion, Field, Match, Operator, PolicyDocument, Rule, RuleSet};
use crate::native::ci::ir::deterministic_guid;
use crate::native::os_ids::OS_WRITABLE_MACHINE_KEYS_PATH;

/// Everyone SID (`S-1-1-0`), default rule target.
pub const SID_EVERYONE: &str = "S-1-1-0";
/// Built-in Administrators SID (`S-1-5-32-544`).
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// Path variables supported by legacy rule-collection policies (#86).
pub const RULECOLL_PATH_VARS: &[&str] = &[
    "%WINDIR%",
    "%SYSTEM32%",
    "%OSDRIVE%",
    "%PROGRAMFILES%",
    "%REMOVABLE%",
    "%HOT%",
];

/// User-writable OS subfolders excluded from Exe, Dll, and Script baseline
/// `%WINDIR%\*` / `%SYSTEM32%\*` rules (#86, ISM-1870).
pub const HARDENED_COMMON_WRITABLE_PATHS: &[&str] = &[
    OS_WRITABLE_MACHINE_KEYS_PATH,
    "%SYSTEM32%\\spool\\drivers\\color\\*",
    "%SYSTEM32%\\Tasks\\*",
    "%WINDIR%\\Tasks\\*",
    "%WINDIR%\\Temp\\*",
];

/// Additional user-writable OS subfolders excluded from Script baseline rules (#86).
pub const HARDENED_SCRIPT_EXTRA_WRITABLE_PATHS: &[&str] = &[
    "%SYSTEM32%\\Com\\dmp\\*",
    "%SYSTEM32%\\FxsTmp\\*",
    "%SYSTEM32%\\spool\\PRINTERS\\*",
    "%SYSTEM32%\\spool\\SERVERS\\*",
    "%WINDIR%\\Registration\\CRMLog\\*",
    "%WINDIR%\\tracing\\*",
];

/// Rule collection type (`@Type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CollectionType {
    /// Executables (`Exe`).
    Exe,
    /// Dynamic libraries (`Dll`).
    Dll,
    /// Scripts (`Script`).
    Script,
    /// Windows Installer packages (`Msi`).
    Msi,
    /// Packaged apps (`Appx`, publisher rules only).
    Appx,
    /// Hidden managed-installer collection (`ManagedInstaller`).
    ManagedInstaller,
}

impl CollectionType {
    /// Exact XML `@Type` attribute string.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::Exe => "Exe",
            Self::Dll => "Dll",
            Self::Script => "Script",
            Self::Msi => "Msi",
            Self::Appx => "Appx",
            Self::ManagedInstaller => "ManagedInstaller",
        }
    }

    /// Parses an XML `@Type` string.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "Exe" => Some(Self::Exe),
            "Dll" => Some(Self::Dll),
            "Script" => Some(Self::Script),
            "Msi" => Some(Self::Msi),
            "Appx" => Some(Self::Appx),
            "ManagedInstaller" => Some(Self::ManagedInstaller),
            _ => None,
        }
    }

    /// Whether `RuleCollectionExtensions` is permitted on this collection.
    #[must_use]
    pub const fn supports_extensions(self) -> bool {
        matches!(self, Self::Exe | Self::Dll)
    }
}

/// Collection enforcement mode (`@EnforcementMode`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum EnforcementMode {
    /// Not configured (note: OS still enforces if rules are present!).
    #[default]
    NotConfigured,
    /// Enforcing allowlist.
    Enabled,
    /// Audit only.
    AuditOnly,
}

impl EnforcementMode {
    /// Exact XML attribute value.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::NotConfigured => "NotConfigured",
            Self::Enabled => "Enabled",
            Self::AuditOnly => "AuditOnly",
        }
    }

    /// Parses an XML attribute value.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "NotConfigured" => Some(Self::NotConfigured),
            "Enabled" => Some(Self::Enabled),
            "AuditOnly" => Some(Self::AuditOnly),
            _ => None,
        }
    }

    /// Restrictiveness rank used in local merge semantics (`Enabled > AuditOnly > NotConfigured`).
    #[must_use]
    pub const fn restrictiveness(self) -> u8 {
        match self {
            Self::NotConfigured => 0,
            Self::AuditOnly => 1,
            Self::Enabled => 2,
        }
    }
}

/// Rule action (`@Action`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleAction {
    /// Permit execution.
    Allow,
    /// Block execution.
    Deny,
}

impl RuleAction {
    /// Exact XML attribute value.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::Deny => "Deny",
        }
    }

    /// Parses an XML attribute value.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "Allow" => Some(Self::Allow),
            "Deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Hash type in `<FileHash Type="...">`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum HashAlgorithm {
    /// SHA-256 Authenticode (default).
    #[default]
    Sha256,
    /// Flat-file SHA-256.
    Sha256Flat,
    /// SHA-1 (legacy compatibility).
    Sha1,
}

impl HashAlgorithm {
    /// Exact XML `@Type` attribute value.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA256",
            Self::Sha256Flat => "SHA256Flat",
            Self::Sha1 => "SHA1",
        }
    }

    /// Parses an XML `@Type` value.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "SHA256" => Some(Self::Sha256),
            "SHA256Flat" => Some(Self::Sha256Flat),
            "SHA1" => Some(Self::Sha1),
            _ => None,
        }
    }
}

/// One `<FileHash>` entry inside `<FileHashCondition>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHashEntry {
    /// Hash algorithm (`SHA256`, `SHA256Flat`, `SHA1`).
    pub algorithm: HashAlgorithm,
    /// `0x`-prefixed uppercase hexadecimal digest.
    pub data: String,
    /// Optional `@SourceFileName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file_name: Option<String>,
    /// Optional `@SourceFileLength`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file_length: Option<u64>,
}

/// Condition of a rule or exception entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleCondition {
    /// `<FilePublisherCondition>`.
    Publisher {
        /// Subject DN (`*` alone or literal subject DN).
        publisher_name: String,
        /// Product name (`*` alone or literal).
        product_name: String,
        /// Binary name (`*` or `?` alone or substring).
        binary_name: String,
        /// `BinaryVersionRange/@LowSection` (four dotted parts or `*`).
        low_section: String,
        /// `BinaryVersionRange/@HighSection` (four dotted parts or `*`).
        high_section: String,
    },
    /// `<FilePathCondition>`.
    Path {
        /// Path pattern (1..=32767 chars).
        path: String,
    },
    /// `<FileHashCondition>`.
    Hash {
        /// One or more `<FileHash>` entries.
        hashes: Vec<FileHashEntry>,
    },
}

/// One `FilePublisherRule`, `FilePathRule`, or `FileHashRule`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollectionRule {
    /// Stable GUID (`@Id`).
    pub id: Guid,
    /// Rule name (1..=1024 chars).
    pub name: String,
    /// Rule description (0..=1024 chars).
    #[serde(default)]
    pub description: String,
    /// Target user or group SID (`@UserOrGroupSid`).
    pub user_or_group_sid: String,
    /// `Allow` or `Deny`.
    pub action: RuleAction,
    /// Primary condition.
    pub condition: RuleCondition,
    /// Optional `<Exceptions>` (allowed on Publisher and Path rules; forbidden on Hash rules).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<RuleCondition>,
    /// Optional Palisade back-reference for event attribution (#90).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backref: Option<RuleId>,
}

/// `ThresholdExtensions/Services/@EnforcementMode` (#86).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServicesEnforcementMode {
    /// Not configured.
    #[default]
    NotConfigured,
    /// Enforce on both user and non-user (SYSTEM/service) processes.
    Enabled,
    /// Enforce on services only.
    ServicesOnly,
}

impl ServicesEnforcementMode {
    /// Exact XML attribute value.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::NotConfigured => "NotConfigured",
            Self::Enabled => "Enabled",
            Self::ServicesOnly => "ServicesOnly",
        }
    }

    /// Parses an XML attribute value.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "NotConfigured" => Some(Self::NotConfigured),
            "Enabled" => Some(Self::Enabled),
            "ServicesOnly" => Some(Self::ServicesOnly),
            _ => None,
        }
    }
}

/// `RedstoneExtensions/SystemApps/@Allow` (#86).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemAppsAllow {
    /// Automatically allow OS system apps (`Enabled`).
    #[default]
    Enabled,
    /// Do not automatically allow OS system apps (`NotEnabled`).
    NotEnabled,
}

impl SystemAppsAllow {
    /// Exact XML attribute value.
    #[must_use]
    pub const fn as_xml(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::NotEnabled => "NotEnabled",
        }
    }

    /// Parses an XML attribute value.
    #[must_use]
    pub fn from_xml(s: &str) -> Option<Self> {
        match s {
            "Enabled" => Some(Self::Enabled),
            "NotEnabled" => Some(Self::NotEnabled),
            _ => None,
        }
    }
}

/// `<RuleCollectionExtensions>` block (valid on `Exe` and `Dll` only; both
/// `ThresholdExtensions` and `RedstoneExtensions` are always emitted together).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollectionExtensions {
    /// `ThresholdExtensions/Services/@EnforcementMode`.
    pub services: ServicesEnforcementMode,
    /// `RedstoneExtensions/SystemApps/@Allow`.
    pub system_apps: SystemAppsAllow,
}

/// One `<RuleCollection>` inside a [`RuleCollectionPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollection {
    /// Collection type (`Exe`, `Dll`, `Script`, `Msi`, `Appx`, `ManagedInstaller`).
    pub collection_type: CollectionType,
    /// Enforcement mode.
    pub enforcement_mode: EnforcementMode,
    /// Ordered rules.
    #[serde(default)]
    pub rules: Vec<RuleCollectionRule>,
    /// Optional `RuleCollectionExtensions` (`Exe` and `Dll` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extensions: Option<RuleCollectionExtensions>,
}

/// Root legacy rule-collection policy document (`Version="1"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollectionPolicy {
    /// Schema version (always `1`).
    pub version: u32,
    /// Rule collections (unique by `collection_type`).
    #[serde(default)]
    pub collections: Vec<RuleCollection>,
    /// Preserved raw `<PolicyExtensions>` elements from imported XML (never generated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_extensions: Vec<String>,
}

impl Default for RuleCollectionPolicy {
    fn default() -> Self {
        Self {
            version: 1,
            collections: Vec::new(),
            policy_extensions: Vec::new(),
        }
    }
}

/// Options controlling [`hardened_os_baseline`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineOptions {
    /// Enforcement mode for all baseline collections (default `AuditOnly`).
    pub mode: EnforcementMode,
    /// Include the default Administrators `*` allow rule. Disabled by default
    /// for Essential Eight compliance (ISM-0846).
    pub include_administrators_wildcard: bool,
    /// Include the `Dll` collection (recommended for ISM-1657).
    pub include_dll: bool,
    /// Additional user-writable folder paths discovered by a scanner (E05/E17).
    pub extra_writable_paths: Vec<String>,
    /// Optional `RuleCollectionExtensions` applied to `Exe` (and `Dll`).
    pub extensions: Option<RuleCollectionExtensions>,
}

impl Default for BaselineOptions {
    fn default() -> Self {
        Self {
            mode: EnforcementMode::AuditOnly,
            include_administrators_wildcard: false,
            include_dll: true,
            extra_writable_paths: Vec::new(),
            extensions: Some(RuleCollectionExtensions {
                services: ServicesEnforcementMode::NotConfigured,
                system_apps: SystemAppsAllow::Enabled,
            }),
        }
    }
}

/// Builds the hardened OS baseline rule-collection policy with automatic
/// user-writable subfolder exceptions (#86, ISM-1870).
#[must_use]
pub fn hardened_os_baseline(opts: &BaselineOptions) -> RuleCollectionPolicy {
    let mode = if opts.mode == EnforcementMode::NotConfigured {
        EnforcementMode::AuditOnly
    } else {
        opts.mode
    };

    let common_exceptions =
        |extra_script: bool| -> Vec<RuleCondition> {
            let mut ex: Vec<RuleCondition> = HARDENED_COMMON_WRITABLE_PATHS
                .iter()
                .map(|p| RuleCondition::Path {
                    path: (*p).to_owned(),
                })
                .collect();
            if extra_script {
                ex.extend(HARDENED_SCRIPT_EXTRA_WRITABLE_PATHS.iter().map(|p| {
                    RuleCondition::Path {
                        path: (*p).to_owned(),
                    }
                }));
            }
            ex.extend(
                opts.extra_writable_paths
                    .iter()
                    .map(|p| RuleCondition::Path { path: p.clone() }),
            );
            ex
        };

    let make_path_collection = |ct: CollectionType, script_extra: bool| -> RuleCollection {
        let mut rules = Vec::new();
        if opts.include_administrators_wildcard {
            rules.push(RuleCollectionRule {
                id: deterministic_guid(&format!("baseline:{}:admin", ct.as_xml())),
                name: "(Baseline) Allow Administrators all files".into(),
                description: "Allows members of local Administrators to run any file.".into(),
                user_or_group_sid: SID_ADMINISTRATORS.into(),
                action: RuleAction::Allow,
                condition: RuleCondition::Path { path: "*".into() },
                exceptions: Vec::new(),
                backref: None,
            });
        }
        rules.push(RuleCollectionRule {
            id: deterministic_guid(&format!("baseline:{}:programfiles", ct.as_xml())),
            name: "(Baseline) Allow Program Files".into(),
            description: "Allows Everyone to run files from Program Files.".into(),
            user_or_group_sid: SID_EVERYONE.into(),
            action: RuleAction::Allow,
            condition: RuleCondition::Path {
                path: "%PROGRAMFILES%\\*".into(),
            },
            exceptions: Vec::new(),
            backref: None,
        });
        rules.push(RuleCollectionRule {
            id: deterministic_guid(&format!("baseline:{}:windir", ct.as_xml())),
            name: "(Baseline) Allow Windows directory (hardened)".into(),
            description:
                "Allows Everyone to run OS files from %WINDIR% excluding user-writable subfolders."
                    .into(),
            user_or_group_sid: SID_EVERYONE.into(),
            action: RuleAction::Allow,
            condition: RuleCondition::Path {
                path: "%WINDIR%\\*".into(),
            },
            exceptions: common_exceptions(script_extra),
            backref: None,
        });
        RuleCollection {
            collection_type: ct,
            enforcement_mode: mode,
            rules,
            extensions: if ct.supports_extensions() {
                opts.extensions
            } else {
                None
            },
        }
    };

    let mut collections = vec![make_path_collection(CollectionType::Exe, false)];
    if opts.include_dll {
        collections.push(make_path_collection(CollectionType::Dll, false));
    }
    collections.push(make_path_collection(CollectionType::Script, true));

    // MSI collection
    let mut msi_rules = Vec::new();
    if opts.include_administrators_wildcard {
        msi_rules.push(RuleCollectionRule {
            id: deterministic_guid("baseline:Msi:admin"),
            name: "(Baseline) Allow Administrators all installers".into(),
            description: "Allows local Administrators to run all installer packages.".into(),
            user_or_group_sid: SID_ADMINISTRATORS.into(),
            action: RuleAction::Allow,
            condition: RuleCondition::Path { path: "*".into() },
            exceptions: Vec::new(),
            backref: None,
        });
    }
    msi_rules.push(RuleCollectionRule {
        id: deterministic_guid("baseline:Msi:signed"),
        name: "(Baseline) Allow digitally signed installers".into(),
        description: "Allows Everyone to run digitally signed Windows Installer files.".into(),
        user_or_group_sid: SID_EVERYONE.into(),
        action: RuleAction::Allow,
        condition: RuleCondition::Publisher {
            publisher_name: "*".into(),
            product_name: "*".into(),
            binary_name: "*".into(),
            low_section: "*".into(),
            high_section: "*".into(),
        },
        exceptions: Vec::new(),
        backref: None,
    });
    msi_rules.push(RuleCollectionRule {
        id: deterministic_guid("baseline:Msi:windir_installer"),
        name: "(Baseline) Allow %WINDIR%\\Installer".into(),
        description: "Allows Everyone to run installer packages from %WINDIR%\\Installer.".into(),
        user_or_group_sid: SID_EVERYONE.into(),
        action: RuleAction::Allow,
        condition: RuleCondition::Path {
            path: "%WINDIR%\\Installer\\*".into(),
        },
        exceptions: Vec::new(),
        backref: None,
    });
    collections.push(RuleCollection {
        collection_type: CollectionType::Msi,
        enforcement_mode: mode,
        rules: msi_rules,
        extensions: None,
    });

    // Appx collection (required whenever Exe is enforced so packaged apps aren't blocked)
    collections.push(RuleCollection {
        collection_type: CollectionType::Appx,
        enforcement_mode: mode,
        rules: vec![RuleCollectionRule {
            id: deterministic_guid("baseline:Appx:all_signed"),
            name: "(Baseline) Allow all signed packaged apps".into(),
            description: "Allows Everyone to run all signed packaged apps.".into(),
            user_or_group_sid: SID_EVERYONE.into(),
            action: RuleAction::Allow,
            condition: RuleCondition::Publisher {
                publisher_name: "*".into(),
                product_name: "*".into(),
                binary_name: "*".into(),
                low_section: "*".into(),
                high_section: "*".into(),
            },
            exceptions: Vec::new(),
            backref: None,
        }],
        extensions: None,
    });

    RuleCollectionPolicy {
        version: 1,
        collections,
        policy_extensions: Vec::new(),
    }
}

/// Simulates additive GPO merge over an ordered list of GPO policies (from
/// farthest/highest precedence to closest to the device, where the closest GPO
/// sets each collection's enforcement mode and GPO beats local policy; #86).
#[must_use]
pub fn simulate_merge(
    gpos_farthest_to_closest: &[RuleCollectionPolicy],
    local: Option<&RuleCollectionPolicy>,
) -> RuleCollectionPolicy {
    let mut by_type: BTreeMap<CollectionType, RuleCollection> = BTreeMap::new();

    // Start from local policy if provided; GPOs override its mode and union rules.
    if let Some(loc) = local {
        for col in &loc.collections {
            by_type.insert(col.collection_type, col.clone());
        }
    }

    for gpo in gpos_farthest_to_closest {
        for col in &gpo.collections {
            by_type
                .entry(col.collection_type)
                .and_modify(|existing| {
                    // Closest GPO determines enforcement mode when configured.
                    if col.enforcement_mode != EnforcementMode::NotConfigured {
                        existing.enforcement_mode = col.enforcement_mode;
                    }
                    let mut seen_ids: BTreeSet<Guid> =
                        existing.rules.iter().map(|r| r.id).collect();
                    for rule in &col.rules {
                        if seen_ids.insert(rule.id) {
                            existing.rules.push(rule.clone());
                        }
                    }
                    if col.extensions.is_some() {
                        existing.extensions = col.extensions;
                    }
                })
                .or_insert_with(|| col.clone());
        }
    }

    RuleCollectionPolicy {
        version: 1,
        collections: by_type.into_values().collect(),
        policy_extensions: Vec::new(),
    }
}

/// Simulates local policy merge semantics (`-Merge`): the more restrictive
/// enforcement mode wins (`Enabled > AuditOnly > NotConfigured`) and duplicate
/// rule IDs are deduplicated (#86).
#[must_use]
pub fn simulate_local_merge(policies: &[RuleCollectionPolicy]) -> RuleCollectionPolicy {
    let mut by_type: BTreeMap<CollectionType, RuleCollection> = BTreeMap::new();
    for pol in policies {
        for col in &pol.collections {
            by_type
                .entry(col.collection_type)
                .and_modify(|existing| {
                    if col.enforcement_mode.restrictiveness()
                        > existing.enforcement_mode.restrictiveness()
                    {
                        existing.enforcement_mode = col.enforcement_mode;
                    }
                    let mut seen_ids: BTreeSet<Guid> =
                        existing.rules.iter().map(|r| r.id).collect();
                    for rule in &col.rules {
                        if seen_ids.insert(rule.id) {
                            existing.rules.push(rule.clone());
                        }
                    }
                })
                .or_insert_with(|| col.clone());
        }
    }
    RuleCollectionPolicy {
        version: 1,
        collections: by_type.into_values().collect(),
        policy_extensions: Vec::new(),
    }
}

/// Returns the 4-step clearing runbook required to safely remove a legacy
/// rule-collection policy (#86).
#[must_use]
pub fn clearing_runbook() -> Vec<&'static str> {
    vec![
        "1. Apply an empty root policy document (Version=\"1\", no RuleCollection elements).",
        "2. Stop telemetry / managed-installer origin tagging.",
        "3. Set the Application Identity service (AppIDSvc) and associated drivers to demand start and stop them.",
        "4. Delete cached legacy rule-collection policy files under OS_RULECOLL_CACHE_DIR if the service was stopped while enforcing.",
    ]
}

/// Options for [`translate_to_rulecoll`].
#[derive(Clone, Debug)]
pub struct RuleCollTranslateOptions {
    /// Enforcement mode applied to generated collections.
    pub mode: EnforcementMode,
    /// Whether to seed the policy with [`hardened_os_baseline`] first.
    pub include_hardened_baseline: bool,
    /// Baseline options when `include_hardened_baseline` is true.
    pub baseline: BaselineOptions,
    /// Optional directory-resolved map from account/group names to SIDs.
    pub resolved_sids: BTreeMap<String, String>,
}

impl Default for RuleCollTranslateOptions {
    fn default() -> Self {
        Self {
            mode: EnforcementMode::AuditOnly,
            include_hardened_baseline: true,
            baseline: BaselineOptions::default(),
            resolved_sids: BTreeMap::new(),
        }
    }
}

/// Report emitted by [`translate_to_rulecoll`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCollCompileReport {
    /// Number of Palisade rules translated.
    pub translated_rules: usize,
    /// Rules that could not be translated, with reasons.
    pub untranslatable: Vec<(RuleId, String)>,
    /// Warnings produced during translation.
    pub warnings: Vec<String>,
}

/// Error returned by rule-collection emission, parsing, or translation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleCollError {
    /// XML syntax or limit error.
    Xml(String),
    /// Invalid field value or structure.
    InvalidValue(String),
    /// Unresolvable user/group name when SID resolution is required (#86).
    UnresolvedSid(String),
    /// Hash rule cannot carry exceptions (#86).
    HashRuleWithExceptions(RuleId),
}

impl fmt::Display for RuleCollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Xml(msg) => write!(f, "rule-collection XML error: {msg}"),
            Self::InvalidValue(msg) => write!(f, "invalid rule-collection value: {msg}"),
            Self::UnresolvedSid(name) => write!(f, "cannot resolve principal `{name}` to a SID"),
            Self::HashRuleWithExceptions(id) => {
                write!(f, "rule {id}: FileHashRule cannot carry exceptions")
            }
        }
    }
}

impl std::error::Error for RuleCollError {}

/// Translates a Palisade [`PolicyDocument`] into a [`RuleCollectionPolicy`] (#86).
pub fn translate_to_rulecoll(
    doc: &PolicyDocument,
    opts: &RuleCollTranslateOptions,
) -> Result<(RuleCollectionPolicy, RuleCollCompileReport), RuleCollError> {
    let eff_mode = match opts.mode {
        EnforcementMode::NotConfigured => match doc.policy.mode {
            Mode::Enforce => EnforcementMode::Enabled,
            _ => EnforcementMode::AuditOnly,
        },
        other => other,
    };

    let mut policy = if opts.include_hardened_baseline {
        let mut bopts = opts.baseline.clone();
        bopts.mode = eff_mode;
        hardened_os_baseline(&bopts)
    } else {
        RuleCollectionPolicy::default()
    };

    let mut report = RuleCollCompileReport::default();
    let rule_sets_by_id: BTreeMap<_, &RuleSet> =
        doc.rule_sets.iter().map(|rs| (rs.id, rs)).collect();
    let scoped_rule_sets: BTreeSet<_> = doc
        .policy
        .rule_set_scopes
        .iter()
        .map(|rss| rss.rule_set)
        .collect();
    let policy_has_scope = doc.policy.scope.is_some();

    for rs_id in &doc.policy.rule_sets {
        let Some(rs) = rule_sets_by_id.get(rs_id) else {
            continue;
        };
        let rs_block_reason: Option<&'static str> = if policy_has_scope {
            Some("policy scope has no legacy rule-collection equivalent")
        } else if scoped_rule_sets.contains(rs_id) {
            Some("rule-set scope has no legacy rule-collection equivalent")
        } else if rs.mode_override.is_some() {
            Some("rule-set mode_override has no legacy rule-collection equivalent")
        } else {
            None
        };
        for rule in &rs.rules {
            if !rule.enabled {
                continue;
            }
            if let Some(reason) = rs_block_reason {
                report.untranslatable.push((rule.id, reason.to_owned()));
                continue;
            }
            if rule.scope.is_some() {
                report.untranslatable.push((
                    rule.id,
                    "rule scope has no legacy rule-collection equivalent".to_owned(),
                ));
                continue;
            }
            if rule.activates_at.is_some() || rule.expires_at.is_some() {
                report.untranslatable.push((
                    rule.id,
                    "rule activation/expiry window has no legacy rule-collection equivalent"
                        .to_owned(),
                ));
                continue;
            }
            translate_rule_into_collections(&mut policy, rule, eff_mode, opts, &mut report)?;
        }
    }

    Ok((policy, report))
}

const fn is_principal_field(f: Field) -> bool {
    matches!(f, Field::UserSid | Field::UserGroups | Field::UserName)
}

const fn is_hash_field(f: Field) -> bool {
    matches!(
        f,
        Field::HashAuthenticodeSha256 | Field::HashSha256 | Field::HashSha1
    )
}

fn check_criterion_operator(c: &Criterion) -> Result<(), String> {
    if c.set.is_some() {
        return Err(format!(
            "library set criterion `{:?}` has no legacy rule-collection equivalent",
            c.field
        ));
    }
    let op = c.operator.positive();
    let allowed = match c.field {
        Field::HashAuthenticodeSha256 | Field::HashSha256 | Field::HashSha1 => {
            matches!(op, Operator::Equals)
        }
        Field::SignerPublisher
        | Field::MetaProductName
        | Field::MetaOriginalFilename
        | Field::PathFull
        | Field::PathDirectory => matches!(op, Operator::Equals | Operator::Wildcard),
        Field::UserSid | Field::UserName => matches!(op, Operator::Equals),
        Field::UserGroups => matches!(op, Operator::Equals | Operator::MemberOf | Operator::AnyOf),
        _ => false,
    };
    if !allowed {
        return Err(format!(
            "operator `{:?}` on `{:?}` has no legacy rule-collection equivalent",
            c.operator, c.field
        ));
    }
    Ok(())
}

fn translate_rule_into_collections(
    policy: &mut RuleCollectionPolicy,
    rule: &Rule,
    mode: EnforcementMode,
    opts: &RuleCollTranslateOptions,
    report: &mut RuleCollCompileReport,
) -> Result<(), RuleCollError> {
    let action = match &rule.action {
        Action::Allow {} => RuleAction::Allow,
        Action::Deny(_) => RuleAction::Deny,
        other => {
            report.untranslatable.push((
                rule.id,
                format!(
                    "action `{:?}` has no legacy rule-collection equivalent",
                    other.kind()
                ),
            ));
            return Ok(());
        }
    };

    let mut pos: Vec<&Criterion> = Vec::new();
    let mut neg: Vec<&Criterion> = Vec::new();
    if let Err(reason) = flatten_match(&rule.match_, false, &mut pos, &mut neg) {
        report.untranslatable.push((rule.id, reason));
        return Ok(());
    }

    for c in pos.iter().chain(&neg) {
        if let Err(reason) = check_criterion_operator(c) {
            report.untranslatable.push((rule.id, reason));
            return Ok(());
        }
    }

    // Resolve user/group SIDs (default [S-1-1-0]); emit one rule per SID when
    // a principal disjunction names multiple principals, and fail closed on
    // empty principal values instead of widening to Everyone.
    let sids = match resolve_rule_sids(&pos, opts)? {
        PrincipalResolution::Sids(sids) => sids,
        PrincipalResolution::Untranslatable(reason) => {
            report.untranslatable.push((rule.id, reason));
            return Ok(());
        }
    };

    // Determine target collection types.
    let collections = target_collections(&rule.object_types);

    // Build condition (Hash > Publisher > Path), failing closed if extra
    // positive criteria would be silently dropped or multi-value fields cannot
    // be represented without widening/narrowing the rule.
    let (condition, is_hash) = if pos.iter().any(|c| is_hash_field(c.field)) {
        if let Some(extra) = pos
            .iter()
            .find(|c| !is_hash_field(c.field) && !is_principal_field(c.field))
        {
            report.untranslatable.push((
                rule.id,
                format!(
                    "legacy hash rule cannot combine additional criterion `{:?}`",
                    extra.field
                ),
            ));
            return Ok(());
        }
        let mut hashes = Vec::new();
        for hc in pos.iter().filter(|c| is_hash_field(c.field)) {
            let alg = match hc.field {
                Field::HashAuthenticodeSha256 => HashAlgorithm::Sha256,
                Field::HashSha256 => HashAlgorithm::Sha256Flat,
                _ => HashAlgorithm::Sha1,
            };
            for h in &hc.values {
                hashes.push(FileHashEntry {
                    algorithm: alg,
                    data: format!("0x{}", h.to_ascii_uppercase()),
                    source_file_name: None,
                    source_file_length: None,
                });
            }
        }
        if hashes.is_empty() {
            report
                .untranslatable
                .push((rule.id, "hash rule has no hash values".into()));
            return Ok(());
        }
        (RuleCondition::Hash { hashes }, true)
    } else if let Some(pub_c) = pos.iter().find(|c| c.field == Field::SignerPublisher) {
        if let Some(extra) = pos.iter().find(|c| {
            !matches!(
                c.field,
                Field::SignerPublisher | Field::MetaProductName | Field::MetaOriginalFilename
            ) && !is_principal_field(c.field)
        }) {
            report.untranslatable.push((
                rule.id,
                format!(
                    "legacy publisher rule cannot combine additional criterion `{:?}`",
                    extra.field
                ),
            ));
            return Ok(());
        }
        for field in [
            Field::SignerPublisher,
            Field::MetaProductName,
            Field::MetaOriginalFilename,
        ] {
            let matching: Vec<&&Criterion> = pos.iter().filter(|c| c.field == field).collect();
            if matching.len() > 1 || matching.iter().any(|c| c.values.len() > 1) {
                report.untranslatable.push((
                    rule.id,
                    format!("legacy publisher rule supports at most one value for `{field:?}`"),
                ));
                return Ok(());
            }
        }
        let publisher = pub_c
            .values
            .first()
            .cloned()
            .unwrap_or_else(|| "*".to_owned());
        let product = pos
            .iter()
            .find(|c| c.field == Field::MetaProductName)
            .and_then(|c| c.values.first().cloned())
            .unwrap_or_else(|| "*".to_owned());
        let binary = pos
            .iter()
            .find(|c| c.field == Field::MetaOriginalFilename)
            .and_then(|c| c.values.first().cloned())
            .unwrap_or_else(|| "*".to_owned());
        (
            RuleCondition::Publisher {
                publisher_name: publisher,
                product_name: product,
                binary_name: binary,
                low_section: "*".to_owned(),
                high_section: "*".to_owned(),
            },
            false,
        )
    } else if let Some(path_c) = pos
        .iter()
        .find(|c| matches!(c.field, Field::PathFull | Field::PathDirectory))
    {
        if let Some(extra) = pos.iter().find(|c| {
            !matches!(c.field, Field::PathFull | Field::PathDirectory)
                && !is_principal_field(c.field)
        }) {
            report.untranslatable.push((
                rule.id,
                format!(
                    "legacy path rule cannot combine additional criterion `{:?}`",
                    extra.field
                ),
            ));
            return Ok(());
        }
        let path_crits: Vec<&&Criterion> = pos
            .iter()
            .filter(|c| matches!(c.field, Field::PathFull | Field::PathDirectory))
            .collect();
        if path_crits.len() > 1 || path_c.values.len() != 1 {
            report.untranslatable.push((
                rule.id,
                "legacy path rule supports exactly one path value".into(),
            ));
            return Ok(());
        }
        let raw = path_c.values[0].clone();
        if let Err(reason) = check_rulecoll_path_vars(&raw) {
            report.untranslatable.push((rule.id, reason));
            return Ok(());
        }
        let p = format_rulecoll_path(path_c.field, &raw);
        (RuleCondition::Path { path: p }, false)
    } else {
        report.untranslatable.push((
            rule.id,
            "rule has no hash, publisher, or path condition translatable to legacy rule-collection"
                .into(),
        ));
        return Ok(());
    };

    // Build exceptions from ALL negated criteria; fail closed if any negated
    // criterion cannot be expressed instead of silently dropping it.
    let mut exceptions = Vec::new();
    for nc in &neg {
        if matches!(nc.field, Field::PathFull | Field::PathDirectory) {
            if nc.values.is_empty() {
                report
                    .untranslatable
                    .push((rule.id, "negated path exception has no values".into()));
                return Ok(());
            }
            for raw in &nc.values {
                if let Err(reason) = check_rulecoll_path_vars(raw) {
                    report.untranslatable.push((rule.id, reason));
                    return Ok(());
                }
                exceptions.push(RuleCondition::Path {
                    path: format_rulecoll_path(nc.field, raw),
                });
            }
        } else if is_hash_field(nc.field) {
            if nc.values.is_empty() {
                report
                    .untranslatable
                    .push((rule.id, "negated hash exception has no values".into()));
                return Ok(());
            }
            let alg = match nc.field {
                Field::HashAuthenticodeSha256 => HashAlgorithm::Sha256,
                Field::HashSha256 => HashAlgorithm::Sha256Flat,
                _ => HashAlgorithm::Sha1,
            };
            let hashes = nc
                .values
                .iter()
                .map(|h| FileHashEntry {
                    algorithm: alg,
                    data: format!("0x{}", h.to_ascii_uppercase()),
                    source_file_name: None,
                    source_file_length: None,
                })
                .collect();
            exceptions.push(RuleCondition::Hash { hashes });
        } else {
            report.untranslatable.push((
                rule.id,
                format!(
                    "negated criterion `{:?}` cannot be expressed as a legacy rule-collection exception",
                    nc.field
                ),
            ));
            return Ok(());
        }
    }

    if is_hash && !exceptions.is_empty() {
        return Err(RuleCollError::HashRuleWithExceptions(rule.id));
    }

    for ct in collections {
        if ct == CollectionType::Appx && !matches!(condition, RuleCondition::Publisher { .. }) {
            report.untranslatable.push((
                rule.id,
                "Appx collection supports Publisher rules only".into(),
            ));
            continue;
        }
        let col = ensure_collection(policy, ct, mode);
        for (sid_idx, sid) in sids.iter().enumerate() {
            let guid_seed = if sids.len() == 1 {
                format!("rulecoll:{}:{}", ct.as_xml(), rule.id)
            } else {
                format!("rulecoll:{}:{}:{sid_idx}:{sid}", ct.as_xml(), rule.id)
            };
            let rule_guid = deterministic_guid(&guid_seed);
            col.rules.push(RuleCollectionRule {
                id: rule_guid,
                name: rule.name.clone(),
                description: rule.description.clone().unwrap_or_default(),
                user_or_group_sid: sid.clone(),
                action,
                condition: condition.clone(),
                exceptions: exceptions.clone(),
                backref: Some(rule.id),
            });
        }
    }
    report.translated_rules += 1;
    Ok(())
}

fn ensure_collection(
    policy: &mut RuleCollectionPolicy,
    ct: CollectionType,
    mode: EnforcementMode,
) -> &mut RuleCollection {
    if let Some(pos) = policy
        .collections
        .iter()
        .position(|c| c.collection_type == ct)
    {
        return &mut policy.collections[pos];
    }
    policy.collections.push(RuleCollection {
        collection_type: ct,
        enforcement_mode: mode,
        rules: Vec::new(),
        extensions: None,
    });
    let last = policy.collections.len() - 1;
    &mut policy.collections[last]
}

fn target_collections(types: &[ObjectType]) -> Vec<CollectionType> {
    if types.is_empty() {
        return vec![CollectionType::Exe];
    }
    let mut out = BTreeSet::new();
    for t in types {
        match t {
            ObjectType::Executable | ObjectType::Driver => {
                out.insert(CollectionType::Exe);
            }
            ObjectType::Library => {
                out.insert(CollectionType::Dll);
            }
            ObjectType::Script(_) => {
                out.insert(CollectionType::Script);
            }
            ObjectType::Installer => {
                out.insert(CollectionType::Msi);
            }
            ObjectType::PackagedApp => {
                out.insert(CollectionType::Appx);
            }
            _ => {
                out.insert(CollectionType::Exe);
            }
        }
    }
    out.into_iter().collect()
}

fn format_rulecoll_path(field: Field, raw: &str) -> String {
    if field == Field::PathDirectory && !raw.ends_with('*') {
        if raw.ends_with('\\') {
            format!("{raw}*")
        } else {
            format!("{raw}\\*")
        }
    } else {
        raw.to_owned()
    }
}

fn flatten_match<'a>(
    node: &'a Match,
    negated: bool,
    pos: &mut Vec<&'a Criterion>,
    neg: &mut Vec<&'a Criterion>,
) -> Result<(), String> {
    match node {
        Match::All(children) => {
            if negated && children.len() > 1 {
                return Err(
                    "negated `all` conjunction cannot be represented as independent legacy exceptions"
                        .to_owned(),
                );
            }
            let mut hash_children = 0usize;
            let mut principal_children = 0usize;
            for ch in children {
                let pos_before = pos.len();
                flatten_match(ch, negated, pos, neg)?;
                if !negated {
                    let added = &pos[pos_before..];
                    if added.iter().any(|c| is_hash_field(c.field)) {
                        hash_children += 1;
                    }
                    if added.iter().any(|c| is_principal_field(c.field)) {
                        principal_children += 1;
                    }
                }
            }
            if hash_children > 1 {
                return Err(
                    "multi-hash `all` conjunction cannot be represented as an OR-evaluated legacy FileHashCondition"
                        .to_owned(),
                );
            }
            if principal_children > 1 {
                return Err(
                    "multi-principal `all` conjunction cannot be represented in a legacy rule-collection rule"
                        .to_owned(),
                );
            }
            Ok(())
        }
        Match::Any(children) => {
            // Under negation (`NOT (a OR b)` == `NOT a AND NOT b`), each branch
            // becomes an independent exception. In positive position, only
            // homogeneous principal (`UserSid | UserGroups | UserName`) or
            // hash-list disjunctions map faithfully into legacy rules.
            if !negated && children.len() > 1 {
                let all_principals = children.iter().all(|ch| {
                    matches!(
                        ch,
                        Match::Criterion(c)
                            if c.operator.is_positive() && is_principal_field(c.field)
                    )
                });
                let all_hashes = children.iter().all(|ch| {
                    matches!(
                        ch,
                        Match::Criterion(c)
                            if c.operator.is_positive() && is_hash_field(c.field)
                    )
                });
                if !all_principals && !all_hashes {
                    return Err(
                        "positive `any` disjunction cannot be flattened into a single legacy rule"
                            .to_owned(),
                    );
                }
            }
            for ch in children {
                flatten_match(ch, negated, pos, neg)?;
            }
            Ok(())
        }
        Match::Not(inner) => flatten_match(inner, !negated, pos, neg),
        Match::Criterion(c) => {
            if negated ^ !c.operator.is_positive() {
                neg.push(c);
            } else {
                pos.push(c);
            }
            Ok(())
        }
        Match::Ref(_) => Err(
            "named match references (`ref`) must be resolved before legacy rule-collection translation"
                .to_owned(),
        ),
    }
}

enum PrincipalResolution {
    Sids(Vec<String>),
    Untranslatable(String),
}

fn resolve_rule_sids(
    criteria: &[&Criterion],
    opts: &RuleCollTranslateOptions,
) -> Result<PrincipalResolution, RuleCollError> {
    let principal_crits: Vec<&&Criterion> = criteria
        .iter()
        .filter(|c| is_principal_field(c.field))
        .collect();
    if principal_crits.is_empty() {
        return Ok(PrincipalResolution::Sids(vec![SID_EVERYONE.to_owned()]));
    }
    let mut sids = Vec::new();
    for c in principal_crits {
        if c.values.is_empty() {
            return Ok(PrincipalResolution::Untranslatable(format!(
                "principal criterion `{:?}` has no values",
                c.field
            )));
        }
        for val in &c.values {
            if val.trim().is_empty() {
                return Ok(PrincipalResolution::Untranslatable(format!(
                    "principal criterion `{:?}` contains an empty value",
                    c.field
                )));
            }
            let sid = match c.field {
                Field::UserSid | Field::UserGroups => {
                    if val.starts_with("S-1-") {
                        val.clone()
                    } else if let Some(resolved) = opts.resolved_sids.get(val) {
                        resolved.clone()
                    } else {
                        return Err(RuleCollError::UnresolvedSid(val.clone()));
                    }
                }
                Field::UserName => {
                    if let Some(resolved) = opts.resolved_sids.get(val) {
                        resolved.clone()
                    } else {
                        return Err(RuleCollError::UnresolvedSid(val.clone()));
                    }
                }
                _ => unreachable!("filtered by is_principal_field"),
            };
            if !sids.contains(&sid) {
                sids.push(sid);
            }
        }
    }
    Ok(PrincipalResolution::Sids(sids))
}

fn check_rulecoll_path_vars(path: &str) -> Result<(), String> {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(end_rel) = path[i + 1..].find('%')
        {
            let var = &path[i..=i + 1 + end_rel];
            let upper = var.to_ascii_uppercase();
            if !RULECOLL_PATH_VARS.contains(&upper.as_str()) {
                return Err(format!(
                    "path variable `{var}` has no legacy rule-collection equivalent"
                ));
            }
            i += end_rel + 2;
            continue;
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};

    use super::*;
    use crate::library::{LibraryId, LibraryRef, Pin};
    use crate::model::{Os, Policy, RuleSetKind, Timestamp};
    use crate::scope::{RuleSetScope, Scope};

    fn make_uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        Uuid7::from_bytes(b).unwrap()
    }

    fn crit(field: Field, op: Operator, vals: &[&str]) -> Match {
        Match::Criterion(Criterion::new(
            field,
            op,
            vals.iter().map(|s| (*s).to_owned()),
        ))
    }

    fn make_rule(id_n: u8, action: Action, match_: Match) -> Rule {
        Rule {
            id: RuleId(make_uuid(id_n)),
            display_id: None,
            name: format!("Rule {id_n}"),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: Default::default(),
            object_types: vec![ObjectType::Executable],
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

    fn make_doc(rules: Vec<Rule>) -> PolicyDocument {
        let rs_id = RuleSetId(make_uuid(200));
        PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(make_uuid(201)),
                name: "HardeningTest".into(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rs_id],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rs_id,
                name: "Set".into(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Os::Windows,
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                metadata: Default::default(),
                rules,
            }],
        }
    }

    fn opts() -> RuleCollTranslateOptions {
        let mut resolved_sids = BTreeMap::new();
        resolved_sids.insert("CORP\\GroupA".into(), "S-1-5-21-1-2-3-1001".into());
        resolved_sids.insert("CORP\\GroupB".into(), "S-1-5-21-1-2-3-1002".into());
        resolved_sids.insert("CORP\\Alice".into(), "S-1-5-21-1-2-3-2001".into());
        RuleCollTranslateOptions {
            include_hardened_baseline: false,
            resolved_sids,
            ..RuleCollTranslateOptions::default()
        }
    }

    #[test]
    fn fails_closed_on_scopes_mode_override_and_time_windows() {
        let base_rule = make_rule(
            1,
            Action::Allow {},
            crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\tool.exe"]),
        );

        // Policy-level scope.
        let mut doc = make_doc(vec![base_rule.clone()]);
        doc.policy.scope = Some(Scope::default());
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 0);
        assert_eq!(rep.untranslatable.len(), 1);
        assert!(pol.collections.is_empty());

        // Rule-set assignment scope.
        let mut doc = make_doc(vec![base_rule.clone()]);
        doc.policy.rule_set_scopes.push(RuleSetScope {
            rule_set: doc.policy.rule_sets[0],
            scopes: vec![Scope::default()],
        });
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 0);
        assert_eq!(rep.untranslatable.len(), 1);
        assert!(pol.collections.is_empty());

        // Rule-set mode_override.
        let mut doc = make_doc(vec![base_rule.clone()]);
        doc.rule_sets[0].mode_override = Some(Mode::Audit);
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 0);
        assert_eq!(rep.untranslatable.len(), 1);
        assert!(pol.collections.is_empty());

        // Rule-level scope, activates_at, and expires_at.
        let mut r_scoped = base_rule.clone();
        r_scoped.id = RuleId(make_uuid(2));
        r_scoped.scope = Some(Box::new(Scope::default()));

        let mut r_activates = base_rule.clone();
        r_activates.id = RuleId(make_uuid(3));
        r_activates.activates_at = Some(Timestamp::parse("2030-01-01T00:00:00Z").unwrap());

        let mut r_expires = base_rule;
        r_expires.id = RuleId(make_uuid(4));
        r_expires.expires_at = Some(Timestamp::parse("2025-01-01T00:00:00Z").unwrap());

        let doc = make_doc(vec![r_scoped, r_activates, r_expires]);
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 0);
        assert_eq!(rep.untranslatable.len(), 3);
        assert!(pol.collections.is_empty());
    }

    #[test]
    fn fails_closed_on_unsupported_operators_hash_conjunctions_and_empty_principals() {
        let sha256 = "aa".repeat(32);
        let sha1 = "bb".repeat(20);
        let rules = vec![
            // Unsupported positive operators on path & publisher & hash.
            make_rule(
                10,
                Action::Allow {},
                crit(Field::PathFull, Operator::Contains, &["\\Temp\\"]),
            ),
            make_rule(
                11,
                Action::Allow {},
                crit(Field::PathFull, Operator::StartsWith, &["%WINDIR%"]),
            ),
            make_rule(
                12,
                Action::Allow {},
                crit(Field::PathFull, Operator::EndsWith, &[".exe"]),
            ),
            make_rule(
                13,
                Action::Allow {},
                crit(Field::PathFull, Operator::Regex, &[".*\\.exe"]),
            ),
            make_rule(
                14,
                Action::Allow {},
                Match::Criterion(Criterion::in_hash_set(
                    Field::HashSha256,
                    LibraryRef {
                        id: LibraryId(make_uuid(99)),
                        pin: Pin::Latest,
                    },
                    false,
                )),
            ),
            make_rule(
                15,
                Action::Allow {},
                crit(Field::HashSha256, Operator::MemberOf, &[&sha256]),
            ),
            make_rule(
                16,
                Action::Allow {},
                crit(Field::SignerPublisher, Operator::Contains, &["Contoso"]),
            ),
            // Unsupported negated operator in exception.
            make_rule(
                17,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathDirectory, Operator::Equals, &["%WINDIR%"]),
                    crit(Field::PathFull, Operator::NotContains, &["Temp"]),
                ]),
            ),
            // Multi-hash All conjunction must fail closed (FileHashCondition is OR).
            make_rule(
                18,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::HashSha256, Operator::Equals, &[&sha256]),
                    crit(Field::HashSha1, Operator::Equals, &[&sha1]),
                ]),
            ),
            // Multi-principal All conjunction must fail closed (cannot intersect SIDs).
            make_rule(
                19,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    crit(Field::UserSid, Operator::Equals, &["S-1-5-21-1-2-3-1001"]),
                    crit(Field::UserGroups, Operator::MemberOf, &["CORP\\GroupB"]),
                ]),
            ),
            // Empty principal values must fail closed instead of widening to Everyone.
            make_rule(
                20,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    crit(Field::UserGroups, Operator::MemberOf, &[]),
                ]),
            ),
            make_rule(
                21,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    crit(Field::UserSid, Operator::Equals, &["   "]),
                ]),
            ),
            // Unsupported operator on UserGroups (AllOf) and UserName (Contains).
            make_rule(
                22,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    crit(
                        Field::UserGroups,
                        Operator::AllOf,
                        &["CORP\\GroupA", "CORP\\GroupB"],
                    ),
                ]),
            ),
            make_rule(
                23,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\a.exe"]),
                    crit(Field::UserName, Operator::Contains, &["Alice"]),
                ]),
            ),
            // Unsupported field (e.g. EnvVar) fails operator check cleanly.
            make_rule(
                24,
                Action::Allow {},
                crit(Field::EnvVar, Operator::Equals, &["1"]),
            ),
        ];
        let count = rules.len();
        let doc = make_doc(rules);
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 0);
        assert_eq!(rep.untranslatable.len(), count, "{:?}", rep.untranslatable);
        assert!(pol.collections.is_empty());
    }

    #[test]
    fn emits_one_rule_per_principal_for_any_principals_and_handles_double_negation_and_hash_any() {
        let sha256 = "aa".repeat(32);
        let sha1 = "bb".repeat(20);
        let doc = make_doc(vec![
            // 1. Multi-principal Deny via Match::Any emits one rule per distinct SID.
            make_rule(
                30,
                Action::Deny(Default::default()),
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\bad.exe"]),
                    Match::Any(vec![
                        crit(Field::UserGroups, Operator::MemberOf, &["CORP\\GroupA"]),
                        crit(Field::UserGroups, Operator::MemberOf, &["CORP\\GroupB"]),
                        crit(Field::UserName, Operator::Equals, &["CORP\\Alice"]),
                    ]),
                ]),
            ),
            // 2. Duplicate SID across UserSid + UserGroups (legacy_xml round-trip shape) deduplicates to 1 rule.
            make_rule(
                31,
                Action::Allow {},
                Match::All(vec![
                    crit(Field::PathFull, Operator::Equals, &["%WINDIR%\\ok.exe"]),
                    Match::Any(vec![
                        crit(Field::UserSid, Operator::Equals, &["S-1-5-21-1-2-3-1001"]),
                        crit(Field::UserGroups, Operator::MemberOf, &["CORP\\GroupA"]),
                    ]),
                ]),
            ),
            // 3. Double negation `Not(NotEquals)` resolves as positive condition via XOR.
            make_rule(
                32,
                Action::Allow {},
                Match::Not(Box::new(crit(
                    Field::PathFull,
                    Operator::NotEquals,
                    &["%WINDIR%\\double.exe"],
                ))),
            ),
            // 4. Positive `Any` over hashes remains valid OR-evaluated FileHashCondition.
            make_rule(
                33,
                Action::Allow {},
                Match::Any(vec![
                    crit(Field::HashSha256, Operator::Equals, &[&sha256]),
                    crit(Field::HashSha1, Operator::Equals, &[&sha1]),
                ]),
            ),
        ]);
        let (pol, rep) = translate_to_rulecoll(&doc, &opts()).unwrap();
        assert_eq!(rep.translated_rules, 4);
        assert!(rep.untranslatable.is_empty(), "{:?}", rep.untranslatable);
        let exe = pol
            .collections
            .iter()
            .find(|c| c.collection_type == CollectionType::Exe)
            .unwrap();
        // Rule 30 -> 3 rules (one per principal), Rule 31 -> 1 rule, Rule 32 -> 1 rule, Rule 33 -> 1 rule.
        assert_eq!(exe.rules.len(), 6);

        let deny_sids: Vec<&str> = exe.rules[0..3]
            .iter()
            .map(|r| r.user_or_group_sid.as_str())
            .collect();
        assert_eq!(
            deny_sids,
            vec![
                "S-1-5-21-1-2-3-1001",
                "S-1-5-21-1-2-3-1002",
                "S-1-5-21-1-2-3-2001"
            ]
        );
        // Each emitted rule for multi-principal gets a unique deterministic GUID.
        let unique_ids: BTreeSet<Guid> = exe.rules[0..3].iter().map(|r| r.id).collect();
        assert_eq!(unique_ids.len(), 3);

        // Rule 31 deduplicated to single SID.
        assert_eq!(exe.rules[3].user_or_group_sid, "S-1-5-21-1-2-3-1001");

        // Rule 32 double negation became positive FilePathRule.
        assert_eq!(
            exe.rules[4].condition,
            RuleCondition::Path {
                path: "%WINDIR%\\double.exe".to_owned()
            }
        );
        assert!(exe.rules[4].exceptions.is_empty());

        // Rule 33 Any hashes became single FileHashCondition with 2 entries.
        assert!(matches!(
            &exe.rules[5].condition,
            RuleCondition::Hash { hashes } if hashes.len() == 2
        ));
    }
}
