//! Office suite macro and document-borne script controls (#101).
//!
//! - [`OfficeMacroSettings`] (`scripts.office_macro`): runtime controls for the
//!   `office_macro` pseudo-type, whose mode comes from `scripts.types.office_macro`
//!   (#92). Macro content arrives through AMSI VBA / XLM scans (#96).
//! - [`OfficeMacroPolicySettings`] (`scripts.office_macro_policy`): optional
//!   management of the office suite's own macro policy values, compiled by
//!   [`OfficeMacroPolicySettings::compile`] into the per-user policy registry
//!   values the agent writes at logon.
//! - [`normalize_vba_content`] and [`builtin_office_macro_pack`]: VBA / XLM
//!   content normalisation and the built-in macro behaviour rules.
//! - [`decide_macro_execution`]: the runtime decision for one macro scan.
//! - [`publisher_review_due`]: the trusted-publisher review campaign (ISM-1676).
//!
//! OS-mandated registry paths live in [`crate::native::os_ids`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::amsi_rules::{
    AmsiAppScope, AmsiContentPack, ContentEvaluation, ContentRule, ContentRuleAction,
    ContentRuleMatch, matcher_matches, sha256_hex,
};
use super::mode::EffectiveScriptMode;
use crate::model::Date;
use crate::model::lifecycle::limits::REVIEW_PERIOD_DAYS;
use crate::native::os_ids;

/// Current version of the built-in office suite macro content pack (#101).
pub const BUILTIN_MACRO_PACK_VERSION: &str = "1.0.0";
/// Maximum macro buffer normalised by [`normalize_vba_content`] (256 KiB).
pub const MAX_MACRO_NORMALIZE_BYTES: usize = 256 * 1024;
/// Default office suite policy version subkey.
pub const DEFAULT_OFFICE_VERSION: &str = "16.0";
/// Maximum trusted macro publishers in a policy.
pub const MAX_TRUSTED_PUBLISHERS: usize = 256;

/// Office suite application (#101).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum OfficeApp {
    /// Word processor.
    WordProcessor,
    /// Spreadsheet.
    Spreadsheet,
    /// Presentation app.
    Presentation,
    /// Desktop database.
    Database,
    /// Diagramming app.
    Diagramming,
    /// Desktop publishing app.
    DesktopPublishing,
    /// Mail client.
    MailClient,
}

impl OfficeApp {
    /// Every office suite application, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::WordProcessor,
        Self::Spreadsheet,
        Self::Presentation,
        Self::Database,
        Self::Diagramming,
        Self::DesktopPublishing,
        Self::MailClient,
    ];

    const fn index(self) -> usize {
        match self {
            Self::WordProcessor => 0,
            Self::Spreadsheet => 1,
            Self::Presentation => 2,
            Self::Database => 3,
            Self::Diagramming => 4,
            Self::DesktopPublishing => 5,
            Self::MailClient => 6,
        }
    }

    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WordProcessor => "word_processor",
            Self::Spreadsheet => "spreadsheet",
            Self::Presentation => "presentation",
            Self::Database => "database",
            Self::Diagramming => "diagramming",
            Self::DesktopPublishing => "desktop_publishing",
            Self::MailClient => "mail_client",
        }
    }

    /// The application's registry subkey under the office suite version key.
    #[must_use]
    pub const fn registry_subkey(self) -> &'static str {
        os_ids::OFFICE_APP_SUBKEYS[self.index()]
    }

    /// The application's process image name (lowercase).
    #[must_use]
    pub const fn image_name(self) -> &'static str {
        os_ids::OFFICE_APP_IMAGES[self.index()]
    }

    /// Identifies an office suite application from a process image path or name.
    #[must_use]
    pub fn from_image(image: &str) -> Option<Self> {
        let name = image.rsplit(['\\', '/']).next().unwrap_or(image);
        Self::ALL
            .into_iter()
            .find(|app| name.eq_ignore_ascii_case(app.image_name()))
    }

    /// Whether `setting` exists for this application.
    #[must_use]
    pub const fn supports(self, setting: AppSetting) -> bool {
        use AppSetting as S;
        match setting {
            S::VbaWarnings | S::DisableTrustedLocations | S::BlockNetworkTrustedLocations => {
                !matches!(self, Self::MailClient)
            }
            S::BlockInternetMacros => matches!(
                self,
                Self::WordProcessor
                    | Self::Spreadsheet
                    | Self::Presentation
                    | Self::Database
                    | Self::Diagramming
                    | Self::DesktopPublishing
            ),
            S::DisableUnsignedAddins | S::NoTrustBarForUnsigned => matches!(
                self,
                Self::WordProcessor
                    | Self::Spreadsheet
                    | Self::Presentation
                    | Self::Diagramming
                    | Self::DesktopPublishing
            ),
            S::PackagerPrompt => matches!(
                self,
                Self::WordProcessor | Self::Spreadsheet | Self::Presentation
            ),
        }
    }
}

/// A per-application macro policy setting (#101).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AppSetting {
    /// VBA macro notification setting.
    VbaWarnings,
    /// Block macros in files from the internet.
    BlockInternetMacros,
    /// Disable all Trusted Locations.
    DisableTrustedLocations,
    /// Disallow Trusted Locations on the network.
    BlockNetworkTrustedLocations,
    /// Require add-ins to be signed by a trusted publisher.
    DisableUnsignedAddins,
    /// No message bar to enable unsigned or untrusted-publisher content.
    NoTrustBarForUnsigned,
    /// OLE package activation prompt.
    PackagerPrompt,
}

/// VBA macro notification setting (`vba_warnings`, #101).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VbaWarnings {
    /// Not managed by Palisade.
    #[default]
    Unmanaged,
    /// Disable all macros without notification (value 4).
    DisableAll,
    /// Disable all macros except digitally signed macros (value 3).
    DisableExceptSigned,
    /// Disable all macros with notification (value 2).
    DisableWithNotification,
}

impl VbaWarnings {
    /// The registry value, or `None` when unmanaged.
    #[must_use]
    pub const fn registry_value(self) -> Option<u32> {
        match self {
            Self::Unmanaged => None,
            Self::DisableAll => Some(4),
            Self::DisableExceptSigned => Some(3),
            Self::DisableWithNotification => Some(2),
        }
    }
}

/// A setting that Palisade either leaves alone or turns on (#101).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Managed {
    /// Not managed by Palisade.
    #[default]
    Unmanaged,
    /// Enforced on.
    Enabled,
}

impl Managed {
    /// Whether the setting is enforced on.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// OLE package activation prompt (`packager_prompt`, #101, ISM-1542).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PackagerPrompt {
    /// Not managed by Palisade.
    #[default]
    Unmanaged,
    /// Prompt before activating an OLE package (value 1).
    Prompt,
    /// Never activate OLE packages (value 2).
    Disallow,
}

impl PackagerPrompt {
    /// The registry value, or `None` when unmanaged.
    #[must_use]
    pub const fn registry_value(self) -> Option<u32> {
        match self {
            Self::Unmanaged => None,
            Self::Prompt => Some(1),
            Self::Disallow => Some(2),
        }
    }
}

/// Macro settings for one office suite application (#101).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OfficeAppMacroSettings {
    /// VBA macro notification setting.
    pub vba_warnings: VbaWarnings,
    /// Block macros in files carrying an internet-zone Mark-of-the-Web.
    pub block_internet_macros: Managed,
    /// Disable every Trusted Location.
    pub disable_trusted_locations: Managed,
    /// Disallow Trusted Locations on network shares.
    pub block_network_trusted_locations: Managed,
    /// Require add-ins to be signed by a trusted publisher.
    pub disable_unsigned_addins: Managed,
    /// Hide the message bar that lets users enable unsigned or untrusted-publisher content (ISM-1675).
    pub no_trust_bar_for_unsigned: Managed,
    /// OLE package activation prompt.
    pub packager_prompt: PackagerPrompt,
}

impl OfficeAppMacroSettings {
    /// Field-wise overlay: every managed field of `over` replaces `self`'s.
    #[must_use]
    pub fn overlay(self, over: &Self) -> Self {
        fn pick<T: Copy + PartialEq + Default>(base: T, over: T) -> T {
            if over == T::default() { base } else { over }
        }
        Self {
            vba_warnings: pick(self.vba_warnings, over.vba_warnings),
            block_internet_macros: pick(self.block_internet_macros, over.block_internet_macros),
            disable_trusted_locations: pick(
                self.disable_trusted_locations,
                over.disable_trusted_locations,
            ),
            block_network_trusted_locations: pick(
                self.block_network_trusted_locations,
                over.block_network_trusted_locations,
            ),
            disable_unsigned_addins: pick(
                self.disable_unsigned_addins,
                over.disable_unsigned_addins,
            ),
            no_trust_bar_for_unsigned: pick(
                self.no_trust_bar_for_unsigned,
                over.no_trust_bar_for_unsigned,
            ),
            packager_prompt: pick(self.packager_prompt, over.packager_prompt),
        }
    }
}

/// How the agent treats `office_macro_policy` (#101).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OfficeMacroPolicyMode {
    /// Neither read nor written.
    #[default]
    Off,
    /// Report drift from the desired values without writing them.
    AuditOnly,
    /// Write the desired values into each user's policy hive at logon.
    Enforce,
}

/// Optional management of the office suite's macro policy values (`scripts.office_macro_policy`, #101).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OfficeMacroPolicySettings {
    /// Whether the agent audits or enforces the values (default `off`).
    pub mode: OfficeMacroPolicyMode,
    /// Office suite version subkey (default `16.0`).
    #[schemars(length(min = 3, max = 8))]
    pub office_version: String,
    /// Settings applied to every application that supports them.
    pub defaults: OfficeAppMacroSettings,
    /// Per-application overrides of `defaults` (managed fields replace the default).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub apps: BTreeMap<OfficeApp, OfficeAppMacroSettings>,
    /// Turn VBA off for every office suite application (ISM-1671).
    pub vba_off: Managed,
    /// Only trust VBA macros that use V3 signatures (ISM-1891).
    pub require_v3_signatures: Managed,
    /// Prevent the spreadsheet from running XLM (4.0) macros.
    pub block_xlm_macros: Managed,
    /// Scan every document's macros at runtime through AMSI (ISM-1672).
    pub macro_runtime_scan: Managed,
}

impl Default for OfficeMacroPolicySettings {
    fn default() -> Self {
        Self {
            mode: OfficeMacroPolicyMode::Off,
            office_version: DEFAULT_OFFICE_VERSION.to_owned(),
            defaults: OfficeAppMacroSettings::default(),
            apps: BTreeMap::new(),
            vba_off: Managed::Unmanaged,
            require_v3_signatures: Managed::Unmanaged,
            block_xlm_macros: Managed::Unmanaged,
            macro_runtime_scan: Managed::Unmanaged,
        }
    }
}

/// ISM controls a compiled value contributes to.
pub type IsmIds = &'static [&'static str];

/// One `REG_DWORD` policy value compiled from [`OfficeMacroPolicySettings`] (#101).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OfficePolicyValue {
    /// Key path relative to the user hive root (`HKU\<SID>`).
    pub subkey: String,
    /// Value name.
    pub name: String,
    /// Desired `REG_DWORD` data.
    pub data: u32,
    /// The application it applies to, or `None` for suite-wide values.
    pub app: Option<OfficeApp>,
    /// Policy setting name (`vba_warnings`, `vba_off`, ...).
    pub setting: &'static str,
    /// ISM controls the value contributes to.
    pub ism: IsmIds,
}

/// The office suite policy key of one application's `Security` subkey.
#[must_use]
pub fn app_security_key(root: &str, version: &str, app: OfficeApp) -> String {
    format!("{root}\\{version}\\{}\\Security", app.registry_subkey())
}

/// The Trusted Locations subkey of one application.
#[must_use]
pub fn app_trusted_locations_key(root: &str, version: &str, app: OfficeApp) -> String {
    format!(
        "{}\\Trusted Locations",
        app_security_key(root, version, app)
    )
}

/// The suite-wide `Common` subkey.
#[must_use]
pub fn common_key(root: &str, version: &str) -> String {
    format!("{root}\\{version}\\Common")
}

/// Registry value names the office suite reads (#101).
pub mod value_names {
    /// VBA macro notification setting.
    pub const VBA_WARNINGS: &str = "VBAWarnings";
    /// Block macros in files from the internet.
    pub const BLOCK_INTERNET: &str = "blockcontentexecutionfrominternet";
    /// Disable all Trusted Locations.
    pub const ALL_LOCATIONS_DISABLED: &str = "AllLocationsDisabled";
    /// Allow Trusted Locations on the network (0 disallows).
    pub const ALLOW_NETWORK_LOCATIONS: &str = "AllowNetworkLocations";
    /// Require add-ins signed by a trusted publisher.
    pub const REQUIRE_ADDIN_SIG: &str = "RequireAddinSig";
    /// No message bar for unsigned add-ins / untrusted publishers.
    pub const NO_TB_PROMPT_UNSIGNED: &str = "NoTBPromptUnsignedAddin";
    /// OLE package activation prompt.
    pub const PACKAGER_PROMPT: &str = "PackagerPrompt";
    /// VBA off for the suite.
    pub const VBA_OFF: &str = "VBAOff";
    /// Only V3 VBA signatures.
    pub const ONLY_V3: &str = "OnlyTrustVBASignatureV3";
    /// Disable XLM macros.
    pub const XL4_MACRO_OFF: &str = "XL4MacroOff";
    /// Macro runtime scan scope (2 = all documents).
    pub const MACRO_RUNTIME_SCAN_SCOPE: &str = "MacroRuntimeScanScope";
    /// A Trusted Location's path.
    pub const LOCATION_PATH: &str = "Path";
    /// Whether a Trusted Location trusts its subfolders.
    pub const LOCATION_ALLOW_SUBFOLDERS: &str = "AllowSubfolders";
}

impl OfficeMacroPolicySettings {
    /// The effective settings for `app` (`defaults` overlaid with `apps[app]`).
    #[must_use]
    pub fn for_app(&self, app: OfficeApp) -> OfficeAppMacroSettings {
        self.apps
            .get(&app)
            .map_or(self.defaults, |over| self.defaults.overlay(over))
    }

    /// Compiles the desired per-user policy values, deterministic and sorted
    /// by `(subkey, name)`. Returns nothing when `mode` is `off`.
    #[must_use]
    pub fn compile(&self) -> Vec<OfficePolicyValue> {
        use value_names as N;
        if self.mode == OfficeMacroPolicyMode::Off {
            return Vec::new();
        }
        let root = os_ids::OFFICE_POLICY_ROOT;
        let ver = self.office_version.as_str();
        let mut out = Vec::new();
        let mut push = |subkey: String,
                        name: &str,
                        data: u32,
                        app: Option<OfficeApp>,
                        setting: &'static str,
                        ism: IsmIds| {
            out.push(OfficePolicyValue {
                subkey,
                name: name.to_owned(),
                data,
                app,
                setting,
                ism,
            });
        };

        for app in OfficeApp::ALL {
            let s = self.for_app(app);
            let sec = app_security_key(root, ver, app);
            let tl = app_trusted_locations_key(root, ver, app);
            if app.supports(AppSetting::VbaWarnings)
                && let Some(v) = s.vba_warnings.registry_value()
            {
                push(
                    sec.clone(),
                    N::VBA_WARNINGS,
                    v,
                    Some(app),
                    "vba_warnings",
                    &["ISM-1671", "ISM-1674", "ISM-1675", "ISM-1489"],
                );
            }
            if app.supports(AppSetting::BlockInternetMacros) && s.block_internet_macros.is_enabled()
            {
                push(
                    sec.clone(),
                    N::BLOCK_INTERNET,
                    1,
                    Some(app),
                    "block_internet_macros",
                    &["ISM-1488"],
                );
            }
            if app.supports(AppSetting::DisableTrustedLocations)
                && s.disable_trusted_locations.is_enabled()
            {
                push(
                    tl.clone(),
                    N::ALL_LOCATIONS_DISABLED,
                    1,
                    Some(app),
                    "disable_trusted_locations",
                    &["ISM-1487"],
                );
            }
            if app.supports(AppSetting::BlockNetworkTrustedLocations)
                && s.block_network_trusted_locations.is_enabled()
            {
                push(
                    tl,
                    N::ALLOW_NETWORK_LOCATIONS,
                    0,
                    Some(app),
                    "block_network_trusted_locations",
                    &["ISM-1487"],
                );
            }
            if app.supports(AppSetting::DisableUnsignedAddins)
                && s.disable_unsigned_addins.is_enabled()
            {
                push(
                    sec.clone(),
                    N::REQUIRE_ADDIN_SIG,
                    1,
                    Some(app),
                    "disable_unsigned_addins",
                    &["ISM-1674"],
                );
            }
            if app.supports(AppSetting::NoTrustBarForUnsigned)
                && s.no_trust_bar_for_unsigned.is_enabled()
            {
                push(
                    sec.clone(),
                    N::NO_TB_PROMPT_UNSIGNED,
                    1,
                    Some(app),
                    "no_trust_bar_for_unsigned",
                    &["ISM-1675"],
                );
            }
            if app.supports(AppSetting::PackagerPrompt)
                && let Some(v) = s.packager_prompt.registry_value()
            {
                push(
                    sec,
                    N::PACKAGER_PROMPT,
                    v,
                    Some(app),
                    "packager_prompt",
                    &["ISM-1542"],
                );
            }
        }
        if self.vba_off.is_enabled() {
            push(
                common_key(root, ver),
                N::VBA_OFF,
                1,
                None,
                "vba_off",
                &["ISM-1671"],
            );
        }
        if self.macro_runtime_scan.is_enabled() {
            push(
                format!("{}\\Security", common_key(root, ver)),
                N::MACRO_RUNTIME_SCAN_SCOPE,
                2,
                None,
                "macro_runtime_scan",
                &["ISM-1672"],
            );
        }
        if self.require_v3_signatures.is_enabled() {
            push(
                os_ids::VBA_POLICY_SECURITY.to_owned(),
                N::ONLY_V3,
                1,
                None,
                "require_v3_signatures",
                &["ISM-1891"],
            );
        }
        if self.block_xlm_macros.is_enabled() {
            push(
                app_security_key(root, ver, OfficeApp::Spreadsheet),
                N::XL4_MACRO_OFF,
                1,
                Some(OfficeApp::Spreadsheet),
                "block_xlm_macros",
                &["ISM-1671"],
            );
        }
        out.sort_by(|a, b| (&a.subkey, &a.name).cmp(&(&b.subkey, &b.name)));
        out
    }

    /// Returns validation problems as `(json_pointer_suffix, message)`.
    #[must_use]
    pub fn problems(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if !is_office_version(&self.office_version) {
            out.push((
                "office_version".to_owned(),
                format!(
                    "`office_version` `{}` must look like `16.0` (digits, a dot, digits)",
                    self.office_version
                ),
            ));
        }
        out
    }
}

/// Whether `v` is a version subkey such as `16.0`.
#[must_use]
pub fn is_office_version(v: &str) -> bool {
    let Some((major, minor)) = v.split_once('.') else {
        return false;
    };
    (1..=3).contains(&major.len())
        && (1..=3).contains(&minor.len())
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

/// A trusted macro publisher approved by policy (#101, ISM-1676).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedMacroPublisher {
    /// Display name of the publisher.
    pub name: String,
    /// SHA-256 thumbprint of the publisher's signing certificate (64 hex digits).
    pub sha256_thumbprint: String,
    /// Person or team accountable for the publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_owner: Option<String>,
    /// Date the publisher was last reviewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_on: Option<Date>,
}

impl TrustedMacroPublisher {
    /// Whether the thumbprint is 64 hex digits.
    #[must_use]
    pub fn thumbprint_is_valid(&self) -> bool {
        self.sha256_thumbprint.len() == 64
            && self
                .sha256_thumbprint
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
    }

    /// Whether `thumbprint` (any case) names this publisher.
    #[must_use]
    pub fn matches(&self, thumbprint: &str) -> bool {
        self.sha256_thumbprint
            .eq_ignore_ascii_case(thumbprint.trim())
    }
}

/// Runtime controls for the `office_macro` pseudo-type (`scripts.office_macro`, #101).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OfficeMacroSettings {
    /// Enable the built-in macro behaviour content pack.
    pub builtin_macro_pack: bool,
    /// Block macros from documents with an internet origin (Mark-of-the-Web
    /// zone 3 or 4, or a Palisade internet origin) unless signed by a trusted publisher.
    pub block_from_internet_origin: bool,
    /// Publishers whose signed macros are trusted (ISM-1674, ISM-1676).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 256))]
    pub trusted_publishers: Vec<TrustedMacroPublisher>,
    /// Days between trusted publisher reviews (1 to 365, default 365).
    #[schemars(range(min = 1, max = 365))]
    pub publisher_review_days: u16,
}

impl Default for OfficeMacroSettings {
    fn default() -> Self {
        Self {
            builtin_macro_pack: true,
            block_from_internet_origin: true,
            trusted_publishers: Vec::new(),
            publisher_review_days: 365,
        }
    }
}

impl OfficeMacroSettings {
    /// The trusted publisher matching `thumbprint`, if any.
    #[must_use]
    pub fn trusted_publisher(&self, thumbprint: &str) -> Option<&TrustedMacroPublisher> {
        self.trusted_publishers
            .iter()
            .find(|p| p.matches(thumbprint))
    }

    /// Content rules in force for macro scans: the built-in pack (when
    /// enabled) followed by `extra` rules scoped to VBA or any host.
    #[must_use]
    pub fn content_rules(&self, extra: &[ContentRule]) -> Vec<ContentRule> {
        let mut rules = if self.builtin_macro_pack {
            builtin_office_macro_pack().rules
        } else {
            Vec::new()
        };
        rules.extend(
            extra
                .iter()
                .filter(|r| matches!(r.scope, AmsiAppScope::Vba | AmsiAppScope::Any))
                .cloned(),
        );
        rules
    }

    /// Returns validation problems as `(json_pointer_suffix, message)`.
    #[must_use]
    pub fn problems(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if !(1..=365).contains(&self.publisher_review_days) {
            out.push((
                "publisher_review_days".to_owned(),
                format!(
                    "`publisher_review_days` is {}; expected 1..=365 (ISM-1676 requires at least annual review)",
                    self.publisher_review_days
                ),
            ));
        }
        if self.trusted_publishers.len() > MAX_TRUSTED_PUBLISHERS {
            out.push((
                "trusted_publishers".to_owned(),
                format!("more than {MAX_TRUSTED_PUBLISHERS} trusted publishers"),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, p) in self.trusted_publishers.iter().enumerate() {
            if p.name.trim().is_empty() {
                out.push((
                    format!("trusted_publishers/{i}/name"),
                    "trusted publisher `name` must not be empty".to_owned(),
                ));
            }
            if !p.thumbprint_is_valid() {
                out.push((
                    format!("trusted_publishers/{i}/sha256_thumbprint"),
                    "`sha256_thumbprint` must be 64 hex digits".to_owned(),
                ));
            } else if !seen.insert(p.sha256_thumbprint.to_ascii_lowercase()) {
                out.push((
                    format!("trusted_publishers/{i}/sha256_thumbprint"),
                    "duplicate trusted publisher thumbprint".to_owned(),
                ));
            }
        }
        out
    }
}

/// One trusted publisher due for review (ISM-1676).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublisherReviewItem {
    /// Index in `trusted_publishers`.
    pub index: usize,
    /// Publisher display name.
    pub name: String,
    /// Due date, or `None` when never reviewed (immediately due).
    pub review_by: Option<Date>,
    /// Owner, if set.
    pub owner: Option<String>,
}

/// Trusted publishers due for review on or before `as_of`, undated first.
///
/// A publisher is due `publisher_review_days` after `reviewed_on`; one
/// never reviewed is due at once. This reuses the rule review period (#17).
#[must_use]
pub fn publisher_review_due(
    settings: &OfficeMacroSettings,
    as_of: Date,
) -> Vec<PublisherReviewItem> {
    let period = i64::from(settings.publisher_review_days).clamp(1, REVIEW_PERIOD_DAYS);
    let mut out: Vec<PublisherReviewItem> = settings
        .trusted_publishers
        .iter()
        .enumerate()
        .filter_map(|(index, p)| {
            let due = p.reviewed_on.map(|d| Date(d.0.saturating_add(period)));
            due.is_none_or(|d| d <= as_of).then(|| PublisherReviewItem {
                index,
                name: p.name.clone(),
                review_by: due,
                owner: p.review_owner.clone(),
            })
        })
        .collect();
    out.sort_by_key(|i| (i.review_by, i.index));
    out
}

// ---------------------------------------------------------------------------
// Content normalisation and the built-in pack
// ---------------------------------------------------------------------------

/// Bounded, non-executing VBA / XLM macro content normaliser (#101).
///
/// 1. Truncates to [`MAX_MACRO_NORMALIZE_BYTES`].
/// 2. Joins `_` line continuations (space or tab before the `_`).
/// 3. Replaces `Chr(n)` / `ChrW(n)` / `Chr$(n)` calls with printable ASCII
///    `n` by the quoted character, so `Chr(87) & "Script"` reads `"W" & "Script"`.
/// 4. Folds adjacent string literals joined by `&` or `+`.
/// 5. Lowercases and collapses whitespace, keeping one line break where a
///    run of whitespace held one.
/// 6. Drops whitespace after `(` or `,` and before `(`, `)` or `,` outside
///    string literals, so `CreateObject( "x" )` reads `createobject("x")`.
#[must_use]
pub fn normalize_vba_content(raw: &str) -> String {
    let bounded = truncate_utf8(raw, MAX_MACRO_NORMALIZE_BYTES);
    let joined = join_line_continuations(bounded);
    let decoded = decode_chr_calls(&joined);
    let folded = fold_vba_concat(&decoded);
    tighten_punctuation(&collapse_and_lower(&folded))
}

/// Removes single spaces next to call punctuation outside string literals.
fn tighten_punctuation(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut in_string = false;
    for (i, &c) in chars.iter().enumerate() {
        if c == '"' {
            in_string = !in_string;
        } else if c == '\n' {
            // VBA string literals never span lines.
            in_string = false;
        } else if c == ' ' && !in_string {
            let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
            let next = chars.get(i + 1).copied();
            if matches!(prev, Some('(' | ',')) || matches!(next, Some('(' | ')' | ',')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Evaluates a macro buffer from AMSI host `app_name` against `rules`,
/// using [`normalize_vba_content`]. Block beats audit beats allow.
#[must_use]
pub fn evaluate_macro_content(
    app_name: &str,
    content: &str,
    rules: &[ContentRule],
) -> ContentEvaluation {
    let normalized = normalize_vba_content(content);
    let digest = sha256_hex(&normalized);
    let mut matched = Vec::new();
    let mut block_rule_ids = Vec::new();
    let mut best: Option<ContentRuleAction> = None;
    for rule in rules {
        if !rule.enabled || !rule.scope.matches_app_name(app_name) {
            continue;
        }
        if matcher_matches(&rule.matcher, &normalized, &digest) {
            matched.push(rule.id.clone());
            if rule.action == ContentRuleAction::Block {
                block_rule_ids.push(rule.id.clone());
            }
            best = Some(match (best, rule.action) {
                (Some(ContentRuleAction::Block), _) | (_, ContentRuleAction::Block) => {
                    ContentRuleAction::Block
                }
                (Some(ContentRuleAction::Audit), _) | (_, ContentRuleAction::Audit) => {
                    ContentRuleAction::Audit
                }
                _ => ContentRuleAction::Allow,
            });
        }
    }
    ContentEvaluation {
        action: best,
        matched_rule_ids: matched,
        block_rule_ids,
        normalised_sha256: digest,
        truncated: content.len() > MAX_MACRO_NORMALIZE_BYTES,
    }
}

fn rule(
    id: &str,
    name: &str,
    matcher: ContentRuleMatch,
    action: ContentRuleAction,
    mitre: &[&str],
) -> ContentRule {
    ContentRule {
        id: id.to_owned(),
        name: name.to_owned(),
        scope: AmsiAppScope::Vba,
        matcher,
        action,
        mitre_tags: mitre.iter().map(|t| (*t).to_owned()).collect(),
        enabled: true,
    }
}

fn regex(pattern: &str) -> ContentRuleMatch {
    ContentRuleMatch::Regex {
        pattern: pattern.to_owned(),
    }
}

/// `Shell` called with parentheses or a quoted argument anywhere, or as a
/// statement with an unquoted expression argument (`Shell cmd`). The
/// statement form counts only outside string literals and comments on its
/// line: every `"` before it is paired, and no `'` comment marker precedes it.
/// It skips declarations and tests such as `Dim shell As Object` and
/// `If shell Is Nothing`, and assignments such as `shell = 1`.
const SHELL_CALL_PATTERN: &str = concat!(
    r#"(^|[^a-z0-9_.])(vba\.)?shell(\s*\(|\s+")"#,
    r#"|(?m)^(?:[^"'\n]*"[^"\n]*")*(?:[^"'\n]*[^a-z0-9_."'\n])?(?:vba\.)?shell "#,
    r#"(?:[b-hj-z0-9_]|[ai](?:[^s]|$)|[ai]s[a-z0-9_])"#,
);

/// The built-in office suite macro behaviour pack (#101).
///
/// Rules match both macro source text and the call logs the office suite
/// hands to AMSI at runtime (for example `IWshShell3.Run(...)`).
#[must_use]
pub fn builtin_office_macro_pack() -> AmsiContentPack {
    use ContentRuleAction::{Audit, Block};
    AmsiContentPack {
        id: "palisade.builtin.office_macro".to_owned(),
        version: BUILTIN_MACRO_PACK_VERSION.to_owned(),
        rules: vec![
            rule(
                "macro.vba.shell",
                "Macro starts a process with Shell",
                regex(SHELL_CALL_PATTERN),
                Block,
                &["T1204.002", "T1059.005"],
            ),
            rule(
                "macro.vba.wscript_shell",
                "Macro creates a script host shell object",
                regex(
                    r#"createobject\s*\(\s*"wscript\.shell"|getobject\s*\(\s*"new:72c24dd5|iwshshell[0-9]*\.(run|exec)"#,
                ),
                Block,
                &["T1204.002", "T1059.005"],
            ),
            rule(
                "macro.vba.shell_application",
                "Macro uses the shell application object to run a command",
                regex(
                    r#"createobject\s*\(\s*"shell\.application"|ishelldispatch[0-9]*\.shellexecute"#,
                ),
                Block,
                &["T1204.002", "T1059"],
            ),
            rule(
                "macro.vba.url_download",
                "Macro downloads a file with URLDownloadToFile",
                ContentRuleMatch::Literal {
                    needle: "urldownloadtofile".to_owned(),
                },
                Block,
                &["T1105"],
            ),
            rule(
                "macro.vba.win32_declare",
                "Macro declares a Win32 API function",
                regex(r"(^|[^a-z0-9_])declare\s+(ptrsafe\s+)?(function|sub)\s+[a-z0-9_]+\s+lib\s"),
                Block,
                &["T1106", "T1204.002"],
            ),
            rule(
                "macro.xlm.exec_call_register",
                "XLM macro runs a program or calls a DLL (EXEC, CALL, REGISTER)",
                regex(r#"(^|[^a-z0-9_.])(exec|call|register)\s*\(\s*""#),
                Block,
                &["T1059", "T1218"],
            ),
            rule(
                "macro.vba.wmi_process_create",
                "Macro creates a process through WMI",
                regex(r#"(?s)winmgmts:.{0,200}win32_process|win32_process.{0,80}\.create\s*\("#),
                Block,
                &["T1047", "T1204.002"],
            ),
            rule(
                "macro.vba.http_stream_download",
                "Macro fetches content over HTTP and writes it to disk",
                ContentRuleMatch::TokenSequence {
                    tokens: vec!["xmlhttp".to_owned(), "adodb.stream".to_owned()],
                },
                Block,
                &["T1105"],
            ),
            rule(
                "macro.vba.auto_exec",
                "Macro runs automatically when the document opens or closes",
                regex(
                    r"(^|[^a-z0-9_])(auto_?open|autoexec|autoclose|document_open|workbook_open|document_close)([^a-z0-9_]|$)",
                ),
                Audit,
                &["T1137"],
            ),
            rule(
                "macro.vba.vbom_tamper",
                "Macro changes the VBA project object model trust setting",
                ContentRuleMatch::Literal {
                    needle: "accessvbom".to_owned(),
                },
                Block,
                &["T1562.001"],
            ),
        ],
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

fn join_line_continuations(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for line in s.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim_end();
        // VBA continuation: whitespace (space or tab), `_`, end of line.
        if let Some(head) = trimmed.strip_suffix('_')
            && head.ends_with([' ', '\t'])
        {
            out.push_str(head);
            out.push(' ');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Replaces `chr(n)`, `chrw(n)`, `chr$(n)`, `chrw$(n)` with `"c"` for printable ASCII `n`.
fn decode_chr_calls(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut last = 0usize;
    while i < bytes.len() {
        let word_start = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if word_start && bytes[i..].starts_with(b"chr") {
            let mut j = i + 3;
            if bytes.get(j) == Some(&b'w') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'$') {
                j += 1;
            }
            while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            if bytes.get(j) == Some(&b'(') {
                let mut k = j + 1;
                while bytes.get(k).is_some_and(u8::is_ascii_whitespace) {
                    k += 1;
                }
                let digits_start = k;
                while bytes.get(k).is_some_and(u8::is_ascii_digit) && k - digits_start < 5 {
                    k += 1;
                }
                let digits = &lower[digits_start..k];
                while bytes.get(k).is_some_and(u8::is_ascii_whitespace) {
                    k += 1;
                }
                if !digits.is_empty()
                    && bytes.get(k) == Some(&b')')
                    && let Ok(code) = digits.parse::<u8>()
                    && (0x20..0x7f).contains(&code)
                    && code != b'"'
                {
                    out.push_str(&s[last..i]);
                    out.push('"');
                    out.push(char::from(code));
                    out.push('"');
                    i = k + 1;
                    last = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    out.push_str(&s[last..]);
    out
}

/// Folds `"a" & "b"` and `"a" + "b"` into `"ab"`.
fn fold_vba_concat(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let mut in_string = false;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap_or('\0');
        if ch == '"' {
            if in_string {
                // `""` inside a VBA string is an escaped quote.
                if bytes.get(i + 1) == Some(&b'"') {
                    out.push_str("\"\"");
                    i += 2;
                    continue;
                }
                let mut j = i + 1;
                while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
                    j += 1;
                }
                if matches!(bytes.get(j), Some(b'&' | b'+')) {
                    let mut k = j + 1;
                    while bytes.get(k).is_some_and(u8::is_ascii_whitespace) {
                        k += 1;
                    }
                    if bytes.get(k) == Some(&b'"') {
                        i = k + 1;
                        continue;
                    }
                }
            }
            in_string = !in_string;
        } else if ch == '\n' {
            // VBA string literals never span lines.
            in_string = false;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Lowercases and collapses each whitespace run to one space, or to one
/// newline when the run holds a line break, so statement boundaries survive.
fn collapse_and_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if ch == '\n' && !out.is_empty() {
                if out.ends_with(' ') {
                    out.pop();
                }
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            } else if !prev_ws {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_ws = false;
        }
    }
    while out.ends_with([' ', '\n']) {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Runtime decision
// ---------------------------------------------------------------------------

/// Where a document came from (#101, #115).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentOrigin {
    /// Mark-of-the-Web `ZoneId`, if the document carries one.
    pub motw_zone: Option<u32>,
    /// Whether Palisade's own origin metadata records an internet source (#115).
    pub palisade_internet_origin: bool,
}

impl DocumentOrigin {
    /// Whether the origin is the internet or restricted sites (zone 3 or 4, or any
    /// custom zone above), or Palisade recorded an internet origin.
    #[must_use]
    pub const fn is_internet(self) -> bool {
        self.palisade_internet_origin
            || match self.motw_zone {
                Some(z) => z >= 3,
                None => false,
            }
    }
}

/// The VBA project's signature, when it is signed (#101).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroSigner {
    /// Signer subject (common name or full distinguished name).
    pub subject: String,
    /// SHA-256 thumbprint of the signing certificate.
    pub sha256_thumbprint: String,
    /// Whether the project carries a V3 signature.
    pub v3: bool,
}

/// What Palisade does with one macro scan (#101).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacroDecision {
    /// The macro may run.
    Allow,
    /// Would be blocked; reported only (audit mode).
    AuditBlock,
    /// Blocked.
    Block,
}

/// Why a macro was (or would be) blocked.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum MacroBlockReason {
    /// A content rule with action `block` matched.
    ContentRule(String),
    /// Internet-origin document whose macro is unsigned.
    InternetOriginUnsigned,
    /// Internet-origin document whose macro is signed by a publisher not in `trusted_publishers`.
    InternetOriginUntrustedSigner,
    /// The macro content exceeded [`MAX_MACRO_NORMALIZE_BYTES`], so part of
    /// it was never scanned; an incomplete scan is never treated as clean.
    ContentTruncated,
}

/// The outcome of [`decide_macro_execution`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroVerdict {
    /// The decision.
    pub decision: MacroDecision,
    /// Every reason the macro would be blocked (empty when allowed).
    pub reasons: Vec<MacroBlockReason>,
    /// IDs of every matched content rule (including audit rules).
    pub matched_rule_ids: Vec<String>,
    /// Whether the signer is a policy-approved trusted publisher.
    pub trusted_publisher: bool,
}

/// Decides one macro scan (#101).
///
/// `mode` is the effective `office_macro` mode (`scripts.types.office_macro`
/// within the master ceiling, #92). Content `block` rules, a truncated
/// (incomplete) content scan, and the internet-origin rule
/// (`block_from_internet_origin`) produce block reasons. A trusted publisher
/// satisfies the internet-origin rule but never overrides a content `block`
/// rule or an incomplete scan.
#[must_use]
pub fn decide_macro_execution(
    mode: EffectiveScriptMode,
    settings: &OfficeMacroSettings,
    origin: DocumentOrigin,
    signer: Option<&MacroSigner>,
    content: &ContentEvaluation,
) -> MacroVerdict {
    let trusted =
        signer.is_some_and(|s| settings.trusted_publisher(&s.sha256_thumbprint).is_some());
    if mode == EffectiveScriptMode::Disabled {
        return MacroVerdict {
            decision: MacroDecision::Allow,
            reasons: Vec::new(),
            matched_rule_ids: Vec::new(),
            trusted_publisher: trusted,
        };
    }
    let mut reasons: Vec<MacroBlockReason> = content
        .block_rule_ids
        .iter()
        .cloned()
        .map(MacroBlockReason::ContentRule)
        .collect();
    if content.truncated {
        reasons.push(MacroBlockReason::ContentTruncated);
    }
    if settings.block_from_internet_origin && origin.is_internet() && !trusted {
        reasons.push(if signer.is_some() {
            MacroBlockReason::InternetOriginUntrustedSigner
        } else {
            MacroBlockReason::InternetOriginUnsigned
        });
    }
    let decision = match (reasons.is_empty(), mode) {
        (true, _) => MacroDecision::Allow,
        (false, EffectiveScriptMode::Enforce) => MacroDecision::Block,
        (false, _) => MacroDecision::AuditBlock,
    };
    MacroVerdict {
        decision,
        reasons,
        matched_rule_ids: content.matched_rule_ids.clone(),
        trusted_publisher: trusted,
    }
}

#[cfg(test)]
mod tests;
