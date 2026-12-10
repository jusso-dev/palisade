//! Effective office suite macro settings and Trusted Locations (#101).
//!
//! The read matches what the office suite does: a policy value (user policy
//! hive, then machine policy hive) beats the user's own Trust Center choice,
//! and an absent value falls back to the suite default. A setting that comes
//! from a policy hive cannot be changed by the user (ISM-1489).
//!
//! Reads go through [`palisade_core::platform::Registry`] so they run against
//! the mock registry on any OS. A user who is not logged on has no loaded
//! hive. Their read fails and is reported as unreadable; the agent caches the
//! result from the user's last logon.
//!
//! A value whose read fails is [`SettingSource::Unreadable`], never a reason
//! to fall back to a lower-precedence value: the unread value could override
//! it. The read records every failure in [`EffectiveMacroSettings::errors`].

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::native::os_ids;
use palisade_policy::scripts::office_macro::{
    AppSetting, OfficeApp, app_security_key, app_trusted_locations_key, common_key, value_names,
};
use serde::{Deserialize, Serialize};

/// Most Trusted Locations read per application and scope. A scope with more
/// marks the application's inventory incomplete
/// ([`EffectiveAppSettings::trusted_locations_complete`]).
pub const MAX_LOCATIONS_PER_SCOPE: usize = 64;

/// Where an effective setting came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingSource {
    /// The user's policy hive (`HKU\<SID>\Software\Policies`).
    UserPolicy,
    /// The machine policy hive (`HKLM\Software\Policies`).
    MachinePolicy,
    /// The user's own preference (`HKU\<SID>\Software`); the user can change it.
    UserPreference,
    /// Not set; the suite default applies.
    Default,
    /// A read failed, so the effective value is unknown.
    Unreadable,
}

impl SettingSource {
    /// Whether the user cannot change the setting (it is enforced by policy).
    #[must_use]
    pub const fn is_policy(self) -> bool {
        matches!(self, Self::UserPolicy | Self::MachinePolicy)
    }
}

/// One effective `REG_DWORD` setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveDword {
    /// The effective value, or `None` when unset (suite default).
    pub value: Option<u32>,
    /// Where it came from.
    pub source: SettingSource,
}

impl EffectiveDword {
    const UNSET: Self = Self {
        value: None,
        source: SettingSource::Default,
    };
    const UNREADABLE: Self = Self {
        value: None,
        source: SettingSource::Unreadable,
    };

    /// Whether the effective value is `want` and enforced by policy.
    #[must_use]
    pub fn is_policy_value(&self, want: u32) -> bool {
        self.value == Some(want) && self.source.is_policy()
    }

    /// Whether a read failed, so the effective value is unknown.
    #[must_use]
    pub fn is_unreadable(&self) -> bool {
        self.source == SettingSource::Unreadable
    }
}

/// Scope of a Trusted Location entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustedLocationScope {
    /// Defined by policy.
    Policy,
    /// Added by the user.
    User,
}

/// A Trusted Location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedLocation {
    /// The application.
    pub app: OfficeApp,
    /// Policy or user.
    pub scope: TrustedLocationScope,
    /// The location's key name (`Location0`, ...).
    pub key: String,
    /// The folder path as configured (may contain `%VAR%`).
    pub path: String,
    /// Whether subfolders are trusted too.
    pub allow_subfolders: bool,
    /// Whether the path is on the network (`\\server\share`).
    pub network: bool,
}

/// Effective macro settings for one application.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveAppSettings {
    /// The application.
    pub app: OfficeApp,
    /// VBA macro notification setting.
    pub vba_warnings: EffectiveDword,
    /// Block macros from the internet.
    pub block_internet: EffectiveDword,
    /// All Trusted Locations disabled.
    pub all_locations_disabled: EffectiveDword,
    /// Network Trusted Locations allowed.
    pub allow_network_locations: EffectiveDword,
    /// Add-ins must be signed by a trusted publisher.
    pub require_addin_sig: EffectiveDword,
    /// No message bar for unsigned / untrusted-publisher content.
    pub no_trust_bar_unsigned: EffectiveDword,
    /// OLE package activation prompt.
    pub packager_prompt: EffectiveDword,
    /// XLM macros off (spreadsheet only).
    pub xl4_macro_off: EffectiveDword,
    /// Trusted Locations in force (empty when all are disabled).
    pub trusted_locations: Vec<TrustedLocation>,
    /// Whether `trusted_locations` lists every location in force. It is
    /// `false` when a scope held more than [`MAX_LOCATIONS_PER_SCOPE`]
    /// locations or a location could not be read.
    #[serde(default)]
    pub trusted_locations_complete: bool,
}

/// Effective macro settings for one user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveMacroSettings {
    /// The user's SID.
    pub sid: String,
    /// Office suite version subkey read.
    pub office_version: String,
    /// Per-application settings.
    pub apps: Vec<EffectiveAppSettings>,
    /// VBA turned off for the suite.
    pub vba_off: EffectiveDword,
    /// Macro runtime scan scope.
    pub macro_runtime_scan_scope: EffectiveDword,
    /// Only V3 VBA signatures trusted.
    pub only_v3_signatures: EffectiveDword,
    /// Registry read errors (the affected settings read as
    /// [`SettingSource::Unreadable`]). Includes a user hive that is not loaded.
    pub errors: Vec<String>,
}

impl EffectiveMacroSettings {
    /// The settings for `app`.
    #[must_use]
    pub fn app(&self, app: OfficeApp) -> Option<&EffectiveAppSettings> {
        self.apps.iter().find(|a| a.app == app)
    }
}

struct Reader<'a> {
    reg: &'a dyn Registry,
    sid: &'a str,
    /// Whether `HKU\<sid>` is loaded; reads under it fail when it is not.
    hive_loaded: bool,
    errors: Vec<String>,
}

/// A failed read (already recorded in [`Reader::errors`]).
struct ReadFailed;

impl Reader<'_> {
    fn user_path(&self, path: &str) -> String {
        format!("{}\\{path}", self.sid)
    }

    fn value(
        &mut self,
        hive: Hive,
        path: &str,
        name: &str,
    ) -> Result<Option<RegistryValue>, ReadFailed> {
        if hive == Hive::Users && !self.hive_loaded {
            // Already recorded once as the missing hive.
            return Err(ReadFailed);
        }
        self.reg.value(hive, path, name).map_err(|e| {
            self.errors.push(format!("{path}\\{name}: {e}"));
            ReadFailed
        })
    }

    fn dword(&mut self, hive: Hive, path: &str, name: &str) -> Result<Option<u32>, ReadFailed> {
        Ok(match self.value(hive, path, name)? {
            Some(RegistryValue::Dword(v)) => Some(v),
            Some(RegistryValue::Qword(v)) => u32::try_from(v).ok(),
            _ => None,
        })
    }

    fn string(&mut self, hive: Hive, path: &str, name: &str) -> Result<Option<String>, ReadFailed> {
        Ok(match self.value(hive, path, name)? {
            Some(RegistryValue::String(s) | RegistryValue::ExpandString(s)) => Some(s),
            _ => None,
        })
    }

    /// Policy beats preference: user policy, machine policy, user preference.
    /// Falls back to the next source only when a value is absent; a failed
    /// read makes the setting [`SettingSource::Unreadable`].
    fn effective(
        &mut self,
        policy_subkey: &str,
        user_subkey: Option<&str>,
        name: &str,
    ) -> EffectiveDword {
        let mut sources = vec![
            (
                Hive::Users,
                self.user_path(policy_subkey),
                SettingSource::UserPolicy,
            ),
            (
                Hive::LocalMachine,
                policy_subkey.to_owned(),
                SettingSource::MachinePolicy,
            ),
        ];
        if let Some(user) = user_subkey {
            sources.push((
                Hive::Users,
                self.user_path(user),
                SettingSource::UserPreference,
            ));
        }
        for (hive, path, source) in sources {
            match self.dword(hive, &path, name) {
                Ok(Some(v)) => {
                    return EffectiveDword {
                        value: Some(v),
                        source,
                    };
                }
                Ok(None) => {}
                Err(ReadFailed) => return EffectiveDword::UNREADABLE,
            }
        }
        EffectiveDword::UNSET
    }

    fn locations(
        &mut self,
        hive: Hive,
        root: &str,
        app: OfficeApp,
        scope: TrustedLocationScope,
        out: &mut Vec<TrustedLocation>,
    ) -> bool {
        if hive == Hive::Users && !self.hive_loaded {
            return false;
        }
        let keys = match self.reg.subkeys(hive, root) {
            Ok(keys) => keys,
            Err(e) if e.kind() == palisade_core::platform::ErrorKind::NotFound => return true,
            Err(e) => {
                self.errors.push(format!("{root}: {e}"));
                return false;
            }
        };
        let mut complete = keys.len() <= MAX_LOCATIONS_PER_SCOPE;
        for key in keys.into_iter().take(MAX_LOCATIONS_PER_SCOPE) {
            let path = format!("{root}\\{key}");
            let folder = match self.string(hive, &path, value_names::LOCATION_PATH) {
                Ok(Some(folder)) => folder,
                Ok(None) => continue,
                Err(ReadFailed) => {
                    complete = false;
                    continue;
                }
            };
            let folder = folder.trim().to_owned();
            if folder.is_empty() {
                continue;
            }
            // An unreadable subfolder flag counts as set: the wider trust.
            let allow_subfolders = self
                .dword(hive, &path, value_names::LOCATION_ALLOW_SUBFOLDERS)
                .map_or(true, |v| v.is_some_and(|v| v != 0));
            out.push(TrustedLocation {
                app,
                scope,
                network: folder.starts_with(r"\\"),
                key,
                path: folder,
                allow_subfolders,
            });
        }
        complete
    }
}

/// Reads the effective macro settings and Trusted Locations of user `sid`
/// for office suite version `version` (such as `16.0`).
#[must_use]
pub fn read_effective_settings(
    reg: &dyn Registry,
    sid: &str,
    version: &str,
) -> EffectiveMacroSettings {
    use value_names as N;
    let mut errors = Vec::new();
    // `HKU\<sid>` exists only while the user's hive is loaded. Without it,
    // every user value is unknown, not absent.
    let hive_loaded = match reg.key_exists(Hive::Users, sid) {
        Ok(true) => true,
        Ok(false) => {
            errors.push(format!("HKU\\{sid}: the user's hive is not loaded"));
            false
        }
        Err(e) => {
            errors.push(format!("HKU\\{sid}: {e}"));
            false
        }
    };
    let mut r = Reader {
        reg,
        sid,
        hive_loaded,
        errors,
    };
    let pol = os_ids::OFFICE_POLICY_ROOT;
    let usr = os_ids::OFFICE_USER_ROOT;
    let mut apps = Vec::new();
    for app in OfficeApp::ALL {
        let psec = app_security_key(pol, version, app);
        let usec = app_security_key(usr, version, app);
        let ptl = app_trusted_locations_key(pol, version, app);
        let utl = app_trusted_locations_key(usr, version, app);
        let unset = EffectiveDword::UNSET;
        let vba_warnings = r.effective(&psec, Some(&usec), N::VBA_WARNINGS);
        let block_internet = if app.supports(AppSetting::BlockInternetMacros) {
            r.effective(&psec, Some(&usec), N::BLOCK_INTERNET)
        } else {
            unset
        };
        let all_locations_disabled = r.effective(&ptl, Some(&utl), N::ALL_LOCATIONS_DISABLED);
        let allow_network_locations = r.effective(&ptl, Some(&utl), N::ALLOW_NETWORK_LOCATIONS);
        let require_addin_sig = r.effective(&psec, Some(&usec), N::REQUIRE_ADDIN_SIG);
        let no_trust_bar_unsigned = r.effective(&psec, Some(&usec), N::NO_TB_PROMPT_UNSIGNED);
        let packager_prompt = r.effective(&psec, Some(&usec), N::PACKAGER_PROMPT);
        let xl4_macro_off = if app == OfficeApp::Spreadsheet {
            r.effective(&psec, Some(&usec), N::XL4_MACRO_OFF)
        } else {
            unset
        };

        let mut trusted_locations = Vec::new();
        let mut trusted_locations_complete = true;
        if all_locations_disabled.value != Some(1) {
            let user_ptl = r.user_path(&ptl);
            let user_utl = r.user_path(&utl);
            for (hive, root, scope) in [
                (Hive::Users, user_ptl.as_str(), TrustedLocationScope::Policy),
                (
                    Hive::LocalMachine,
                    ptl.as_str(),
                    TrustedLocationScope::Policy,
                ),
                (Hive::Users, user_utl.as_str(), TrustedLocationScope::User),
            ] {
                trusted_locations_complete &=
                    r.locations(hive, root, app, scope, &mut trusted_locations);
            }
            // An unknown network setting keeps network locations: the wider trust.
            if allow_network_locations.value != Some(1)
                && allow_network_locations.source != SettingSource::Unreadable
            {
                trusted_locations.retain(|l| !l.network);
            }
        }
        apps.push(EffectiveAppSettings {
            app,
            vba_warnings,
            block_internet,
            all_locations_disabled,
            allow_network_locations,
            require_addin_sig,
            no_trust_bar_unsigned,
            packager_prompt,
            xl4_macro_off,
            trusted_locations,
            trusted_locations_complete,
        });
    }
    let vba_off = r.effective(&common_key(pol, version), None, N::VBA_OFF);
    let macro_runtime_scan_scope = r.effective(
        &format!("{}\\Security", common_key(pol, version)),
        None,
        N::MACRO_RUNTIME_SCAN_SCOPE,
    );
    let only_v3_signatures = r.effective(
        os_ids::VBA_POLICY_SECURITY,
        Some(os_ids::VBA_USER_SECURITY),
        N::ONLY_V3,
    );
    EffectiveMacroSettings {
        sid: sid.to_owned(),
        office_version: version.to_owned(),
        apps,
        vba_off,
        macro_runtime_scan_scope,
        only_v3_signatures,
        errors: r.errors,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use palisade_core::test_util::MockRegistry;

    use super::*;

    pub(crate) const SID: &str = "S-1-5-21-1-2-3-1001";

    /// A registry with the user's hive loaded and nothing set.
    pub(crate) fn loaded() -> MockRegistry {
        let mut reg = MockRegistry::new();
        reg.create_key(Hive::Users, SID);
        reg
    }

    /// Wraps a registry so reads under any path containing `fail` (case
    /// insensitive) fail with access denied.
    pub(crate) struct FailUnder<'a>(pub &'a MockRegistry, pub &'a str);

    impl FailUnder<'_> {
        fn check(&self, path: &str) -> palisade_core::platform::Result<()> {
            if path
                .to_ascii_lowercase()
                .contains(&self.1.to_ascii_lowercase())
            {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "denied",
                ))
            } else {
                Ok(())
            }
        }
    }

    impl Registry for FailUnder<'_> {
        fn key_exists(&self, hive: Hive, path: &str) -> palisade_core::platform::Result<bool> {
            self.0.key_exists(hive, path)
        }
        fn value(
            &self,
            hive: Hive,
            path: &str,
            name: &str,
        ) -> palisade_core::platform::Result<Option<RegistryValue>> {
            self.check(&format!("{path}\\{name}"))?;
            self.0.value(hive, path, name)
        }
        fn subkeys(&self, hive: Hive, path: &str) -> palisade_core::platform::Result<Vec<String>> {
            self.check(path)?;
            self.0.subkeys(hive, path)
        }
    }

    pub(crate) fn set_user(reg: &mut MockRegistry, path: &str, name: &str, value: RegistryValue) {
        reg.set_value(Hive::Users, &format!("{SID}\\{path}"), name, value);
    }

    pub(crate) fn add_location(
        reg: &mut MockRegistry,
        root: &str,
        app: OfficeApp,
        key: &str,
        path: &str,
    ) {
        let base = app_trusted_locations_key(root, "16.0", app);
        set_user(
            reg,
            &format!("{base}\\{key}"),
            value_names::LOCATION_PATH,
            RegistryValue::String(path.to_owned()),
        );
        set_user(
            reg,
            &format!("{base}\\{key}"),
            value_names::LOCATION_ALLOW_SUBFOLDERS,
            RegistryValue::Dword(1),
        );
    }

    #[test]
    fn policy_beats_user_preference() {
        let mut reg = MockRegistry::new();
        let word_pol =
            app_security_key(os_ids::OFFICE_POLICY_ROOT, "16.0", OfficeApp::WordProcessor);
        let word_usr = app_security_key(os_ids::OFFICE_USER_ROOT, "16.0", OfficeApp::WordProcessor);
        let sheet_usr = app_security_key(os_ids::OFFICE_USER_ROOT, "16.0", OfficeApp::Spreadsheet);
        set_user(
            &mut reg,
            &word_usr,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(1),
        );
        set_user(
            &mut reg,
            &word_pol,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(4),
        );
        set_user(
            &mut reg,
            &sheet_usr,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(1),
        );
        let sheet_pol =
            app_security_key(os_ids::OFFICE_POLICY_ROOT, "16.0", OfficeApp::Spreadsheet);
        reg.set_value(
            Hive::LocalMachine,
            &sheet_pol,
            value_names::BLOCK_INTERNET,
            RegistryValue::Dword(1),
        );

        let eff = read_effective_settings(&reg, SID, "16.0");
        assert!(eff.errors.is_empty(), "{:?}", eff.errors);
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert_eq!(word.vba_warnings.value, Some(4));
        assert_eq!(word.vba_warnings.source, SettingSource::UserPolicy);
        let sheet = eff.app(OfficeApp::Spreadsheet).unwrap();
        assert_eq!(sheet.vba_warnings.source, SettingSource::UserPreference);
        assert!(!sheet.vba_warnings.source.is_policy());
        assert_eq!(sheet.block_internet.source, SettingSource::MachinePolicy);
        let deck = eff.app(OfficeApp::Presentation).unwrap();
        assert_eq!(deck.vba_warnings.source, SettingSource::Default);
    }

    #[test]
    fn trusted_locations_honour_disable_and_network_settings() {
        let mut reg = MockRegistry::new();
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::WordProcessor,
            "Location0",
            r"C:\Templates",
        );
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::WordProcessor,
            "Location1",
            r"\\fs\macros",
        );
        add_location(
            &mut reg,
            os_ids::OFFICE_POLICY_ROOT,
            OfficeApp::WordProcessor,
            "Location9",
            r"%APPDATA%\Templates",
        );
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::Spreadsheet,
            "Location0",
            r"C:\Sheets",
        );
        let sheet_tl =
            app_trusted_locations_key(os_ids::OFFICE_POLICY_ROOT, "16.0", OfficeApp::Spreadsheet);
        set_user(
            &mut reg,
            &sheet_tl,
            value_names::ALL_LOCATIONS_DISABLED,
            RegistryValue::Dword(1),
        );

        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        let paths: Vec<(&str, TrustedLocationScope)> = word
            .trusted_locations
            .iter()
            .map(|l| (l.path.as_str(), l.scope))
            .collect();
        assert_eq!(
            paths,
            [
                (r"%APPDATA%\Templates", TrustedLocationScope::Policy),
                (r"C:\Templates", TrustedLocationScope::User),
            ],
            "network location dropped while network locations are not allowed"
        );
        assert!(word.trusted_locations.iter().all(|l| l.allow_subfolders));
        assert!(
            eff.app(OfficeApp::Spreadsheet)
                .unwrap()
                .trusted_locations
                .is_empty()
        );

        let word_utl =
            app_trusted_locations_key(os_ids::OFFICE_USER_ROOT, "16.0", OfficeApp::WordProcessor);
        set_user(
            &mut reg,
            &word_utl,
            value_names::ALLOW_NETWORK_LOCATIONS,
            RegistryValue::Dword(1),
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert!(word.trusted_locations.iter().any(|l| l.network));
    }

    #[test]
    fn suite_wide_settings_are_read() {
        let mut reg = MockRegistry::new();
        set_user(
            &mut reg,
            &common_key(os_ids::OFFICE_POLICY_ROOT, "16.0"),
            value_names::VBA_OFF,
            RegistryValue::Dword(1),
        );
        set_user(
            &mut reg,
            os_ids::VBA_POLICY_SECURITY,
            value_names::ONLY_V3,
            RegistryValue::Dword(1),
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        assert!(eff.vba_off.is_policy_value(1));
        assert!(eff.only_v3_signatures.is_policy_value(1));
        assert_eq!(eff.macro_runtime_scan_scope, EffectiveDword::UNSET);
    }

    /// A failed user-policy read must not fall back to the machine policy:
    /// the unread user value could override it.
    #[test]
    fn failed_policy_read_is_unreadable_not_a_fallback() {
        let mut reg = loaded();
        let word_pol =
            app_security_key(os_ids::OFFICE_POLICY_ROOT, "16.0", OfficeApp::WordProcessor);
        reg.set_value(
            Hive::LocalMachine,
            &word_pol,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(4),
        );
        let failing = format!("{SID}\\{word_pol}\\{}", value_names::VBA_WARNINGS);
        let eff = read_effective_settings(&FailUnder(&reg, &failing), SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert_eq!(word.vba_warnings, EffectiveDword::UNREADABLE);
        assert!(word.vba_warnings.is_unreadable());
        assert!(!word.vba_warnings.is_policy_value(4));
        assert_eq!(eff.errors.len(), 1, "{:?}", eff.errors);
        // Without the failure, the machine policy value applies.
        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert!(word.vba_warnings.is_policy_value(4));
        assert_eq!(word.vba_warnings.source, SettingSource::MachinePolicy);
    }

    /// `HKU\<SID>` absent means the hive is not loaded: every user value is
    /// unknown, not a default or a machine-policy fallback.
    #[test]
    fn unloaded_user_hive_is_unreadable_inventory() {
        let mut reg = MockRegistry::new();
        let word_pol =
            app_security_key(os_ids::OFFICE_POLICY_ROOT, "16.0", OfficeApp::WordProcessor);
        reg.set_value(
            Hive::LocalMachine,
            &word_pol,
            value_names::VBA_WARNINGS,
            RegistryValue::Dword(4),
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        assert_eq!(eff.errors.len(), 1, "{:?}", eff.errors);
        assert!(eff.errors[0].contains("not loaded"), "{:?}", eff.errors);
        assert!(eff.apps.iter().all(|a| a.vba_warnings.is_unreadable()));
        assert!(eff.apps.iter().all(|a| !a.trusted_locations_complete));
        assert!(eff.vba_off.is_unreadable());
    }

    /// More than [`MAX_LOCATIONS_PER_SCOPE`] locations, or a location that
    /// cannot be read, marks the inventory incomplete.
    #[test]
    fn location_cap_and_unreadable_locations_mark_inventory_incomplete() {
        let mut reg = loaded();
        for i in 0..MAX_LOCATIONS_PER_SCOPE {
            add_location(
                &mut reg,
                os_ids::OFFICE_USER_ROOT,
                OfficeApp::WordProcessor,
                &format!("Location{i:03}"),
                r"C:\Templates",
            );
        }
        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert_eq!(word.trusted_locations.len(), MAX_LOCATIONS_PER_SCOPE);
        assert!(word.trusted_locations_complete);
        assert!(eff.apps.iter().all(|a| a.trusted_locations_complete));

        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::WordProcessor,
            "Location999",
            r"C:\Shared",
        );
        let eff = read_effective_settings(&reg, SID, "16.0");
        let word = eff.app(OfficeApp::WordProcessor).unwrap();
        assert_eq!(word.trusted_locations.len(), MAX_LOCATIONS_PER_SCOPE);
        assert!(
            !word.trusted_locations_complete,
            "one location past the cap"
        );

        // An unreadable location path or subfolder flag.
        let mut reg = loaded();
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::Spreadsheet,
            "Location0",
            r"C:\Sheets",
        );
        let eff = read_effective_settings(
            &FailUnder(&reg, &format!("Location0\\{}", value_names::LOCATION_PATH)),
            SID,
            "16.0",
        );
        let sheet = eff.app(OfficeApp::Spreadsheet).unwrap();
        assert!(sheet.trusted_locations.is_empty());
        assert!(!sheet.trusted_locations_complete);
        let eff = read_effective_settings(
            &FailUnder(
                &reg,
                &format!("Location0\\{}", value_names::LOCATION_ALLOW_SUBFOLDERS),
            ),
            SID,
            "16.0",
        );
        let sheet = eff.app(OfficeApp::Spreadsheet).unwrap();
        assert!(sheet.trusted_locations[0].allow_subfolders, "fails wide");
        assert!(sheet.trusted_locations_complete);

        // An unreadable network setting keeps network locations.
        let mut reg = loaded();
        add_location(
            &mut reg,
            os_ids::OFFICE_USER_ROOT,
            OfficeApp::Spreadsheet,
            "Location0",
            r"\\fs\macros",
        );
        let eff = read_effective_settings(
            &FailUnder(&reg, value_names::ALLOW_NETWORK_LOCATIONS),
            SID,
            "16.0",
        );
        let sheet = eff.app(OfficeApp::Spreadsheet).unwrap();
        assert!(sheet.allow_network_locations.is_unreadable());
        assert!(sheet.trusted_locations.iter().any(|l| l.network));
    }

    #[test]
    fn unreadable_hive_reports_errors_not_values() {
        struct Broken;
        impl Registry for Broken {
            fn key_exists(&self, _: Hive, _: &str) -> palisade_core::platform::Result<bool> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "denied",
                ))
            }
            fn value(
                &self,
                _: Hive,
                _: &str,
                _: &str,
            ) -> palisade_core::platform::Result<Option<RegistryValue>> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "denied",
                ))
            }
            fn subkeys(&self, _: Hive, _: &str) -> palisade_core::platform::Result<Vec<String>> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "denied",
                ))
            }
        }
        let eff = read_effective_settings(&Broken, SID, "16.0");
        assert!(!eff.errors.is_empty());
        assert!(eff.apps.iter().all(|a| a.vba_warnings.is_unreadable()));
        assert!(eff.apps.iter().all(|a| !a.trusted_locations_complete));
        // A loaded hive whose location list cannot be read is incomplete.
        let reg = loaded();
        let tl = app_trusted_locations_key(os_ids::OFFICE_USER_ROOT, "16.0", OfficeApp::Database);
        let eff = read_effective_settings(&FailUnder(&reg, &tl), SID, "16.0");
        assert!(
            !eff.app(OfficeApp::Database)
                .unwrap()
                .trusted_locations_complete
        );
        assert!(
            eff.app(OfficeApp::Spreadsheet)
                .unwrap()
                .trusted_locations_complete
        );
    }
}
