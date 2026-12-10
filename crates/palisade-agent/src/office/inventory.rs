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

#![forbid(unsafe_code)]

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::native::os_ids;
use palisade_policy::scripts::office_macro::{
    AppSetting, OfficeApp, app_security_key, app_trusted_locations_key, common_key, value_names,
};
use serde::{Deserialize, Serialize};

/// Most Trusted Locations read per application and scope.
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

    /// Whether the effective value is `want` and enforced by policy.
    #[must_use]
    pub fn is_policy_value(&self, want: u32) -> bool {
        self.value == Some(want) && self.source.is_policy()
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
    /// Registry read errors (the affected settings read as unset).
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
    errors: Vec<String>,
}

impl Reader<'_> {
    fn user_path(&self, path: &str) -> String {
        format!("{}\\{path}", self.sid)
    }

    fn dword(&mut self, hive: Hive, path: &str, name: &str) -> Option<u32> {
        match self.reg.value(hive, path, name) {
            Ok(Some(RegistryValue::Dword(v))) => Some(v),
            Ok(Some(RegistryValue::Qword(v))) => u32::try_from(v).ok(),
            Ok(_) => None,
            Err(e) => {
                self.errors.push(format!("{path}\\{name}: {e}"));
                None
            }
        }
    }

    fn string(&mut self, hive: Hive, path: &str, name: &str) -> Option<String> {
        match self.reg.value(hive, path, name) {
            Ok(Some(RegistryValue::String(s) | RegistryValue::ExpandString(s))) => Some(s),
            Ok(_) => None,
            Err(e) => {
                self.errors.push(format!("{path}\\{name}: {e}"));
                None
            }
        }
    }

    /// Policy beats preference: user policy, machine policy, user preference.
    fn effective(
        &mut self,
        policy_subkey: &str,
        user_subkey: Option<&str>,
        name: &str,
    ) -> EffectiveDword {
        let up = self.user_path(policy_subkey);
        if let Some(v) = self.dword(Hive::Users, &up, name) {
            return EffectiveDword {
                value: Some(v),
                source: SettingSource::UserPolicy,
            };
        }
        if let Some(v) = self.dword(Hive::LocalMachine, policy_subkey, name) {
            return EffectiveDword {
                value: Some(v),
                source: SettingSource::MachinePolicy,
            };
        }
        if let Some(user) = user_subkey {
            let path = self.user_path(user);
            if let Some(v) = self.dword(Hive::Users, &path, name) {
                return EffectiveDword {
                    value: Some(v),
                    source: SettingSource::UserPreference,
                };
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
    ) {
        let keys = match self.reg.subkeys(hive, root) {
            Ok(keys) => keys,
            Err(e) if e.kind() == palisade_core::platform::ErrorKind::NotFound => return,
            Err(e) => {
                self.errors.push(format!("{root}: {e}"));
                return;
            }
        };
        for key in keys.into_iter().take(MAX_LOCATIONS_PER_SCOPE) {
            let path = format!("{root}\\{key}");
            let Some(folder) = self.string(hive, &path, value_names::LOCATION_PATH) else {
                continue;
            };
            let folder = folder.trim().to_owned();
            if folder.is_empty() {
                continue;
            }
            let allow_subfolders = self
                .dword(hive, &path, value_names::LOCATION_ALLOW_SUBFOLDERS)
                .is_some_and(|v| v != 0);
            out.push(TrustedLocation {
                app,
                scope,
                network: folder.starts_with(r"\\"),
                key,
                path: folder,
                allow_subfolders,
            });
        }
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
    let mut r = Reader {
        reg,
        sid,
        errors: Vec::new(),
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
        if all_locations_disabled.value != Some(1) {
            let user_ptl = r.user_path(&ptl);
            r.locations(
                Hive::Users,
                &user_ptl,
                app,
                TrustedLocationScope::Policy,
                &mut trusted_locations,
            );
            r.locations(
                Hive::LocalMachine,
                &ptl,
                app,
                TrustedLocationScope::Policy,
                &mut trusted_locations,
            );
            let user_utl = r.user_path(&utl);
            r.locations(
                Hive::Users,
                &user_utl,
                app,
                TrustedLocationScope::User,
                &mut trusted_locations,
            );
            if allow_network_locations.value != Some(1) {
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
        assert!(eff.apps.iter().all(|a| a.vba_warnings.value.is_none()));
    }
}
