//! Per-user known-folder resolution for live learning and policy path
//! variables (#70).
//!
//! Because the agent runs as `LOCAL SYSTEM`, its own environment variables
//! belong to the service account rather than the interactive user whose
//! process triggered evaluation or learning. [`RegistryUserFolderResolver`]
//! resolves per-user known folders (`%USERPROFILE%`, `%LOCALAPPDATA%`,
//! `%APPDATA%`, `%TEMP%`, Downloads, Desktop and Documents) directly from the
//! user's profile and shell-folder registry keys through
//! [`palisade_core::platform::Registry`], with no `unsafe` code (ADR 0011).
//!
//! [`apply_user_folders`] overlays a resolved [`UserKnownFolders`] onto a
//! machine-wide [`PathVariables`] template while clearing any stale per-user
//! variables so one user's paths can never leak into another user's scope or
//! location classification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::platform::{
    Environment, ErrorKind, Hive, PlatformError, Registry, RegistryValue, Result,
    UserFolderResolver, UserKnownFolders, expand_env_vars,
};
use palisade_policy::facts::{PathVariable, PathVariables};

use crate::profile::os_ids::{PROFILE_LIST as PROFILE_LIST_KEY, SHELL_FOLDERS, USER_SHELL_FOLDERS};

/// Per-user environment variables under `HKEY_USERS\<SID>`.
const USER_ENVIRONMENT: &str = "Environment";
/// Windows `FOLDERID_Downloads` value name in `User Shell Folders`.
const DOWNLOADS_GUID: &str = "{374DE290-123F-4565-9164-39C4925E467B}";

/// Resolves per-user known folders from a [`Registry`] and [`Environment`]
/// (#70).
///
/// On Windows, pair this with [`crate::platform::windows::WindowsRegistry`]
/// and [`crate::platform::StdEnvironment`]; in tests on any OS, pair it with
/// `MockRegistry` and `MockEnvironment`.
#[derive(Clone, Debug)]
pub struct RegistryUserFolderResolver<R, E> {
    registry: R,
    env: E,
}

impl<R, E> RegistryUserFolderResolver<R, E> {
    /// Creates a resolver backed by `registry` and `env`.
    #[must_use]
    pub const fn new(registry: R, env: E) -> Self {
        Self { registry, env }
    }
}

impl<R, E> RegistryUserFolderResolver<R, E>
where
    R: Registry,
    E: Environment,
{
    fn read_text(&self, hive: Hive, key: &str, name: &str) -> Result<Option<String>> {
        match self.registry.value(hive, key, name)? {
            Some(RegistryValue::String(s) | RegistryValue::ExpandString(s)) => {
                let trimmed = s.trim();
                Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
            }
            _ => Ok(None),
        }
    }

    fn expand_with(&self, raw: &str, overrides: &BTreeMap<String, String>) -> Option<String> {
        let expanded = expand_env_vars(raw, |name| {
            let key = name.to_ascii_uppercase();
            overrides.get(&key).cloned().or_else(|| self.env.var(name))
        })
        .ok()?;
        let trimmed = expanded.trim();
        // Unexpanded `%VAR%` placeholders or empty strings fail closed.
        if trimmed.is_empty() || has_unexpanded_var(trimmed) {
            return None;
        }
        Some(trimmed.to_owned())
    }

    fn shell_folder(
        &self,
        sid: &str,
        value_name: &str,
        overrides: &BTreeMap<String, String>,
    ) -> Result<Option<String>> {
        let user_shell = format!("{sid}\\{USER_SHELL_FOLDERS}");
        if let Some(raw) = self.read_text(Hive::Users, &user_shell, value_name)? {
            return Ok(self.expand_with(&raw, overrides));
        }
        let legacy_shell = format!("{sid}\\{SHELL_FOLDERS}");
        if let Some(raw) = self.read_text(Hive::Users, &legacy_shell, value_name)? {
            return Ok(self.expand_with(&raw, overrides));
        }
        Ok(None)
    }
}

impl<R, E> UserFolderResolver for RegistryUserFolderResolver<R, E>
where
    R: Registry + Send + Sync,
    E: Environment + Send + Sync,
{
    fn resolve(&self, user_sid: &str) -> Result<Option<UserKnownFolders>> {
        let sid = validate_sid(user_sid)?;
        let mut overrides = BTreeMap::new();

        let profile_key = format!("{PROFILE_LIST_KEY}\\{sid}");
        let profile_raw = self.read_text(Hive::LocalMachine, &profile_key, "ProfileImagePath")?;
        let user_profile = profile_raw
            .as_deref()
            .and_then(|raw| self.expand_with(raw, &overrides));
        if let Some(ref profile) = user_profile {
            overrides.insert("USERPROFILE".to_owned(), profile.clone());
        }

        let local_app_data = self
            .shell_folder(&sid, "Local AppData", &overrides)?
            .or_else(|| {
                user_profile
                    .as_deref()
                    .map(|p| join_win(p, r"AppData\Local"))
            });
        if let Some(ref local) = local_app_data {
            overrides.insert("LOCALAPPDATA".to_owned(), local.clone());
        }

        let app_data = self.shell_folder(&sid, "AppData", &overrides)?.or_else(|| {
            user_profile
                .as_deref()
                .map(|p| join_win(p, r"AppData\Roaming"))
        });
        if let Some(ref roaming) = app_data {
            overrides.insert("APPDATA".to_owned(), roaming.clone());
        }

        let downloads = self
            .shell_folder(&sid, DOWNLOADS_GUID, &overrides)?
            .or_else(|| user_profile.as_deref().map(|p| join_win(p, "Downloads")));
        let desktop = self
            .shell_folder(&sid, "Desktop", &overrides)?
            .or_else(|| user_profile.as_deref().map(|p| join_win(p, "Desktop")));
        let documents = self
            .shell_folder(&sid, "Personal", &overrides)?
            .or_else(|| user_profile.as_deref().map(|p| join_win(p, "Documents")));

        let env_key = format!("{sid}\\{USER_ENVIRONMENT}");
        let mut temp = Vec::new();
        let mut seen_temp = BTreeSet::new();
        for name in ["TEMP", "TMP"] {
            if let Some(raw) = self.read_text(Hive::Users, &env_key, name)?
                && let Some(expanded) = self.expand_with(&raw, &overrides)
                && seen_temp.insert(expanded.to_ascii_lowercase())
            {
                temp.push(expanded);
            }
        }
        if temp.is_empty()
            && let Some(ref local) = local_app_data
        {
            temp.push(join_win(local, "Temp"));
        }

        if user_profile.is_none()
            && local_app_data.is_none()
            && app_data.is_none()
            && temp.is_empty()
            && downloads.is_none()
            && desktop.is_none()
            && documents.is_none()
        {
            return Ok(None);
        }

        Ok(Some(UserKnownFolders {
            user_profile,
            local_app_data,
            app_data,
            temp,
            downloads,
            desktop,
            documents,
        }))
    }
}

/// Builds per-user [`PathVariables`] from machine-wide `base` variables and
/// the acting user's resolved `folders` (#70).
///
/// Any pre-existing per-user variables (`%USERPROFILE%`, `%LOCALAPPDATA%`,
/// `%APPDATA%`, `%TEMP%`) in `base` are cleared first so one user's profile
/// never leaks to another user. When `folders` is `None`, per-user variables
/// remain unset so location heuristics fail closed.
#[must_use]
pub fn apply_user_folders(
    base: &PathVariables,
    folders: Option<&UserKnownFolders>,
) -> PathVariables {
    let mut vars = base.clone();
    vars.set(PathVariable::UserProfile, &[]);
    vars.set(PathVariable::LocalAppData, &[]);
    vars.set(PathVariable::AppData, &[]);
    vars.set(PathVariable::Temp, &[]);

    let Some(folders) = folders else {
        return vars;
    };
    if let Some(profile) = folders.user_profile.as_deref() {
        vars.set(PathVariable::UserProfile, &[profile]);
    }
    if let Some(local) = folders.local_app_data.as_deref() {
        vars.set(PathVariable::LocalAppData, &[local]);
    }
    if let Some(roaming) = folders.app_data.as_deref() {
        vars.set(PathVariable::AppData, &[roaming]);
    }
    if !folders.temp.is_empty() {
        let refs: Vec<&str> = folders.temp.iter().map(String::as_str).collect();
        vars.set(PathVariable::Temp, &refs);
    }
    vars
}

/// Validates and canonicalises a Windows SID text before using it as a
/// registry key component. Rejects empty strings, path separators, NULs, or
/// non-SID strings so untrusted input cannot traverse registry keys.
fn validate_sid(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let valid = trimmed
        .strip_prefix("S-1-")
        .or_else(|| trimmed.strip_prefix("s-1-"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .split('-')
                    .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
        });
    if !valid {
        return Err(PlatformError::new(
            ErrorKind::InvalidInput,
            format!("invalid user SID `{trimmed}`"),
        ));
    }
    Ok(trimmed.to_ascii_uppercase())
}

fn join_win(base: &str, suffix: &str) -> String {
    format!("{}\\{}", base.trim_end_matches('\\'), suffix)
}

fn has_unexpanded_var(s: &str) -> bool {
    let mut rest = s;
    while let Some(open) = rest.find('%') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('%') else {
            break;
        };
        if close > 0 {
            return true;
        }
        rest = &after[1..];
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use palisade_core::test_util::{MockEnvironment, MockRegistry};

    use super::*;

    const ALICE_SID: &str = "S-1-5-21-100-200-300-1001";
    const BOB_SID: &str = "S-1-5-21-100-200-300-1002";

    fn mock_env() -> MockEnvironment {
        let mut env = MockEnvironment::new();
        env.set_var("SystemDrive", "C:");
        env.set_var("SystemRoot", r"C:\Windows");
        env
    }

    #[test]
    fn resolves_profile_shell_folders_and_temp_per_user() {
        let mut reg = MockRegistry::new();
        reg.set_value(
            Hive::LocalMachine,
            &format!("{PROFILE_LIST_KEY}\\{ALICE_SID}"),
            "ProfileImagePath",
            RegistryValue::ExpandString(r"%SystemDrive%\Users\alice".to_owned()),
        );
        reg.set_value(
            Hive::Users,
            &format!("{ALICE_SID}\\{USER_SHELL_FOLDERS}"),
            "Local AppData",
            RegistryValue::ExpandString(r"%USERPROFILE%\AppData\Local".to_owned()),
        );
        reg.set_value(
            Hive::Users,
            &format!("{ALICE_SID}\\{USER_SHELL_FOLDERS}"),
            "AppData",
            RegistryValue::ExpandString(r"%USERPROFILE%\AppData\Roaming".to_owned()),
        );
        reg.set_value(
            Hive::Users,
            &format!("{ALICE_SID}\\{USER_SHELL_FOLDERS}"),
            DOWNLOADS_GUID,
            RegistryValue::ExpandString(r"D:\Redirected\alice\Downloads".to_owned()),
        );
        reg.set_value(
            Hive::Users,
            &format!("{ALICE_SID}\\{USER_ENVIRONMENT}"),
            "TEMP",
            RegistryValue::ExpandString(r"%LOCALAPPDATA%\Temp".to_owned()),
        );
        reg.set_value(
            Hive::Users,
            &format!("{ALICE_SID}\\{USER_ENVIRONMENT}"),
            "TMP",
            RegistryValue::ExpandString(r"D:\Scratch\alice-tmp".to_owned()),
        );

        let resolver = RegistryUserFolderResolver::new(reg, mock_env());
        let folders = resolver.resolve(ALICE_SID).unwrap().unwrap();
        assert_eq!(folders.user_profile.as_deref(), Some(r"C:\Users\alice"));
        assert_eq!(
            folders.local_app_data.as_deref(),
            Some(r"C:\Users\alice\AppData\Local")
        );
        assert_eq!(
            folders.app_data.as_deref(),
            Some(r"C:\Users\alice\AppData\Roaming")
        );
        assert_eq!(
            folders.downloads.as_deref(),
            Some(r"D:\Redirected\alice\Downloads")
        );
        assert_eq!(
            folders.temp,
            vec![
                r"C:\Users\alice\AppData\Local\Temp".to_owned(),
                r"D:\Scratch\alice-tmp".to_owned(),
            ]
        );

        // Unknown SID returns None cleanly.
        assert_eq!(resolver.resolve(BOB_SID).unwrap(), None);
    }

    #[test]
    fn unloaded_user_hive_derives_standard_subpaths_from_profile_list() {
        let mut reg = MockRegistry::new();
        reg.set_value(
            Hive::LocalMachine,
            &format!("{PROFILE_LIST_KEY}\\{BOB_SID}"),
            "ProfileImagePath",
            RegistryValue::String(r"C:\Users\bob".to_owned()),
        );
        let resolver = RegistryUserFolderResolver::new(reg, mock_env());
        let folders = resolver.resolve(BOB_SID).unwrap().unwrap();
        assert_eq!(folders.user_profile.as_deref(), Some(r"C:\Users\bob"));
        assert_eq!(
            folders.local_app_data.as_deref(),
            Some(r"C:\Users\bob\AppData\Local")
        );
        assert_eq!(
            folders.app_data.as_deref(),
            Some(r"C:\Users\bob\AppData\Roaming")
        );
        assert_eq!(
            folders.temp,
            vec![r"C:\Users\bob\AppData\Local\Temp".to_owned()]
        );
    }

    #[test]
    fn rejects_malformed_sid_preventing_registry_traversal() {
        let resolver = RegistryUserFolderResolver::new(MockRegistry::new(), mock_env());
        for bad in ["", "not-a-sid", r"S-1-5-21\..\Other", "S-1-5-18\0x"] {
            let err = resolver.resolve(bad).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput, "{bad}");
        }
    }

    #[test]
    fn apply_user_folders_clears_stale_per_user_vars_and_keeps_machine_vars() {
        let base = PathVariables::new()
            .with(PathVariable::Windir, &[r"C:\Windows"])
            .with(PathVariable::ProgramFiles, &[r"C:\Program Files"])
            .with(PathVariable::UserProfile, &[r"C:\Users\stale"])
            .with(
                PathVariable::LocalAppData,
                &[r"C:\Users\stale\AppData\Local"],
            )
            .with(PathVariable::Temp, &[r"C:\Users\stale\AppData\Local\Temp"]);

        // None clears per-user vars (fail closed) while preserving machine vars.
        let cleared = apply_user_folders(&base, None);
        assert_eq!(cleared.get(PathVariable::Windir).len(), 1);
        assert_eq!(cleared.get(PathVariable::ProgramFiles).len(), 1);
        assert!(cleared.get(PathVariable::UserProfile).is_empty());
        assert!(cleared.get(PathVariable::LocalAppData).is_empty());
        assert!(cleared.get(PathVariable::AppData).is_empty());
        assert!(cleared.get(PathVariable::Temp).is_empty());

        // Resolved user replaces per-user vars cleanly.
        let alice = UserKnownFolders {
            user_profile: Some(r"C:\Users\alice".to_owned()),
            local_app_data: Some(r"C:\Users\alice\AppData\Local".to_owned()),
            app_data: Some(r"C:\Users\alice\AppData\Roaming".to_owned()),
            temp: vec![r"C:\Users\alice\AppData\Local\Temp".to_owned()],
            ..UserKnownFolders::default()
        };
        let applied = apply_user_folders(&base, Some(&alice));
        assert_eq!(
            applied.get(PathVariable::UserProfile)[0].as_str(),
            r"C:\Users\alice"
        );
        assert_eq!(
            applied.get(PathVariable::LocalAppData)[0].as_str(),
            r"C:\Users\alice\AppData\Local"
        );
    }
}
