//! Elevation target types (#152): installers, uninstallers, named OS admin
//! tasks (control panel applets and console snap-ins), COM elevation,
//! approved scripts and packaged apps.
//!
//! Plain `.exe` elevation is only part of real-world admin need. Each target
//! type here has its own matching keys and launch mechanics, so that the
//! elevated component is precise and a shell host (`explorer.exe`,
//! `mmc.exe`, `control.exe`, `rundll32.exe`) is **never** elevated wholesale:
//!
//! - [`installers`]: MSI/MSP/MSU/EXE installer rules (product code, upgrade
//!   code, publisher, product name, version range, per-operation control),
//!   the `installer_owner` and temp-protection options, setup-wrapper
//!   detection, and uninstaller targets resolved from the registered
//!   `UninstallString`.
//! - [`admin_tasks`]: the versioned admin task catalogue and its exact
//!   command-line matchers, custom console rules and the tray tools palette.
//! - [`com`]: elevation moniker parsing, CLSID/AppID/display name matching
//!   and mandatory hosting-server validation.
//! - [`scripts_apps`]: elevated scripts pinned by hash or signature with an
//!   exact interpreter host, and packaged app targets.
//!
//! Everything here is pure data and logic (ADR 0003). The agent resolves
//! the facts (registry, signatures, file-system permissions) and stages
//! installers (`palisade_agent::elevation_targets`).

#![forbid(unsafe_code)]

pub mod admin_tasks;
pub mod com;
pub mod installers;
mod os_ids;
pub mod scripts_apps;

#[cfg(test)]
mod tests;

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::ops::Version;

pub use admin_tasks::{
    AdminTask, AdminTaskDecision, AdminTaskRule, CATALOGUE_VERSION, ConsoleFileFacts,
    CustomConsoleRule, HostLaunch, Invocation, LaunchForm, LaunchKind, MAX_PALETTE_TOOLS, OsFacts,
    PaletteTool, Risk, SystemDir, ToolsPalette, admin_task_catalogue, evaluate_admin_task,
    evaluate_custom_console, find_task, is_shell_host, match_admin_task, parse_palette_csv,
};
pub use com::{
    ComCatalogueEntry, ComDecision, ComElevationRule, ComRefusal, ComServerFacts, ComServerKind,
    ElevatedComHost, ElevationMoniker, MonikerBinding, MonikerError, MonikerLevel, com_catalogue,
    evaluate_com, parse_elevation_moniker,
};
pub use installers::{
    ChildScope, DistributionInstallRule, InstallerDecision, InstallerFacts, InstallerKind,
    InstallerOp, InstallerOwner, InstallerRule, MsiTarget, MsiexecCommand, RegisteredCommand,
    SetupFramework, SetupWrapperFacts, UninstallDecision, UninstallEntry, UninstallSource,
    UninstallerRule, canonical_guid, detect_setup_framework, evaluate_installer,
    evaluate_uninstall, parse_msiexec, registered_command,
};
pub use scripts_apps::{
    InterpreterHost, PackagedAppAction, PackagedAppDecision, PackagedAppFacts, PackagedAppRule,
    ParsedScriptLaunch, ScriptDecision, ScriptFacts, ScriptKind, ScriptLaunch, ScriptRefusal,
    ScriptRule, evaluate_packaged_app, evaluate_script, parse_script_launch,
};

/// What a matched target rule does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetAction {
    /// Run the target with the elevated token.
    #[default]
    Elevate,
    /// Refuse elevation (and, for uninstallers, the operation itself), also
    /// for administrators. A block always wins over an elevate.
    Block,
}

/// A rule that cannot be used, and why. Rules that fail validation never
/// match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetError {
    /// The rule field at fault.
    pub field: &'static str,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl TargetError {
    pub(crate) const fn new(field: &'static str, reason: &'static str) -> Self {
        Self { field, reason }
    }
}

impl fmt::Display for TargetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}`: {}", self.field, self.reason)
    }
}

impl std::error::Error for TargetError {}

/// An inclusive version range. Either bound may be absent. Bounds are 1 to
/// 4 dot-separated numbers ([`Version::parse_strict`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionRange {
    /// The lowest matching version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<String>,
    /// The highest matching version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
}

impl VersionRange {
    /// A range from `min` to `max`, both inclusive.
    #[must_use]
    pub fn between(min: &str, max: &str) -> Self {
        Self {
            min: Some(min.to_owned()),
            max: Some(max.to_owned()),
        }
    }

    /// Checks that each bound parses and that `min <= max`.
    pub fn validate(&self, field: &'static str) -> Result<(), TargetError> {
        let parse = |bound: Option<&String>| match bound {
            None => Ok(None),
            Some(text) => Version::parse_strict(text)
                .map(Some)
                .ok_or(TargetError::new(field, "not a version")),
        };
        let min = parse(self.min.as_ref())?;
        let max = parse(self.max.as_ref())?;
        match (min, max) {
            (None, None) => Err(TargetError::new(field, "a version range needs a bound")),
            (Some(lo), Some(hi)) if lo > hi => {
                Err(TargetError::new(field, "the minimum is above the maximum"))
            }
            _ => Ok(()),
        }
    }

    /// Whether `version` (a fact, such as `10.2.1 beta`) is in the range. An
    /// unreadable version or bound is never in it (fail closed).
    #[must_use]
    pub fn contains(&self, version: &str) -> bool {
        let Some((version, _)) = Version::parse_fact(version) else {
            return false;
        };
        let within = |bound: Option<&String>, ok: fn(Version, Version) -> bool| match bound {
            None => true,
            Some(text) => Version::parse_strict(text).is_some_and(|b| ok(version, b)),
        };
        within(self.min.as_ref(), |v, b| v >= b) && within(self.max.as_ref(), |v, b| v <= b)
    }
}

/// Case-insensitive `*`/`?` wildcard match, as rule text fields use.
#[must_use]
pub fn glob(pattern: &str, text: &str) -> bool {
    crate::native::simulate::wildcard_match_ci(pattern, text)
}

/// An optional wildcard matcher: absent matches anything, present needs a
/// value that matches.
pub(crate) fn opt_glob(pattern: Option<&String>, value: Option<&str>) -> bool {
    pattern.is_none_or(|p| value.is_some_and(|v| glob(p, v)))
}

/// A path in the form the matchers compare: `/` as `\`, ASCII lowercase,
/// the `\\?\` prefix removed and repeated separators collapsed (but not the
/// leading `\\` of a UNC path).
#[must_use]
pub fn normalize_path(path: &str) -> String {
    let path = path.trim();
    let path = path
        .strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix("//?/"))
        .unwrap_or(path);
    let unc = path.starts_with(r"\\") || path.starts_with("//");
    let mut out = String::with_capacity(path.len());
    if unc {
        out.push('\\');
    }
    let mut last_sep = false;
    for c in path.chars() {
        let c = if c == '/' {
            '\\'
        } else {
            c.to_ascii_lowercase()
        };
        if c == '\\' {
            if last_sep {
                continue;
            }
            last_sep = true;
        } else {
            last_sep = false;
        }
        out.push(c);
    }
    out
}

/// The final component of a path, after the last `\` or `/`.
#[must_use]
pub fn file_name(path: &str) -> &str {
    crate::trust::basename(path)
}

/// Whether a normalised path lies in a location that standard users can
/// usually write or that is not local: user profiles, temp folders,
/// `ProgramData`, the public profile and network paths. The agent's
/// file-system permission check is authoritative; this is the fail-closed
/// pre-check for rule validation and launches.
#[must_use]
pub fn is_mutable_location(path: &str) -> bool {
    let p = normalize_path(path);
    if p.starts_with(r"\\") || !crate::trust::is_absolute_windows_path(&p) {
        return true;
    }
    const MUTABLE: &[&str] = &[
        r"\users\",
        r"\temp\",
        r"\tmp\",
        r"\appdata\",
        r"\downloads\",
        r"\programdata\",
        r"\windows\tasks\",
        r"\windows\tracing\",
        r"\$recycle.bin\",
    ];
    MUTABLE.iter().any(|m| p.contains(m))
}

/// Whether `s` is 64 hexadecimal digits.
#[must_use]
pub fn is_sha256_hex(s: &str) -> bool {
    crate::trust::is_valid_sha256_hex(s)
}
