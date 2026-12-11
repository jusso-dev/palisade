//! Validation of the file, registry and process-access sections, and the
//! safety rail on which processes a profile may contain (#174).
//!
//! [`lint`] reports every problem in one pass, each with a stable
//! [`LintCode`], a [`Severity`] and a JSON Pointer relative to the
//! profile. A profile with an `error` finding must be rejected.

use std::fmt;

use super::ContainmentAccess;
use super::env::Environment;
use super::file::{MonitoredLocations, PatternError, normalise_pattern};
use super::process::RuleAction;
use super::registry::{KeyError, MonitoredKey, is_sid, kernel_forms};
use super::safety::pattern_targets_critical;
use crate::validate::Severity;

macro_rules! lint_codes {
    ($( $(#[$meta:meta])* $var:ident => $name:literal $([$sev:ident])? ),+ $(,)?) => {
        /// The stable code of a finding.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum LintCode {
            $( $(#[$meta])* $var ),+
        }
        impl LintCode {
            /// The stable `snake_case` name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$var => $name),+ }
            }
            /// The severity this code always has.
            #[must_use]
            pub const fn severity(self) -> Severity {
                match self { $(Self::$var => lint_codes!(@sev $($sev)?)),+ }
            }
        }
    };
    (@sev warn) => { Severity::Warning };
    (@sev) => { Severity::Error };
}

lint_codes! {
    /// A contained-process target could select a process that is never
    /// contained (the agent, `System`, `smss`, `csrss`, `wininit`,
    /// `services` or `lsass`).
    TargetsCriticalProcess => "containment_targets_critical_process",
    /// A file path pattern is empty, relative or has a bad macro.
    InvalidPathPattern => "containment_invalid_path_pattern",
    /// A registry key pattern has an unknown root or a bad `HKU` SID.
    InvalidKeyPattern => "containment_invalid_key_pattern",
    /// An `applies_to_users` entry is not a SID.
    InvalidUserSid => "containment_invalid_user_sid",
    /// A monitored path is the bare root of a volume, which would put
    /// every file operation on the system volume through the filter.
    MonitoredVolumeRoot => "containment_monitored_volume_root",
    /// An extension filter or monitored extension is empty or holds a
    /// separator.
    InvalidExtension => "containment_invalid_extension",
    /// A `strip` rule lists no rights, so it does nothing.
    StripWithoutRights => "containment_strip_without_rights",
    /// `monitor_all` is set: every operation is evaluated, which costs
    /// performance.
    MonitorAllPerformance => "containment_monitor_all_performance" [warn],
    /// `deny_injection` is off: a contained process may write into other
    /// processes.
    InjectionAllowed => "containment_injection_allowed" [warn],
}

/// One finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LintFinding {
    /// The code.
    pub code: LintCode,
    /// `code.severity()`.
    pub severity: Severity,
    /// JSON Pointer, relative to the containment profile.
    pub pointer: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for LintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.code.as_str(),
            self.pointer,
            self.message
        )
    }
}

/// The inputs of one lint run.
#[derive(Clone, Copy, Debug)]
pub struct LintInput<'a> {
    /// Image path or name patterns choosing which processes the profile
    /// contains (from #173's profile targets), with their JSON Pointers.
    pub targets: &'a [(String, String)],
    /// The sections.
    pub access: &'a ContainmentAccess,
    /// The organisation's monitored file locations.
    pub monitored: &'a MonitoredLocations,
    /// The organisation's monitored registry keys.
    pub monitored_keys: &'a [MonitoredKey],
}

struct Linter {
    out: Vec<LintFinding>,
}

impl Linter {
    fn push(&mut self, code: LintCode, pointer: String, message: String) {
        self.out.push(LintFinding {
            code,
            severity: code.severity(),
            pointer,
            message,
        });
    }

    fn path(&mut self, pattern: &str, pointer: String) {
        if let Err(e) = normalise_pattern(pattern, None) {
            let why = match e {
                PatternError::Empty => "is empty".to_owned(),
                PatternError::Relative => {
                    "is relative; start it with a drive, a share, a device, a macro or `**`"
                        .to_owned()
                }
                PatternError::Macro(m) => format!("has a bad macro ({m:?})"),
            };
            self.push(
                LintCode::InvalidPathPattern,
                pointer,
                format!("path pattern `{pattern}` {why}"),
            );
        }
    }

    fn key(&mut self, pattern: &str, pointer: String) {
        // Any SID will do: only the shape is checked.
        if let Err(e) = kernel_forms(pattern, Some("S-1-5-21-0-0-0-0"), true) {
            let why = match e {
                KeyError::Empty => "is empty",
                KeyError::UnknownRoot => {
                    "has an unknown root (use HKLM, HKLM-32, HKLM-64, HKCU, HKU\\<sid>, HKCR)"
                }
                KeyError::MissingSid => "names HKU without a SID",
                KeyError::InvalidSid => "names HKU with something that is not a SID",
                KeyError::NoUser => "needs a user",
            };
            self.push(
                LintCode::InvalidKeyPattern,
                pointer,
                format!("key pattern `{pattern}` {why}"),
            );
        }
    }

    fn extension(&mut self, e: &str, pointer: String) {
        let bare = e.trim().trim_start_matches('*').trim_start_matches('.');
        if bare.is_empty() || bare.contains(['\\', '/']) {
            self.push(
                LintCode::InvalidExtension,
                pointer,
                format!("extension `{e}` is not a file extension"),
            );
        }
    }
}

/// Whether `pattern` is the bare root of a volume: `C:\`, `*:\`,
/// `%SYSTEMDRIVE%\`, `\\?\C:\`.
fn is_volume_root(pattern: &str) -> bool {
    let env = Environment::for_user("u", "S-1-5-21-0-0-0-0");
    let Ok(pats) = normalise_pattern(pattern, Some(&env)) else {
        return false;
    };
    pats.iter().any(|p| {
        let b = p.as_bytes();
        (b.len() == 3 && b[1] == b':' && b[2] == b'\\') || b.len() == 2 && b[1] == b':'
    }) || pattern.trim().trim_end_matches('\\') == "*:"
}

/// Checks a profile's targets and sections. Every finding is returned.
#[must_use]
pub fn lint(input: &LintInput<'_>) -> Vec<LintFinding> {
    let mut l = Linter { out: Vec::new() };
    for (pattern, pointer) in input.targets {
        if let Some(c) = pattern_targets_critical(pattern) {
            l.push(
                LintCode::TargetsCriticalProcess,
                pointer.clone(),
                format!(
                    "target `{pattern}` would contain `{}`, which is never contained",
                    c.name()
                ),
            );
        }
    }

    let file = &input.access.file;
    for (i, ex) in file.exceptions.iter().enumerate() {
        let base = format!("/file/exceptions/{i}");
        l.path(&ex.path_pattern, format!("{base}/path_pattern"));
        for (j, e) in ex.extension_filter.iter().enumerate() {
            l.extension(e, format!("{base}/extension_filter/{j}"));
        }
        for (j, sid) in ex.applies_to_users.iter().enumerate() {
            if !is_sid(sid) {
                l.push(
                    LintCode::InvalidUserSid,
                    format!("{base}/applies_to_users/{j}"),
                    format!("`{sid}` is not a SID"),
                );
            }
        }
    }
    if file.monitor_all {
        l.push(
            LintCode::MonitorAllPerformance,
            "/file/monitor_all".to_owned(),
            "every file operation of the contained tree is evaluated; list monitored paths instead"
                .to_owned(),
        );
    }
    for (i, p) in input.monitored.paths.iter().enumerate() {
        let ptr = format!("/monitored/paths/{i}");
        if is_volume_root(p) {
            l.push(
                LintCode::MonitoredVolumeRoot,
                ptr,
                format!("`{p}` is the root of a volume; monitor the folders that matter instead"),
            );
        } else {
            l.path(p, ptr);
        }
    }
    for (i, e) in input.monitored.extensions.iter().enumerate() {
        l.extension(e, format!("/monitored/extensions/{i}"));
    }

    let reg = &input.access.registry;
    for (i, ex) in reg.exceptions.iter().enumerate() {
        l.key(
            &ex.key_pattern,
            format!("/registry/exceptions/{i}/key_pattern"),
        );
    }
    for (i, m) in input.monitored_keys.iter().enumerate() {
        l.key(&m.key_pattern, format!("/monitored_keys/{i}/key_pattern"));
    }
    if reg.monitor_all {
        l.push(
            LintCode::MonitorAllPerformance,
            "/registry/monitor_all".to_owned(),
            "every registry operation of the contained tree is evaluated".to_owned(),
        );
    }

    let pa = &input.access.process_access;
    for (i, rule) in pa.rules.iter().enumerate() {
        if rule.action == RuleAction::Strip && rule.rights.is_empty() {
            l.push(
                LintCode::StripWithoutRights,
                format!("/process_access/rules/{i}/rights"),
                "a strip rule must list the rights it removes".to_owned(),
            );
        }
    }
    if !pa.deny_injection {
        l.push(
            LintCode::InjectionAllowed,
            "/process_access/deny_injection".to_owned(),
            "the contained tree may write into processes it did not start".to_owned(),
        );
    }
    l.out
}

/// Whether `findings` hold an error.
#[must_use]
pub fn has_errors(findings: &[LintFinding]) -> bool {
    findings.iter().any(|f| f.severity == Severity::Error)
}
