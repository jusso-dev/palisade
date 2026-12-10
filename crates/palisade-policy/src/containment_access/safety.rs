//! Processes that are never contained (#174).
//!
//! Containing the kernel's `System` process, the session and service
//! managers, the local security authority or the Palisade agent would hang
//! or crash the device, or let a profile switch the agent off. They are
//! exempt in two places:
//!
//! - [`super::lint`] rejects a profile whose contained-process targets
//!   could select one of them.
//! - Every evaluator allows an operation whose actor is one of them
//!   ([`super::MatchedBy::CriticalExempt`]), so a profile that slipped past
//!   the linter still cannot contain them.
//!
//! An OS process is recognised by its image name *and* location
//! (`%SYSTEMROOT%\System32`), so a copy named `lsass.exe` elsewhere is not
//! exempt. The agent is recognised only by the exact image paths it reports
//! for itself ([`Environment::agent_images`]): a name alone would let a
//! contained process escape by copying itself to `palisade-agent.exe`.

use palisade_core::path::normalize_with;

use super::env::Environment;
use super::glob::fold;

/// The OS processes that are never contained (image names, lower case).
/// `System` has no image file; it is matched by that bare name.
pub const CRITICAL_OS_IMAGES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
];

/// The kernel's `System` process, which has no image path.
pub const SYSTEM_PROCESS: &str = "System";

/// The Palisade service images that are never contained.
pub const AGENT_IMAGES: &[&str] = &["palisade-agent.exe", "palisade-watchdog.exe"];

/// Which never-contained process a path or pattern names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CriticalProcess {
    /// The kernel's `System` process.
    System,
    /// A critical OS process, by image name.
    Os(&'static str),
    /// The Palisade agent or its watchdog.
    Agent(&'static str),
}

impl CriticalProcess {
    /// A display name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::System => SYSTEM_PROCESS,
            Self::Os(n) | Self::Agent(n) => n,
        }
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn parent_dir(path: &str) -> &str {
    path.rfind(['\\', '/']).map_or("", |i| &path[..i])
}

/// The folded system directory: `%SYSTEMROOT%\System32` from `env`, or
/// `C:\Windows\System32` when the environment does not say.
fn system_dir(env: &Environment) -> String {
    let root = env.var("SYSTEMROOT").unwrap_or(r"C:\Windows");
    fold(&format!(r"{}\System32", root.trim_end_matches('\\')))
}

/// The never-contained process an actual image path names, if any. The
/// path is normalised with `env`'s volume map first, so a device path to
/// the system volume is recognised; one on another volume is not.
#[must_use]
pub fn critical_image(image_path: &str, env: &Environment) -> Option<CriticalProcess> {
    if image_path.eq_ignore_ascii_case(SYSTEM_PROCESS) {
        return Some(CriticalProcess::System);
    }
    let normalised = normalize_with(image_path, &env.volumes);
    let folded = fold(normalised.as_str());
    if let Some(agent) = env.agent_images.iter().find(|a| fold(a) == folded) {
        let name = file_name(agent).to_ascii_lowercase();
        let known = AGENT_IMAGES.iter().find(|a| **a == name).copied();
        return Some(CriticalProcess::Agent(known.unwrap_or(AGENT_IMAGES[0])));
    }
    let name = file_name(&folded).to_ascii_lowercase();
    let dir = parent_dir(&folded);
    let kernel_form = dir == r"\SYSTEMROOT\SYSTEM32";
    CRITICAL_OS_IMAGES
        .iter()
        .find(|n| **n == name)
        .filter(|_| kernel_form || dir == system_dir(env))
        .map(|os| CriticalProcess::Os(os))
}

/// Whether the process running `image_path` is never contained.
#[must_use]
pub fn is_never_contained(image_path: &str, env: &Environment) -> bool {
    critical_image(image_path, env).is_some()
}

/// The never-contained process a target *pattern* could select, if any.
/// Used by the linter on the patterns that choose which processes a
/// profile contains: a bare image name, a full path or a wildcard pattern.
/// A pattern selects a critical process when it matches the process's
/// image name in its real location, or its bare name.
#[must_use]
pub fn pattern_targets_critical(pattern: &str) -> Option<CriticalProcess> {
    let glob = super::glob::Glob::new(&fold(pattern.trim()));
    if glob.matches(&fold(SYSTEM_PROCESS)) {
        return Some(CriticalProcess::System);
    }
    for os in CRITICAL_OS_IMAGES {
        let full = fold(&format!(r"C:\Windows\System32\{os}"));
        if glob.matches(&fold(os)) || glob.matches(&full) {
            return Some(CriticalProcess::Os(os));
        }
    }
    for agent in AGENT_IMAGES {
        let full = fold(&format!(r"C:\Program Files\Palisade\{agent}"));
        if glob.matches(&fold(agent)) || glob.matches(&full) {
            return Some(CriticalProcess::Agent(agent));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Environment {
        let mut env = Environment::for_user("a", "S-1-5-21-1-2-3-1001");
        env.volumes.insert(r"\Device\HarddiskVolume3", 'C');
        env.agent_images = vec![r"C:\Program Files\Palisade\palisade-agent.exe".to_owned()];
        env
    }

    #[test]
    fn os_processes_need_the_system_directory() {
        let env = env();
        assert_eq!(
            critical_image(r"C:\Windows\System32\lsass.exe", &env),
            Some(CriticalProcess::Os("lsass.exe"))
        );
        assert_eq!(
            critical_image(r"c:\windows\system32\CSRSS.EXE", &env),
            Some(CriticalProcess::Os("csrss.exe"))
        );
        assert_eq!(
            critical_image(r"\Device\HarddiskVolume3\Windows\System32\smss.exe", &env),
            Some(CriticalProcess::Os("smss.exe"))
        );
        assert_eq!(
            critical_image(r"\SystemRoot\System32\smss.exe", &env),
            Some(CriticalProcess::Os("smss.exe"))
        );
        // A removable volume with the same layout is not the system.
        assert_eq!(
            critical_image(r"\Device\HarddiskVolume9\Windows\System32\lsass.exe", &env),
            None
        );
        assert_eq!(
            critical_image(r"C:\Users\a\Downloads\lsass.exe", &env),
            None
        );
        assert_eq!(
            critical_image(r"C:\Temp\Windows\System32\lsass.exe", &env),
            None
        );
        assert_eq!(
            critical_image("System", &env),
            Some(CriticalProcess::System)
        );
    }

    #[test]
    fn agent_only_by_reported_path() {
        let env = env();
        assert!(is_never_contained(
            r"c:\program files\PALISADE\palisade-agent.exe",
            &env
        ));
        // A copy with the agent's name elsewhere is not exempt.
        assert!(!is_never_contained(
            r"C:\Users\a\Palisade\palisade-agent.exe",
            &env
        ));
        assert!(!is_never_contained(
            r"C:\Program Files\Palisade\palisade-agent.exe",
            &Environment::default()
        ));
    }

    #[test]
    fn patterns_that_could_select_critical_processes() {
        assert_eq!(
            pattern_targets_critical("lsass.exe"),
            Some(CriticalProcess::Os("lsass.exe"))
        );
        assert_eq!(
            pattern_targets_critical(r"C:\Windows\System32\*.exe"),
            Some(CriticalProcess::Os("smss.exe"))
        );
        assert_eq!(
            pattern_targets_critical("**"),
            Some(CriticalProcess::System)
        );
        assert_eq!(
            pattern_targets_critical(r"**\palisade-*.exe"),
            Some(CriticalProcess::Agent("palisade-agent.exe"))
        );
        assert_eq!(pattern_targets_critical(r"**\winword.exe"), None);
        assert_eq!(pattern_targets_critical("anydesk.exe"), None);
    }
}
