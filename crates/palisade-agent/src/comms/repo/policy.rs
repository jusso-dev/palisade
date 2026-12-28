//! What the agent will upload (#64 `file_upload.*`): which kinds of file,
//! from where, how large and how often.
//!
//! The server asks; the agent decides. A request is refused when:
//!
//! - the path is under a location that holds secrets or personal files
//!   ([`BUILTIN_EXCLUSIONS`]), or under one of the policy's
//!   `exclude_paths`. Built-in exclusions cannot be switched off, and a
//!   path that is not a plain absolute local path (a share, a device path,
//!   one with `..`) counts as excluded (ADR 0018: fail closed);
//! - the content is not executable and `allow_other` is off (the default),
//!   or it is executable and `allow_executable` is off;
//! - it is larger than the request's limit or the policy's;
//! - the policy requires a user notice and delivery to active sessions fails;
//! - more than `max_files_per_hour` files went in the last hour.
//!
//! Signed policy adds site exclusions or requires notice before a transfer.
//! A device without an active verified policy refuses binary retrieval.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use palisade_proto::comms::repo::{DEFAULT_MAX_FILE, MAX_FILE, RefusalReason};

/// Locations never uploaded, whatever the policy says: credential and key
/// stores, browser profiles, cloud and shell credentials, the registry
/// hives that hold account secrets, user document folders, and the agent's
/// own data. `?:` is any drive, `*` is any one folder name and a trailing
/// `*` is any suffix; matching is by whole folder names, without regard to
/// case. Where a store sits under a vendor's folder, the vendor is `*`, so
/// the pattern covers more rather than less.
pub const BUILTIN_EXCLUSIONS: &[&str] = &[
    // Account and machine secrets: the registry hives, the directory
    // database, service profiles, and the OS's machine key, credential and
    // vault stores (under the OS vendor's folder, matched by `*`).
    r"?:\Windows\System32\config",
    r"?:\Windows\NTDS",
    r"?:\Windows\System32\*\Protect",
    r"?:\Windows\ServiceProfiles",
    r"?:\ProgramData\*\Crypto",
    r"?:\ProgramData\*\Vault",
    r"?:\ProgramData\Palisade",
    // Per-user credential, key, certificate and vault stores.
    r"?:\Users\*\AppData\*\*\Credentials",
    r"?:\Users\*\AppData\*\*\Protect",
    r"?:\Users\*\AppData\*\*\Crypto",
    r"?:\Users\*\AppData\*\*\SystemCertificates",
    r"?:\Users\*\AppData\*\*\Vault",
    // Browser profiles (saved passwords, cookies) and packaged-app data.
    r"?:\Users\*\AppData\Local\*\*\User Data",
    r"?:\Users\*\AppData\Roaming\*\*\Profiles",
    r"?:\Users\*\AppData\Local\Packages",
    // Every dot-folder in a profile: SSH and GPG keys, cloud, cluster and
    // container credentials, tool configuration.
    r"?:\Users\*\.*",
    // Personal files.
    r"?:\Users\*\Documents",
    r"?:\Users\*\Pictures",
    r"?:\Users\*\Videos",
    r"?:\Users\*\Music",
    r"?:\Users\*\Desktop",
    r"?:\Users\*\OneDrive",
    r"?:\Users\*\OneDrive - *",
];

/// The `file_upload.*` settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileUploadPolicy {
    /// Upload content that can run code (`file_upload.allowed` for
    /// executable content). Default `true`.
    pub allow_executable: bool,
    /// Upload any other content. Default `false`.
    pub allow_other: bool,
    /// More excluded locations, in the [`BUILTIN_EXCLUSIONS`] syntax.
    pub exclude_paths: Vec<String>,
    /// Tell the user before uploading. Default `false`.
    pub require_user_notice: bool,
    /// The largest file, in bytes, whatever the request says. Default
    /// 32 MiB, at most 512 MiB.
    pub max_size: u64,
    /// The most files uploaded in any hour. Default 10.
    pub max_files_per_hour: u32,
}

impl Default for FileUploadPolicy {
    fn default() -> Self {
        Self {
            allow_executable: true,
            allow_other: false,
            exclude_paths: Vec::new(),
            require_user_notice: false,
            max_size: DEFAULT_MAX_FILE,
            max_files_per_hour: 10,
        }
    }
}

impl FileUploadPolicy {
    pub(in crate::comms) fn from_signed(
        policy: Option<&palisade_policy::engine::Snapshot>,
    ) -> Self {
        let mut result = Self::default();
        let Some(policy) = policy else {
            result.allow_executable = false;
            return result;
        };
        if let Some(upload) = &policy.policy().document().policy.settings.file_upload {
            result.allow_executable = upload.allowed;
            result.exclude_paths.clone_from(&upload.exclude_paths);
            result.require_user_notice = upload.require_user_notice;
        }
        result
    }

    /// The size limit for a request asking for at most `requested` bytes.
    #[must_use]
    pub fn size_limit(&self, requested: u64) -> u64 {
        requested.min(self.max_size).min(MAX_FILE)
    }

    /// Whether `path` may never be uploaded.
    #[must_use]
    pub fn excluded(&self, path: &str) -> bool {
        let Some(segments) = local_segments(path) else {
            return true;
        };
        BUILTIN_EXCLUSIONS
            .iter()
            .copied()
            .chain(self.exclude_paths.iter().map(String::as_str))
            .any(|pattern| covers(pattern, &segments))
    }

    /// Whether content of this kind may be uploaded.
    #[must_use]
    pub fn kind_allowed(&self, executable: bool) -> bool {
        if executable {
            self.allow_executable
        } else {
            self.allow_other
        }
    }

    /// The refusal to report if the required user notice cannot be delivered.
    #[must_use]
    pub fn pre_check(&self) -> Option<RefusalReason> {
        self.require_user_notice
            .then_some(RefusalReason::NoticeUnavailable)
    }
}

/// The folder names of a plain absolute local path, lowercased, starting
/// with the drive (`c:`). `None` for anything else: a share, a device or
/// extended-length path other than `\\?\C:\`, a relative path, or one with
/// `.` or `..` folders.
fn local_segments(path: &str) -> Option<Vec<String>> {
    let path = path.replace('/', "\\");
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    if !path.get(2..).is_some_and(|rest| rest.starts_with('\\')) {
        return None;
    }
    let mut parts = path.split('\\');
    let drive = parts.next()?;
    let bytes = drive.as_bytes();
    if bytes.len() != 2 || !bytes.first()?.is_ascii_alphabetic() || bytes.get(1) != Some(&b':') {
        return None;
    }
    let mut out = vec![drive.to_ascii_lowercase()];
    for p in parts {
        match p {
            "" => {}
            p if p.ends_with(['.', ' ']) || p.contains(':') => return None,
            p => out.push(p.to_lowercase()),
        }
    }
    Some(out)
}

/// Whether `pattern` names `segments` or a folder above it.
fn covers(pattern: &str, segments: &[String]) -> bool {
    let pattern: Vec<String> = pattern
        .replace('/', "\\")
        .split('\\')
        .filter(|p| !p.is_empty())
        .map(str::to_lowercase)
        .collect();
    if pattern.is_empty() || pattern.len() > segments.len() {
        return false;
    }
    pattern
        .iter()
        .zip(segments)
        .all(|(p, s)| segment_matches(p, s))
}

/// One folder name against one pattern segment: `?:` is any drive, `*`
/// alone is any name, and a trailing `*` is any suffix.
fn segment_matches(pattern: &str, segment: &str) -> bool {
    if pattern == "?:" {
        return segment.len() == 2 && segment.ends_with(':');
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => segment.starts_with(prefix),
        None => pattern == segment,
    }
}

/// Files uploaded in the last hour.
#[derive(Debug, Default)]
pub struct HourlyLimit {
    sent: VecDeque<Instant>,
}

impl HourlyLimit {
    /// Whether one more may go at `now` under `max` an hour.
    #[must_use]
    pub fn allows(&mut self, now: Instant, max: u32) -> bool {
        const HOUR: Duration = Duration::from_secs(3600);
        while self
            .sent
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= HOUR)
        {
            self.sent.pop_front();
        }
        self.sent.len() < usize::try_from(max).unwrap_or(usize::MAX)
    }

    /// Records one upload at `now`.
    pub fn record(&mut self, now: Instant) {
        self.sent.push_back(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_and_personal_locations_are_excluded_on_any_drive_and_case() {
        let p = FileUploadPolicy::default();
        for path in [
            r"C:\Windows\System32\config\SAM",
            r"d:\windows\ntds\ntds.dit",
            r"C:\Users\alice\.ssh\id_ed25519",
            r"C:\Users\Bob\AppData\Local\Vendor\Browser\User Data\Default\Login Data",
            r"C:\Users\bob\Documents\tool.exe",
            r"C:\Users\bob\OneDrive - Example Corp\x.exe",
            r"C:\ProgramData\Palisade\data\identity",
            r"\\?\C:\Users\a\.aws\credentials",
            r"C:\Users\a\.kube\config",
            r"C:\Users\a\AppData\Roaming\Vendor\Credentials\blob",
            r"C:\Users\a\AppData\Roaming\Vendor\Browser\Profiles\x\logins.json",
            r"C:\ProgramData\Vendor\Crypto\Keys\k",
            "C:/Users/a/Desktop/x.exe",
            r"C:\Tools\helper.exe:stream",
            r"C:\Tools.\helper.exe",
            r"C:\Tools \helper.exe",
            // Not plain local paths.
            r"\\server\share\x.exe",
            r"\\?\UNC\server\share\x.exe",
            r"\\.\PhysicalDrive0",
            r"C:\Program Files\..\Users\a\.ssh\x",
            r"relative\x.exe",
            "",
            r"CC:\x.exe",
            r"1:\x.exe",
        ] {
            assert!(p.excluded(path), "{path}");
        }
        for path in [
            r"C:\Program Files\App\app.exe",
            r"C:\Users\bob\Downloads\setup.exe",
            r"C:\Users\bob\AppData\Local\Temp\x.exe",
            r"C:\Windows\System32\notepad.exe",
            r"C:\Users\bob\Documentsx\a.exe",
            r"\\?\C:\Tools\a.exe",
            r"C:\",
        ] {
            assert!(!p.excluded(path), "{path}");
        }
    }

    #[test]
    fn policy_exclusions_add_to_the_built_in_ones() {
        let p = FileUploadPolicy {
            exclude_paths: vec![
                r"?:\Tools".into(),
                r"C:\Users\*\Downloads".into(),
                String::new(),
            ],
            ..FileUploadPolicy::default()
        };
        assert!(p.excluded(r"E:\tools\a.exe"));
        assert!(p.excluded(r"C:\Users\x\Downloads\a.exe"));
        assert!(!p.excluded(r"D:\Users\x\Downloads\a.exe"));
        assert!(p.excluded(r"C:\Users\a\.ssh\k"));
        assert!(!p.excluded(r"C:\Apps\a.exe"));
    }

    #[test]
    fn kinds_sizes_and_the_notice() {
        let mut p = FileUploadPolicy::default();
        assert!(p.kind_allowed(true));
        assert!(!p.kind_allowed(false));
        assert_eq!(p.size_limit(u64::MAX), DEFAULT_MAX_FILE);
        assert_eq!(p.size_limit(10), 10);
        p.max_size = u64::MAX;
        assert_eq!(p.size_limit(u64::MAX), MAX_FILE);
        assert_eq!(p.pre_check(), None);
        p.require_user_notice = true;
        assert_eq!(p.pre_check(), Some(RefusalReason::NoticeUnavailable));
        p.allow_executable = false;
        p.allow_other = true;
        assert!(!p.kind_allowed(true));
        assert!(p.kind_allowed(false));
    }

    #[test]
    fn from_signed_none_fails_closed() {
        let p = FileUploadPolicy::from_signed(None);
        assert!(!p.allow_executable);
        assert!(!p.allow_other);
        assert!(!p.kind_allowed(true));
        assert!(!p.kind_allowed(false));
    }

    #[test]
    fn the_hourly_limit_slides() {
        let mut l = HourlyLimit::default();
        let t = Instant::now();
        assert!(l.allows(t, 2));
        l.record(t);
        l.record(t + Duration::from_secs(10));
        assert!(!l.allows(t + Duration::from_secs(20), 2));
        assert!(l.allows(t + Duration::from_secs(3600), 2));
        assert!(!l.allows(t, 0));
    }
}
