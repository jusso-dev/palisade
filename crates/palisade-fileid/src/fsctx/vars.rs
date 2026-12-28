//! Palisade path variables (`%WINDIR%`, `%PROGRAMFILES%`, `%REMOVABLE%`, etc.).

#![forbid(unsafe_code)]

use std::fmt;

use super::path::{NormalizedPath, PathError};
use super::volume::{LocationClass, VolumeInfo};

/// Palisade symbolic path variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathVariable {
    /// `%OSDRIVE%` (OS volume root).
    OsDrive,
    /// `%WINDIR%`.
    WinDir,
    /// `%SYSTEM32%` (`System32` and `SysWOW64`).
    System32,
    /// `%PROGRAMFILES%` (both Program Files folders).
    ProgramFiles,
    /// `%PROGRAMDATA%`.
    ProgramData,
    /// `%USERPROFILE%`.
    UserProfile,
    /// `%APPDATA%` (roaming).
    AppData,
    /// `%LOCALAPPDATA%`.
    LocalAppData,
    /// `%TEMP%` (user and system temp folders).
    Temp,
    /// `%REMOVABLE%` (removable/optical media).
    Removable,
    /// `%HOT%` (hot-pluggable device).
    Hot,
    /// `%NETWORK%` (network share).
    Network,
}

impl PathVariable {
    /// All variables in reporting order.
    pub const ALL: [Self; 12] = [
        Self::OsDrive,
        Self::WinDir,
        Self::System32,
        Self::ProgramFiles,
        Self::ProgramData,
        Self::UserProfile,
        Self::AppData,
        Self::LocalAppData,
        Self::Temp,
        Self::Removable,
        Self::Hot,
        Self::Network,
    ];

    /// Token syntax as written in rules (e.g. `"%WINDIR%"`).
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::OsDrive => "%OSDRIVE%",
            Self::WinDir => "%WINDIR%",
            Self::System32 => "%SYSTEM32%",
            Self::ProgramFiles => "%PROGRAMFILES%",
            Self::ProgramData => "%PROGRAMDATA%",
            Self::UserProfile => "%USERPROFILE%",
            Self::AppData => "%APPDATA%",
            Self::LocalAppData => "%LOCALAPPDATA%",
            Self::Temp => "%TEMP%",
            Self::Removable => "%REMOVABLE%",
            Self::Hot => "%HOT%",
            Self::Network => "%NETWORK%",
        }
    }

    /// Parses a variable token ignoring ASCII case.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|v| v.token().eq_ignore_ascii_case(token))
    }
}

impl fmt::Display for PathVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// Long-name normalised folders backing the folder [`PathVariable`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KnownFolders {
    /// OS volume root (`C:\`).
    pub os_drive: Vec<NormalizedPath>,
    /// Windows directory.
    pub windir: Vec<NormalizedPath>,
    /// `System32` and `SysWOW64`.
    pub system32: Vec<NormalizedPath>,
    /// Both Program Files directories.
    pub program_files: Vec<NormalizedPath>,
    /// `ProgramData`.
    pub program_data: Vec<NormalizedPath>,
    /// User profile directory.
    pub user_profile: Vec<NormalizedPath>,
    /// Roaming AppData directory.
    pub app_data: Vec<NormalizedPath>,
    /// Local AppData directory.
    pub local_app_data: Vec<NormalizedPath>,
    /// User and system temporary directories.
    pub temp: Vec<NormalizedPath>,
}

impl KnownFolders {
    fn folders(&self, v: PathVariable) -> &[NormalizedPath] {
        match v {
            PathVariable::OsDrive => &self.os_drive,
            PathVariable::WinDir => &self.windir,
            PathVariable::System32 => &self.system32,
            PathVariable::ProgramFiles => &self.program_files,
            PathVariable::ProgramData => &self.program_data,
            PathVariable::UserProfile => &self.user_profile,
            PathVariable::AppData => &self.app_data,
            PathVariable::LocalAppData => &self.local_app_data,
            PathVariable::Temp => &self.temp,
            PathVariable::Removable | PathVariable::Hot | PathVariable::Network => &[],
        }
    }
}

/// Returns every [`PathVariable`] covering `path` (in [`PathVariable::ALL`] order).
pub fn path_variables_matched(
    path: &NormalizedPath,
    folders: &KnownFolders,
    volume: Option<&VolumeInfo>,
) -> Result<Vec<PathVariable>, PathError> {
    path.require_long_names()?;
    let mut out = Vec::new();
    for v in PathVariable::ALL {
        let hit = match v {
            PathVariable::Removable => volume.is_some_and(|vol| {
                matches!(
                    vol.location_class(),
                    LocationClass::Removable | LocationClass::Optical
                )
            }),
            PathVariable::Hot => volume.is_some_and(|vol| vol.is_hotplug == Some(true)),
            PathVariable::Network => {
                volume.is_some_and(|vol| vol.location_class() == LocationClass::Network)
                    || matches!(path.root(), super::path::Root::Unc { .. })
            }
            _ => folders
                .folders(v)
                .iter()
                .any(|f| f.short_name_candidates().is_empty() && path.is_within_dir(f)),
        };
        if hit {
            out.push(v);
        }
    }
    Ok(out)
}

#[cfg(any(test, all(windows, feature = "os-trust")))]
pub(crate) fn single_mount_candidate(mounts: &[String], relative: &str) -> Option<String> {
    let [root] = mounts else { return None };
    let path = super::normalize_win32(root).ok()?;
    if !matches!(path.root(), super::Root::Drive(_))
        || path.stream().is_some()
        || !relative.starts_with('\\')
        || relative.starts_with(r"\\")
    {
        return None;
    }
    Some(format!(r"\\?\{}{}", root.trim_end_matches('\\'), relative))
}

#[cfg(any(test, all(windows, feature = "os-trust")))]
pub(crate) fn bound_mount_root(final_name: &str, guid_name: &str) -> Option<(String, String)> {
    use super::path::{Root, normalize_win32};
    let final_path = normalize_win32(final_name).ok()?;
    let volume_path = normalize_win32(guid_name).ok()?;
    let (Root::Drive(drive), Root::VolumeGuid(guid)) = (final_path.root(), volume_path.root())
    else {
        return None;
    };
    if volume_path.components().is_empty() || final_path.stream() != volume_path.stream() {
        return None;
    }
    let mount = final_path
        .components()
        .strip_suffix(volume_path.components())?;
    let root = normalize_win32(&format!(r"\\?\{drive}:\{}", mount.join("\\"))).ok()?;
    Some((root.to_win32_string(), format!(r"\\?\Volume{guid}\")))
}

#[cfg(test)]
mod tests {
    use super::super::path::normalize_win32;
    use super::super::volume::DriveType;
    use super::*;

    fn p(s: &str) -> NormalizedPath {
        normalize_win32(s).unwrap()
    }

    fn folders() -> KnownFolders {
        KnownFolders {
            os_drive: vec![p(r"C:\")],
            windir: vec![p(r"C:\Windows")],
            system32: vec![p(r"C:\Windows\System32"), p(r"C:\Windows\SysWOW64")],
            program_files: vec![p(r"C:\Program Files"), p(r"C:\Program Files (x86)")],
            program_data: vec![p(r"C:\ProgramData")],
            user_profile: vec![p(r"C:\Users\alice")],
            app_data: vec![p(r"C:\Users\alice\AppData\Roaming")],
            local_app_data: vec![p(r"C:\Users\alice\AppData\Local")],
            temp: vec![
                p(r"C:\Users\alice\AppData\Local\Temp"),
                p(r"C:\Windows\Temp"),
            ],
        }
    }

    struct SensitiveUsers;
    impl super::super::path::CaseSensitivityResolver for SensitiveUsers {
        fn is_case_sensitive(&self, dir: &NormalizedPath) -> Option<bool> {
            Some(dir.case_folded() == r"C:\USERS")
        }
    }

    #[test]
    fn folders_locations_case_sensitivity_and_tokens() {
        let f = folders();
        use PathVariable::*;
        for (path, want) in [
            (
                r"c:\windows\syswow64\x.dll",
                &[OsDrive, WinDir, System32][..],
            ),
            (
                r"C:\Program Files (x86)\App\a.exe",
                &[OsDrive, ProgramFiles],
            ),
            (
                r"C:\Users\Alice\AppData\Local\Temp\x.exe",
                &[OsDrive, UserProfile, LocalAppData, Temp],
            ),
            (r"C:\Windows\Temp\x.exe", &[OsDrive, WinDir, Temp]),
            (
                r"C:\Windows\System32\cmd.exe:ads",
                &[OsDrive, WinDir, System32],
            ),
            // Directory-attached ADS belongs to the parent directory, not the directory itself.
            (r"C:\Windows\System32:payload.exe", &[OsDrive, WinDir]),
            (r"C:\Program Files:payload.exe", &[OsDrive]),
            (r"C:\Windows2\x.exe", &[OsDrive]),
            (r"D:\x.exe", &[]),
        ] {
            assert_eq!(
                path_variables_matched(&p(path), &f, None).unwrap(),
                want,
                "{path}"
            );
        }

        let mut other = p(r"C:\Users\ALICE\x.exe");
        other.resolve_case_sensitivity(&SensitiveUsers);
        let vars = path_variables_matched(&other, &f, None).unwrap();
        assert!(!vars.contains(&UserProfile) && vars.contains(&OsDrive));
        let mut same = p(r"C:\Users\alice\x.exe");
        same.resolve_case_sensitivity(&SensitiveUsers);
        assert!(
            path_variables_matched(&same, &f, None)
                .unwrap()
                .contains(&UserProfile)
        );

        let usb = VolumeInfo {
            drive_type: Some(DriveType::Removable),
            is_hotplug: Some(true),
            ..VolumeInfo::default()
        };
        assert_eq!(
            path_variables_matched(&p(r"E:\x.exe"), &KnownFolders::default(), Some(&usb)).unwrap(),
            [Removable, Hot]
        );
        assert_eq!(
            path_variables_matched(&p(r"\\server\share\x.exe"), &KnownFolders::default(), None)
                .unwrap(),
            [Network]
        );
        let optical = VolumeInfo {
            drive_type: Some(DriveType::CdRom),
            is_hotplug: Some(false),
            ..VolumeInfo::default()
        };
        assert_eq!(
            path_variables_matched(&p(r"D:\setup.exe"), &f, Some(&optical)).unwrap(),
            [Removable]
        );

        assert!(path_variables_matched(&p(r"C:\PROGRA~1\x.exe"), &f, None).is_err());
        let bad = KnownFolders {
            program_files: vec![p(r"C:\PROGRA~1")],
            ..KnownFolders::default()
        };
        assert_eq!(
            path_variables_matched(&p(r"C:\Program Files\x.exe"), &bad, None).unwrap(),
            []
        );

        for v in PathVariable::ALL {
            assert_eq!(PathVariable::from_token(&v.token().to_lowercase()), Some(v));
        }
        assert_eq!(PathVariable::from_token("%NOPE%"), None);
    }

    #[test]
    fn mount_candidates_and_binding() {
        let (first, second, suffix) = (
            String::from(r"C:\One\"),
            String::from(r"C:\Two\"),
            r"\Tools\sample.bin:meta",
        );
        assert_eq!(
            single_mount_candidate(std::slice::from_ref(&first), suffix).as_deref(),
            Some(r"\\?\C:\One\Tools\sample.bin:meta")
        );
        for (mounts, rel) in [
            (vec![first.clone(), second.clone()], suffix),
            (vec![second, first.clone()], suffix),
            (vec![first, "unresolved".into()], suffix),
            (vec![], suffix),
            (vec![r"\\host\share\".into()], suffix),
            (vec![r"C:\One\".into()], r"\\other\name"),
        ] {
            assert_eq!(single_mount_candidate(&mounts, rel), None);
        }

        let guid = r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\";
        for (name, rel, root) in [
            (r"E:\Tools\app.exe", r"Tools\app.exe", Some(r"E:\")),
            (
                r"C:\Media\External\Tools\app.exe",
                r"Tools\app.exe",
                Some(r"C:\Media\External"),
            ),
            (
                r"C:\Media\Tools\app.exe:meta",
                r"Tools\app.exe:meta:$DATA",
                Some(r"C:\Media"),
            ),
            (
                r"C:\Media\Tools\app.exe",
                r"Tools\app.exe::$DATA",
                Some(r"C:\Media"),
            ),
            (r"C:\Media\Tools\app.exe:meta", r"Tools\app.exe", None),
            (r"C:\Media\Tools\app.exe", r"tools\app.exe", None),
            (r"C:\Media\Tools\app.exe", r"Other\app.exe", None),
            (r"\\server\share\Tools\app.exe", r"Tools\app.exe", None),
        ] {
            assert_eq!(
                bound_mount_root(name, &format!("{guid}{rel}")),
                root.map(|r| (r.to_owned(), guid.to_owned()))
            );
        }
        assert!(bound_mount_root(r"C:\Media\Tools\app.exe", r"E:\Tools\app.exe").is_none());
    }
}
