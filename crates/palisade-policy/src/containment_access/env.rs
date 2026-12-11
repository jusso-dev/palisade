//! What the agent knows at evaluation time: per-user folders, the volume
//! map, the active control set and the hooks that turn a path the file
//! system reported into its final long form (#174).
//!
//! Patterns name per-user folders with macros (`%APPDATA%`, `{Documents}`).
//! They are expanded for the user the contained process runs as when the
//! section is evaluated, not when the policy is compiled, so one profile
//! serves every user of a device.

use std::collections::BTreeMap;

use palisade_core::path::VolumeMap;

/// The device class of a volume.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    /// A fixed disk.
    Fixed,
    /// A removable drive (USB storage, SD card).
    Removable,
    /// A network share or a drive mapped to one.
    Network,
    /// An optical drive.
    Cdrom,
}

/// Turns a path the file system reported into its final long form: 8.3
/// short names expanded, symlinks and junctions resolved. On Windows the
/// driver supplies the `FltGetFileNameInformation` normalised name, so the
/// agent's hook is usually the identity; tests use a table.
pub trait PathResolver {
    /// The final long path for `path`, or `None` to keep it as it is.
    fn resolve(&self, path: &str) -> Option<String>;
}

/// A resolver that changes nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoResolve;

impl PathResolver for NoResolve {
    fn resolve(&self, _path: &str) -> Option<String> {
        None
    }
}

/// A table of short or linked spellings and the final path for each, for
/// tests and the simulator. A key matches a whole path or a whole-component
/// prefix of one, compared case-insensitively.
#[derive(Clone, Debug, Default)]
pub struct TableResolver(pub Vec<(String, String)>);

impl PathResolver for TableResolver {
    fn resolve(&self, path: &str) -> Option<String> {
        let folded = super::glob::fold(path);
        self.0.iter().find_map(|(from, to)| {
            let key = super::glob::fold(from);
            let rest = folded.strip_prefix(key.as_str())?;
            (rest.is_empty() || rest.starts_with('\\'))
                .then(|| format!("{to}{}", &path[path.len() - rest.len()..]))
        })
    }
}

/// The values a section is evaluated against.
#[derive(Clone, Debug)]
pub struct Environment {
    /// Macro values for the acting user: `USERPROFILE`, `APPDATA`,
    /// `LOCALAPPDATA`, `TEMP`, `PROGRAMDATA`, `Desktop`, `Documents`,
    /// `Downloads` and any other environment variable. Keys are compared
    /// case-insensitively.
    pub vars: BTreeMap<String, String>,
    /// NT device names to drive letters.
    pub volumes: VolumeMap,
    /// The NT device name of each local drive letter (upper case), the
    /// reverse of [`volumes`](Self::volumes), so a pattern written against
    /// `\Device\HarddiskVolume*` matches a path reported with a drive letter.
    pub volume_devices: BTreeMap<char, String>,
    /// The UNC root (`\\server\share`) each mapped network drive points at.
    pub mapped_drives: BTreeMap<char, String>,
    /// The device type of each drive letter (upper case).
    pub drive_types: BTreeMap<char, DeviceType>,
    /// The active control set, `N` in `ControlSet00N`.
    pub current_control_set: u8,
    /// The acting user's SID, for `HKCU` and `HKU\<sid>`.
    pub user_sid: Option<String>,
    /// The image paths of the agent's own processes, as the agent reports
    /// them. These processes are never contained ([`super::safety`]).
    pub agent_images: Vec<String>,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            vars: BTreeMap::new(),
            volumes: VolumeMap::new(),
            volume_devices: BTreeMap::new(),
            mapped_drives: BTreeMap::new(),
            drive_types: BTreeMap::new(),
            current_control_set: 1,
            user_sid: None,
            agent_images: Vec::new(),
        }
    }
}

impl Environment {
    /// A typical environment for user `name` with profile
    /// `C:\Users\<name>`, SID `sid`, drive `C:` fixed. For tests and the
    /// simulator.
    #[must_use]
    pub fn for_user(name: &str, sid: &str) -> Self {
        let profile = format!(r"C:\Users\{name}");
        let mut vars = BTreeMap::new();
        for (k, v) in [
            ("USERPROFILE", profile.clone()),
            ("APPDATA", format!(r"{profile}\AppData\Roaming")),
            ("LOCALAPPDATA", format!(r"{profile}\AppData\Local")),
            ("TEMP", format!(r"{profile}\AppData\Local\Temp")),
            ("TMP", format!(r"{profile}\AppData\Local\Temp")),
            ("PROGRAMDATA", r"C:\ProgramData".to_owned()),
            ("SYSTEMROOT", r"C:\Windows".to_owned()),
            ("SYSTEMDRIVE", "C:".to_owned()),
            ("Desktop", format!(r"{profile}\Desktop")),
            ("Documents", format!(r"{profile}\Documents")),
            ("Downloads", format!(r"{profile}\Downloads")),
        ] {
            vars.insert(k.to_ascii_uppercase(), v);
        }
        let mut drive_types = BTreeMap::new();
        drive_types.insert('C', DeviceType::Fixed);
        Self {
            vars,
            volumes: VolumeMap::new(),
            volume_devices: BTreeMap::new(),
            mapped_drives: BTreeMap::new(),
            drive_types,
            current_control_set: 1,
            user_sid: Some(sid.to_owned()),
            agent_images: Vec::new(),
        }
    }

    /// Records a local volume: NT `device` (`\Device\HarddiskVolume3`) is
    /// drive `drive`, of type `kind`. Returns `false`, and records nothing,
    /// if the volume map refuses the pair.
    pub fn add_volume(&mut self, device: &str, drive: char, kind: DeviceType) -> bool {
        if !self.volumes.insert(device, drive) {
            return false;
        }
        let drive = drive.to_ascii_uppercase();
        self.volume_devices
            .insert(drive, device.trim_end_matches('\\').to_owned());
        self.drive_types.insert(drive, kind);
        true
    }

    /// Records drive `drive` mapped to the share `unc` (`\\server\share`).
    pub fn map_drive(&mut self, drive: char, unc: &str) {
        let drive = drive.to_ascii_uppercase();
        self.mapped_drives
            .insert(drive, unc.trim_end_matches('\\').to_owned());
        self.drive_types.insert(drive, DeviceType::Network);
    }

    /// The value of macro or variable `name`.
    #[must_use]
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars
            .get(&name.to_ascii_uppercase())
            .map(String::as_str)
    }

    /// The fixed drive letters, for `*:\`.
    pub fn fixed_drives(&self) -> impl Iterator<Item = char> + '_ {
        self.drive_types
            .iter()
            .filter(|(_, t)| **t == DeviceType::Fixed)
            .map(|(d, _)| *d)
    }

    /// The device type of the volume `path` (normalised) is on.
    #[must_use]
    pub fn device_type_of(&self, path: &str) -> Option<DeviceType> {
        if path.starts_with(r"\\") {
            return Some(DeviceType::Network);
        }
        let upper = path.to_ascii_uppercase();
        if upper.starts_with(r"\DEVICE\CDROM") {
            return Some(DeviceType::Cdrom);
        }
        if upper.starts_with(r"\DEVICE\MUP\") || upper.starts_with(r"\DEVICE\LANMANREDIRECTOR\") {
            return Some(DeviceType::Network);
        }
        let mut chars = path.chars();
        match (chars.next(), chars.next()) {
            (Some(d), Some(':')) if d.is_ascii_alphabetic() => {
                self.drive_types.get(&d.to_ascii_uppercase()).copied()
            }
            _ => None,
        }
    }
}

/// The macros a pattern may use, in `%NAME%` or `{Name}` form.
pub const KNOWN_MACROS: &[&str] = &[
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "PROGRAMDATA",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "DESKTOP",
    "DOCUMENTS",
    "DOWNLOADS",
];

/// Why a pattern could not be expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpandError {
    /// `%` or `{` with no closing delimiter.
    Unterminated,
    /// A macro the environment has no value for.
    Unknown(String),
}

/// Expands `%NAME%` and `{Name}` macros in `pattern` from `env`. With
/// `env` `None` only the syntax and macro names are checked (validation),
/// and each macro becomes `X:\M` so the rest still parses.
///
/// # Errors
///
/// An unterminated macro, or one with no value.
pub fn expand(pattern: &str, env: Option<&Environment>) -> Result<String, ExpandError> {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(pos) = rest.find(['%', '{']) {
        out.push_str(&rest[..pos]);
        let open = rest.as_bytes()[pos];
        let close = if open == b'%' { '%' } else { '}' };
        let after = &rest[pos + 1..];
        let end = after.find(close).ok_or(ExpandError::Unterminated)?;
        let name = &after[..end];
        if name.is_empty() || name.contains(['\\', '%', '{', '}']) {
            return Err(ExpandError::Unterminated);
        }
        match env {
            Some(env) => {
                let value = env
                    .var(name)
                    .ok_or_else(|| ExpandError::Unknown(name.to_owned()))?;
                out.push_str(value.trim_end_matches('\\'));
            }
            None => {
                let upper = name.to_ascii_uppercase();
                if !KNOWN_MACROS.contains(&upper.as_str()) {
                    return Err(ExpandError::Unknown(name.to_owned()));
                }
                out.push_str(r"X:\M");
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
