//! The ransomware protection settings (#180).
//!
//! Every table and field has a default, so an empty table is the issue's
//! default configuration: reporting mode (`detect`), the user's known
//! folders and cloud sync roots protected, canaries planted, and
//! `alert_only` in `detect` and `kill_tree` in `restrict`.
//!
//! Default authorised applications are the OS's own signed images (by
//! publisher and product, never by path), less the script hosts and
//! system tools in [`RansomwareProtection::never_authorised_images`]. The
//! common office suite, image and archive tools are added per tenant by
//! publisher and product, from the server's templates: the repository does
//! not name commercial products (`docs/NAMING.md`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use super::{Mode, matcher::AppMatch, os_ids, response::ResponseAction};

/// Location placeholder: each user's Documents folder.
pub const DOCUMENTS: &str = "{documents}";
/// Location placeholder: each user's Desktop folder.
pub const DESKTOP: &str = "{desktop}";
/// Location placeholder: each user's Pictures folder.
pub const PICTURES: &str = "{pictures}";
/// Location placeholder: each user's Music folder.
pub const MUSIC: &str = "{music}";
/// Location placeholder: each user's Videos folder.
pub const VIDEOS: &str = "{videos}";
/// Location placeholder: each user's Downloads folder.
pub const DOWNLOADS: &str = "{downloads}";
/// Location placeholder: each user's cloud file-sync roots, from the OS's
/// sync-root registrations.
pub const CLOUD_SYNC_ROOTS: &str = "{cloud_sync_roots}";
/// Location placeholder: the root of each fixed volume (canary folders only).
pub const VOLUME_ROOTS: &str = "{volume_roots}";

/// The settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RansomwareProtection {
    /// Off, detect (report only) or restrict (block).
    pub mode: Mode,
    /// Folders whose files only authorised applications may modify. Each is
    /// a placeholder ([`DOCUMENTS`] and so on) or an absolute path, which
    /// may use `*` and `?` within a component and may be a network share.
    pub protected_locations: Vec<String>,
    /// The extensions (lowercase, no dot) that are protected inside the
    /// protected locations. Empty protects every file there.
    pub protected_extensions: Vec<String>,
    /// The applications that may modify protected files.
    pub authorised_apps: Vec<AppMatch>,
    /// Image file names that a publisher match never authorises, because
    /// they run arbitrary commands or scripts: a ransomware script run by a
    /// signed host must not inherit the host's authorisation. A hash
    /// match still authorises them.
    pub never_authorised_images: Vec<String>,
    /// Whether mapped drives and network shares are protected too.
    pub network_shares: bool,
    /// Registry keys (under `HKLM\` or `HKU\`) that unauthorised processes
    /// may not change.
    pub freeze_registry_keys: Vec<String>,
    /// Whether the user is told about blocks and canary hits.
    pub notify_user: bool,
    /// Behavioural encryption detection.
    pub behaviour: Behaviour,
    /// Decoy files.
    pub canary: Canary,
    /// Shadow copy and recovery protection.
    pub recovery: Recovery,
    /// What to do on a detection.
    pub response: Response,
    /// The first-offence buffer.
    pub buffer: Buffer,
}

impl Default for RansomwareProtection {
    fn default() -> Self {
        Self {
            mode: Mode::Detect,
            protected_locations: [
                DOCUMENTS,
                DESKTOP,
                PICTURES,
                MUSIC,
                VIDEOS,
                DOWNLOADS,
                CLOUD_SYNC_ROOTS,
            ]
            .map(str::to_owned)
            .to_vec(),
            protected_extensions: strings(DEFAULT_PROTECTED_EXTENSIONS),
            authorised_apps: vec![AppMatch::publisher(
                os_ids::OS_PUBLISHER,
                os_ids::OS_PRODUCT,
            )],
            never_authorised_images: strings(DEFAULT_NEVER_AUTHORISED),
            network_shares: false,
            freeze_registry_keys: Vec::new(),
            notify_user: true,
            behaviour: Behaviour::default(),
            canary: Canary::default(),
            recovery: Recovery::default(),
            response: Response::default(),
            buffer: Buffer::default(),
        }
    }
}

/// Office documents, PDF, images, archives, databases, CAD, source code and
/// virtual machine disks.
pub const DEFAULT_PROTECTED_EXTENSIONS: &[&str] = &[
    // Office documents.
    "doc", "docx", "docm", "dot", "dotx", "rtf", "odt", "xls", "xlsx", "xlsm", "xlsb", "csv", "ods",
    "ppt", "pptx", "pptm", "odp", "vsd", "vsdx", "one", "pst", "ost", "msg", "eml", "txt", "md",
    // PDF.
    "pdf", // Images.
    "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "heic", "webp", "raw", "cr2", "nef", "arw",
    "dng", "psd", "svg", // Archives.
    "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "cab", "iso",
    // Databases.
    "db", "sqlite", "sqlite3", "mdb", "accdb", "sql", "bak", "dbf", "mdf", "ldf",
    // CAD.
    "dwg", "dxf", "step", "stp", "iges", "igs", "stl", "skp", "3dm", "sldprt", "sldasm", "ipt",
    // Source code.
    "c", "h", "cpp", "hpp", "cs", "rs", "go", "java", "kt", "py", "js", "ts", "rb", "php", "swift",
    "sln", "csproj", "toml", "json", "yaml", "yml", "xml", "html", "css",
    // Virtual machine disks.
    "vhd", "vhdx", "vmdk", "vdi", "qcow2", "ova", "ovf",
];

/// Script hosts and system tools that run arbitrary commands.
pub const DEFAULT_NEVER_AUTHORISED: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "wmic.exe",
    "cipher.exe",
    "robocopy.exe",
    "xcopy.exe",
    "forfiles.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "cmstp.exe",
    "hh.exe",
];

/// How readily behavioural detection fires.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    /// Twice the suspicious files before a detection.
    Low,
    /// The configured number of suspicious files.
    #[default]
    Medium,
    /// One suspicious file fewer (at least two).
    High,
}

/// Behavioural encryption detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Behaviour {
    /// Whether it runs.
    pub enabled: bool,
    /// The sliding window per process tree, in seconds.
    pub window_secs: u32,
    /// The suspicious files that trigger a detection...
    pub trigger_files: u32,
    /// ...within this many seconds.
    pub trigger_secs: u32,
    /// How readily it fires.
    pub sensitivity: Sensitivity,
    /// The entropy above which an overwrite is suspicious, in thousandths of
    /// a bit per byte (7500 is 7.5 bits per byte).
    pub entropy_millibits: u32,
    /// Files gaining the same unknown extension that count as a mass rename.
    pub mass_rename_files: u32,
    /// Directories one new file name is created in that make it a ransom
    /// note.
    pub ransom_note_dirs: u32,
    /// Directories modified in the window that count as a wide traversal.
    pub traversal_dirs: u32,
    /// Applications never scored: backup software, encryption and
    /// compression tools, build tools. By publisher and product, or hash.
    pub exclusions: Vec<AppMatch>,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 30,
            trigger_files: 3,
            trigger_secs: 10,
            sensitivity: Sensitivity::Medium,
            entropy_millibits: 7500,
            mass_rename_files: 5,
            ransom_note_dirs: 3,
            traversal_dirs: 25,
            exclusions: Vec::new(),
        }
    }
}

impl Behaviour {
    /// The suspicious files that trigger a detection at the configured
    /// sensitivity.
    #[must_use]
    pub fn threshold(&self) -> u32 {
        match self.sensitivity {
            Sensitivity::Low => self.trigger_files.saturating_mul(2),
            Sensitivity::Medium => self.trigger_files,
            Sensitivity::High => self.trigger_files.saturating_sub(1).max(2),
        }
    }
}

/// How canaries are hidden.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryAttribute {
    /// Hidden.
    #[default]
    Hidden,
    /// Hidden and system: not shown even when hidden files are.
    SystemHidden,
    /// Visible.
    Visible,
}

/// Decoy files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Canary {
    /// Whether canaries are planted and watched.
    pub enabled: bool,
    /// How they are hidden.
    pub attribute: CanaryAttribute,
    /// Where: placeholders ([`VOLUME_ROOTS`], [`DOCUMENTS`], [`DESKTOP`]) or
    /// absolute folders.
    pub folders: Vec<String>,
    /// The file types (extensions). Supported: `docx`, `xlsx`, `pdf`, `jpg`.
    pub file_types: Vec<String>,
    /// Put before the base name.
    pub name_prefix: String,
    /// Put after the base name, before the extension.
    pub name_suffix: String,
}

impl Default for Canary {
    fn default() -> Self {
        Self {
            enabled: true,
            attribute: CanaryAttribute::Hidden,
            folders: [VOLUME_ROOTS, DOCUMENTS, DESKTOP]
                .map(str::to_owned)
                .to_vec(),
            file_types: strings(&["docx", "xlsx", "pdf", "jpg"]),
            name_prefix: String::new(),
            name_suffix: String::new(),
        }
    }
}

/// Shadow copy and recovery protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Recovery {
    /// Whether it runs.
    pub enabled: bool,
    /// Applications that may delete shadow copies through the API, and stop
    /// or reconfigure the shadow copy and backup services: backup software.
    pub allowlist: Vec<AppMatch>,
}

impl Default for Recovery {
    fn default() -> Self {
        Self {
            enabled: true,
            allowlist: Vec::new(),
        }
    }
}

/// What to do on a detection, per mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Response {
    /// The actions in `detect` mode.
    pub detect: Vec<ResponseAction>,
    /// The actions in `restrict` mode.
    pub restrict: Vec<ResponseAction>,
    /// Whether `block_hash` takes effect at once, instead of waiting for an
    /// administrator to confirm it.
    pub auto_block: bool,
    /// The most affected files the evidence lists.
    pub top_files: u32,
}

impl Default for Response {
    fn default() -> Self {
        Self {
            detect: vec![ResponseAction::AlertOnly],
            restrict: vec![ResponseAction::KillTree],
            auto_block: false,
            top_files: 20,
        }
    }
}

impl Response {
    /// The actions for `mode`.
    #[must_use]
    pub fn for_mode(&self, mode: Mode) -> &[ResponseAction] {
        match mode {
            Mode::Off => &[],
            Mode::Detect => &self.detect,
            Mode::Restrict => &self.restrict,
        }
    }
}

/// The first-offence buffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Buffer {
    /// Whether originals are kept.
    pub enabled: bool,
    /// The first files of each process tree whose originals are kept.
    pub files_per_tree: u32,
    /// The size cap of the cache, in MiB.
    pub max_mib: u32,
    /// How long a kept original stays, in seconds.
    pub retain_secs: u32,
}

impl Default for Buffer {
    fn default() -> Self {
        Self {
            enabled: true,
            files_per_tree: 10,
            max_mib: 512,
            retain_secs: 86_400,
        }
    }
}

impl Buffer {
    /// The size cap in bytes.
    #[must_use]
    pub fn max_bytes(&self) -> u64 {
        u64::from(self.max_mib).saturating_mul(1024 * 1024)
    }
}

impl RansomwareProtection {
    /// Every problem with the settings, or `Ok`.
    ///
    /// # Errors
    ///
    /// Returns the problems, one sentence each.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut problems = Vec::new();
        for (list, name) in [
            (&self.authorised_apps, "authorised_apps"),
            (&self.behaviour.exclusions, "behaviour.exclusions"),
            (&self.recovery.allowlist, "recovery.allowlist"),
        ] {
            for (i, app) in list.iter().enumerate() {
                if let Some(p) = app.problem() {
                    problems.push(format!("{name}[{i}]: {p}"));
                }
            }
        }
        for ext in &self.protected_extensions {
            if !valid_extension(ext) {
                problems.push(format!(
                    "protected_extensions: `{ext}` must be lowercase letters and digits without a dot"
                ));
            }
        }
        for loc in &self.protected_locations {
            if loc.trim().is_empty() {
                problems.push("protected_locations: an entry is empty".to_owned());
            }
        }
        let b = &self.behaviour;
        if !(1..=600).contains(&b.window_secs) {
            problems.push("behaviour.window_secs must be 1 to 600".to_owned());
        }
        if b.trigger_secs == 0 || b.trigger_secs > b.window_secs {
            problems.push("behaviour.trigger_secs must be 1 to window_secs".to_owned());
        }
        if !(1..=1000).contains(&b.trigger_files) {
            problems.push("behaviour.trigger_files must be 1 to 1000".to_owned());
        }
        if !(6000..=8000).contains(&b.entropy_millibits) {
            problems.push("behaviour.entropy_millibits must be 6000 to 8000".to_owned());
        }
        for (v, name) in [
            (b.mass_rename_files, "mass_rename_files"),
            (b.ransom_note_dirs, "ransom_note_dirs"),
            (b.traversal_dirs, "traversal_dirs"),
        ] {
            if v < 2 {
                problems.push(format!("behaviour.{name} must be at least 2"));
            }
        }
        for t in &self.canary.file_types {
            if !super::canary::SUPPORTED_TYPES.contains(&t.as_str()) {
                problems.push(format!(
                    "canary.file_types: `{t}` is not one of {:?}",
                    super::canary::SUPPORTED_TYPES
                ));
            }
        }
        for part in [&self.canary.name_prefix, &self.canary.name_suffix] {
            if part
                .chars()
                .any(|c| "\\/:*?\"<>|".contains(c) || c.is_control())
            {
                problems.push(format!(
                    "canary: `{part}` has a character file names cannot hold"
                ));
            }
        }
        if self.canary.enabled && self.canary.file_types.is_empty() {
            problems
                .push("canary.file_types must not be empty while canaries are enabled".to_owned());
        }
        if self.buffer.enabled && (self.buffer.files_per_tree == 0 || self.buffer.max_mib == 0) {
            problems.push(
                "buffer.files_per_tree and buffer.max_mib must be positive while the buffer is enabled"
                    .to_owned(),
            );
        }
        if !(1..=1000).contains(&self.response.top_files) {
            problems.push("response.top_files must be 1 to 1000".to_owned());
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems)
        }
    }

    /// Whether `ext` (lowercase, no dot) is a protected extension.
    #[must_use]
    pub fn is_protected_extension(&self, ext: Option<&str>) -> bool {
        if self.protected_extensions.is_empty() {
            return true;
        }
        ext.is_some_and(|e| self.protected_extensions.iter().any(|p| p == e))
    }
}

fn valid_extension(ext: &str) -> bool {
    !ext.is_empty()
        && ext.len() <= 16
        && ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}
