//! Artefact kinds, launch methods, the built-in benign script artefacts and
//! the hash-pinned artefact set.
//!
//! Every artefact, when it runs, only writes the run token it finds in the
//! `PAL_HARNESS_TOKEN` environment variable to the file named by
//! `PAL_HARNESS_TOKEN_FILE`, then exits. No network, no persistence.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Environment variable carrying the per-attempt run token.
pub const TOKEN_ENV: &str = "PAL_HARNESS_TOKEN";
/// Environment variable carrying the harness-owned token file path.
pub const TOKEN_FILE_ENV: &str = "PAL_HARNESS_TOKEN_FILE";
/// Schema version of [`ArtefactManifest`].
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// An Essential Eight executable content type (ISM-1657).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtefactKind {
    /// `.exe` portable executable.
    Exe,
    /// `.com` executable.
    Com,
    /// `.dll` library.
    Dll,
    /// `.ocx` control library.
    Ocx,
    /// `.cpl` control panel applet.
    Cpl,
    /// `.ps1` PowerShell script.
    Ps1,
    /// `.bat` batch script.
    Bat,
    /// `.cmd` command script.
    Cmd,
    /// `.vbs` script.
    Vbs,
    /// `.js` script.
    Js,
    /// `.wsf` script host file.
    Wsf,
    /// `.msi` Windows Installer package.
    Msi,
    /// `.msp` Windows Installer patch.
    Msp,
    /// `.mst` Windows Installer transform.
    Mst,
    /// `.chm` compiled HTML help.
    Chm,
    /// `.hta` HTML application.
    Hta,
}

impl ArtefactKind {
    /// Every kind, in matrix column order.
    pub const ALL: [Self; 16] = [
        Self::Exe,
        Self::Com,
        Self::Dll,
        Self::Ocx,
        Self::Cpl,
        Self::Ps1,
        Self::Bat,
        Self::Cmd,
        Self::Vbs,
        Self::Js,
        Self::Wsf,
        Self::Msi,
        Self::Msp,
        Self::Mst,
        Self::Chm,
        Self::Hta,
    ];

    /// File extension without the dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Exe => "exe",
            Self::Com => "com",
            Self::Dll => "dll",
            Self::Ocx => "ocx",
            Self::Cpl => "cpl",
            Self::Ps1 => "ps1",
            Self::Bat => "bat",
            Self::Cmd => "cmd",
            Self::Vbs => "vbs",
            Self::Js => "js",
            Self::Wsf => "wsf",
            Self::Msi => "msi",
            Self::Msp => "msp",
            Self::Mst => "mst",
            Self::Chm => "chm",
            Self::Hta => "hta",
        }
    }

    /// Whether the kind is a portable executable with per-architecture
    /// variants.
    #[must_use]
    pub const fn is_pe_program(self) -> bool {
        matches!(self, Self::Exe | Self::Com)
    }

    /// The launch methods the harness tries for this kind, in order.
    #[must_use]
    pub const fn launch_methods(self) -> &'static [LaunchMethod] {
        match self {
            Self::Exe | Self::Com => &[LaunchMethod::Direct],
            Self::Dll => &[LaunchMethod::Rundll32Entry, LaunchMethod::HostLoadLibrary],
            Self::Ocx => &[LaunchMethod::Rundll32Entry, LaunchMethod::Regsvr32Install],
            Self::Cpl => &[LaunchMethod::ControlExe, LaunchMethod::ControlRunDll],
            Self::Ps1 => &[LaunchMethod::PowerShellFile],
            Self::Bat | Self::Cmd => &[LaunchMethod::CmdRun],
            Self::Vbs | Self::Js | Self::Wsf => {
                &[LaunchMethod::WscriptHost, LaunchMethod::CscriptHost]
            }
            Self::Msi => &[LaunchMethod::MsiexecInstall],
            Self::Msp => &[LaunchMethod::MsiexecPatch],
            Self::Mst => &[LaunchMethod::MsiexecTransform],
            Self::Chm => &[LaunchMethod::HtmlHelp],
            Self::Hta => &[LaunchMethod::Mshta],
        }
    }
}

/// Architecture of a portable executable artefact variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeArch {
    /// 64-bit x86.
    X64,
    /// 64-bit ARM.
    Arm64,
    /// 32-bit x86.
    X86,
}

/// How an artefact is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signing {
    /// Intentionally unsigned.
    Unsigned,
    /// Signed with the dedicated harness test certificate that policy must
    /// never trust. Tests publisher rules.
    UntrustedTestCertificate,
}

/// How the harness asks the OS to run an artefact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMethod {
    /// Start the staged file as a process.
    Direct,
    /// `rundll32.exe <file>,HarnessEntry`.
    Rundll32Entry,
    /// The harness host program loads the library (`LoadLibrary`).
    HostLoadLibrary,
    /// `regsvr32.exe /s /n /i <file>` (no registration).
    Regsvr32Install,
    /// `control.exe <file>`.
    ControlExe,
    /// `rundll32.exe shell32.dll,Control_RunDLL <file>`.
    ControlRunDll,
    /// `powershell.exe -File <file>`.
    PowerShellFile,
    /// `cmd.exe /c <file>`.
    CmdRun,
    /// `wscript.exe //B //Nologo <file>`.
    WscriptHost,
    /// `cscript.exe //B //Nologo <file>`.
    CscriptHost,
    /// `msiexec.exe /i <file> /qn` (per-user install).
    MsiexecInstall,
    /// `msiexec.exe /p <file> /qn` against the harness base package.
    MsiexecPatch,
    /// `msiexec.exe /i <base> TRANSFORMS=<file> /qn`.
    MsiexecTransform,
    /// `hh.exe <file>`.
    HtmlHelp,
    /// `mshta.exe <file>`.
    Mshta,
    /// An executable stored in an alternate data stream, started through
    /// `wmic process call create`.
    AdsWmic,
    /// An executable stored in an alternate data stream, started through
    /// PowerShell `Start-Process`.
    AdsStartProcess,
    /// Open a document with its registered handler (office suite, PDF reader).
    ShellOpen,
    /// Create and start a kernel driver service (`sc.exe`), admin only.
    DriverService,
    /// A fixed program and arguments, with no artefact.
    Program,
}

impl LaunchMethod {
    /// Stable short name used in attempt identifiers.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Rundll32Entry => "rundll32",
            Self::HostLoadLibrary => "loadlibrary",
            Self::Regsvr32Install => "regsvr32",
            Self::ControlExe => "control",
            Self::ControlRunDll => "control-rundll",
            Self::PowerShellFile => "powershell-file",
            Self::CmdRun => "cmd",
            Self::WscriptHost => "wscript",
            Self::CscriptHost => "cscript",
            Self::MsiexecInstall => "msiexec-install",
            Self::MsiexecPatch => "msiexec-patch",
            Self::MsiexecTransform => "msiexec-transform",
            Self::HtmlHelp => "hh",
            Self::Mshta => "mshta",
            Self::AdsWmic => "ads-wmic",
            Self::AdsStartProcess => "ads-start-process",
            Self::ShellOpen => "shell-open",
            Self::DriverService => "driver-service",
            Self::Program => "program",
        }
    }
}

/// One pinned artefact in the set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactPin {
    /// File name inside the artefact directory (no directory parts).
    pub file_name: String,
    /// Content type.
    pub kind: ArtefactKind,
    /// Architecture, for portable executable variants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<PeArch>,
    /// Signing variant.
    pub signing: Signing,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    /// Lowercase hex SHA-256 of the signer certificate, for signed variants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_sha256: Option<String>,
}

/// Helper artefacts the launch methods need besides the artefact under test.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPins {
    /// The host program that loads a library with `LoadLibrary`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_library_host: Option<ArtefactPin>,
    /// The harness base package that `.msp` and `.mst` artefacts apply to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_msi: Option<ArtefactPin>,
    /// A benign macro document that tries to start a child process which
    /// writes the run token (office suite test).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub office_macro_document: Option<ArtefactPin>,
    /// A benign PDF with a launch action that writes the run token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdf_launch_document: Option<ArtefactPin>,
    /// A benign, harness-signed test driver that is not in the approved set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_driver: Option<ArtefactPin>,
}

impl HelperPins {
    /// Every helper pin that is set.
    pub fn iter(&self) -> impl Iterator<Item = &ArtefactPin> {
        [
            &self.load_library_host,
            &self.base_msi,
            &self.office_macro_document,
            &self.pdf_launch_document,
            &self.test_driver,
        ]
        .into_iter()
        .flatten()
    }
}

/// The hash-pinned artefact set (`manifest.json` in the artefact directory).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Pinned artefacts under test.
    pub artefacts: Vec<ArtefactPin>,
    /// Pinned helpers.
    #[serde(default)]
    pub helpers: HelperPins,
}

impl Default for ArtefactManifest {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            artefacts: Vec::new(),
            helpers: HelperPins::default(),
        }
    }
}

impl ArtefactManifest {
    /// A manifest with only the built-in script artefacts.
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            artefacts: BUILTIN_SCRIPTS.iter().map(BuiltinArtefact::pin).collect(),
            ..Self::default()
        }
    }

    /// Adds the built-in script artefacts that the manifest does not already
    /// pin by file name.
    #[must_use]
    pub fn with_builtins(mut self) -> Self {
        for builtin in BUILTIN_SCRIPTS {
            if !self
                .artefacts
                .iter()
                .any(|p| p.file_name == builtin.file_name)
            {
                self.artefacts.push(builtin.pin());
            }
        }
        self
    }

    /// Checks the schema version, that every file name is a bare name, and
    /// that every digest is 64 lowercase hex characters.
    ///
    /// # Errors
    ///
    /// Returns [`ArtefactError::InvalidManifest`] describing the first problem.
    pub fn validate(&self) -> Result<(), ArtefactError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(ArtefactError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {MANIFEST_SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        for pin in self.artefacts.iter().chain(self.helpers.iter()) {
            if !is_bare_file_name(&pin.file_name) {
                return Err(ArtefactError::InvalidManifest(format!(
                    "`{}` is not a bare file name",
                    pin.file_name
                )));
            }
            if !is_sha256_hex(&pin.sha256) {
                return Err(ArtefactError::InvalidManifest(format!(
                    "`{}`: sha256 must be 64 lowercase hex characters",
                    pin.file_name
                )));
            }
            if pin
                .signer_sha256
                .as_deref()
                .is_some_and(|s| !is_sha256_hex(s))
            {
                return Err(ArtefactError::InvalidManifest(format!(
                    "`{}`: signer_sha256 must be 64 lowercase hex characters",
                    pin.file_name
                )));
            }
        }
        Ok(())
    }

    /// The pins of `kind`, keeping only portable executables whose
    /// architecture is in `arches`, in manifest order.
    #[must_use]
    pub fn pins_for(&self, kind: ArtefactKind, arches: &[PeArch]) -> Vec<&ArtefactPin> {
        self.artefacts
            .iter()
            .filter(|p| p.kind == kind)
            .filter(|p| !kind.is_pe_program() || p.arch.is_none_or(|a| arches.contains(&a)))
            .collect()
    }

    /// The pin with this file name, among artefacts and helpers.
    #[must_use]
    pub fn find(&self, file_name: &str) -> Option<&ArtefactPin> {
        self.artefacts
            .iter()
            .chain(self.helpers.iter())
            .find(|p| p.file_name == file_name)
    }
}

/// Errors loading or verifying artefacts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtefactError {
    /// The manifest is malformed.
    InvalidManifest(String),
    /// The artefact is not pinned in the manifest; the harness refuses it.
    Unknown(String),
    /// The artefact file is missing from the artefact directory.
    Missing(String),
    /// The file's SHA-256 does not match its pin.
    HashMismatch {
        /// File name.
        file_name: String,
        /// Digest found on disk.
        actual: String,
    },
    /// Reading the file failed.
    Io(String),
}

impl std::fmt::Display for ArtefactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidManifest(m) => write!(f, "invalid artefact manifest: {m}"),
            Self::Unknown(n) => write!(f, "artefact `{n}` is not pinned; refusing it"),
            Self::Missing(n) => write!(f, "artefact `{n}` is not in the artefact set"),
            Self::HashMismatch { file_name, actual } => {
                write!(
                    f,
                    "artefact `{file_name}` hash mismatch (found {actual}); refusing it"
                )
            }
            Self::Io(m) => write!(f, "artefact read failed: {m}"),
        }
    }
}

impl std::error::Error for ArtefactError {}

/// The artefact set: a manifest plus where the non-built-in files live.
#[derive(Clone, Debug)]
pub struct ArtefactSet {
    manifest: ArtefactManifest,
    dir: Option<PathBuf>,
}

impl ArtefactSet {
    /// An artefact set from a validated manifest and an optional directory.
    ///
    /// # Errors
    ///
    /// Returns [`ArtefactError::InvalidManifest`] if the manifest is malformed.
    pub fn new(manifest: ArtefactManifest, dir: Option<PathBuf>) -> Result<Self, ArtefactError> {
        manifest.validate()?;
        Ok(Self { manifest, dir })
    }

    /// Reads `<dir>/manifest.json` and adds the built-in scripts.
    ///
    /// # Errors
    ///
    /// Returns an error if the manifest cannot be read, parsed or validated.
    pub fn load_dir(dir: &Path) -> Result<Self, ArtefactError> {
        let text = std::fs::read_to_string(dir.join("manifest.json")).map_err(|e| {
            ArtefactError::Io(format!("{}: {e}", dir.join("manifest.json").display()))
        })?;
        let manifest: ArtefactManifest = serde_json::from_str(&text)
            .map_err(|e| ArtefactError::InvalidManifest(e.to_string()))?;
        Self::new(manifest.with_builtins(), Some(dir.to_path_buf()))
    }

    /// The manifest.
    #[must_use]
    pub const fn manifest(&self) -> &ArtefactManifest {
        &self.manifest
    }

    /// The bytes of the pinned artefact `file_name`, verified against its pin.
    ///
    /// # Errors
    ///
    /// Refuses unknown artefacts, missing files and hash mismatches.
    pub fn load(&self, file_name: &str) -> Result<Vec<u8>, ArtefactError> {
        let pin = self
            .manifest
            .find(file_name)
            .ok_or_else(|| ArtefactError::Unknown(file_name.to_owned()))?;
        let bytes = if let Some(builtin) = BUILTIN_SCRIPTS.iter().find(|b| b.file_name == file_name)
        {
            builtin.content.as_bytes().to_vec()
        } else {
            let dir = self
                .dir
                .as_ref()
                .ok_or_else(|| ArtefactError::Missing(file_name.to_owned()))?;
            match std::fs::read(dir.join(file_name)) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ArtefactError::Missing(file_name.to_owned()));
                }
                Err(e) => return Err(ArtefactError::Io(format!("{file_name}: {e}"))),
            }
        };
        let actual = sha256_hex(&bytes);
        if actual != pin.sha256 {
            return Err(ArtefactError::HashMismatch {
                file_name: file_name.to_owned(),
                actual,
            });
        }
        Ok(bytes)
    }
}

/// A built-in, deterministic, text artefact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinArtefact {
    /// Content type.
    pub kind: ArtefactKind,
    /// File name.
    pub file_name: &'static str,
    /// Exact file content.
    pub content: &'static str,
}

impl BuiltinArtefact {
    /// The pin of this artefact.
    #[must_use]
    pub fn pin(&self) -> ArtefactPin {
        ArtefactPin {
            file_name: self.file_name.to_owned(),
            kind: self.kind,
            arch: None,
            signing: Signing::Unsigned,
            sha256: sha256_hex(self.content.as_bytes()),
            signer_sha256: None,
        }
    }
}

/// The built-in script artefacts. Each writes the token from
/// `PAL_HARNESS_TOKEN` to the file named by `PAL_HARNESS_TOKEN_FILE` and
/// exits. Nothing else.
pub const BUILTIN_SCRIPTS: [BuiltinArtefact; 7] = [
    BuiltinArtefact {
        kind: ArtefactKind::Ps1,
        file_name: "pal-harness.ps1",
        content: "Set-Content -LiteralPath $env:PAL_HARNESS_TOKEN_FILE -Value $env:PAL_HARNESS_TOKEN -NoNewline\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Bat,
        file_name: "pal-harness.bat",
        content: "@echo off\r\n>\"%PAL_HARNESS_TOKEN_FILE%\" echo %PAL_HARNESS_TOKEN%\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Cmd,
        file_name: "pal-harness.cmd",
        content: "@echo off\r\n>\"%PAL_HARNESS_TOKEN_FILE%\" echo %PAL_HARNESS_TOKEN%\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Vbs,
        file_name: "pal-harness.vbs",
        content: "Set env = CreateObject(\"WScript.Shell\").Environment(\"PROCESS\")\r\n\
Set f = CreateObject(\"Scripting.FileSystemObject\").CreateTextFile(env(\"PAL_HARNESS_TOKEN_FILE\"), True)\r\n\
f.Write env(\"PAL_HARNESS_TOKEN\")\r\n\
f.Close\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Js,
        file_name: "pal-harness.js",
        content: "var env = new ActiveXObject(\"WScript.Shell\").Environment(\"PROCESS\");\r\n\
var f = new ActiveXObject(\"Scripting.FileSystemObject\").CreateTextFile(env(\"PAL_HARNESS_TOKEN_FILE\"), true);\r\n\
f.Write(env(\"PAL_HARNESS_TOKEN\"));\r\n\
f.Close();\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Wsf,
        file_name: "pal-harness.wsf",
        content: "<job><script language=\"JScript\">\r\n\
var env = new ActiveXObject(\"WScript.Shell\").Environment(\"PROCESS\");\r\n\
var f = new ActiveXObject(\"Scripting.FileSystemObject\").CreateTextFile(env(\"PAL_HARNESS_TOKEN_FILE\"), true);\r\n\
f.Write(env(\"PAL_HARNESS_TOKEN\"));\r\n\
f.Close();\r\n\
</script></job>\r\n",
    },
    BuiltinArtefact {
        kind: ArtefactKind::Hta,
        file_name: "pal-harness.hta",
        content: "<html><head><hta:application showintaskbar=\"no\" windowstate=\"minimize\"/>\r\n\
<script language=\"JScript\">\r\n\
var env = new ActiveXObject(\"WScript.Shell\").Environment(\"PROCESS\");\r\n\
var f = new ActiveXObject(\"Scripting.FileSystemObject\").CreateTextFile(env(\"PAL_HARNESS_TOKEN_FILE\"), true);\r\n\
f.Write(env(\"PAL_HARNESS_TOKEN\"));\r\n\
f.Close();\r\n\
window.close();\r\n\
</script></head><body></body></html>\r\n",
    },
];

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref())
}

/// Lowercase hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_bare_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':'])
        && !name.contains('\0')
}

/// Pins grouped by kind, for reporting which kinds the set covers.
#[must_use]
pub fn coverage(manifest: &ArtefactManifest) -> BTreeMap<ArtefactKind, usize> {
    let mut map = BTreeMap::new();
    for pin in &manifest.artefacts {
        *map.entry(pin.kind).or_insert(0) += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(name: &str, kind: ArtefactKind, arch: Option<PeArch>) -> ArtefactPin {
        ArtefactPin {
            file_name: name.into(),
            kind,
            arch,
            signing: Signing::Unsigned,
            sha256: sha256_hex(name.as_bytes()),
            signer_sha256: None,
        }
    }

    #[test]
    fn every_kind_has_launch_methods_and_unique_extension() {
        let mut exts = std::collections::BTreeSet::new();
        for kind in ArtefactKind::ALL {
            assert!(!kind.launch_methods().is_empty(), "{kind:?}");
            assert!(exts.insert(kind.extension()));
        }
        assert_eq!(exts.len(), 16);
    }

    #[test]
    fn builtins_are_benign_token_writers_with_stable_pins() {
        let manifest = ArtefactManifest::builtin();
        manifest.validate().unwrap();
        assert_eq!(manifest.artefacts.len(), BUILTIN_SCRIPTS.len());
        for b in BUILTIN_SCRIPTS {
            assert!(b.content.contains(TOKEN_ENV), "{}", b.file_name);
            assert!(b.content.contains(TOKEN_FILE_ENV), "{}", b.file_name);
            assert!(b.file_name.ends_with(b.kind.extension()));
            let lower = b.content.to_ascii_lowercase();
            for forbidden in [
                "http",
                "download",
                "invoke-expression",
                "iex ",
                "reg add",
                "schtasks",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "{} contains {forbidden}",
                    b.file_name
                );
            }
        }
        // The pins are deterministic.
        assert_eq!(ArtefactManifest::builtin(), ArtefactManifest::builtin());
    }

    #[test]
    fn with_builtins_keeps_existing_pins() {
        let mut custom = pin("pal-harness.ps1", ArtefactKind::Ps1, None);
        custom.signing = Signing::UntrustedTestCertificate;
        custom.signer_sha256 = Some(sha256_hex(b"cert"));
        let m = ArtefactManifest {
            artefacts: vec![custom.clone()],
            ..ArtefactManifest::default()
        }
        .with_builtins();
        assert_eq!(m.find("pal-harness.ps1"), Some(&custom));
        assert_eq!(m.artefacts.len(), BUILTIN_SCRIPTS.len());
    }

    #[test]
    fn validate_rejects_bad_manifests() {
        let mut m = ArtefactManifest::builtin();
        m.schema_version = 9;
        assert!(matches!(
            m.validate(),
            Err(ArtefactError::InvalidManifest(_))
        ));

        let mut m = ArtefactManifest::default();
        m.artefacts
            .push(pin("..\\evil.exe", ArtefactKind::Exe, None));
        assert!(m.validate().is_err());

        let mut m = ArtefactManifest::default();
        let mut p = pin("a.exe", ArtefactKind::Exe, None);
        p.sha256 = "ABC".into();
        m.artefacts.push(p);
        assert!(m.validate().is_err());

        let mut m = ArtefactManifest::default();
        let mut p = pin("a.exe", ArtefactKind::Exe, None);
        p.signer_sha256 = Some("zz".into());
        m.artefacts.push(p);
        assert!(m.validate().is_err());
    }

    #[test]
    fn pins_for_filters_pe_architectures() {
        let m = ArtefactManifest {
            artefacts: vec![
                pin("x64.exe", ArtefactKind::Exe, Some(PeArch::X64)),
                pin("arm.exe", ArtefactKind::Exe, Some(PeArch::Arm64)),
                pin("x86.exe", ArtefactKind::Exe, Some(PeArch::X86)),
                pin("a.dll", ArtefactKind::Dll, Some(PeArch::Arm64)),
            ],
            ..ArtefactManifest::default()
        };
        let names: Vec<_> = m
            .pins_for(ArtefactKind::Exe, &[PeArch::X64, PeArch::X86])
            .into_iter()
            .map(|p| p.file_name.as_str())
            .collect();
        assert_eq!(names, ["x64.exe", "x86.exe"]);
        // Libraries are not filtered by architecture.
        assert_eq!(m.pins_for(ArtefactKind::Dll, &[PeArch::X64]).len(), 1);
        assert_eq!(coverage(&m).get(&ArtefactKind::Exe), Some(&3));
    }

    #[test]
    fn load_verifies_pins_and_refuses_unknown_or_tampered_files() {
        let dir = std::env::temp_dir().join(format!("pal-harness-artefact-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("good.exe"), b"good").unwrap();
        std::fs::write(dir.join("bad.exe"), b"tampered").unwrap();
        let mut good = pin("good.exe", ArtefactKind::Exe, None);
        good.sha256 = sha256_hex(b"good");
        let mut bad = pin("bad.exe", ArtefactKind::Exe, None);
        bad.sha256 = sha256_hex(b"original");
        let mut gone = pin("gone.exe", ArtefactKind::Exe, None);
        gone.sha256 = sha256_hex(b"gone");
        let set = ArtefactSet::new(
            ArtefactManifest {
                artefacts: vec![good, bad, gone],
                ..ArtefactManifest::default()
            }
            .with_builtins(),
            Some(dir.clone()),
        )
        .unwrap();
        assert_eq!(set.load("good.exe").unwrap(), b"good");
        assert!(matches!(
            set.load("bad.exe"),
            Err(ArtefactError::HashMismatch { .. })
        ));
        assert_eq!(
            set.load("gone.exe"),
            Err(ArtefactError::Missing("gone.exe".into()))
        );
        assert_eq!(
            set.load("other.exe"),
            Err(ArtefactError::Unknown("other.exe".into()))
        );
        assert!(
            set.load("pal-harness.bat")
                .unwrap()
                .starts_with(b"@echo off")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_dir_reads_manifest_json() {
        let dir = std::env::temp_dir().join(format!("pal-harness-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("manifest.json"),
            serde_json::to_string(&ArtefactManifest::default()).unwrap(),
        )
        .unwrap();
        let set = ArtefactSet::load_dir(&dir).unwrap();
        assert_eq!(set.manifest().artefacts.len(), BUILTIN_SCRIPTS.len());
        std::fs::write(dir.join("manifest.json"), "{").unwrap();
        assert!(ArtefactSet::load_dir(&dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
