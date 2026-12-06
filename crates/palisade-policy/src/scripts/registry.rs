//! Script type registry: all 24 built-in script and content types, custom types,
//! extra extensions, and `(extension, processor)` resolution (#92).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::mode::ScriptTypeMode;
use super::processor::{Processor, builtin_processors};

/// Current version of the built-in script registry.
pub const BUILTIN_REGISTRY_VERSION: &str = "1.0.0";

/// Stable typed slug identifying a [`ScriptType`] (for example `powershell`,
/// `vbscript`, `windows_installer`, `java_archive`, `python`, `office_macro`).
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct ScriptTypeId(#[schemars(regex(pattern = r"^[a-z][a-z0-9_]{0,63}$"))] String);

impl ScriptTypeId {
    /// Well-known built-in type slugs (all 24 #92 types).
    pub const POWERSHELL: &'static str = "powershell";
    /// Batch script (`.bat`).
    pub const BATCH: &'static str = "batch";
    /// Windows command script (`.cmd`).
    pub const COMMAND: &'static str = "command";
    /// VBScript (`.vbs`, `.vbe`).
    pub const VBSCRIPT: &'static str = "vbscript";
    /// JScript via Windows Script Host (`.js`, `.jse`).
    pub const JSCRIPT: &'static str = "jscript";
    /// Windows Script File (`.wsf`, `.wsh`).
    pub const WSF: &'static str = "wsf";
    /// Windows Script Component / scriptlet (`.wsc`, `.sct`).
    pub const WINDOWS_SCRIPT_COMPONENT: &'static str = "windows_script_component";
    /// HTML Application (`.hta`).
    pub const HTML_APPLICATION: &'static str = "html_application";
    /// Compiled HTML Help (`.chm`).
    pub const COMPILED_HTML: &'static str = "compiled_html";
    /// Windows Installer packages and transforms (`.msi`, `.msp`, `.mst`).
    pub const WINDOWS_INSTALLER: &'static str = "windows_installer";
    /// Windows Update Standalone package (`.msu`).
    pub const MSU: &'static str = "msu";
    /// Control Panel applet (`.cpl`).
    pub const CONTROL_PANEL_APPLET: &'static str = "control_panel_applet";
    /// Registry script (`.reg`).
    pub const REGISTRY_SCRIPT: &'static str = "registry_script";
    /// Java archive / class (`.jar`, `.class`).
    pub const JAVA_ARCHIVE: &'static str = "java_archive";
    /// Python scripts and bytecode (`.py`, `.pyw`, `.pyc`, `.pyo`, `.pyz`, `.py3`).
    pub const PYTHON: &'static str = "python";
    /// Perl scripts and modules (`.pl`, `.pm`).
    pub const PERL: &'static str = "perl";
    /// Ruby scripts (`.rb`).
    pub const RUBY: &'static str = "ruby";
    /// Tcl scripts (`.tcl`).
    pub const TCL: &'static str = "tcl";
    /// Node.js scripts (`.mjs`, `.cjs`, and `.js` under `node`).
    pub const NODE: &'static str = "node";
    /// POSIX shell scripts (`.sh`, Unix-like platforms).
    pub const SHELL: &'static str = "shell";
    /// Office-suite document macro pseudo-type seam (#101).
    pub const OFFICE_MACRO: &'static str = "office_macro";
    /// Management Console snap-in (`.msc`).
    pub const MSC: &'static str = "msc";
    /// Setup information file (`.inf`).
    pub const INF: &'static str = "inf";
    /// Shortcut-launched content (`.scf`, `.lnk`, `.url`; observe only).
    pub const SCF_LNK_URL: &'static str = "scf_lnk_url";

    /// Validates and constructs a [`ScriptTypeId`].
    ///
    /// # Errors
    ///
    /// Returns an error if `slug` is empty, longer than 64 bytes, or not
    /// lowercase ASCII `[a-z][a-z0-9_]*`.
    pub fn parse(slug: impl Into<String>) -> Result<Self, String> {
        let s = slug.into();
        if !Self::is_valid_slug(&s) {
            return Err(format!(
                "invalid script type slug `{s}`: expected 1..=64 chars matching ^[a-z][a-z0-9_]*$"
            ));
        }
        Ok(Self(s))
    }

    /// Whether `slug` is a valid script type identifier.
    #[must_use]
    pub fn is_valid_slug(slug: &str) -> bool {
        let mut bytes = slug.bytes();
        bytes.next().is_some_and(|b| b.is_ascii_lowercase())
            && slug.len() <= 64
            && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    }

    /// The underlying slug string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScriptTypeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ScriptTypeId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// How a script type is bound to processors (#92).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DefinitionKind {
    /// Bound via OS default file association plus known hosts.
    FileAssociation,
    /// Bound explicitly to named processors (required on Unix-like systems and for shared extensions such as `.js`).
    ExplicitProcessor,
}

/// Target operating system platform for a script type.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ScriptPlatform {
    /// Windows.
    Windows,
    /// Linux.
    Linux,
    /// macOS.
    MacOs,
}

/// ISM / Essential Eight content category (#92, ISM-1657).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum IsmCategory {
    /// Scripts (PowerShell, WSH, batch, Python, Node, etc.).
    Script,
    /// Installers (`.msi`, `.msp`, `.mst`, `.msu`, `.inf`).
    Installer,
    /// Compiled HTML Help (`.chm`).
    CompiledHtml,
    /// HTML Application (`.hta`).
    HtmlApplication,
    /// Control Panel applet (`.cpl`).
    ControlPanelApplet,
    /// Native library / extension module (`.pyd`, `.dll`).
    Library,
    /// Office-suite document macro (#101).
    Macro,
}

/// A `(process, extension)` pair whose file opens for read are evaluated as
/// script executions (for example `powershell.exe` + `psm1`, #92).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadAsExecuteOverride {
    /// Processor ID or executable image name (e.g. `powershell.exe`).
    #[schemars(length(min = 1, max = 128))]
    pub process: String,
    /// Lowercase extension without leading dot (e.g. `psm1`).
    #[schemars(length(min = 1, max = 32))]
    pub extension: String,
}

/// One script or content type definition in the registry (#92).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptType {
    /// Stable slug identifier.
    pub id: ScriptTypeId,
    /// Human-readable display name.
    #[schemars(length(min = 1, max = 128))]
    pub display_name: String,
    /// Lowercase file extensions without leading dot (may be empty for pseudo-types such as `office_macro`).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Processor IDs that execute this type.
    #[serde(default)]
    pub processors: Vec<String>,
    /// File-association vs explicit-processor binding.
    pub definition_kind: DefinitionKind,
    /// Whether the primary host is enlightened for OS lockdown policy.
    pub enlightened: bool,
    /// Platforms on which this type applies.
    pub platforms: Vec<ScriptPlatform>,
    /// Essential Eight / ISM-1657 category.
    pub ism_category: IsmCategory,
    /// Default per-type mode for new policies.
    pub default_mode: ScriptTypeMode,
    /// Whether shipped in the built-in registry (`false` for admin-defined custom types).
    pub builtin: bool,
    /// Guidance and caveat notes.
    #[serde(default)]
    pub notes: String,
}

/// Validation problem found in a [`ScriptRegistry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryIssue {
    /// `true` when fatal (rejects the registry/policy), `false` when a warning.
    pub is_error: bool,
    /// Stable issue code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
}

/// Versioned registry of built-in and custom script types and processors (#92).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScriptRegistry {
    /// Content version of the registry.
    pub version: String,
    /// Registered script types (24 built-in types plus any custom types).
    pub types: Vec<ScriptType>,
    /// Registered script processors / interpreters.
    pub processors: Vec<Processor>,
    /// Extra extensions monitored for a built-in type ("Monitor additional extensions for execution").
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_extensions: BTreeMap<ScriptTypeId, Vec<String>>,
    /// `(process, extension)` read-as-execute overrides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_as_execute: Vec<ReadAsExecuteOverride>,
    /// Processes for which any opened file is treated as executable (off by default; performance warning).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_as_executable_processes: Vec<String>,
}

impl Default for ScriptRegistry {
    fn default() -> Self {
        Self::builtin()
    }
}

impl ScriptRegistry {
    /// Returns the built-in registry containing all 24 standard script types and processors (#92).
    #[must_use]
    pub fn builtin() -> Self {
        Self {
            version: BUILTIN_REGISTRY_VERSION.to_owned(),
            types: builtin_script_types(),
            processors: builtin_processors(),
            extra_extensions: BTreeMap::new(),
            read_as_execute: vec![ReadAsExecuteOverride {
                process: "powershell.exe".to_owned(),
                extension: "psm1".to_owned(),
            }],
            open_as_executable_processes: Vec::new(),
        }
    }

    /// Looks up a script type by slug.
    #[must_use]
    pub fn type_by_id(&self, id: &str) -> Option<&ScriptType> {
        self.types.iter().find(|t| t.id.as_str() == id)
    }

    /// Looks up a processor by ID.
    #[must_use]
    pub fn processor_by_id(&self, id: &str) -> Option<&Processor> {
        self.processors.iter().find(|p| p.id == id)
    }

    /// Returns all effective extensions for `script_type`, including configured `extra_extensions`.
    #[must_use]
    pub fn effective_extensions(&self, id: &ScriptTypeId) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(t) = self.type_by_id(id.as_str()) {
            out.extend(t.extensions.iter().cloned());
        }
        if let Some(extras) = self.extra_extensions.get(id) {
            for e in extras {
                let norm = e.trim_start_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
        out
    }

    /// Resolves a script type from `(extension, optional processor_id)`.
    ///
    /// When `processor_id` is supplied, `(extension, processor)` is matched first
    /// so shared extensions such as `.js` map to `node` under `node` and to
    /// `jscript` under `wscript`/`cscript` (#92).
    #[must_use]
    pub fn resolve(&self, ext: &str, processor_id: Option<&str>) -> Option<&ScriptType> {
        let norm = ext.trim_start_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        if let Some(proc_id) = processor_id
            && let Some(found) = self.types.iter().find(|t| {
                t.processors.iter().any(|p| p.eq_ignore_ascii_case(proc_id))
                    && self.type_has_ext(t, &norm)
            })
        {
            return Some(found);
        }
        self.types.iter().find(|t| self.type_has_ext(t, &norm))
    }

    fn type_has_ext(&self, t: &ScriptType, norm_ext: &str) -> bool {
        if t.extensions
            .iter()
            .any(|e| e.eq_ignore_ascii_case(norm_ext))
        {
            return true;
        }
        self.extra_extensions.get(&t.id).is_some_and(|extras| {
            extras
                .iter()
                .any(|e| e.trim_start_matches('.').eq_ignore_ascii_case(norm_ext))
        })
    }

    /// Adds a custom (non-built-in) script type and validates registry invariants (#92).
    ///
    /// # Errors
    ///
    /// Returns fatal validation issues if the custom type is malformed or
    /// conflicts on `(extension, processor)`.
    pub fn add_custom_type(
        &mut self,
        mut custom: ScriptType,
    ) -> Result<Vec<RegistryIssue>, Vec<RegistryIssue>> {
        custom.builtin = false;
        self.types.push(custom);
        let issues = self.validate();
        if issues.iter().any(|i| i.is_error) {
            self.types.pop();
            Err(issues)
        } else {
            Ok(issues)
        }
    }

    /// Validates the registry:
    /// - Unique script type IDs and valid slug syntax.
    /// - Custom types must declare at least one processor.
    /// - `(extension, processor)` uniqueness across all types.
    /// - Warns when a custom type declares an extension already owned by a built-in type.
    #[must_use]
    pub fn validate(&self) -> Vec<RegistryIssue> {
        let mut issues = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut builtin_exts: BTreeMap<String, String> = BTreeMap::new();
        for t in &self.types {
            if t.builtin {
                for ext in &t.extensions {
                    builtin_exts
                        .entry(ext.to_ascii_lowercase())
                        .or_insert_with(|| t.id.as_str().to_owned());
                }
            }
        }

        let mut ext_proc_owner: BTreeMap<(String, String), String> = BTreeMap::new();
        for t in &self.types {
            if !ScriptTypeId::is_valid_slug(t.id.as_str()) {
                issues.push(RegistryIssue {
                    is_error: true,
                    code: "invalid_script_type_id".to_owned(),
                    message: format!("script type `{}` is not a valid lowercase slug", t.id),
                });
            }
            if !seen_ids.insert(t.id.as_str().to_owned()) {
                issues.push(RegistryIssue {
                    is_error: true,
                    code: "duplicate_script_type_id".to_owned(),
                    message: format!("duplicate script type `{}`", t.id),
                });
            }
            if !t.builtin && t.processors.is_empty() {
                issues.push(RegistryIssue {
                    is_error: true,
                    code: "custom_type_missing_processor".to_owned(),
                    message: format!(
                        "custom script type `{}` must specify at least one processor",
                        t.id
                    ),
                });
            }
            for ext in self.effective_extensions(&t.id) {
                if ext.starts_with('.') || ext.is_empty() {
                    issues.push(RegistryIssue {
                        is_error: true,
                        code: "invalid_extension".to_owned(),
                        message: format!(
                            "script type `{}` has invalid extension `{ext}` (must be lower-case without leading dot)",
                            t.id
                        ),
                    });
                    continue;
                }
                if !t.builtin
                    && let Some(owner) = builtin_exts.get(&ext)
                {
                    issues.push(RegistryIssue {
                        is_error: false,
                        code: "custom_type_extension_overlap".to_owned(),
                        message: format!(
                            "custom script type `{}` uses extension `.{ext}` which already belongs to built-in type `{owner}`",
                            t.id
                        ),
                    });
                }
                for proc_id in &t.processors {
                    let key = (ext.clone(), proc_id.to_ascii_lowercase());
                    if let Some(prev) = ext_proc_owner.insert(key, t.id.as_str().to_owned())
                        && prev != t.id.as_str()
                    {
                        issues.push(RegistryIssue {
                            is_error: true,
                            code: "duplicate_extension_for_processor".to_owned(),
                            message: format!(
                                "extension `.{ext}` for processor `{proc_id}` is claimed by both `{prev}` and `{}`",
                                t.id
                            ),
                        });
                    }
                }
            }
        }
        issues
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn tid(slug: &str) -> ScriptTypeId {
    ScriptTypeId(slug.to_owned())
}

/// Returns all 24 built-in [`ScriptType`] definitions (#92).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn builtin_script_types() -> Vec<ScriptType> {
    use DefinitionKind as DK;
    use IsmCategory as Cat;
    use ScriptPlatform as P;
    use ScriptTypeId as Id;
    use ScriptTypeMode as M;

    vec![
        ScriptType {
            id: tid(Id::POWERSHELL),
            display_name: "PowerShell".to_owned(),
            extensions: s(&["ps1", "psm1", "psd1", "ps1xml", "psc1", "pssc", "cdxml"]),
            processors: s(&["powershell", "powershell_ise", "pwsh"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Enlightened via OS lockdown/WLDP; untrusted scripts run in CLM or block."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::BATCH),
            display_name: "Batch Script".to_owned(),
            extensions: s(&["bat"]),
            processors: s(&["cmd"]),
            definition_kind: DK::FileAssociation,
            enlightened: false,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Unenlightened host (cmd.exe); requires command-line / adapter enforcement."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::COMMAND),
            display_name: "Windows Command Script".to_owned(),
            extensions: s(&["cmd"]),
            processors: s(&["cmd"]),
            definition_kind: DK::FileAssociation,
            enlightened: false,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Unenlightened host (cmd.exe); requires command-line / adapter enforcement."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::VBSCRIPT),
            display_name: "VBScript".to_owned(),
            extensions: s(&["vbs", "vbe"]),
            processors: s(&["wscript", "cscript"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Enlightened via Windows Script Host; .vbe is encoded and unsigned.".to_owned(),
        },
        ScriptType {
            id: tid(Id::JSCRIPT),
            display_name: "JScript (WSH)".to_owned(),
            extensions: s(&["js", "jse"]),
            processors: s(&["wscript", "cscript"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Enlightened via WSH; .js is distinguished from Node.js by processor.".to_owned(),
        },
        ScriptType {
            id: tid(Id::WSF),
            display_name: "Windows Script File".to_owned(),
            extensions: s(&["wsf", "wsh"]),
            processors: s(&["wscript", "cscript"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "XML-wrapped WSH jobs; external <script src=...> references are also evaluated."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::WINDOWS_SCRIPT_COMPONENT),
            display_name: "Windows Script Component".to_owned(),
            extensions: s(&["wsc", "sct"]),
            processors: s(&["regsvr32", "wscript", "cscript"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "COM scriptlets often abused via regsvr32 /i:<url> scrobj.dll.".to_owned(),
        },
        ScriptType {
            id: tid(Id::HTML_APPLICATION),
            display_name: "HTML Application".to_owned(),
            extensions: s(&["hta"]),
            processors: s(&["mshta", "rundll32"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::HtmlApplication,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Enlightened via mshta.exe; inline protocols and remote URLs are always denied."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::COMPILED_HTML),
            display_name: "Compiled HTML Help".to_owned(),
            extensions: s(&["chm"]),
            processors: s(&["hh"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::CompiledHtml,
            default_mode: M::Inherit,
            builtin: true,
            notes: "ISM-1657 compiled HTML; hh.exe -decompile is denied for non-admins.".to_owned(),
        },
        ScriptType {
            id: tid(Id::WINDOWS_INSTALLER),
            display_name: "Windows Installer".to_owned(),
            extensions: s(&["msi", "msp", "mst"]),
            processors: s(&["msiexec"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Installer,
            default_mode: M::Inherit,
            builtin: true,
            notes: "MSI, MSP patches and MST transforms; each target is validated independently."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::MSU),
            display_name: "Windows Update Standalone Package".to_owned(),
            extensions: s(&["msu"]),
            processors: s(&["wusa"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Installer,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Standalone OS update packages executed via wusa.exe.".to_owned(),
        },
        ScriptType {
            id: tid(Id::CONTROL_PANEL_APPLET),
            display_name: "Control Panel Applet".to_owned(),
            extensions: s(&["cpl"]),
            processors: s(&["control", "rundll32"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::ControlPanelApplet,
            default_mode: M::Inherit,
            builtin: true,
            notes: "ISM-1657 PE DLL control panel applets; enforced without separate opt-in."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::REGISTRY_SCRIPT),
            display_name: "Registry Script".to_owned(),
            extensions: s(&["reg"]),
            processors: s(&["regedit", "reg", "regini"]),
            definition_kind: DK::FileAssociation,
            enlightened: false,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Unenlightened; unapproved .reg imports by non-admins are denied in enforce."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::JAVA_ARCHIVE),
            display_name: "Java Archive / Class".to_owned(),
            extensions: s(&["jar", "class"]),
            processors: s(&["java", "javaw", "javaws"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; requires interpreter restriction or target validation."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::PYTHON),
            display_name: "Python".to_owned(),
            extensions: s(&["py", "pyw", "pyc", "pyo", "pyz", "py3"]),
            processors: s(&["python", "py"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; .pyd extension modules are governed as native libraries."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::PERL),
            display_name: "Perl".to_owned(),
            extensions: s(&["pl", "pm"]),
            processors: s(&["perl"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; restrict default locations or deny interpreter."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::RUBY),
            display_name: "Ruby".to_owned(),
            extensions: s(&["rb"]),
            processors: s(&["ruby"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; restrict default locations or deny interpreter."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::TCL),
            display_name: "Tcl".to_owned(),
            extensions: s(&["tcl"]),
            processors: s(&["tclsh"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; restrict default locations or deny interpreter."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::NODE),
            display_name: "Node.js".to_owned(),
            extensions: s(&["mjs", "cjs", "js"]),
            processors: s(&["node"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows, P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unenlightened interpreter; shares .js with WSH JScript via explicit processor matching."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::SHELL),
            display_name: "POSIX Shell".to_owned(),
            extensions: s(&["sh"]),
            processors: s(&["posix_shell"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Linux, P::MacOs],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Unix-like shell scripts and shebang (#!) targets.".to_owned(),
        },
        ScriptType {
            id: tid(Id::OFFICE_MACRO),
            display_name: "Office Suite Macro".to_owned(),
            extensions: Vec::new(),
            processors: Vec::new(),
            definition_kind: DK::ExplicitProcessor,
            enlightened: true,
            platforms: vec![P::Windows, P::MacOs],
            ism_category: Cat::Macro,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Pseudo-type seam for office-suite document macros (#101).".to_owned(),
        },
        ScriptType {
            id: tid(Id::MSC),
            display_name: "Management Console Snap-in".to_owned(),
            extensions: s(&["msc"]),
            processors: s(&["mmc"]),
            definition_kind: DK::FileAssociation,
            enlightened: true,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Management console snap-in definitions opened by mmc.exe.".to_owned(),
        },
        ScriptType {
            id: tid(Id::INF),
            display_name: "Setup Information File".to_owned(),
            extensions: s(&["inf"]),
            processors: s(&["rundll32"]),
            definition_kind: DK::ExplicitProcessor,
            enlightened: false,
            platforms: vec![P::Windows],
            ism_category: Cat::Installer,
            default_mode: M::Inherit,
            builtin: true,
            notes: "Executed via infdefaultinstall / rundll32 setupapi,InstallHinfSection."
                .to_owned(),
        },
        ScriptType {
            id: tid(Id::SCF_LNK_URL),
            display_name: "Shortcut-Launched Content".to_owned(),
            extensions: s(&["scf", "lnk", "url"]),
            processors: Vec::new(),
            definition_kind: DK::FileAssociation,
            enlightened: false,
            platforms: vec![P::Windows],
            ism_category: Cat::Script,
            default_mode: M::Audit,
            builtin: true,
            notes: "Observe-only shortcut content tracking (.scf, .lnk, .url).".to_owned(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_registry_has_all_24_types_and_passes_validation() {
        let reg = ScriptRegistry::builtin();
        assert_eq!(reg.types.len(), 24);
        assert!(reg.validate().is_empty(), "{:?}", reg.validate());

        // .js resolves by processor class: WSH -> jscript, node -> node.
        assert_eq!(
            reg.resolve("js", Some("cscript")).unwrap().id.as_str(),
            ScriptTypeId::JSCRIPT
        );
        assert_eq!(
            reg.resolve("js", Some("node")).unwrap().id.as_str(),
            ScriptTypeId::NODE
        );
        // Leading dot and uppercase handled cleanly.
        assert_eq!(
            reg.resolve(".PS1", Some("powershell")).unwrap().id.as_str(),
            ScriptTypeId::POWERSHELL
        );
    }

    #[test]
    fn custom_type_validation_enforces_processor_and_warns_on_overlap() {
        let mut reg = ScriptRegistry::builtin();
        let no_proc = ScriptType {
            id: ScriptTypeId::parse("custom_dsl").unwrap(),
            display_name: "Custom DSL".to_owned(),
            extensions: vec!["cdsl".to_owned()],
            processors: Vec::new(),
            definition_kind: DefinitionKind::ExplicitProcessor,
            enlightened: false,
            platforms: vec![ScriptPlatform::Windows],
            ism_category: IsmCategory::Script,
            default_mode: ScriptTypeMode::Audit,
            builtin: false,
            notes: String::new(),
        };
        assert!(reg.add_custom_type(no_proc).is_err());

        // Overlapping extension on a different processor warns (non-fatal).
        let overlap = ScriptType {
            id: ScriptTypeId::parse("custom_py").unwrap(),
            display_name: "Custom Python Host".to_owned(),
            extensions: vec!["py".to_owned()],
            processors: vec!["my_embedded_py".to_owned()],
            definition_kind: DefinitionKind::ExplicitProcessor,
            enlightened: false,
            platforms: vec![ScriptPlatform::Windows],
            ism_category: IsmCategory::Script,
            default_mode: ScriptTypeMode::Audit,
            builtin: false,
            notes: String::new(),
        };
        let warnings = reg.add_custom_type(overlap).expect("warning only");
        assert!(
            warnings
                .iter()
                .any(|w| !w.is_error && w.code == "custom_type_extension_overlap")
        );

        // Duplicate (extension, processor) is a hard error.
        let conflict = ScriptType {
            id: ScriptTypeId::parse("dup_py").unwrap(),
            display_name: "Dup Python".to_owned(),
            extensions: vec!["py".to_owned()],
            processors: vec!["python".to_owned()],
            definition_kind: DefinitionKind::ExplicitProcessor,
            enlightened: false,
            platforms: vec![ScriptPlatform::Windows],
            ism_category: IsmCategory::Script,
            default_mode: ScriptTypeMode::Audit,
            builtin: false,
            notes: String::new(),
        };
        let errs = reg.add_custom_type(conflict).unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.is_error && e.code == "duplicate_extension_for_processor")
        );
    }
}
