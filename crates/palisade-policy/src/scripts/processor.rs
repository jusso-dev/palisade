//! Multi-attribute script processor (interpreter) definitions and identification (#92, #98).
//!
//! Processors are identified by at least two independent attributes (e.g.
//! `OriginalFileName` + signer, image name + `OriginalFileName`, content tag,
//! or known SHA-256 hash) so renamed or relocated copies of signed hosts
//! (such as `powershell.exe` copied to `%TEMP%\x.exe`) are still detected.

#![forbid(unsafe_code)]

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Functional class of a script processor / interpreter (#92).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ProcessorClass {
    /// Dedicated script host (`powershell`, `pwsh`, `wscript`, `cscript`, `mshta`).
    ScriptHost,
    /// Command shell (`cmd`, `bash`/`sh`).
    Shell,
    /// General-purpose language interpreter (`python`, `java`, `perl`, `ruby`, `tclsh`, `node`).
    GeneralInterpreter,
    /// System installer, applet, or DLL loader (`msiexec`, `wusa`, `hh`, `control`, `rundll32`, `regsvr32`, `regedit`, `reg`, `regini`, `mmc`).
    Loader,
}

/// Which built-in or generic command-line extractor parses arguments for a processor (#92).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArgExtractorKind {
    /// Windows PowerShell / PowerShell 7 (`-File`, positional `.ps1`, `-Command`, `-EncodedCommand`).
    PowerShell,
    /// Windows Script Host (`wscript.exe` / `cscript.exe` with `//options`).
    Wsh,
    /// HTML Application host (`mshta.exe`).
    Mshta,
    /// Command prompt (`cmd.exe /c|/k`, `call`, `start`).
    Cmd,
    /// Windows Installer (`msiexec.exe /i|/p|/update|/x`, `TRANSFORMS=`, `PATCH=`).
    Msiexec,
    /// Windows Update Standalone Installer (`wusa.exe`).
    Wusa,
    /// Compiled HTML Help (`hh.exe`).
    Hh,
    /// Control Panel host (`control.exe`).
    Control,
    /// DLL entry-point host (`rundll32.exe`).
    Rundll32,
    /// COM / scriptlet registration host (`regsvr32.exe`).
    Regsvr32,
    /// Java runtime (`java.exe`, `javaw.exe`, `javaws.exe`).
    Java,
    /// Python interpreter (`python.exe`, `pythonw.exe`, `py.exe`).
    Python,
    /// Perl interpreter (`perl.exe`).
    Perl,
    /// Ruby interpreter (`ruby.exe`).
    Ruby,
    /// Tcl interpreter (`tclsh`, `wish`).
    Tcl,
    /// Node.js runtime (`node.exe`).
    Node,
    /// Registry script hosts (`regedit.exe`, `reg.exe`, `regini.exe`).
    Registry,
    /// Management Console (`mmc.exe`).
    Mmc,
    /// POSIX shell (`bash`, `sh`, `zsh`, `dash`, `ksh`).
    PosixShell,
    /// Admin-defined generic interpreter: positional script argument plus optional inline-code flags (#98).
    Generic {
        /// Zero-based argument index after `argv[0]` holding the script path (default 0 = first positional arg).
        #[serde(default)]
        positional_index: usize,
        /// Flags that pass inline code rather than a script file (for example `-e`, `-c`).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        inline_flags: Vec<String>,
        /// Flags that consume one value argument before the positional script path.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        value_flags: Vec<String>,
    },
}

/// Signer constraint (`publisher` + optional `product`) identifying a processor binary (#92).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessorSigner {
    /// Expected leaf signer subject common name or organisation substring.
    #[schemars(length(min = 1, max = 256))]
    pub publisher: String,
    /// Optional PE `ProductName` / signed product attribute paired with `publisher`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 256))]
    pub product: Option<String>,
}

/// Definition of a script processor / interpreter in the registry (#92).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Processor {
    /// Stable lowercase slug (e.g. `powershell`, `cscript`, `python`).
    #[schemars(length(min = 1, max = 64))]
    pub id: String,
    /// Expected on-disk image names (lowercase, e.g. `powershell.exe`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_names: Vec<String>,
    /// PE version-resource `OriginalFileName` values (case-insensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub original_filenames: Vec<String>,
    /// Expected signer publisher + product pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<ProcessorSigner>,
    /// Optional pluggable content classification tags (e.g. YARA-style signatures).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_tags: Vec<String>,
    /// Known SHA-256 digests of specific processor builds (fallback attribute).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_sha256: Vec<String>,
    /// Default installation path prefixes (using path variables such as `%SYSTEM32%`, `%PROGRAMFILES%`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_locations: Vec<String>,
    /// How script targets are extracted from this processor's command line.
    pub arg_extractor: ArgExtractorKind,
    /// Whether this host consults OS lockdown / code integrity policy directly.
    pub enlightened: bool,
    /// Functional processor class.
    pub class: ProcessorClass,
}

/// Pluggable content classifier hook (for YARA-compatible engines, #92).
pub trait ContentClassifier {
    /// Returns content tag slugs detected in `bytes`.
    fn classify(&self, bytes: &[u8]) -> Vec<String>;
}

/// Default no-op content classifier when no external engine is attached.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopClassifier;

impl ContentClassifier for NoopClassifier {
    fn classify(&self, _bytes: &[u8]) -> Vec<String> {
        Vec::new()
    }
}

/// Observed identity attributes of a running process image candidate (#92).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessorCandidate<'a> {
    /// Normalised full path of the executable image (e.g. `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`).
    pub image_path: Option<&'a str>,
    /// On-disk file name (e.g. `powershell.exe` or renamed `x.exe`).
    pub file_name: Option<&'a str>,
    /// PE version-resource `OriginalFileName`.
    pub original_filename: Option<&'a str>,
    /// Trusted signer leaf subject common name / publisher.
    pub publisher: Option<&'a str>,
    /// PE version-resource `ProductName`.
    pub product: Option<&'a str>,
    /// File SHA-256 digest (lowercase hex).
    pub sha256: Option<&'a str>,
    /// Content tags produced by a [`ContentClassifier`].
    pub content_tags: &'a [String],
}

/// Independent attribute that contributed to identifying a [`Processor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedAttribute {
    /// On-disk image name matched `image_names`.
    ImageName,
    /// PE `OriginalFileName` matched `original_filenames`.
    OriginalFileName,
    /// Trusted signer (publisher + optional product) matched `signers`.
    Signer,
    /// Content tag matched `content_tags`.
    ContentTag,
    /// SHA-256 matched `known_sha256`.
    KnownHash,
}

/// Outcome of matching a [`ProcessorCandidate`] against a processor table (#92).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessorMatch {
    /// Matched processor ID.
    pub processor_id: String,
    /// Independent attributes that matched (at least 2, or `KnownHash`).
    pub matched_attributes: Vec<MatchedAttribute>,
    /// `true` when `OriginalFileName` (or hash/content tag) matched the processor
    /// but the on-disk file name does not match `image_names`.
    pub is_renamed: bool,
    /// `true` when `image_path` is known and lies outside `default_locations`.
    pub is_relocated: bool,
}

impl Processor {
    /// Evaluates `candidate` against this processor definition using multi-attribute
    /// identification (#92). Requires at least two independent attributes (or a
    /// `KnownHash` match) so name matching alone is never sufficient.
    #[must_use]
    pub fn match_candidate(&self, candidate: &ProcessorCandidate<'_>) -> Option<ProcessorMatch> {
        let mut attrs = Vec::new();

        let disk_name = candidate.file_name.or_else(|| {
            candidate
                .image_path
                .and_then(|p| p.rsplit(['\\', '/']).next())
        });
        let name_matches = disk_name.is_some_and(|n| {
            self.image_names
                .iter()
                .any(|want| want.eq_ignore_ascii_case(n))
        });
        if name_matches {
            attrs.push(MatchedAttribute::ImageName);
        }

        let orig_matches = candidate.original_filename.is_some_and(|o| {
            self.original_filenames
                .iter()
                .any(|want| want.eq_ignore_ascii_case(o))
        });
        if orig_matches {
            attrs.push(MatchedAttribute::OriginalFileName);
        }

        let signer_matches = candidate.publisher.is_some_and(|pub_name| {
            self.signers.iter().any(|s| {
                let pub_ok = pub_name
                    .to_ascii_lowercase()
                    .contains(&s.publisher.to_ascii_lowercase());
                let prod_ok = s.product.as_deref().is_none_or(|want_prod| {
                    candidate.product.is_some_and(|p| {
                        p.to_ascii_lowercase()
                            .contains(&want_prod.to_ascii_lowercase())
                    })
                });
                pub_ok && prod_ok
            })
        });
        if signer_matches {
            attrs.push(MatchedAttribute::Signer);
        }

        let tag_matches = candidate.content_tags.iter().any(|t| {
            self.content_tags
                .iter()
                .any(|want| want.eq_ignore_ascii_case(t))
        });
        if tag_matches {
            attrs.push(MatchedAttribute::ContentTag);
        }

        let hash_matches = candidate.sha256.is_some_and(|h| {
            self.known_sha256
                .iter()
                .any(|want| want.eq_ignore_ascii_case(h))
        });
        if hash_matches {
            attrs.push(MatchedAttribute::KnownHash);
        }

        // Require at least two independent attributes (or an exact known hash).
        // Crucially, OriginalFileName + Signer catches a renamed copy such as
        // `powershell.exe` renamed to `notepad.exe`, whereas Signer alone never
        // matches (since many OS binaries share the same publisher).
        let strong_enough = if hash_matches {
            true
        } else if attrs.len() >= 2 {
            // Ensure at least one processor-specific attribute matched (not just signer).
            name_matches || orig_matches || tag_matches
        } else {
            false
        };
        if !strong_enough {
            return None;
        }

        let is_renamed =
            disk_name.is_some() && !name_matches && (orig_matches || tag_matches || hash_matches);
        let is_relocated = candidate.image_path.is_some_and(|path| {
            !self.default_locations.is_empty()
                && !in_default_location(path, &self.default_locations)
        });

        Some(ProcessorMatch {
            processor_id: self.id.clone(),
            matched_attributes: attrs,
            is_renamed,
            is_relocated,
        })
    }
}

/// Identifies the best matching processor for `candidate` from `processors` (#92).
///
/// Prefers matches with more matched attributes, breaking ties by `OriginalFileName`
/// match and declaration order.
#[must_use]
pub fn identify_processor(
    processors: &[Processor],
    candidate: &ProcessorCandidate<'_>,
) -> Option<ProcessorMatch> {
    processors
        .iter()
        .filter_map(|p| p.match_candidate(candidate))
        .max_by_key(|m| {
            (
                m.matched_attributes.len(),
                m.matched_attributes
                    .contains(&MatchedAttribute::OriginalFileName),
                m.matched_attributes.contains(&MatchedAttribute::KnownHash),
            )
        })
}

fn in_default_location(path: &str, defaults: &[String]) -> bool {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    defaults.iter().any(|loc| {
        for expanded in expand_default_location(loc) {
            if norm.starts_with(&expanded) {
                return true;
            }
        }
        false
    })
}

fn expand_default_location(pattern: &str) -> Vec<String> {
    let lower = pattern.replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("%system32%") {
        vec![
            format!("c:\\windows\\system32{rest}"),
            format!("c:\\windows\\syswow64{rest}"),
        ]
    } else if let Some(rest) = lower.strip_prefix("%windir%") {
        vec![format!("c:\\windows{rest}")]
    } else if let Some(rest) = lower.strip_prefix("%programfiles%") {
        vec![
            format!("c:\\program files{rest}"),
            format!("c:\\program files (x86){rest}"),
        ]
    } else {
        vec![lower]
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn os_signer(product: Option<&str>) -> Vec<ProcessorSigner> {
    vec![ProcessorSigner {
        publisher: "Windows".to_owned(),
        product: product.map(str::to_owned),
    }]
}

/// Returns all built-in script processors (#92, #93, #98).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn builtin_processors() -> Vec<Processor> {
    vec![
        Processor {
            id: "powershell".to_owned(),
            image_names: s(&["powershell.exe"]),
            original_filenames: s(&["PowerShell.EXE", "powershell.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["interpreter.powershell"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\WindowsPowerShell\\v1.0\\"]),
            arg_extractor: ArgExtractorKind::PowerShell,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "powershell_ise".to_owned(),
            image_names: s(&["powershell_ise.exe"]),
            original_filenames: s(&["PowerShell_ISE.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["interpreter.powershell_ise"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\WindowsPowerShell\\v1.0\\"]),
            arg_extractor: ArgExtractorKind::PowerShell,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "pwsh".to_owned(),
            image_names: s(&["pwsh.exe", "pwsh"]),
            original_filenames: s(&["pwsh.exe", "pwsh.dll"]),
            signers: vec![ProcessorSigner {
                publisher: "PowerShell".to_owned(),
                product: Some("PowerShell".to_owned()),
            }],
            content_tags: s(&["interpreter.pwsh"]),
            known_sha256: Vec::new(),
            default_locations: s(&[
                "%PROGRAMFILES%\\PowerShell\\",
                "/usr/bin/",
                "/usr/local/bin/",
            ]),
            arg_extractor: ArgExtractorKind::PowerShell,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "wscript".to_owned(),
            image_names: s(&["wscript.exe"]),
            original_filenames: s(&["wscript.exe"]),
            signers: os_signer(Some("Windows Script Host")),
            content_tags: s(&["interpreter.wsh"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Wsh,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "cscript".to_owned(),
            image_names: s(&["cscript.exe"]),
            original_filenames: s(&["cscript.exe"]),
            signers: os_signer(Some("Windows Script Host")),
            content_tags: s(&["interpreter.wsh"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Wsh,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "mshta".to_owned(),
            image_names: s(&["mshta.exe"]),
            original_filenames: s(&["MSHTA.EXE", "mshta.exe"]),
            signers: os_signer(None),
            content_tags: s(&["interpreter.mshta"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Mshta,
            enlightened: true,
            class: ProcessorClass::ScriptHost,
        },
        Processor {
            id: "cmd".to_owned(),
            image_names: s(&["cmd.exe"]),
            original_filenames: s(&["Cmd.Exe", "cmd.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["interpreter.cmd"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Cmd,
            enlightened: false,
            class: ProcessorClass::Shell,
        },
        Processor {
            id: "msiexec".to_owned(),
            image_names: s(&["msiexec.exe"]),
            original_filenames: s(&["msiexec.exe"]),
            signers: os_signer(Some("Windows Installer")),
            content_tags: s(&["loader.msiexec"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Msiexec,
            enlightened: true,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "wusa".to_owned(),
            image_names: s(&["wusa.exe"]),
            original_filenames: s(&["wusa.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.wusa"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Wusa,
            enlightened: true,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "hh".to_owned(),
            image_names: s(&["hh.exe"]),
            original_filenames: s(&["hh.exe"]),
            signers: os_signer(None),
            content_tags: s(&["loader.hh"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%WINDIR%\\"]),
            arg_extractor: ArgExtractorKind::Hh,
            enlightened: true,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "control".to_owned(),
            image_names: s(&["control.exe"]),
            original_filenames: s(&["control.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.control"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Control,
            enlightened: true,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "rundll32".to_owned(),
            image_names: s(&["rundll32.exe"]),
            original_filenames: s(&["RUNDLL32.EXE", "rundll32.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.rundll32"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Rundll32,
            enlightened: false,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "regsvr32".to_owned(),
            image_names: s(&["regsvr32.exe"]),
            original_filenames: s(&["REGSVR32.EXE", "regsvr32.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.regsvr32"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Regsvr32,
            enlightened: false,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "regedit".to_owned(),
            image_names: s(&["regedit.exe"]),
            original_filenames: s(&["REGEDIT.EXE", "regedit.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.regedit"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%WINDIR%\\", "%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Registry,
            enlightened: false,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "reg".to_owned(),
            image_names: s(&["reg.exe"]),
            original_filenames: s(&["reg.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.reg"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Registry,
            enlightened: false,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "regini".to_owned(),
            image_names: s(&["regini.exe"]),
            original_filenames: s(&["regini.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.regini"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Registry,
            enlightened: false,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "java".to_owned(),
            image_names: s(&["java.exe", "java"]),
            original_filenames: s(&["java.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "Java".to_owned(),
                product: None,
            }],
            content_tags: s(&["interpreter.java"]),
            known_sha256: Vec::new(),
            default_locations: s(&[
                "%PROGRAMFILES%\\Java\\",
                "%PROGRAMFILES%\\Eclipse Adoptium\\",
            ]),
            arg_extractor: ArgExtractorKind::Java,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "javaw".to_owned(),
            image_names: s(&["javaw.exe", "javaw"]),
            original_filenames: s(&["javaw.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "Java".to_owned(),
                product: None,
            }],
            content_tags: s(&["interpreter.java"]),
            known_sha256: Vec::new(),
            default_locations: s(&[
                "%PROGRAMFILES%\\Java\\",
                "%PROGRAMFILES%\\Eclipse Adoptium\\",
            ]),
            arg_extractor: ArgExtractorKind::Java,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "javaws".to_owned(),
            image_names: s(&["javaws.exe", "javaws"]),
            original_filenames: s(&["javaws.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "Java".to_owned(),
                product: None,
            }],
            content_tags: s(&["interpreter.javaws"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\Java\\"]),
            arg_extractor: ArgExtractorKind::Java,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "python".to_owned(),
            image_names: s(&[
                "python.exe",
                "pythonw.exe",
                "python3.exe",
                "python3.11.exe",
                "python3.12.exe",
                "python3.13.exe",
                "python",
                "python3",
            ]),
            original_filenames: s(&["python.exe", "pythonw.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "Python Software Foundation".to_owned(),
                product: Some("Python".to_owned()),
            }],
            content_tags: s(&["interpreter.python"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\Python"]),
            arg_extractor: ArgExtractorKind::Python,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "py".to_owned(),
            image_names: s(&["py.exe", "pyw.exe"]),
            original_filenames: s(&["py.exe", "pyw.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "Python Software Foundation".to_owned(),
                product: Some("Python".to_owned()),
            }],
            content_tags: s(&["interpreter.python_launcher"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%WINDIR%\\"]),
            arg_extractor: ArgExtractorKind::Python,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "perl".to_owned(),
            image_names: s(&["perl.exe", "wperl.exe", "perl"]),
            original_filenames: s(&["perl.exe", "wperl.exe"]),
            signers: Vec::new(),
            content_tags: s(&["interpreter.perl"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\Perl\\", "C:\\Strawberry\\perl\\bin\\"]),
            arg_extractor: ArgExtractorKind::Perl,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "ruby".to_owned(),
            image_names: s(&["ruby.exe", "rubyw.exe", "ruby"]),
            original_filenames: s(&["ruby.exe", "rubyw.exe"]),
            signers: Vec::new(),
            content_tags: s(&["interpreter.ruby"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\Ruby", "C:\\Ruby"]),
            arg_extractor: ArgExtractorKind::Ruby,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "tclsh".to_owned(),
            image_names: s(&["tclsh.exe", "wish.exe", "tclsh", "wish"]),
            original_filenames: s(&["tclsh.exe", "wish.exe"]),
            signers: Vec::new(),
            content_tags: s(&["interpreter.tcl"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\Tcl\\"]),
            arg_extractor: ArgExtractorKind::Tcl,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "node".to_owned(),
            image_names: s(&["node.exe", "node"]),
            original_filenames: s(&["node.exe"]),
            signers: vec![ProcessorSigner {
                publisher: "OpenJS Foundation".to_owned(),
                product: Some("Node.js".to_owned()),
            }],
            content_tags: s(&["interpreter.node"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%PROGRAMFILES%\\nodejs\\"]),
            arg_extractor: ArgExtractorKind::Node,
            enlightened: false,
            class: ProcessorClass::GeneralInterpreter,
        },
        Processor {
            id: "mmc".to_owned(),
            image_names: s(&["mmc.exe"]),
            original_filenames: s(&["mmc.exe"]),
            signers: os_signer(Some("Windows")),
            content_tags: s(&["loader.mmc"]),
            known_sha256: Vec::new(),
            default_locations: s(&["%SYSTEM32%\\"]),
            arg_extractor: ArgExtractorKind::Mmc,
            enlightened: true,
            class: ProcessorClass::Loader,
        },
        Processor {
            id: "posix_shell".to_owned(),
            image_names: s(&["bash", "sh", "zsh", "dash", "ksh", "busybox"]),
            original_filenames: s(&["bash", "sh"]),
            signers: Vec::new(),
            content_tags: s(&["interpreter.posix_shell"]),
            known_sha256: Vec::new(),
            default_locations: s(&["/bin/", "/usr/bin/", "/usr/local/bin/"]),
            arg_extractor: ArgExtractorKind::PosixShell,
            enlightened: false,
            class: ProcessorClass::Shell,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_renamed_and_relocated_powershell_via_original_filename_and_signer() {
        let procs = builtin_processors();
        // Renamed & copied to %TEMP%\x.exe
        let cand = ProcessorCandidate {
            image_path: Some(r"C:\Users\alice\AppData\Local\Temp\x.exe"),
            file_name: Some("x.exe"),
            original_filename: Some("PowerShell.EXE"),
            publisher: Some("Windows OS Signer"),
            product: Some("Windows Operating System"),
            sha256: None,
            content_tags: &[],
        };
        let m = identify_processor(&procs, &cand).expect("must match renamed powershell");
        assert_eq!(m.processor_id, "powershell");
        assert!(m.is_renamed);
        assert!(m.is_relocated);
        assert!(
            m.matched_attributes
                .contains(&MatchedAttribute::OriginalFileName)
        );
        assert!(m.matched_attributes.contains(&MatchedAttribute::Signer));
    }

    #[test]
    fn name_only_is_not_sufficient_without_second_attribute() {
        let procs = builtin_processors();
        let cand = ProcessorCandidate {
            image_path: Some(r"C:\Temp\powershell.exe"),
            file_name: Some("powershell.exe"),
            original_filename: None,
            publisher: None,
            product: None,
            sha256: None,
            content_tags: &[],
        };
        assert!(identify_processor(&procs, &cand).is_none());
    }

    #[test]
    fn legitimate_default_location_powershell_is_neither_renamed_nor_relocated() {
        let procs = builtin_processors();
        let cand = ProcessorCandidate {
            image_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            file_name: Some("powershell.exe"),
            original_filename: Some("PowerShell.EXE"),
            publisher: Some("Windows OS Signer"),
            product: Some("Windows Operating System"),
            sha256: None,
            content_tags: &[],
        };
        let m = identify_processor(&procs, &cand).expect("must match");
        assert_eq!(m.processor_id, "powershell");
        assert!(!m.is_renamed);
        assert!(!m.is_relocated);
    }
}
