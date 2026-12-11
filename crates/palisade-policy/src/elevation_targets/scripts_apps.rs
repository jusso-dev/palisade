//! Approved script and packaged app elevation targets (#152).
//!
//! **Scripts.** `.ps1`, `.bat`, `.cmd`, `.vbs`, `.vbe`, `.js`, `.jse`,
//! `.wsf`, `.reg` and `.msc` run elevated through their host, and the
//! **script file** is what the rule matches: pinned by SHA-256 or by a
//! valid Authenticode (or catalog) signer, at a path users cannot write.
//! The interpreter is pinned to an exact host path and elevated only with
//! that script. Interpreter arguments are normalised and refused when they
//! could run anything else: `-Command`, `-EncodedCommand` or a different
//! `-File` (PowerShell), `/k` or extra commands (`cmd.exe`), engine
//! overrides such as `//E:` (script host). With
//! `restrict_shell_metacharacters` (the default), chaining and redirection
//! characters outside the quoted script path refuse the launch. A
//! one-line `.ps1` is a command, not a script, and goes through the
//! command rules instead. Elevated scripts still obey the script policy
//! (#99), which decides the language mode.
//!
//! **Packaged apps.** Rules match by package family name, publisher,
//! version range and declared capabilities. Blocking elevation is the
//! common case; `elevate_if_required` only applies to full-trust packaged
//! processes, since the OS does not let other packaged processes elevate.
//! The OS's own packaged-app block UI may be shown instead of Palisade's.

use serde::{Deserialize, Serialize};

use super::{
    TargetAction, TargetError, VersionRange, file_name, glob, is_mutable_location, is_sha256_hex,
    normalize_path, opt_glob,
};
use crate::context::cmdline::{PowerShellEdition, canonicalize_powershell_param, split_args};

/// The characters that chain commands or redirect output.
const SHELL_METACHARACTERS: &[char] = &['&', '|', '<', '>', '^', '\n', '\r'];

/// A script type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptKind {
    /// PowerShell (`.ps1`).
    Ps1,
    /// Batch (`.bat`).
    Bat,
    /// Command script (`.cmd`).
    Cmd,
    /// VBScript (`.vbs`).
    Vbs,
    /// Encoded VBScript (`.vbe`).
    Vbe,
    /// JScript (`.js`).
    Js,
    /// Encoded JScript (`.jse`).
    Jse,
    /// Script host job file (`.wsf`).
    Wsf,
    /// Registry import file (`.reg`).
    Reg,
    /// Console file (`.msc`).
    Msc,
}

impl ScriptKind {
    /// The kind a file name's extension implies.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let name = file_name(path).to_ascii_lowercase();
        Some(match name.rsplit_once('.')?.1 {
            "ps1" => Self::Ps1,
            "bat" => Self::Bat,
            "cmd" => Self::Cmd,
            "vbs" => Self::Vbs,
            "vbe" => Self::Vbe,
            "js" => Self::Js,
            "jse" => Self::Jse,
            "wsf" => Self::Wsf,
            "reg" => Self::Reg,
            "msc" => Self::Msc,
            _ => return None,
        })
    }

    /// Whether `host` runs this kind.
    #[must_use]
    pub const fn runs_on(self, host: InterpreterHost) -> bool {
        matches!(
            (self, host),
            (
                Self::Ps1,
                InterpreterHost::WindowsPowerShell | InterpreterHost::PowerShell7
            ) | (Self::Bat | Self::Cmd, InterpreterHost::Cmd)
                | (
                    Self::Vbs | Self::Vbe | Self::Js | Self::Jse | Self::Wsf,
                    InterpreterHost::WScript | InterpreterHost::CScript
                )
                | (Self::Reg, InterpreterHost::Regedit | InterpreterHost::Reg)
                | (Self::Msc, InterpreterHost::Mmc)
        )
    }
}

/// An interpreter host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterpreterHost {
    /// `powershell.exe` (5.1).
    WindowsPowerShell,
    /// `pwsh.exe` (7).
    PowerShell7,
    /// `cmd.exe`.
    Cmd,
    /// `wscript.exe`.
    WScript,
    /// `cscript.exe`.
    CScript,
    /// `regedit.exe /s`.
    Regedit,
    /// `reg.exe import`.
    Reg,
    /// `mmc.exe`.
    Mmc,
}

impl InterpreterHost {
    /// The host's file name.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::WindowsPowerShell => "powershell.exe",
            Self::PowerShell7 => "pwsh.exe",
            Self::Cmd => "cmd.exe",
            Self::WScript => "wscript.exe",
            Self::CScript => "cscript.exe",
            Self::Regedit => "regedit.exe",
            Self::Reg => "reg.exe",
            Self::Mmc => "mmc.exe",
        }
    }
}

/// A launch to check: the interpreter image and the full command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScriptLaunch<'a> {
    /// The process image path.
    pub image_path: &'a str,
    /// The full command line, program name first.
    pub command_line: &'a str,
}

/// The script a launch runs, once the interpreter arguments are accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedScriptLaunch {
    /// The host.
    pub host: InterpreterHost,
    /// The script path, as written.
    pub script_path: String,
    /// The arguments passed to the script.
    pub script_args: Vec<String>,
}

/// Why a launch is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptRefusal {
    /// The image is not a known interpreter host.
    UnknownHost,
    /// The arguments run inline code (`-Command`, `-EncodedCommand`, a
    /// positional command, `/k`).
    InlineCommand,
    /// An interpreter argument that is not allowed (engine overrides, a
    /// second `-File`, an unknown switch).
    ForbiddenArgument,
    /// No script path was found.
    NoScript,
    /// The script's extension does not belong to the host.
    KindMismatch,
    /// Chaining or redirection characters outside the script path.
    ShellMetacharacters,
    /// The interpreter is not the rule's exact host path.
    InterpreterNotPinned,
    /// The script path is not the rule's.
    PathMismatch,
    /// The script, or a folder above it, is user-writable.
    MutableScript,
    /// The script does not have the pinned hash or signer.
    NotPinned,
    /// A one-line `.ps1` is a command, for the command rules.
    SingleLineScript,
}

fn host_of(image_path: &str) -> Option<InterpreterHost> {
    let name = file_name(image_path).to_ascii_lowercase();
    [
        InterpreterHost::WindowsPowerShell,
        InterpreterHost::PowerShell7,
        InterpreterHost::Cmd,
        InterpreterHost::WScript,
        InterpreterHost::CScript,
        InterpreterHost::Regedit,
        InterpreterHost::Reg,
        InterpreterHost::Mmc,
    ]
    .into_iter()
    .find(|h| h.file_name() == name)
}

fn parse_powershell(
    args: &[String],
    edition: PowerShellEdition,
) -> Result<(String, Vec<String>), ScriptRefusal> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        let canonical = canonicalize_powershell_param(arg, edition);
        match canonical {
            Some("File") => {
                let path = args.get(i + 1).ok_or(ScriptRefusal::NoScript)?;
                let rest = args.get(i + 2..).unwrap_or_default().to_vec();
                return Ok((path.clone(), rest));
            }
            Some("Command" | "EncodedCommand" | "EncodedArguments" | "CommandWithArgs") => {
                return Err(ScriptRefusal::InlineCommand);
            }
            Some("NoProfile" | "NonInteractive" | "NoLogo") => i += 1,
            Some("ExecutionPolicy" | "WindowStyle") => {
                if args.get(i + 1).is_none() {
                    return Err(ScriptRefusal::ForbiddenArgument);
                }
                i += 2;
            }
            Some(_) => return Err(ScriptRefusal::ForbiddenArgument),
            // A positional argument is `-Command` in 5.1 and `-File` in 7;
            // only an explicit `-File` is accepted.
            None if arg.starts_with(['-', '/']) => return Err(ScriptRefusal::ForbiddenArgument),
            None => return Err(ScriptRefusal::InlineCommand),
        }
    }
    Err(ScriptRefusal::NoScript)
}

fn parse_cmd(args: &[String]) -> Result<(String, Vec<String>), ScriptRefusal> {
    let mut i = 0;
    let mut has_c = false;
    while let Some(arg) = args.get(i) {
        let lower = arg.to_ascii_lowercase();
        match lower.as_str() {
            "/c" | "/r" => {
                has_c = true;
                i += 1;
                break;
            }
            "/k" => return Err(ScriptRefusal::InlineCommand),
            "/d" | "/q" | "/s" | "/e:off" | "/v:off" => i += 1,
            _ => return Err(ScriptRefusal::ForbiddenArgument),
        }
    }
    if !has_c {
        return Err(ScriptRefusal::NoScript);
    }
    let path = args.get(i).ok_or(ScriptRefusal::NoScript)?;
    Ok((path.clone(), args.get(i + 1..).unwrap_or_default().to_vec()))
}

fn parse_wsh(args: &[String]) -> Result<(String, Vec<String>), ScriptRefusal> {
    let mut iter = args.iter();
    for arg in iter.by_ref() {
        let Some(opt) = arg.strip_prefix("//") else {
            return Ok((arg.clone(), iter.cloned().collect()));
        };
        let opt = opt.to_ascii_lowercase();
        let allowed = matches!(opt.as_str(), "b" | "nologo" | "i")
            || opt
                .strip_prefix("t:")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            || opt.strip_prefix("job:").is_some_and(|n| !n.is_empty());
        if !allowed {
            return Err(ScriptRefusal::ForbiddenArgument);
        }
    }
    Err(ScriptRefusal::NoScript)
}

fn parse_exact(args: &[String], prefix: &[&str]) -> Result<(String, Vec<String>), ScriptRefusal> {
    if args.len() != prefix.len() + 1 {
        return Err(if args.len() <= prefix.len() {
            ScriptRefusal::NoScript
        } else {
            ScriptRefusal::ForbiddenArgument
        });
    }
    if args
        .iter()
        .zip(prefix)
        .any(|(a, p)| !a.eq_ignore_ascii_case(p))
    {
        return Err(ScriptRefusal::ForbiddenArgument);
    }
    Ok((args[prefix.len()].clone(), Vec::new()))
}

/// Whether `command_line` has chaining or redirection characters outside
/// the (first) occurrence of `script_path`. For PowerShell hosts `;` and
/// the backtick also count.
fn has_metacharacters(command_line: &str, script_path: &str, host: InterpreterHost) -> bool {
    let lower = command_line.to_ascii_lowercase();
    let path = script_path.to_ascii_lowercase();
    let rest = match lower.find(&path) {
        Some(at) if !path.is_empty() => format!("{}{}", &lower[..at], &lower[at + path.len()..]),
        _ => lower,
    };
    let powershell = matches!(
        host,
        InterpreterHost::WindowsPowerShell | InterpreterHost::PowerShell7
    );
    rest.contains(SHELL_METACHARACTERS) || (powershell && rest.contains([';', '`']))
}

/// Accepts or refuses the interpreter arguments of a launch, and finds the
/// script. Metacharacters are checked by [`evaluate_script`].
pub fn parse_script_launch(launch: ScriptLaunch<'_>) -> Result<ParsedScriptLaunch, ScriptRefusal> {
    let host = host_of(launch.image_path).ok_or(ScriptRefusal::UnknownHost)?;
    let args: Vec<String> = split_args(launch.command_line)
        .into_iter()
        .skip(1)
        .collect();
    let (script_path, script_args) = match host {
        InterpreterHost::WindowsPowerShell => {
            parse_powershell(&args, PowerShellEdition::WindowsPowerShell51)?
        }
        InterpreterHost::PowerShell7 => parse_powershell(&args, PowerShellEdition::PowerShell7)?,
        InterpreterHost::Cmd => parse_cmd(&args)?,
        InterpreterHost::WScript | InterpreterHost::CScript => parse_wsh(&args)?,
        InterpreterHost::Regedit => parse_exact(&args, &["/s"])?,
        InterpreterHost::Reg => parse_exact(&args, &["import"])?,
        InterpreterHost::Mmc => parse_exact(&args, &[])?,
    };
    if !ScriptKind::from_path(&script_path).is_some_and(|k| k.runs_on(host)) {
        return Err(ScriptRefusal::KindMismatch);
    }
    Ok(ParsedScriptLaunch {
        host,
        script_path,
        script_args,
    })
}

const fn default_true() -> bool {
    true
}

/// An elevated script rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptRule {
    /// Stable rule ID.
    pub id: String,
    /// Elevate or block.
    #[serde(default)]
    pub action: TargetAction,
    /// The script's absolute path.
    pub path: String,
    /// The script's SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The script's verified signer, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// The interpreter host.
    pub interpreter: InterpreterHost,
    /// The interpreter's exact absolute path.
    pub interpreter_path: String,
    /// Refuse chaining and redirection characters.
    #[serde(default = "default_true")]
    pub restrict_shell_metacharacters: bool,
}

impl ScriptRule {
    /// Checks the rule: absolute, non-user-writable script and interpreter
    /// paths, a script kind the interpreter runs, and a hash or signer pin
    /// (`.reg` files cannot be signed, so they need a hash).
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        if !crate::trust::is_absolute_windows_path(&self.path) || is_mutable_location(&self.path) {
            return Err(TargetError::new(
                "path",
                "must be absolute and not user-writable",
            ));
        }
        let kind = ScriptKind::from_path(&self.path)
            .ok_or(TargetError::new("path", "not a script type"))?;
        if !kind.runs_on(self.interpreter) {
            return Err(TargetError::new(
                "interpreter",
                "does not run this script type",
            ));
        }
        if !crate::trust::is_absolute_windows_path(&self.interpreter_path)
            || is_mutable_location(&self.interpreter_path)
            || !file_name(&self.interpreter_path).eq_ignore_ascii_case(self.interpreter.file_name())
        {
            return Err(TargetError::new(
                "interpreter_path",
                "must be the host's absolute, protected path",
            ));
        }
        if self.sha256.as_deref().is_some_and(|h| !is_sha256_hex(h)) {
            return Err(TargetError::new("sha256", "not a SHA-256 digest"));
        }
        let pinned = self.sha256.is_some() || (self.publisher.is_some() && kind != ScriptKind::Reg);
        if !pinned {
            return Err(TargetError::new("sha256", "needs a hash or a signer"));
        }
        Ok(())
    }
}

/// What the agent read about the script file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptFacts {
    /// Its SHA-256, in hex.
    pub sha256: String,
    /// The signer of a valid Authenticode or catalog signature, if any.
    pub publisher: Option<String>,
    /// Whether a non-administrator can write it or a folder above it.
    pub user_writable: bool,
    /// Its number of non-empty lines (for the `.ps1` script/command split).
    pub line_count: usize,
}

/// The outcome of [`evaluate_script`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptDecision {
    /// Not an interpreter launch, or no rule names the script.
    NoMatch,
    /// Elevate the interpreter with exactly this script.
    Elevate {
        /// The matching rule.
        rule_id: String,
        /// The parsed launch.
        launch: ParsedScriptLaunch,
    },
    /// A block rule names the script.
    Blocked {
        /// The matching rule.
        rule_id: String,
    },
    /// Refused.
    Refused {
        /// The rule that named the script, if the launch got that far.
        rule_id: Option<String>,
        /// Why.
        reason: ScriptRefusal,
    },
}

/// Evaluates script rules for a launch. `facts` describe the file at the
/// parsed script path.
#[must_use]
pub fn evaluate_script(
    rules: &[ScriptRule],
    launch: ScriptLaunch<'_>,
    facts: &ScriptFacts,
) -> ScriptDecision {
    let parsed = match parse_script_launch(launch) {
        Ok(p) => p,
        Err(ScriptRefusal::UnknownHost) => return ScriptDecision::NoMatch,
        Err(reason) => {
            return ScriptDecision::Refused {
                rule_id: None,
                reason,
            };
        }
    };
    let script = normalize_path(&parsed.script_path);
    let usable: Vec<&ScriptRule> = rules
        .iter()
        .filter(|r| r.validate().is_ok() && normalize_path(&r.path) == script)
        .collect();
    if let Some(block) = usable.iter().find(|r| r.action == TargetAction::Block) {
        return ScriptDecision::Blocked {
            rule_id: block.id.clone(),
        };
    }
    let Some(rule) = usable.first() else {
        return ScriptDecision::NoMatch;
    };
    let refuse = |reason| ScriptDecision::Refused {
        rule_id: Some(rule.id.clone()),
        reason,
    };
    if rule.interpreter != parsed.host
        || normalize_path(&rule.interpreter_path) != normalize_path(launch.image_path)
    {
        return refuse(ScriptRefusal::InterpreterNotPinned);
    }
    if rule.restrict_shell_metacharacters
        && has_metacharacters(launch.command_line, &parsed.script_path, parsed.host)
    {
        return refuse(ScriptRefusal::ShellMetacharacters);
    }
    if ScriptKind::from_path(&parsed.script_path) == Some(ScriptKind::Ps1) && facts.line_count < 2 {
        return refuse(ScriptRefusal::SingleLineScript);
    }
    if facts.user_writable {
        return refuse(ScriptRefusal::MutableScript);
    }
    let pinned = rule
        .sha256
        .as_deref()
        .is_none_or(|h| h.eq_ignore_ascii_case(&facts.sha256))
        && opt_glob(rule.publisher.as_ref(), facts.publisher.as_deref());
    if !pinned {
        return refuse(ScriptRefusal::NotPinned);
    }
    ScriptDecision::Elevate {
        rule_id: rule.id.clone(),
        launch: parsed,
    }
}

// ---------------------------------------------------------------------------
// Packaged apps
// ---------------------------------------------------------------------------

/// What a packaged app rule does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackagedAppAction {
    /// Refuse elevation of the app's processes.
    #[default]
    BlockElevation,
    /// Elevate the app's full-trust process when it asks for elevation.
    ElevateIfRequired,
}

/// A packaged app rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagedAppRule {
    /// Stable rule ID.
    pub id: String,
    /// What it does.
    #[serde(default)]
    pub action: PackagedAppAction,
    /// The package family name (`Name_PublisherId`), with wildcards.
    pub package_family_name: String,
    /// The package publisher (certificate subject), with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_publisher: Option<String>,
    /// The package version range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<VersionRange>,
    /// Capabilities the package must all declare.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

impl PackagedAppRule {
    /// Checks the rule. A family name without wildcards must end in a
    /// 13-character publisher ID; an elevate rule needs the publisher.
    pub fn validate(&self) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        let pfn = &self.package_family_name;
        let wildcard = pfn.contains(['*', '?']);
        let well_formed = pfn.rsplit_once('_').is_some_and(|(name, id)| {
            !name.is_empty() && id.len() == 13 && id.bytes().all(|b| b.is_ascii_alphanumeric())
        });
        if pfn.trim().is_empty() || (!wildcard && !well_formed) {
            return Err(TargetError::new(
                "package_family_name",
                "not a package family name",
            ));
        }
        if self.action == PackagedAppAction::ElevateIfRequired && self.package_publisher.is_none() {
            return Err(TargetError::new(
                "package_publisher",
                "an elevate rule must name the publisher",
            ));
        }
        if let Some(range) = &self.package_version {
            range.validate("package_version")?;
        }
        Ok(())
    }

    fn matches(&self, facts: &PackagedAppFacts) -> bool {
        glob(&self.package_family_name, &facts.package_family_name)
            && opt_glob(self.package_publisher.as_ref(), Some(&facts.publisher))
            && self
                .package_version
                .as_ref()
                .is_none_or(|r| r.contains(&facts.version))
            && self
                .capabilities
                .iter()
                .all(|c| facts.capabilities.iter().any(|f| f.eq_ignore_ascii_case(c)))
    }
}

/// What the agent read about a packaged app's process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagedAppFacts {
    /// The package family name.
    pub package_family_name: String,
    /// The package publisher (certificate subject).
    pub publisher: String,
    /// The package version.
    pub version: String,
    /// Declared capabilities.
    pub capabilities: Vec<String>,
    /// Whether the process runs as full trust.
    pub full_trust: bool,
}

/// The outcome of [`evaluate_packaged_app`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackagedAppDecision {
    /// No rule matches.
    NoMatch,
    /// Elevate the full-trust process.
    Elevate {
        /// The matching rule.
        rule_id: String,
    },
    /// Elevation is blocked.
    Blocked {
        /// The matching rule.
        rule_id: String,
    },
    /// An elevate rule matches, but the process is not full trust, so
    /// the OS cannot elevate it.
    NotFullTrust {
        /// The matching rule.
        rule_id: String,
    },
}

/// Evaluates packaged app rules: a block wins over an elevate.
#[must_use]
pub fn evaluate_packaged_app(
    rules: &[PackagedAppRule],
    facts: &PackagedAppFacts,
) -> PackagedAppDecision {
    let usable = || {
        rules
            .iter()
            .filter(|r| r.validate().is_ok() && r.matches(facts))
    };
    if let Some(block) = usable().find(|r| r.action == PackagedAppAction::BlockElevation) {
        return PackagedAppDecision::Blocked {
            rule_id: block.id.clone(),
        };
    }
    match usable().next() {
        None => PackagedAppDecision::NoMatch,
        Some(rule) if !facts.full_trust => PackagedAppDecision::NotFullTrust {
            rule_id: rule.id.clone(),
        },
        Some(rule) => PackagedAppDecision::Elevate {
            rule_id: rule.id.clone(),
        },
    }
}
