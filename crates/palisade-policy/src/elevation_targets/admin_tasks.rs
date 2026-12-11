//! Named OS admin tasks: control panel applets, console snap-ins and
//! system tools (#152).
//!
//! The catalogue maps each task to the **exact** command lines that open
//! it: `mmc.exe <system32>\<snap-in>.msc`, `control.exe /name <canonical
//! name>`, `control.exe <applet>.cpl`, `rundll32.exe
//! shell32.dll,Control_RunDLL <applet>.cpl`, and the task's own system
//! tool. A rule names a task (`admin_task: device_manager`), and the host
//! is elevated only for a command line that normalises to one of that
//! task's forms. A shell host (`explorer.exe`, `mmc.exe`, `control.exe`,
//! `rundll32.exe`, the settings admin-flow host) with any other command
//! line is refused: it is never elevated wholesale.
//!
//! Matching follows `CommandLineToArgvW` splitting
//! ([`crate::context::cmdline::split_args`]), lowercases the
//! arguments, and rewrites paths under the system root to `%sys%\`
//! (`System32`), `%wow%\` (`SysWOW64`) and `%win%\` (the root itself).
//! Snap-in files must be fully qualified in `System32`: a bare `.msc` name
//! could be found in a user-writable working folder. Applet names may be
//! bare, as the shell finds them in `System32`. Every other token must be
//! equal, and the token count must be equal: no extra arguments.
//!
//! An elevated `control.exe` may hand its work to a child process; the
//! child token rules (#154) keep that child to the same task.

use serde::{Deserialize, Serialize};

use super::os_ids::CANONICAL_NAME_PREFIX;
use super::{TargetAction, TargetError, file_name, glob, is_mutable_location, normalize_path};
use crate::context::cmdline::split_args;

/// The catalogue version. Bump it when an entry or form changes, so the
/// signed policy records which catalogue it was written against.
pub const CATALOGUE_VERSION: u32 = 1;

/// The most tools a tray palette may hold.
pub const MAX_PALETTE_TOOLS: usize = 24;

/// The `launch_source` of a palette launch.
pub const TRAY_TOOL_LAUNCH_SOURCE: &str = "tray_tool";

/// The earliest build the catalogue targets.
const BASE_BUILD: u32 = 10240;

/// The sub-action of a task's plain "open" forms.
pub const OPEN: &str = "open";

/// How risky elevating a task is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Changes to one device's settings.
    Low,
    /// Changes with wider effect (drivers, services, networking).
    Medium,
    /// Changes to security boundaries (accounts, policy, certificates).
    High,
}

/// What kind of command line a [`LaunchForm`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LaunchKind {
    /// `mmc.exe %sys%\<target>`.
    Msc,
    /// `control.exe /name <prefix><target> [/page <args>]`.
    CanonicalName,
    /// `control.exe <target><args>` and `rundll32.exe
    /// shell32.dll,Control_RunDLL <target><args>`.
    Cpl,
    /// `control.exe <target>`, a control keyword such as `printers`.
    ControlArg,
    /// `rundll32.exe <target>,<args>`: the entry point and its arguments.
    RunDll,
    /// `<target> <args>`: a system tool, relative to `System32` unless it
    /// starts with `%wow%\` or `%win%\`.
    Exe,
}

/// One command line that opens a task. `{drive}` in `args` matches one
/// drive letter and colon.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LaunchForm {
    /// The kind of command line.
    pub kind: LaunchKind,
    /// The snap-in, canonical name, applet, keyword, DLL or program.
    pub target: &'static str,
    /// The rest, as described on [`LaunchKind`].
    pub args: &'static str,
    /// The sub-action this form performs; [`OPEN`] for plain opening.
    pub sub_action: &'static str,
}

pub(super) const fn form(kind: LaunchKind, target: &'static str, args: &'static str) -> LaunchForm {
    LaunchForm {
        kind,
        target,
        args,
        sub_action: OPEN,
    }
}
pub(super) const fn msc(file: &'static str) -> LaunchForm {
    form(LaunchKind::Msc, file, "")
}
pub(super) const fn cname(name: &'static str) -> LaunchForm {
    form(LaunchKind::CanonicalName, name, "")
}
pub(super) const fn cpl(file: &'static str, extra: &'static str) -> LaunchForm {
    form(LaunchKind::Cpl, file, extra)
}
pub(super) const fn carg(arg: &'static str) -> LaunchForm {
    form(LaunchKind::ControlArg, arg, "")
}
pub(super) const fn dll(file: &'static str, entry: &'static str) -> LaunchForm {
    form(LaunchKind::RunDll, file, entry)
}
pub(super) const fn exe(image: &'static str, args: &'static str) -> LaunchForm {
    form(LaunchKind::Exe, image, args)
}

impl LaunchForm {
    pub(super) const fn sub(self, sub_action: &'static str) -> Self {
        Self { sub_action, ..self }
    }

    /// The `(host image, argument tokens)` pairs this form accepts, in
    /// normalised form.
    pub(crate) fn expected(&self) -> Vec<(String, Vec<String>)> {
        let target = self.target.to_ascii_lowercase();
        let args = self.args.to_ascii_lowercase();
        let words = |s: &str| s.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
        let host = |name: &str| format!(r"%sys%\{name}");
        match self.kind {
            LaunchKind::Msc => vec![(host("mmc.exe"), vec![format!(r"%sys%\{target}")])],
            LaunchKind::CanonicalName => {
                let mut t = vec![
                    "/name".to_owned(),
                    format!("{}{target}", CANONICAL_NAME_PREFIX.to_ascii_lowercase()),
                ];
                if !args.is_empty() {
                    t.extend(["/page".to_owned(), args]);
                }
                vec![(host("control.exe"), t)]
            }
            LaunchKind::Cpl => {
                let applet = format!("{target}{args}");
                vec![
                    (host("control.exe"), vec![applet.clone()]),
                    (
                        host("rundll32.exe"),
                        vec!["shell32.dll,control_rundll".to_owned(), applet],
                    ),
                ]
            }
            LaunchKind::ControlArg => vec![(host("control.exe"), vec![target])],
            LaunchKind::RunDll => {
                let mut w = words(&args);
                let entry = if w.is_empty() {
                    String::new()
                } else {
                    w.remove(0)
                };
                let mut t = vec![format!("{target},{entry}")];
                t.extend(w);
                vec![(host("rundll32.exe"), t)]
            }
            LaunchKind::Exe => {
                let image = if target.starts_with('%') {
                    target
                } else {
                    host(&target)
                };
                vec![(image, words(&args))]
            }
        }
    }
}

/// One catalogued admin task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminTask {
    /// Stable numeric ID.
    pub id: u16,
    /// Stable slug, used in rules.
    pub slug: &'static str,
    /// Display name.
    pub display_name: &'static str,
    /// Lowest OS build it applies to.
    pub min_build: u32,
    /// Highest OS build it applies to, if any.
    pub max_build: Option<u32>,
    /// Only on server editions (or with the server tools installed).
    pub server_only: bool,
    /// Elevation risk.
    pub risk: Risk,
    /// Every known command line that opens it; the first is the one the
    /// tray palette launches.
    pub forms: &'static [LaunchForm],
}

impl AdminTask {
    /// Whether the task applies to `build`, on a server when `server`.
    #[must_use]
    pub fn applies_to(&self, build: u32, server: bool) -> bool {
        build >= self.min_build
            && self.max_build.is_none_or(|max| build <= max)
            && (server || !self.server_only)
    }

    /// The sub-actions of the task's forms, deduplicated, in order.
    #[must_use]
    pub fn sub_actions(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for f in self.forms {
            if !out.contains(&f.sub_action) {
                out.push(f.sub_action);
            }
        }
        out
    }

    /// The command line that opens the task (its first form), for the
    /// broker to launch. `{drive}` becomes `system_drive`. `None` for a
    /// task with no forms.
    #[must_use]
    pub fn launch(&self, system: &SystemDir, system_drive: &str) -> Option<HostLaunch> {
        let first = *self.forms.first()?;
        let mut parts = first.expected().swap_remove(0);
        let image = system.expand(&parts.0);
        for t in &mut parts.1 {
            if t == "{drive}" {
                system_drive.clone_into(t);
            } else if t.starts_with('%') {
                *t = system.expand(t);
            } else if first.kind == LaunchKind::CanonicalName
                && t.starts_with(&CANONICAL_NAME_PREFIX.to_ascii_lowercase())
            {
                *t = format!("{CANONICAL_NAME_PREFIX}{}", first.target);
            }
        }
        Some(HostLaunch {
            image,
            args: parts.1,
            launch_source: TRAY_TOOL_LAUNCH_SOURCE,
        })
    }
}

/// A command line for the broker to start elevated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostLaunch {
    /// The full image path.
    pub image: String,
    /// The arguments.
    pub args: Vec<String>,
    /// The `launch_source` the broker records.
    pub launch_source: &'static str,
}

/// The OS system root, for path normalisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemDir {
    root: String,
}

impl SystemDir {
    /// The system root, such as `C:\Windows`.
    #[must_use]
    pub fn new(root: &str) -> Self {
        Self {
            root: normalize_path(root).trim_end_matches('\\').to_owned(),
        }
    }

    /// Rewrites one argument token: lowercased; a path under the system
    /// root (or `%windir%`/`%systemroot%`) becomes `%sys%\...`, `%wow%\...`
    /// or `%win%\...`. Tokens that are not paths are only lowercased.
    #[must_use]
    pub fn normalize_token(&self, token: &str) -> String {
        let lower = token.trim().to_ascii_lowercase();
        let is_path = lower.contains('\\')
            || (lower.len() > 2
                && lower.as_bytes()[0].is_ascii_alphabetic()
                && lower.as_bytes()[1] == b':'
                && lower.as_bytes()[2] == b'/');
        if !is_path {
            return lower;
        }
        let mut p = normalize_path(&lower);
        for var in [r"%windir%\", r"%systemroot%\"] {
            if let Some(rest) = p.strip_prefix(var) {
                p = format!(r"{}\{rest}", self.root);
            }
        }
        let Some(rest) = p
            .strip_prefix(self.root.as_str())
            .and_then(|r| r.strip_prefix('\\'))
        else {
            return p;
        };
        for (dir, var) in [
            (r"system32\", r"%sys%\"),
            (r"sysnative\", r"%sys%\"),
            (r"syswow64\", r"%wow%\"),
        ] {
            if let Some(tail) = rest.strip_prefix(dir) {
                return format!("{var}{tail}");
            }
        }
        format!(r"%win%\{rest}")
    }

    /// Expands a `%sys%\`, `%wow%\` or `%win%\` token back to a full path.
    #[must_use]
    pub fn expand(&self, token: &str) -> String {
        for (var, dir) in [
            (r"%sys%\", r"\system32\"),
            (r"%wow%\", r"\syswow64\"),
            (r"%win%\", r"\"),
        ] {
            if let Some(rest) = token.strip_prefix(var) {
                return format!("{}{dir}{rest}", self.root);
            }
        }
        token.to_owned()
    }
}

/// Hosts that are never elevated except for an exact catalogued command
/// line.
const SHELL_HOSTS: &[&str] = &[
    "explorer.exe",
    "mmc.exe",
    "control.exe",
    "rundll32.exe",
    "systemsettingsadminflows.exe",
];

/// Whether `image` (a path or file name) is a shell host that is never
/// elevated wholesale.
#[must_use]
pub fn is_shell_host(image: &str) -> bool {
    let name = file_name(image).to_ascii_lowercase();
    SHELL_HOSTS.contains(&name.as_str())
}

/// A command line in normalised form: the image token and the argument
/// tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    /// The normalised image path.
    pub image: String,
    /// The image's file name, lowercased.
    pub host: String,
    /// The normalised argument tokens.
    pub args: Vec<String>,
}

/// Normalises a launch: `image_path` is the process image (authoritative),
/// `command_line` the full command line (its program name is skipped).
#[must_use]
pub fn canonical_invocation(
    image_path: &str,
    command_line: &str,
    system: &SystemDir,
) -> Invocation {
    let image = system.normalize_token(image_path);
    let host = file_name(&image).to_owned();
    let mut raw: Vec<String> = split_args(command_line).into_iter().skip(1).collect();
    if host == "rundll32.exe" {
        // `dll, entry` and `dll,entry` are the same call: rejoin the tokens
        // and drop white space around the commas.
        let joined = raw.join(" ");
        let collapsed = joined
            .split(',')
            .map(str::trim)
            .collect::<Vec<_>>()
            .join(",");
        raw = collapsed.split_whitespace().map(str::to_owned).collect();
    }
    let mut args: Vec<String> = raw.iter().map(|t| system.normalize_token(t)).collect();
    match host.as_str() {
        "mmc.exe" => {
            if args.last().is_some_and(|a| a == "/s" || a == "-s") {
                args.pop();
            }
        }
        "control.exe" | "rundll32.exe" => {
            for a in &mut args {
                if let Some(rest) = a.strip_prefix(r"%sys%\") {
                    *a = rest.to_owned();
                }
            }
        }
        _ => {}
    }
    Invocation { image, host, args }
}

fn tokens_match(expected: &[String], actual: &[String]) -> bool {
    expected.len() == actual.len()
        && expected.iter().zip(actual).all(|(e, a)| {
            if e == "{drive}" {
                a.len() == 2 && a.as_bytes()[0].is_ascii_alphabetic() && a.as_bytes()[1] == b':'
            } else {
                e == a
            }
        })
}

fn is_system_image(image: &str) -> bool {
    image.starts_with(r"%sys%\") || image.starts_with(r"%wow%\")
}

/// The task and form an invocation opens, if any.
#[must_use]
pub fn match_invocation<'a>(
    catalogue: &'a [AdminTask],
    inv: &Invocation,
) -> Option<(&'a AdminTask, &'a LaunchForm)> {
    catalogue.iter().find_map(|task| {
        task.forms
            .iter()
            .find(|f| {
                // A 32-bit caller starts the `SysWOW64` copy of a shell
                // host; a system tool must be the exact copy catalogued.
                let wow_ok = f.kind != LaunchKind::Exe;
                f.expected().iter().any(|(image, tokens)| {
                    (image == &inv.image
                        || (wow_ok
                            && image
                                .strip_prefix(r"%sys%\")
                                .is_some_and(|n| inv.image == format!(r"%wow%\{n}"))))
                        && tokens_match(tokens, &inv.args)
                })
            })
            .map(|f| (task, f))
    })
}

/// The task and form a command line opens, if any.
#[must_use]
pub fn match_admin_task<'a>(
    catalogue: &'a [AdminTask],
    image_path: &str,
    command_line: &str,
    system: &SystemDir,
) -> Option<(&'a AdminTask, &'a LaunchForm)> {
    match_invocation(
        catalogue,
        &canonical_invocation(image_path, command_line, system),
    )
}

/// A task by slug or numeric ID.
#[must_use]
pub fn find_task<'a>(catalogue: &'a [AdminTask], key: &str) -> Option<&'a AdminTask> {
    let key = key.trim();
    catalogue
        .iter()
        .find(|t| t.slug.eq_ignore_ascii_case(key) || key.parse::<u16>().is_ok_and(|n| n == t.id))
}

/// A rule naming an admin task.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminTaskRule {
    /// Stable rule ID.
    pub id: String,
    /// The task's slug or numeric ID.
    pub admin_task: String,
    /// Elevate or block.
    #[serde(default)]
    pub action: TargetAction,
    /// The sub-actions allowed (such as `remote` or `suspend`). Empty
    /// allows every form of the task.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sub_actions: Vec<String>,
}

impl AdminTaskRule {
    /// An elevate rule for `task`.
    #[must_use]
    pub fn new(id: &str, task: &str) -> Self {
        Self {
            id: id.to_owned(),
            admin_task: task.to_owned(),
            action: TargetAction::Elevate,
            sub_actions: Vec::new(),
        }
    }

    /// Checks the rule against the catalogue.
    pub fn validate(&self, catalogue: &[AdminTask]) -> Result<(), TargetError> {
        if self.id.trim().is_empty() {
            return Err(TargetError::new("id", "must not be empty"));
        }
        let task = find_task(catalogue, &self.admin_task)
            .ok_or(TargetError::new("admin_task", "not in the catalogue"))?;
        let known = task.sub_actions();
        if self
            .sub_actions
            .iter()
            .any(|s| !known.iter().any(|k| k.eq_ignore_ascii_case(s)))
        {
            return Err(TargetError::new(
                "sub_actions",
                "not a sub-action of the task",
            ));
        }
        Ok(())
    }

    fn allows(&self, sub_action: &str) -> bool {
        self.sub_actions.is_empty()
            || self
                .sub_actions
                .iter()
                .any(|s| s.eq_ignore_ascii_case(sub_action))
    }
}

/// The running OS, for task applicability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsFacts {
    /// The OS build number.
    pub build: u32,
    /// Whether it is a server edition.
    pub server: bool,
}

/// The outcome of an admin task evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminTaskDecision {
    /// Not a catalogued task, and not a shell host: other rules decide.
    NoMatch,
    /// Elevate the host for exactly this command line.
    Elevate {
        /// The matching rule.
        rule_id: String,
        /// The task's slug (or `custom` for a custom console rule).
        task: String,
        /// The form's sub-action.
        sub_action: String,
    },
    /// A block rule matches.
    Blocked {
        /// The matching rule.
        rule_id: String,
        /// The task's slug.
        task: String,
    },
    /// A shell host with a command line that is not a catalogued task:
    /// never elevated wholesale.
    ShellHostRefused {
        /// The host's file name.
        host: String,
    },
    /// A shell host or tool that is not the system's own copy.
    NotSystemHost {
        /// The normalised image path.
        image: String,
    },
    /// The task does not apply to this OS.
    NotApplicable {
        /// The task's slug.
        task: String,
    },
    /// The task matches but the rule does not allow this sub-action.
    SubActionNotAllowed {
        /// The matching rule.
        rule_id: String,
        /// The refused sub-action.
        sub_action: String,
    },
    /// A catalogued task with no rule for it.
    NoRule {
        /// The task's slug.
        task: String,
    },
}

/// Evaluates admin task rules for a launch.
#[must_use]
pub fn evaluate_admin_task(
    rules: &[AdminTaskRule],
    catalogue: &[AdminTask],
    image_path: &str,
    command_line: &str,
    system: &SystemDir,
    os: OsFacts,
) -> AdminTaskDecision {
    let inv = canonical_invocation(image_path, command_line, system);
    let shell = SHELL_HOSTS.contains(&inv.host.as_str());
    if shell && !is_system_image(&inv.image) {
        return AdminTaskDecision::NotSystemHost { image: inv.image };
    }
    let Some((task, form)) = match_invocation(catalogue, &inv) else {
        return if shell {
            AdminTaskDecision::ShellHostRefused { host: inv.host }
        } else {
            AdminTaskDecision::NoMatch
        };
    };
    let slug = task.slug.to_owned();
    if !task.applies_to(os.build, os.server) {
        return AdminTaskDecision::NotApplicable { task: slug };
    }
    let usable = || {
        rules.iter().filter(|r| {
            r.validate(catalogue).is_ok()
                && find_task(catalogue, &r.admin_task).is_some_and(|t| t.id == task.id)
        })
    };
    if let Some(block) = usable().find(|r| r.action == TargetAction::Block) {
        return AdminTaskDecision::Blocked {
            rule_id: block.id.clone(),
            task: slug,
        };
    }
    let mut refused = None;
    for rule in usable() {
        if rule.allows(form.sub_action) {
            return AdminTaskDecision::Elevate {
                rule_id: rule.id.clone(),
                task: slug,
                sub_action: form.sub_action.to_owned(),
            };
        }
        refused.get_or_insert_with(|| rule.id.clone());
    }
    match refused {
        Some(rule_id) => AdminTaskDecision::SubActionNotAllowed {
            rule_id,
            sub_action: form.sub_action.to_owned(),
        },
        None => AdminTaskDecision::NoRule { task: slug },
    }
}

// ---------------------------------------------------------------------------
// Custom snap-ins and applets
// ---------------------------------------------------------------------------

/// A rule for a custom `.msc` or `.cpl`, matched by the console file's
/// hash or signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomConsoleRule {
    /// Stable rule ID.
    pub id: String,
    /// Elevate or block.
    #[serde(default)]
    pub action: TargetAction,
    /// The absolute path of the `.msc` or `.cpl`.
    pub path: String,
    /// Its SHA-256, in hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Its verified signer, with wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

impl CustomConsoleRule {
    /// Checks the rule: an absolute `.msc`/`.cpl` path outside user-writable
    /// locations, pinned by hash or publisher.
    pub fn validate(&self) -> Result<(), TargetError> {
        let ext = self.path.to_ascii_lowercase();
        if !crate::trust::is_absolute_windows_path(&self.path)
            || !(ext.ends_with(".msc") || ext.ends_with(".cpl"))
        {
            return Err(TargetError::new(
                "path",
                "must be an absolute .msc or .cpl path",
            ));
        }
        if is_mutable_location(&self.path) {
            return Err(TargetError::new("path", "is in a user-writable location"));
        }
        if self
            .sha256
            .as_deref()
            .is_some_and(|h| !super::is_sha256_hex(h))
        {
            return Err(TargetError::new("sha256", "not a SHA-256 digest"));
        }
        if self.sha256.is_none() && self.publisher.is_none() {
            return Err(TargetError::new("sha256", "needs a hash or a publisher"));
        }
        Ok(())
    }
}

/// What the agent read about a console file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleFileFacts {
    /// Its path.
    pub path: String,
    /// Its SHA-256, in hex.
    pub sha256: String,
    /// The signer of a valid signature, if any.
    pub publisher: Option<String>,
    /// Whether a non-administrator can write it or a parent folder.
    pub user_writable: bool,
}

/// Evaluates custom console rules: the host must be the system's
/// `mmc.exe` (for `.msc`) or `control.exe`/`rundll32.exe` (for `.cpl`)
/// with exactly the rule's file, and the file must match the pin and not
/// be user-writable.
#[must_use]
pub fn evaluate_custom_console(
    rules: &[CustomConsoleRule],
    image_path: &str,
    command_line: &str,
    system: &SystemDir,
    file: &ConsoleFileFacts,
) -> AdminTaskDecision {
    let inv = canonical_invocation(image_path, command_line, system);
    if !is_system_image(&inv.image) {
        return AdminTaskDecision::NotSystemHost { image: inv.image };
    }
    let file_token = system.normalize_token(&file.path);
    let matching = rules.iter().filter(|r| {
        r.validate().is_ok() && system.normalize_token(&r.path) == file_token && {
            let msc = file_token.ends_with(".msc");
            let bare = file_token.strip_prefix(r"%sys%\").unwrap_or(&file_token);
            let expected: Vec<String> = match inv.host.as_str() {
                "mmc.exe" if msc => vec![file_token.clone()],
                "control.exe" if !msc => vec![bare.to_owned()],
                "rundll32.exe" if !msc => {
                    vec!["shell32.dll,control_rundll".to_owned(), bare.to_owned()]
                }
                _ => return false,
            };
            expected == inv.args
        }
    });
    let mut first = None;
    for rule in matching {
        if rule.action == TargetAction::Block {
            return AdminTaskDecision::Blocked {
                rule_id: rule.id.clone(),
                task: "custom".to_owned(),
            };
        }
        first.get_or_insert(rule);
    }
    let Some(rule) = first else {
        return if SHELL_HOSTS.contains(&inv.host.as_str()) {
            AdminTaskDecision::ShellHostRefused { host: inv.host }
        } else {
            AdminTaskDecision::NoMatch
        };
    };
    let pinned = rule
        .sha256
        .as_deref()
        .is_some_and(|h| h.eq_ignore_ascii_case(&file.sha256))
        || rule
            .publisher
            .as_deref()
            .is_some_and(|p| file.publisher.as_deref().is_some_and(|f| glob(p, f)));
    if file.user_writable || !pinned {
        return AdminTaskDecision::NoRule {
            task: "custom".to_owned(),
        };
    }
    AdminTaskDecision::Elevate {
        rule_id: rule.id.clone(),
        task: "custom".to_owned(),
        sub_action: OPEN.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Tray tools palette
// ---------------------------------------------------------------------------

/// One tool in the tray palette.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaletteTool {
    /// The label shown.
    pub label: String,
    /// The admin task's slug or numeric ID.
    pub admin_task: String,
    /// An optional icon reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// The admin-defined tray palette of elevated tools.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsPalette {
    /// The tools, in display order.
    pub tools: Vec<PaletteTool>,
}

impl ToolsPalette {
    /// Checks the palette: at most [`MAX_PALETTE_TOOLS`] tools, each with a
    /// label and a catalogued task.
    pub fn validate(&self, catalogue: &[AdminTask]) -> Result<(), TargetError> {
        if self.tools.len() > MAX_PALETTE_TOOLS {
            return Err(TargetError::new("tools", "more than 24 tools"));
        }
        for tool in &self.tools {
            if tool.label.trim().is_empty() {
                return Err(TargetError::new("label", "must not be empty"));
            }
            if find_task(catalogue, &tool.admin_task).is_none() {
                return Err(TargetError::new("admin_task", "not in the catalogue"));
            }
        }
        Ok(())
    }

    /// The launch for tool `index`, through the broker.
    #[must_use]
    pub fn launch(
        &self,
        index: usize,
        catalogue: &[AdminTask],
        system: &SystemDir,
        system_drive: &str,
    ) -> Option<HostLaunch> {
        let tool = self.tools.get(index)?;
        find_task(catalogue, &tool.admin_task).and_then(|t| t.launch(system, system_drive))
    }
}

/// Reads a palette from CSV: `label,admin_task[,icon]` per line, with an
/// optional header line starting `label,`. Fields are not quoted.
pub fn parse_palette_csv(text: &str) -> Result<ToolsPalette, TargetError> {
    let mut tools = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.to_ascii_lowercase().starts_with("label,") {
            continue;
        }
        let mut fields = line.split(',').map(str::trim);
        let (Some(label), Some(task)) = (fields.next(), fields.next()) else {
            return Err(TargetError::new(
                "tools",
                "expected label,admin_task[,icon]",
            ));
        };
        let icon = fields.next().filter(|i| !i.is_empty()).map(str::to_owned);
        if fields.next().is_some() {
            return Err(TargetError::new("tools", "too many fields"));
        }
        tools.push(PaletteTool {
            label: label.to_owned(),
            admin_task: task.to_owned(),
            icon,
        });
        if tools.len() > MAX_PALETTE_TOOLS {
            return Err(TargetError::new("tools", "more than 24 tools"));
        }
    }
    Ok(ToolsPalette { tools })
}

// ---------------------------------------------------------------------------
// The catalogue
// ---------------------------------------------------------------------------

pub(super) const fn task(
    id: u16,
    slug: &'static str,
    display_name: &'static str,
    risk: Risk,
    forms: &'static [LaunchForm],
) -> AdminTask {
    AdminTask {
        id,
        slug,
        display_name,
        min_build: BASE_BUILD,
        max_build: None,
        server_only: false,
        risk,
        forms,
    }
}

pub(super) const fn server(t: AdminTask) -> AdminTask {
    AdminTask {
        server_only: true,
        ..t
    }
}

use Risk::{High, Low, Medium};

static CATALOGUE: &[AdminTask] = &[
    task(
        1,
        "device_manager",
        "Device Manager",
        Medium,
        &[
            msc("devmgmt.msc"),
            cname("DeviceManager"),
            cpl("hdwwiz.cpl", ""),
        ],
    ),
    task(
        2,
        "disk_management",
        "Disk Management",
        High,
        &[msc("diskmgmt.msc")],
    ),
    task(
        3,
        "computer_management",
        "Computer Management",
        High,
        &[msc("compmgmt.msc")],
    ),
    task(4, "services", "Services", Medium, &[msc("services.msc")]),
    task(
        5,
        "event_viewer",
        "Event Viewer",
        Low,
        &[msc("eventvwr.msc"), exe("eventvwr.exe", "")],
    ),
    task(
        6,
        "task_scheduler",
        "Task Scheduler",
        High,
        &[msc("taskschd.msc")],
    ),
    task(
        7,
        "local_users_groups",
        "Local Users and Groups",
        High,
        &[msc("lusrmgr.msc")],
    ),
    task(
        8,
        "local_security_policy",
        "Local Security Policy",
        High,
        &[msc("secpol.msc")],
    ),
    task(
        9,
        "group_policy_editor",
        "Local Group Policy Editor",
        High,
        &[msc("gpedit.msc")],
    ),
    task(
        10,
        "certificates_local_machine",
        "Certificates (Local Computer)",
        High,
        &[msc("certlm.msc")],
    ),
    task(
        11,
        "print_management",
        "Print Management",
        Medium,
        &[msc("printmanagement.msc")],
    ),
    task(
        12,
        "printers",
        "Devices and Printers",
        Low,
        &[cname("DevicesAndPrinters"), carg("printers")],
    ),
    task(
        13,
        "network_connections",
        "Network Connections",
        Medium,
        &[cpl("ncpa.cpl", ""), carg("netconnections")],
    ),
    task(
        14,
        "network_sharing_center",
        "Network and Sharing Center",
        Medium,
        &[
            cname("NetworkAndSharingCenter"),
            form(
                LaunchKind::CanonicalName,
                "NetworkAndSharingCenter",
                "Advanced",
            )
            .sub("advanced_sharing"),
        ],
    ),
    task(
        15,
        "firewall",
        "Firewall",
        Medium,
        &[cpl("firewall.cpl", ""), cname("WindowsFirewall")],
    ),
    task(
        16,
        "firewall_advanced",
        "Firewall with Advanced Security",
        High,
        &[msc("wf.msc")],
    ),
    task(
        17,
        "date_time",
        "Date and Time",
        Low,
        &[cpl("timedate.cpl", ""), cname("DateAndTime")],
    ),
    task(
        18,
        "region_system_locale",
        "Region (system locale)",
        Low,
        &[cpl("intl.cpl", ""), cname("RegionAndLanguage")],
    ),
    task(
        19,
        "power_options",
        "Power Options (system-wide)",
        Low,
        &[cpl("powercfg.cpl", ""), cname("PowerOptions")],
    ),
    task(
        20,
        "system_properties",
        "System Properties",
        Medium,
        &[
            cpl("sysdm.cpl", ""),
            cpl("sysdm.cpl", ",,1").sub("computer_name"),
            exe("SystemPropertiesComputerName.exe", "").sub("computer_name"),
            cpl("sysdm.cpl", ",,2").sub("hardware"),
            exe("SystemPropertiesHardware.exe", "").sub("hardware"),
            cpl("sysdm.cpl", ",,3").sub("advanced"),
            exe("SystemPropertiesAdvanced.exe", "").sub("advanced"),
            cpl("sysdm.cpl", ",,4").sub("protection"),
            exe("SystemPropertiesProtection.exe", "").sub("protection"),
        ],
    ),
    task(
        21,
        "environment_variables_system",
        "Environment Variables (system)",
        High,
        &[dll("sysdm.cpl", "EditEnvironmentVariables")],
    ),
    task(
        22,
        "programs_and_features",
        "Programs and Features",
        Medium,
        &[cpl("appwiz.cpl", ""), cname("ProgramsAndFeatures")],
    ),
    task(
        23,
        "optional_features",
        "Optional Features",
        Medium,
        &[exe("optionalfeatures.exe", ""), cpl("appwiz.cpl", ",,2")],
    ),
    task(
        24,
        "add_hardware",
        "Add Hardware",
        Medium,
        &[exe("hdwwiz.exe", "")],
    ),
    task(
        25,
        "disk_encryption",
        "Drive Encryption",
        High,
        &[
            cname("BitLockerDriveEncryption"),
            exe("manage-bde.exe", "-on {drive}").sub("enable"),
            exe("manage-bde.exe", "-protectors -disable {drive}").sub("suspend"),
            exe("manage-bde.exe", "-protectors -enable {drive}").sub("resume"),
            exe("manage-bde.exe", "-off {drive}").sub("disable"),
        ],
    ),
    task(
        26,
        "credential_manager",
        "Credential Manager (system)",
        High,
        &[cname("CredentialManager")],
    ),
    task(
        27,
        "disk_cleanup",
        "Disk Cleanup (system files)",
        Low,
        &[exe("cleanmgr.exe", ""), exe("cleanmgr.exe", "/d {drive}")],
    ),
    task(
        28,
        "optimize_drives",
        "Defragment and Optimise Drives",
        Low,
        &[exe("dfrgui.exe", "")],
    ),
    task(
        29,
        "hypervisor_manager",
        "Hypervisor Manager",
        High,
        &[msc("virtmgmt.msc")],
    ),
    server(task(
        30,
        "dns_console",
        "DNS Manager",
        High,
        &[msc("dnsmgmt.msc")],
    )),
    server(task(
        31,
        "dhcp_console",
        "DHCP Manager",
        High,
        &[msc("dhcpmgmt.msc")],
    )),
    task(
        32,
        "web_server_manager",
        "Web Server Manager",
        High,
        &[exe(r"inetsrv\InetMgr.exe", "")],
    ),
    server(task(
        33,
        "directory_users_computers",
        "Directory Users and Computers",
        High,
        &[msc("dsa.msc")],
    )),
    server(task(
        34,
        "directory_sites_services",
        "Directory Sites and Services",
        High,
        &[msc("dssite.msc")],
    )),
    server(task(
        35,
        "directory_domains_trusts",
        "Directory Domains and Trusts",
        High,
        &[msc("domain.msc")],
    )),
    task(
        36,
        "os_update_settings",
        "OS Update settings",
        Medium,
        &[cname("WindowsUpdate")],
    ),
    task(
        37,
        "performance_monitor",
        "Performance Monitor",
        Low,
        &[msc("perfmon.msc"), exe("perfmon.exe", "")],
    ),
    task(
        38,
        "resource_monitor",
        "Resource Monitor",
        Low,
        &[exe("resmon.exe", ""), exe("perfmon.exe", "/res")],
    ),
    task(
        39,
        "shared_folders",
        "Shared Folders",
        Medium,
        &[msc("fsmgmt.msc")],
    ),
    task(
        40,
        "reliability_monitor",
        "Reliability Monitor",
        Low,
        &[exe("perfmon.exe", "/rel")],
    ),
    task(
        41,
        "sound",
        "Sound (system devices)",
        Low,
        &[cpl("mmsys.cpl", ""), cname("Sound")],
    ),
    task(
        42,
        "user_accounts",
        "User Accounts (others)",
        High,
        &[
            exe("netplwiz.exe", ""),
            carg("userpasswords2"),
            cname("UserAccounts"),
        ],
    ),
    task(
        43,
        "odbc_64",
        "ODBC Data Sources (64-bit)",
        Medium,
        &[exe("odbcad32.exe", "")],
    ),
    task(
        44,
        "odbc_32",
        "ODBC Data Sources (32-bit)",
        Medium,
        &[exe(r"%wow%\odbcad32.exe", "")],
    ),
    task(
        45,
        "iscsi_initiator",
        "iSCSI Initiator",
        Medium,
        &[exe("iscsicpl.exe", ""), cname("iSCSIInitiator")],
    ),
    task(
        46,
        "remote_desktop_settings",
        "Remote Desktop settings",
        High,
        &[
            exe("SystemPropertiesRemote.exe", ""),
            cpl("sysdm.cpl", ",,5"),
        ],
    ),
    task(
        47,
        "storage_spaces",
        "Storage Spaces",
        High,
        &[cname("StorageSpaces")],
    ),
    task(
        48,
        "backup_restore",
        "Backup and Restore",
        Medium,
        &[cname("BackupAndRestoreCenter"), exe("sdclt.exe", "")],
    ),
    task(49, "recovery", "Recovery", High, &[cname("Recovery")]),
    task(
        50,
        "system_restore",
        "System Restore",
        High,
        &[exe("rstrui.exe", "")],
    ),
    task(
        51,
        "component_services",
        "Component Services",
        High,
        &[msc("comexp.msc")],
    ),
    task(
        52,
        "memory_diagnostic",
        "Memory Diagnostic",
        Low,
        &[exe("mdsched.exe", "")],
    ),
    task(
        53,
        "system_configuration",
        "System Configuration",
        High,
        &[exe("msconfig.exe", "")],
    ),
    task(
        54,
        "registry_editor",
        "Registry Editor",
        High,
        &[exe(r"%win%\regedit.exe", "")],
    ),
    task(
        55,
        "tpm_management",
        "Trusted Platform Module Management",
        High,
        &[msc("tpm.msc")],
    ),
    task(
        56,
        "authorization_manager",
        "Authorization Manager",
        High,
        &[msc("azman.msc")],
    ),
    task(
        57,
        "uac_settings",
        "User Account Control settings",
        High,
        &[exe("UserAccountControlSettings.exe", "")],
    ),
    server(task(
        58,
        "file_server_resources",
        "File Server Resource Manager",
        High,
        &[msc("fsrm.msc")],
    )),
    server(task(
        59,
        "routing_remote_access",
        "Routing and Remote Access",
        High,
        &[msc("rrasmgmt.msc")],
    )),
    server(task(
        60,
        "failover_cluster",
        "Failover Cluster Manager",
        High,
        &[msc("cluadmin.msc")],
    )),
    task(
        61,
        "indexing_options",
        "Indexing Options",
        Low,
        &[cname("IndexingOptions")],
    ),
    task(
        62,
        "color_management",
        "Colour Management (system)",
        Low,
        &[cname("ColorManagement")],
    ),
    task(
        63,
        "fonts",
        "Fonts (system-wide install)",
        Medium,
        &[cname("Fonts")],
    ),
    task(
        64,
        "print_server_properties",
        "Print Server Properties",
        Medium,
        &[dll("printui.dll", "PrintUIEntry /s")],
    ),
    task(
        65,
        "local_policy_audit",
        "Resultant Set of Policy",
        Low,
        &[msc("rsop.msc")],
    ),
];

/// The built-in admin task catalogue, version [`CATALOGUE_VERSION`].
#[must_use]
pub fn admin_task_catalogue() -> &'static [AdminTask] {
    CATALOGUE
}
