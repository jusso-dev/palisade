//! The agent side of the on-demand Explorer verb and `pal elevate` (#155).
//!
//! The shell extensions (the classic context-menu handler and the Windows 11
//! command, packaged with sparse identity) hold no policy logic. For each
//! right-click they ask the agent over IPC whether to show the verb, and
//! treat no answer within [`SHELL_IPC_TIMEOUT`] as "hidden"
//! ([`shell_answer`]). The agent answers through [`VerbService`]:
//!
//! 1. resolve a shortcut to its target ([`TargetResolver`]); the target is
//!    evaluated, never the link;
//! 2. read what the target's extension opens with ([`read_association`]),
//!    for the file-association guard;
//! 3. ask [`OnDemandPolicy::verb_visibility`], and cache the answer for
//!    [`VERB_CACHE_TTL`] ([`VerbCache`]).
//!
//! [`ElevateCommand`] is `pal elevate <path> [args]`: the same decision
//! path, with `launch_source=cli`, and the elevated program's exit code
//! passed through.

use std::collections::HashMap;
use std::time::Duration;

use palisade_core::platform::{Hive, MonotonicTime, Registry, RegistryValue};
use palisade_policy::uac_consent::{
    Association, FileType, LaunchSource, NativeRunAsHandling, OnDemandDecision, OnDemandOutcome,
    OnDemandPolicy, SHELL_IPC_TIMEOUT, UacTarget, UserKind, VERB_CACHE_TTL, VerbHidden, VerbQuery,
    VerbVisibility,
};

use crate::profile::os_ids::{EXPLORER_POLICIES, FILE_EXTS_SUFFIX};

/// The machine-wide class registrations under `HKLM`.
const MACHINE_CLASSES: &str = r"SOFTWARE\Classes";

/// The shell-side contract: the agent's answer if it came within
/// [`SHELL_IPC_TIMEOUT`], otherwise hidden. A missing answer (the agent is
/// down, or the IPC failed) is hidden too.
#[must_use]
pub fn shell_answer(elapsed: Duration, answer: Option<VerbVisibility>) -> VerbVisibility {
    match answer {
        Some(answer) if elapsed <= SHELL_IPC_TIMEOUT => answer,
        _ => VerbVisibility::fail_closed(),
    }
}

/// Validates that an extracted executable token from a `shell\open\command`
/// value is structurally well-formed and free of path traversal, shell
/// metacharacters, UNC/device prefixes, alternate data streams, or unbalanced
/// environment-variable syntax.
fn is_valid_handler_program(program: &str) -> bool {
    if program.is_empty()
        || program.trim() != program
        || program.chars().any(char::is_control)
        || program.ends_with('.')
    {
        return false;
    }
    // Reject UNC, extended-length, Win32 device, and NT object prefixes.
    if program.starts_with(r"\\")
        || program.starts_with("//")
        || program.starts_with(r"\/")
        || program.starts_with(r"/\")
        || program.starts_with(r"\??\")
        || program.starts_with("/??/")
    {
        return false;
    }
    // Reject ambiguous shell metacharacters, quotes, wildcards, and redirects.
    if program.chars().any(|c| {
        matches!(
            c,
            '"' | '\'' | '&' | '|' | ';' | '<' | '>' | '^' | '`' | '!' | '?' | '*'
        )
    }) {
        return false;
    }
    // Validate `%VAR%` environment references so stray `%` or `%1` cannot be
    // smuggled inside a handler executable path.
    let mut chars = program.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let mut var_len = 0usize;
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '%' {
                    closed = true;
                    break;
                }
                if !(next.is_ascii_alphanumeric() || matches!(next, '_' | '(' | ')' | ' ')) {
                    return false;
                }
                var_len += 1;
            }
            if !closed || var_len == 0 {
                return false;
            }
        }
    }
    // Allow `:` only as a Windows drive prefix (`C:\...` or `C:/...`).
    let bytes = program.as_bytes();
    let rest = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        &program[2..]
    } else {
        program
    };
    if rest.contains(':') {
        return false;
    }
    // Reject path traversal (`..`) across both slash forms.
    if rest.split(['\\', '/']).any(|seg| seg == "..") {
        return false;
    }
    true
}

/// The executable an `open` command runs, or that the file runs itself.
///
/// Fails closed to [`Association::Unknown`] on malformed quoting, path
/// traversal (`..`), UNC/device prefixes, alternate data streams, or ambiguous
/// shell metacharacters. Unquoted commands take only the first
/// whitespace-delimited token rather than slicing at an embedded `.exe`
/// substring, preventing `wscript.exe.com` and `wscript.exe\..\..\evil.exe`
/// association-guard bypasses.
#[must_use]
pub fn parse_open_command(command: &str) -> Association<'_> {
    let command = command.trim();
    if command.is_empty() || command.chars().any(char::is_control) {
        return Association::Unknown;
    }
    let program = if let Some(rest) = command.strip_prefix('"') {
        let Some((quoted, tail)) = rest.split_once('"') else {
            return Association::Unknown;
        };
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return Association::Unknown;
        }
        quoted
    } else {
        let Some(token) = command.split_whitespace().next() else {
            return Association::Unknown;
        };
        token
    };
    if program == "%1" {
        return Association::SelfExecuting;
    }
    if !is_valid_handler_program(program) {
        return Association::Unknown;
    }
    Association::Handler(program)
}

/// Reads a string value, or `None`.
fn string(registry: &dyn Registry, hive: Hive, path: &str, name: &str) -> Option<String> {
    match registry.value(hive, path, name) {
        Ok(Some(RegistryValue::String(s) | RegistryValue::ExpandString(s))) if !s.is_empty() => {
            Some(s)
        }
        _ => None,
    }
}

/// Reads `<root>\<name>` from the user's classes, then the machine's.
fn class_value(registry: &dyn Registry, sid: &str, path: &str) -> Option<String> {
    string(registry, Hive::Users, &format!(r"{sid}_Classes\{path}"), "").or_else(|| {
        string(
            registry,
            Hive::LocalMachine,
            &format!(r"{MACHINE_CLASSES}\{path}"),
            "",
        )
    })
}

/// The `open` command of `extension` for the user `sid`: the user's choice
/// first, then the user's and the machine's class registrations. `None`
/// when it cannot be read, which the guard treats as a mismatch.
#[must_use]
pub fn read_association(registry: &dyn Registry, sid: &str, extension: &str) -> Option<String> {
    let prog_id = string(
        registry,
        Hive::Users,
        &format!(r"{sid}\{FILE_EXTS_SUFFIX}\{extension}\UserChoice"),
        "ProgId",
    )
    .or_else(|| class_value(registry, sid, extension))?;
    class_value(registry, sid, &format!(r"{prog_id}\shell\open\command"))
}

/// What the agent knows about a file, from the event pipeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetFacts {
    /// The SHA-256, as hex.
    pub sha256: Option<String>,
    /// The signing publisher, if the signature is valid.
    pub publisher: Option<String>,
    /// Whether it has a valid signature.
    pub signed: bool,
    /// The display name from the version resource.
    pub program: Option<String>,
}

impl TargetFacts {
    /// `path` as a policy target with these facts.
    #[must_use]
    pub fn target<'a>(&'a self, path: &'a str) -> UacTarget<'a> {
        UacTarget {
            sha256: self.sha256.as_deref(),
            publisher: self.publisher.as_deref(),
            signed: self.signed,
            program: self.program.as_deref(),
            ..UacTarget::image(path)
        }
    }
}

/// Resolves shortcuts and describes files.
pub trait TargetResolver {
    /// A shortcut's target path, or `None` if it cannot be resolved.
    fn resolve_link(&self, link: &str) -> Option<String>;
    /// What is known about `path`.
    fn facts(&self, path: &str) -> TargetFacts;
}

/// A cache key: who asked about which item.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    sid: String,
    item: String,
    locale: String,
}

/// Verb visibility answers, kept for [`VERB_CACHE_TTL`].
#[derive(Debug, Default)]
pub struct VerbCache {
    entries: HashMap<CacheKey, (MonotonicTime, VerbVisibility)>,
}

/// The most answers the cache keeps; past this it is cleared.
pub const VERB_CACHE_MAX: usize = 4096;

impl VerbCache {
    /// The cached answer, if still fresh at `now`.
    fn get(&self, key: &CacheKey, now: MonotonicTime) -> Option<&VerbVisibility> {
        let ttl = u64::try_from(VERB_CACHE_TTL.as_micros()).unwrap_or(u64::MAX);
        self.entries
            .get(key)
            .filter(|(at, _)| now.0.saturating_sub(at.0) < ttl)
            .map(|(_, v)| v)
    }

    fn insert(&mut self, key: CacheKey, now: MonotonicTime, answer: VerbVisibility) {
        if self.entries.len() >= VERB_CACHE_MAX {
            self.entries.clear();
        }
        self.entries.insert(key, (now, answer));
    }

    /// Drops every answer, as when the policy changes.
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// The number of answers held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One question from the shell extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShellRequest<'a> {
    /// The user's SID.
    pub sid: &'a str,
    /// Whether the user is a standard user or an admin.
    pub user: UserKind,
    /// The right-clicked item.
    pub item: &'a str,
    /// The user's UI locale.
    pub locale: &'a str,
}

/// Answers the shell extension.
#[derive(Debug)]
pub struct VerbService {
    policy: OnDemandPolicy,
    cache: VerbCache,
}

impl VerbService {
    /// A service for `policy`.
    #[must_use]
    pub fn new(policy: OnDemandPolicy) -> Self {
        Self {
            policy,
            cache: VerbCache::default(),
        }
    }

    /// Replaces the policy and drops the cached answers.
    pub fn set_policy(&mut self, policy: OnDemandPolicy) {
        self.policy = policy;
        self.cache.clear();
    }

    /// The cache, for diagnostics.
    #[must_use]
    pub const fn cache(&self) -> &VerbCache {
        &self.cache
    }

    /// Whether the verb shows for `request` at `now`.
    pub fn visibility(
        &mut self,
        registry: &dyn Registry,
        resolver: &dyn TargetResolver,
        request: &ShellRequest<'_>,
        now: MonotonicTime,
    ) -> VerbVisibility {
        let key = CacheKey {
            sid: request.sid.to_owned(),
            item: request.item.to_ascii_lowercase(),
            locale: request.locale.to_owned(),
        };
        if let Some(answer) = self.cache.get(&key, now) {
            return answer.clone();
        }
        let answer = self.compute(registry, resolver, request);
        self.cache.insert(key, now, answer.clone());
        answer
    }

    fn compute(
        &self,
        registry: &dyn Registry,
        resolver: &dyn TargetResolver,
        request: &ShellRequest<'_>,
    ) -> VerbVisibility {
        let link_path = (FileType::from_path(request.item) == Some(FileType::Lnk))
            .then(|| resolver.resolve_link(request.item))
            .flatten();
        let evaluated = link_path.as_deref().unwrap_or(request.item);
        let item_facts = resolver.facts(request.item);
        let target_facts = link_path.as_deref().map(|p| resolver.facts(p));
        let Some(file_type) = FileType::from_path(evaluated) else {
            return VerbVisibility::Hidden(VerbHidden::NotCovered);
        };
        let command = if file_type.expected_hosts().is_empty() {
            None
        } else {
            read_association(registry, request.sid, file_type.extension())
        };
        let association = command
            .as_deref()
            .map_or(Association::Unknown, parse_open_command);
        let query = VerbQuery {
            user: request.user,
            item: item_facts.target(request.item),
            link_target: link_path
                .as_deref()
                .zip(target_facts.as_ref())
                .map(|(p, f)| f.target(p)),
            association,
            locale: request.locale,
        };
        self.policy.verb_visibility(&query)
    }
}

/// A registry value the verb installation writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellPolicyValue {
    /// The key under `HKLM`.
    pub key: &'static str,
    /// The value name.
    pub name: &'static str,
    /// The DWORD to write.
    pub value: u32,
}

/// How the verbs are installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShellPlan {
    /// The extensions the Palisade verb is registered for.
    pub extensions: Vec<&'static str>,
    /// The native "Run as administrator" verb handling.
    pub native_runas: NativeRunAsHandling,
    /// Shell restriction values to write (hiding the native verb).
    pub policy_values: Vec<ShellPolicyValue>,
    /// Register the elevated "Properties" verb for files and folders.
    pub elevated_properties: bool,
}

/// The restriction value that hides the native "Run as" verbs.
pub const HIDE_RUNAS_VALUE: &str = "HideRunAsVerb";

/// How the verbs are installed for `policy`.
#[must_use]
pub fn shell_plan(policy: &OnDemandPolicy) -> ShellPlan {
    let native_runas = policy.native_runas();
    let policy_values = match native_runas {
        NativeRunAsHandling::Hide => vec![ShellPolicyValue {
            key: EXPLORER_POLICIES,
            name: HIDE_RUNAS_VALUE,
            value: 1,
        }],
        NativeRunAsHandling::Keep | NativeRunAsHandling::Override => Vec::new(),
    };
    ShellPlan {
        extensions: FileType::ALL
            .into_iter()
            .filter(|t| policy.covers(*t))
            .map(FileType::extension)
            .collect(),
        native_runas,
        policy_values,
        elevated_properties: policy.elevated_properties,
    }
}

/// Exit code: the request was refused.
pub const EXIT_BLOCKED: i32 = 5;
/// Exit code: the request waits for approval or a challenge.
pub const EXIT_PENDING: i32 = 3;
/// Exit code: the elevated launch failed.
pub const EXIT_LAUNCH_FAILED: i32 = 2;
/// Exit code: bad arguments.
pub const EXIT_USAGE: i32 = 64;

/// `pal elevate <path> [args]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevateCommand {
    /// The program, package or shortcut.
    pub path: String,
    /// Its arguments, passed through unchanged.
    pub args: Vec<String>,
}

/// Starts an elevated program and waits for it.
pub trait ElevatedLauncher {
    /// Runs `path` with `args` elevated and returns its exit code.
    ///
    /// # Errors
    ///
    /// The OS error, as text.
    fn run(
        &mut self,
        path: &str,
        args: &[String],
        reduced_profile: Option<&str>,
    ) -> Result<i32, String>;
}

/// What `pal elevate` did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElevateResult {
    /// The decision.
    pub decision: OnDemandDecision,
    /// The process exit code.
    pub exit_code: i32,
}

impl ElevateCommand {
    /// Parses the arguments after `pal elevate`.
    ///
    /// # Errors
    ///
    /// The usage text when no path is given.
    pub fn parse(args: &[String]) -> Result<Self, &'static str> {
        match args.split_first() {
            Some((path, rest)) if !path.trim().is_empty() => Ok(Self {
                path: path.clone(),
                args: rest.to_vec(),
            }),
            _ => Err("usage: pal elevate <path> [args]"),
        }
    }

    /// Decides and, if allowed, runs the command. The program's exit code
    /// is passed through.
    pub fn run(
        &self,
        policy: &OnDemandPolicy,
        user: UserKind,
        resolver: &dyn TargetResolver,
        launcher: &mut dyn ElevatedLauncher,
    ) -> ElevateResult {
        let is_link = FileType::from_path(&self.path) == Some(FileType::Lnk);
        let link_path = is_link.then(|| resolver.resolve_link(&self.path)).flatten();
        let item_facts = resolver.facts(&self.path);
        let target_facts = link_path.as_deref().map(|p| resolver.facts(p));
        let link_target = link_path
            .as_deref()
            .zip(target_facts.as_ref())
            .map(|(p, f)| f.target(p));
        let decision = policy.evaluate(
            LaunchSource::Cli,
            user,
            &item_facts.target(&self.path),
            link_target.as_ref(),
        );
        let exit_code = match (&decision.outcome, decision.launch_path.as_deref()) {
            (OnDemandOutcome::Elevate { reduced_profile }, Some(path)) => launcher
                .run(path, &self.args, reduced_profile.as_deref())
                .unwrap_or(EXIT_LAUNCH_FAILED),
            (OnDemandOutcome::Challenge | OnDemandOutcome::Request, _) => EXIT_PENDING,
            _ => EXIT_BLOCKED,
        };
        ElevateResult {
            decision,
            exit_code,
        }
    }
}
