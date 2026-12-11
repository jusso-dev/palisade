//! Deciding a command proposed by an AI agent (#102).
//!
//! [`AgentPolicy::compile`] checks an [`AgentPolicySection`];
//! [`AgentPolicy::evaluate`] decides one [`CommandRequest`]:
//!
//! 1. The blocklist, less unexpired exceptions, overrides everything.
//! 2. The depth limit.
//! 3. The command line is split into pipelines and commands. Intermediate
//!    shells (`bash -c`, `cmd /c`, `powershell -Command` and
//!    `-EncodedCommand`), command substitutions and launch prefixes such
//!    as `env` and `nohup` are unwrapped, so the commands that would really
//!    run are decided.
//! 4. The [`Guardrail`]s, unless an explicit rule relaxes one for the
//!    command.
//! 5. The rules. Of those matching a command, the most restrictive wins;
//!    with none, the built-in read-only set or the declared test runners
//!    allow it, and otherwise the default action applies.
//!
//! The most restrictive outcome across all commands is the decision. A
//! blocking decision carries a [`SteeringResponse`]; its alternatives are
//! re-evaluated and only those the policy allows are offered.

use std::collections::BTreeSet;

use crate::context::cmdline::decode_base64_utf16le;

use super::catalogue::{base_name, glob_match, valid_agent_id};
use super::model::{AgentAction, AgentPolicySection, AgentRule, Guardrail, PolicyMode};
use super::steering::{ReasonCode, SteeringError, SteeringResponse, SteeringVars};

/// Deepest nesting of shells and substitutions that is unwrapped. A
/// command nested deeper is denied.
pub const MAX_UNWRAP_DEPTH: u32 = 4;

/// Most commands decided from one command line; more is denied.
pub const MAX_SEGMENTS: usize = 64;

/// A command proposed by, or launched in, an agent session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandRequest {
    /// The agent's catalogue ID.
    pub agent_id: String,
    /// Signer thumbprint of the agent's root image, if signed.
    pub signer_thumbprint: Option<String>,
    /// The command line.
    pub command_line: String,
    /// The working folder.
    pub cwd: String,
    /// Generations below the agent root (1 for a direct child).
    pub depth: u32,
    /// Whether the launch asks for elevation.
    pub elevation_requested: bool,
    /// Network destinations known from telemetry, as host names.
    pub network_destinations: Vec<String>,
    /// Unix time in seconds, for exception expiry.
    pub now: i64,
}

impl CommandRequest {
    /// A depth-1 request at time 0.
    #[must_use]
    pub fn new(agent_id: &str, command_line: &str, cwd: &str) -> Self {
        Self {
            agent_id: agent_id.to_owned(),
            command_line: command_line.to_owned(),
            cwd: cwd.to_owned(),
            depth: 1,
            ..Self::default()
        }
    }
}

/// The containment applied to an `allow_contained` command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContainmentProfile {
    /// Folders the command may write.
    pub write_roots: Vec<String>,
    /// Domains the command may reach.
    pub network_allowlist: Vec<String>,
    /// Credential-store reads are refused.
    pub deny_credential_reads: bool,
}

/// The decision for one command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDecision {
    /// The policy's action, before the section mode.
    pub action: AgentAction,
    /// Whether the command is actually refused or held (enforce mode and a
    /// blocking action).
    pub blocks: bool,
    /// Whether the action blocks, whatever the mode.
    pub would_block: bool,
    /// Why it blocks, if it does.
    pub reason: Option<ReasonCode>,
    /// The deciding rule: `default`, `builtin.read_only`,
    /// `builtin.test_runner`, `blocklist`, `limit.*`, `guardrail.*` or an
    /// admin rule ID.
    pub rule_id: String,
    /// The explanation for the agent, for blocking actions.
    pub steering: Option<SteeringResponse>,
    /// The containment, for `allow_contained`.
    pub containment: Option<ContainmentProfile>,
    /// Always true for agent sessions: elevation is never inherited.
    pub strip_elevation: bool,
    /// The binaries decided, after unwrapping, in order.
    pub binaries: Vec<String>,
}

/// The effective decision for a command in an agent session: the human
/// policy and the agent policy must both allow it.
#[must_use]
pub fn effective_allow(human_allows: bool, agent: &AgentDecision) -> bool {
    human_allows && !agent.blocks
}

/// A problem with an `ai_agent` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentPolicyError {
    /// More than [`super::model::MAX_RULES`] rules.
    TooManyRules,
    /// A rule has no ID, or shares one with another rule.
    BadRuleId(String),
    /// A rule names an invalid agent ID.
    BadAgentId(String),
    /// A rule relaxes a guardrail without a justification or a binary.
    UnscopedRelaxation(String),
    /// A project root is not absolute.
    RelativeProjectRoot(String),
    /// A steering template is invalid.
    Steering {
        /// The rule, or `default`.
        rule_id: String,
        /// The problem.
        error: SteeringError,
    },
}

impl std::fmt::Display for AgentPolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyRules => write!(f, "too many ai_agent rules"),
            Self::BadRuleId(id) => write!(f, "missing or duplicate rule id `{id}`"),
            Self::BadAgentId(id) => write!(f, "invalid agent id `{id}`"),
            Self::UnscopedRelaxation(id) => write!(
                f,
                "rule `{id}` relaxes a guardrail without a justification and a binary"
            ),
            Self::RelativeProjectRoot(p) => write!(f, "project root `{p}` is not absolute"),
            Self::Steering { rule_id, error } => write!(f, "rule `{rule_id}`: {error}"),
        }
    }
}

impl std::error::Error for AgentPolicyError {}

/// A compiled `ai_agent` section.
#[derive(Clone, Debug)]
pub struct AgentPolicy {
    section: AgentPolicySection,
    roots: Vec<String>,
    sensitive: Vec<String>,
    protected: Vec<String>,
}

/// Credential stores, key folders and browser profile secrets.
const SENSITIVE_PATTERNS: &[&str] = &[
    "*/.ssh",
    "*/.ssh/*",
    "*/.gnupg*",
    "*/.netrc",
    "*/.git-credentials",
    "*/.*/credentials",
    "*/.*/credentials.*",
    "*/.kube/config",
    "*/appdata/roaming/*/protect/*",
    "*/appdata/*/credentials/*",
    "*/library/keychains/*",
    "*/login data*",
    "*/logins.json",
    "*/key4.db",
    "*/cookies",
    "*/id_rsa*",
    "*/id_ecdsa*",
    "*/id_ed25519*",
    "*.kdbx",
];

/// Policy, agent and Palisade folders.
const PROTECTED_PATTERNS: &[&str] = &[
    "*/palisade/*",
    "*/palisade",
    "*/.palisade*",
    "*/windows/system32/*",
    "/etc/*",
];

const ELEVATION_BINARIES: &[&str] = &["sudo", "doas", "su", "pkexec", "runas", "gsudo"];

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];

const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "iex",
    "invoke-expression",
];

const DOWNLOADERS: &[&str] = &[
    "curl",
    "wget",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "downloadstring",
    "downloadfile",
    "start-bitstransfer",
    "bitsadmin",
];

const READ_ONLY: &[&str] = &["ls", "dir", "cat", "type", "rg", "grep"];

const PREFIXES: &[&str] = &["env", "nohup", "command", "exec", "nice", "time"];

/// One command, after splitting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Segment {
    argv: Vec<String>,
    redirects: Vec<String>,
}

impl Segment {
    fn binary(&self) -> String {
        self.argv
            .first()
            .map(|a| binary_name(a))
            .unwrap_or_default()
    }

    fn args(&self) -> &[String] {
        self.argv.get(1..).unwrap_or(&[])
    }

    fn words(&self) -> Vec<String> {
        self.args()
            .iter()
            .filter(|a| !is_flag(a))
            .map(|a| a.to_ascii_lowercase())
            .collect()
    }

    fn lower_args(&self) -> Vec<String> {
        self.args().iter().map(|a| a.to_ascii_lowercase()).collect()
    }
}

/// The normalised binary name: base name, lowercase, no launcher extension.
#[must_use]
pub fn binary_name(token: &str) -> String {
    let b = base_name(token).to_ascii_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".com", ".ps1"] {
        if let Some(stem) = b.strip_suffix(ext) {
            return stem.to_owned();
        }
    }
    b
}

fn is_flag(a: &str) -> bool {
    a.starts_with('-') || (a.starts_with('/') && a.len() <= 3 && !a[1..].contains('/'))
}

/// Splits a shell command line into pipelines of commands. Quotes group,
/// `|` joins a pipeline, and `;`, `&`, `&&`, `||` and newlines end one.
/// Command substitutions (`$(...)` and backticks) are returned separately.
fn split_line(line: &str) -> (Vec<Vec<Segment>>, Vec<String>) {
    let mut pipelines = vec![Vec::new()];
    let mut subst = Vec::new();
    let mut seg = Segment::default();
    let mut tok = String::new();
    let mut in_tok = false;
    let mut redirect = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let flush_tok =
        |tok: &mut String, in_tok: &mut bool, seg: &mut Segment, redirect: &mut bool| {
            if *in_tok {
                if *redirect {
                    seg.redirects.push(std::mem::take(tok));
                    *redirect = false;
                } else {
                    seg.argv.push(std::mem::take(tok));
                }
                *in_tok = false;
            }
        };
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' => {
                in_tok = true;
                i += 1;
                while i < chars.len() && chars[i] != '\'' {
                    tok.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                in_tok = true;
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' && chars.get(i + 1) == Some(&'"') {
                        i += 1;
                    }
                    tok.push(chars[i]);
                    i += 1;
                }
            }
            '$' if chars.get(i + 1) == Some(&'(') => {
                let mut depth = 0;
                let start = i + 2;
                let mut j = i + 1;
                while j < chars.len() {
                    match chars[j] {
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                subst.push(chars[start..j.min(chars.len())].iter().collect());
                tok.push('$');
                in_tok = true;
                i = j;
            }
            '`' => {
                let end = chars[i + 1..]
                    .iter()
                    .position(|&x| x == '`')
                    .map_or(chars.len(), |p| i + 1 + p);
                subst.push(chars[i + 1..end].iter().collect());
                tok.push('$');
                in_tok = true;
                i = end;
            }
            '>' => {
                flush_tok(&mut tok, &mut in_tok, &mut seg, &mut redirect);
                // `2>` and `&>`: drop the descriptor just pushed.
                if seg.argv.last().is_some_and(|a| a == "2" || a == "1") {
                    seg.argv.pop();
                }
                while chars.get(i + 1) == Some(&'>') {
                    i += 1;
                }
                if chars.get(i + 1) == Some(&'&') {
                    // `>&2`: a descriptor, not a file.
                    i += 2;
                    while chars.get(i).is_some_and(char::is_ascii_digit) {
                        i += 1;
                    }
                    continue;
                }
                redirect = true;
            }
            '|' | ';' | '&' | '\n' => {
                flush_tok(&mut tok, &mut in_tok, &mut seg, &mut redirect);
                let pipe = c == '|' && chars.get(i + 1) != Some(&'|');
                if c == '|' || c == '&' {
                    while chars.get(i + 1) == Some(&c) {
                        i += 1;
                    }
                }
                let done = std::mem::take(&mut seg);
                let current = pipelines.last_mut();
                if let Some(p) = current
                    && (!done.argv.is_empty() || !done.redirects.is_empty())
                {
                    p.push(done);
                }
                if !pipe {
                    pipelines.push(Vec::new());
                }
            }
            c if c.is_whitespace() => flush_tok(&mut tok, &mut in_tok, &mut seg, &mut redirect),
            _ => {
                tok.push(c);
                in_tok = true;
            }
        }
        i += 1;
    }
    flush_tok(&mut tok, &mut in_tok, &mut seg, &mut redirect);
    if let Some(p) = pipelines.last_mut()
        && (!seg.argv.is_empty() || !seg.redirects.is_empty())
    {
        p.push(seg);
    }
    pipelines.retain(|p| !p.is_empty());
    (pipelines, subst)
}

/// The script an intermediate shell would run, if `seg` is one.
fn unwrap_shell(seg: &Segment) -> Option<String> {
    let bin = seg.binary();
    let args = seg.args();
    if SHELLS.contains(&bin.as_str()) {
        let pos = args
            .iter()
            .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))?;
        return args.get(pos + 1).cloned();
    }
    if bin == "cmd" {
        let pos = args
            .iter()
            .position(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k"))?;
        return Some(args[pos + 1..].join(" "));
    }
    if bin == "powershell" || bin == "pwsh" {
        for (i, a) in args.iter().enumerate() {
            let l = a.to_ascii_lowercase();
            let Some(name) = l.strip_prefix('-') else {
                continue;
            };
            if name.len() >= 2 && "encodedcommand".starts_with(name) || name == "e" {
                return args.get(i + 1).and_then(|p| decode_base64_utf16le(p));
            }
            if !name.is_empty() && "command".starts_with(name) {
                return Some(args[i + 1..].join(" "));
            }
        }
        return None;
    }
    None
}

/// Strips `VAR=value` assignments and launch prefixes such as `env`.
fn strip_prefixes(seg: &mut Segment) {
    loop {
        let Some(first) = seg.argv.first() else {
            return;
        };
        let assignment = first.contains('=') && !first.starts_with('-') && !first.contains('/');
        let prefix = PREFIXES.contains(&binary_name(first).as_str());
        if !assignment && !prefix {
            return;
        }
        seg.argv.remove(0);
        if prefix {
            while seg.argv.first().is_some_and(|a| a.starts_with('-')) {
                seg.argv.remove(0);
            }
        }
    }
}

/// The commands that would run, after unwrapping.
#[derive(Default)]
struct Expansion {
    pipelines: Vec<Vec<Segment>>,
    /// Some pipeline, before or after unwrapping, pipes a download into a
    /// shell.
    pipe_to_shell: bool,
}

/// Expands `line` into `out`, or `None` if nesting or size exceeds the
/// limits.
fn expand(line: &str, depth: u32, out: &mut Expansion) -> Option<()> {
    if depth > MAX_UNWRAP_DEPTH {
        return None;
    }
    let (pipelines, subst) = split_line(line);
    for s in subst {
        expand(&s, depth + 1, out)?;
    }
    for mut pipeline in pipelines {
        pipeline.iter_mut().for_each(strip_prefixes);
        out.pipe_to_shell |= pipes_to_shell(&pipeline);
        let mut kept = Vec::new();
        for seg in pipeline {
            if seg.argv.is_empty() && seg.redirects.is_empty() {
                continue;
            }
            match unwrap_shell(&seg) {
                Some(inner) => expand(&inner, depth + 1, out)?,
                None => kept.push(seg),
            }
        }
        out.pipe_to_shell |= pipes_to_shell(&kept);
        if !kept.is_empty() {
            out.pipelines.push(kept);
        }
    }
    (out.pipelines.iter().map(Vec::len).sum::<usize>() <= MAX_SEGMENTS).then_some(())
}

fn normalise_path(p: &str) -> String {
    let p = p.replace('\\', "/").to_ascii_lowercase();
    let (prefix, rest) = if p.as_bytes().get(1) == Some(&b':') {
        p.split_at(2)
    } else {
        ("", p.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for c in rest.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("{prefix}/{}", parts.join("/"))
}

fn is_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with('/') || p.starts_with('\\') || (b.len() > 2 && b[1] == b':')
}

fn resolve(cwd: &str, arg: &str) -> String {
    if is_absolute(arg) {
        normalise_path(arg)
    } else {
        normalise_path(&format!("{cwd}/{arg}"))
    }
}

/// Paths an argument list refers to, resolved against `cwd`, and whether
/// any is unresolvable (home or environment-relative).
fn target_paths(seg: &Segment, cwd: &str) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut unresolved = false;
    let candidates = seg.args().iter().chain(&seg.redirects).filter_map(|a| {
        if a.contains("://") {
            None
        } else if let Some((flag, v)) = a.split_once('=')
            && flag.starts_with('-')
        {
            Some(v)
        } else if is_flag(a) {
            None
        } else {
            Some(a.as_str())
        }
    });
    for a in candidates {
        if a.starts_with('~') || a.contains('$') || a.contains('%') {
            unresolved = true;
        }
        out.push(resolve(cwd, a));
    }
    (out, unresolved)
}

fn host_of(arg: &str, ssh_like: bool) -> Option<String> {
    let rest = if let Some((_, r)) = arg.split_once("://") {
        r
    } else if ssh_like && !arg.starts_with('-') && arg.contains('@') {
        arg
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn is_network_tool(seg: &Segment) -> bool {
    let bin = seg.binary();
    let words = seg.words();
    let first = words.first().map_or("", String::as_str);
    match bin.as_str() {
        "curl" | "wget" | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod" | "ssh"
        | "scp" | "sftp" | "rsync" | "nc" | "ncat" | "netcat" | "telnet" | "ftp" | "tftp"
        | "bitsadmin" | "start-bitstransfer" => true,
        "git" => matches!(
            first,
            "clone" | "fetch" | "pull" | "push" | "ls-remote" | "submodule"
        ),
        "npm" | "pnpm" | "yarn" | "pip" | "pip3" | "gem" | "cargo" | "go" | "npx" | "uvx" => {
            bin == "npx"
                || bin == "uvx"
                || matches!(
                    first,
                    "install" | "i" | "add" | "publish" | "update" | "get" | "fetch"
                )
        }
        "certutil" => seg.lower_args().iter().any(|a| a.contains("urlcache")),
        _ => false,
    }
}

fn hosts(seg: &Segment) -> Vec<String> {
    let ssh_like = matches!(
        seg.binary().as_str(),
        "ssh" | "scp" | "sftp" | "rsync" | "git"
    );
    seg.args()
        .iter()
        .filter_map(|a| host_of(a, ssh_like))
        .collect()
}

fn requests_elevation(seg: &Segment) -> bool {
    let bin = seg.binary();
    if ELEVATION_BINARIES.contains(&bin.as_str()) {
        return true;
    }
    let args = seg.lower_args();
    args.windows(2)
        .any(|w| w[0].starts_with("-verb") && w[1] == "runas")
}

fn tampers(seg: &Segment) -> bool {
    let bin = seg.binary();
    let words = seg.words();
    let first = words.first().map_or("", String::as_str);
    let args = seg.lower_args();
    let any = |s: &str| args.iter().any(|a| a.contains(s));
    match bin.as_str() {
        "set-mppreference"
        | "add-mppreference"
        | "stop-service"
        | "set-service"
        | "clear-eventlog"
        | "bcdedit"
        | "csrutil"
        | "set-netfirewallprofile" => true,
        "sc" => matches!(first, "stop" | "delete" | "config"),
        "net" | "net1" => first == "stop",
        "systemctl" => matches!(first, "stop" | "disable" | "mask"),
        "launchctl" => matches!(first, "unload" | "bootout" | "remove"),
        "wevtutil" => matches!(first, "cl" | "clear-log" | "sl" | "set-log"),
        "auditpol" => any("/clear") || any("/remove") || any("/set"),
        "fltmc" => matches!(first, "unload" | "detach"),
        "netsh" => any("firewall"),
        "ufw" => first == "disable",
        "setenforce" => first == "0",
        "spctl" => any("disable"),
        "taskkill" | "kill" | "pkill" | "killall" | "stop-process" => any("palisade"),
        _ => false,
    }
}

fn reads_credentials(seg: &Segment) -> bool {
    let bin = seg.binary();
    let words = seg.words();
    let first = words.first().map_or("", String::as_str);
    match bin.as_str() {
        "cmdkey" | "vaultcmd" => true,
        "security" => matches!(
            first,
            "find-generic-password" | "find-internet-password" | "dump-keychain"
        ),
        "reg" => {
            matches!(first, "save" | "export")
                && words.iter().any(|w| {
                    w.ends_with("\\sam") || w.ends_with("\\security") || w.ends_with("\\system")
                })
        }
        _ => false,
    }
}

/// Whether a pipeline pipes a download into a shell, or a command runs
/// downloaded text as code in one go (`iex (iwr ...)`).
fn pipes_to_shell(pipeline: &[Segment]) -> bool {
    let words = |seg: &Segment| -> Vec<String> {
        seg.argv
            .iter()
            .flat_map(|a| {
                a.split(['(', ')', '.', ' ', ';'])
                    .map(binary_name)
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    let mut downloaded = false;
    for seg in pipeline {
        let w = words(seg);
        let has_dl = w.iter().any(|x| DOWNLOADERS.contains(&x.as_str()));
        let bin = seg.binary();
        let target = if ELEVATION_BINARIES.contains(&bin.as_str()) {
            seg.words()
                .first()
                .map(|w| binary_name(w))
                .unwrap_or_default()
        } else {
            bin
        };
        let is_interp = INTERPRETERS.contains(&target.as_str());
        let runs_text = w.iter().any(|x| x == "iex" || x == "invoke-expression");
        if (downloaded && is_interp) || (has_dl && runs_text) {
            return true;
        }
        downloaded |= has_dl;
    }
    false
}

fn domain_allowed(host: &str, allow: &[String]) -> bool {
    allow.iter().any(|d| {
        let d = d.trim_start_matches("*.").to_ascii_lowercase();
        host == d || host.strip_suffix(&d).is_some_and(|p| p.ends_with('.'))
    })
}

/// The non-blocking outcome of one command: action, reason and rule ID.
type Outcome = (AgentAction, Option<ReasonCode>, String, Option<usize>);

impl AgentPolicy {
    /// Checks and compiles a section.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn compile(section: &AgentPolicySection) -> Result<Self, AgentPolicyError> {
        if section.rules.len() > super::model::MAX_RULES {
            return Err(AgentPolicyError::TooManyRules);
        }
        let mut ids = BTreeSet::new();
        for r in &section.rules {
            if r.id.is_empty() || !ids.insert(r.id.as_str()) {
                return Err(AgentPolicyError::BadRuleId(r.id.clone()));
            }
            if let Some(bad) = r.agent_ids.iter().find(|a| !valid_agent_id(a)) {
                return Err(AgentPolicyError::BadAgentId(bad.clone()));
            }
            let justified = r
                .justification
                .as_ref()
                .is_some_and(|j| !j.trim().is_empty());
            if !r.relaxes.is_empty() && (!justified || r.command.binaries.is_empty()) {
                return Err(AgentPolicyError::UnscopedRelaxation(r.id.clone()));
            }
            if let Some(t) = &r.steering {
                t.validate().map_err(|error| AgentPolicyError::Steering {
                    rule_id: r.id.clone(),
                    error,
                })?;
            }
        }
        if let Some(t) = &section.default_steering {
            t.validate().map_err(|error| AgentPolicyError::Steering {
                rule_id: "default".to_owned(),
                error,
            })?;
        }
        if let Some(p) = section.project_roots.iter().find(|p| !is_absolute(p)) {
            return Err(AgentPolicyError::RelativeProjectRoot(p.clone()));
        }
        let lower = |v: &[String]| -> Vec<String> {
            v.iter()
                .map(|s| s.replace('\\', "/").to_ascii_lowercase())
                .collect()
        };
        Ok(Self {
            roots: section
                .project_roots
                .iter()
                .map(|r| normalise_path(r))
                .collect(),
            sensitive: SENSITIVE_PATTERNS
                .iter()
                .map(|s| (*s).to_owned())
                .chain(lower(&section.sensitive_paths))
                .collect(),
            protected: PROTECTED_PATTERNS
                .iter()
                .map(|s| (*s).to_owned())
                .chain(lower(&section.protected_paths))
                .collect(),
            section: section.clone(),
        })
    }

    /// The section this policy was compiled from.
    #[must_use]
    pub fn section(&self) -> &AgentPolicySection {
        &self.section
    }

    /// Whether `path` (normalised) is inside a project root.
    fn in_project(&self, path: &str) -> bool {
        self.roots
            .iter()
            .any(|r| path == r || path.starts_with(&format!("{}/", r.trim_end_matches('/'))))
    }

    fn blocklisted(&self, req: &CommandRequest) -> bool {
        let matches = |agent: &Option<String>, signer: &Option<String>| {
            agent.as_ref().is_some_and(|a| *a == req.agent_id)
                || signer.as_ref().is_some_and(|s| {
                    req.signer_thumbprint
                        .as_ref()
                        .is_some_and(|t| t.eq_ignore_ascii_case(s))
                })
        };
        self.section
            .blocklist
            .iter()
            .any(|b| matches(&b.agent_id, &b.signer_thumbprint))
            && !self
                .section
                .blocklist_exceptions
                .iter()
                .any(|e| req.now < e.expires_at && matches(&e.agent_id, &e.signer_thumbprint))
    }

    fn rule_matches(&self, r: &AgentRule, req: &CommandRequest, seg: &Segment) -> bool {
        let bin = seg.binary();
        let args = seg.args();
        let words = seg.words();
        let c = &r.command;
        if !r.agent_ids.is_empty() && !r.agent_ids.contains(&req.agent_id) {
            return false;
        }
        if !c.binaries.is_empty() && !c.binaries.iter().any(|b| binary_name(b) == bin) {
            return false;
        }
        if !c.subcommands.is_empty()
            && !c.subcommands.iter().any(|s| {
                let want: Vec<String> = s.split_whitespace().map(str::to_ascii_lowercase).collect();
                words.starts_with(&want)
            })
        {
            return false;
        }
        if !c.args_any.is_empty()
            && !args
                .iter()
                .any(|a| c.args_any.iter().any(|p| glob_match(p, a)))
        {
            return false;
        }
        if args
            .iter()
            .any(|a| c.args_none.iter().any(|p| glob_match(p, a)))
        {
            return false;
        }
        let cwd = normalise_path(&req.cwd);
        if r.cwd_in_project
            .is_some_and(|want| self.in_project(&cwd) != want)
        {
            return false;
        }
        if let Some(want) = r.targets_in_project {
            let (paths, unresolved) = target_paths(seg, &req.cwd);
            let inside = !unresolved && paths.iter().all(|p| self.in_project(p));
            if inside != want {
                return false;
            }
        }
        if r.max_depth.is_some_and(|m| req.depth > m) {
            return false;
        }
        r.network_intent
            .is_none_or(|want| is_network_tool(seg) == want)
    }

    fn relaxed(&self, g: Guardrail, req: &CommandRequest, seg: &Segment) -> bool {
        self.section
            .rules
            .iter()
            .any(|r| r.relaxes.contains(&g) && self.rule_matches(r, req, seg))
    }

    /// The first guardrail `seg` trips, if any.
    fn guardrail(&self, req: &CommandRequest, seg: &Segment) -> Option<(Guardrail, ReasonCode)> {
        let (paths, unresolved) = target_paths(seg, &req.cwd);
        let read_only = READ_ONLY.contains(&seg.binary().as_str()) && seg.redirects.is_empty();
        let cwd = normalise_path(&req.cwd);
        let outside = !self.roots.is_empty()
            && (!self.in_project(&cwd)
                || (!read_only && (unresolved || paths.iter().any(|p| !self.in_project(p)))));
        let hosts = hosts(seg);
        let network_bad = hosts
            .iter()
            .chain(&req.network_destinations)
            .any(|h| !domain_allowed(h, &self.section.network_allowlist));
        let checks = [
            (
                Guardrail::NoElevation,
                ReasonCode::Elevation,
                req.elevation_requested || requests_elevation(seg),
            ),
            (
                Guardrail::ProtectPalisadePaths,
                ReasonCode::ProtectedPath,
                !read_only
                    && paths
                        .iter()
                        .any(|p| self.protected.iter().any(|pat| glob_match(pat, p))),
            ),
            (
                Guardrail::NoCredentialAccess,
                ReasonCode::SensitivePath,
                reads_credentials(seg)
                    || paths
                        .iter()
                        .any(|p| self.sensitive.iter().any(|pat| glob_match(pat, p))),
            ),
            (
                Guardrail::NoSecurityToolTampering,
                ReasonCode::SecurityTampering,
                tampers(seg),
            ),
            (
                Guardrail::NetworkAllowlist,
                ReasonCode::NetworkDestination,
                network_bad,
            ),
            (
                Guardrail::ProjectConfinement,
                ReasonCode::OutsideProject,
                outside,
            ),
        ];
        checks
            .into_iter()
            .find(|&(g, _, hit)| hit && !self.relaxed(g, req, seg))
            .map(|(g, r, _)| (g, r))
    }

    fn builtin_allows(&self, req: &CommandRequest, seg: &Segment) -> Option<&'static str> {
        let bin = seg.binary();
        let words = seg.words();
        let mut line = vec![bin.clone()];
        line.extend(seg.lower_args());
        let runner = self.section.test_runners.iter().any(|t| {
            let want: Vec<String> = t
                .split_whitespace()
                .enumerate()
                .map(|(i, w)| {
                    if i == 0 {
                        binary_name(w)
                    } else {
                        w.to_ascii_lowercase()
                    }
                })
                .collect();
            !want.is_empty() && line.starts_with(&want)
        });
        if runner && seg.redirects.is_empty() {
            return Some("builtin.test_runner");
        }
        if !self.section.builtin_read_only || !seg.redirects.is_empty() {
            return None;
        }
        let args = seg.lower_args();
        let unsafe_arg = args.iter().any(|a| {
            a.starts_with("--output") || a.starts_with("--pre") || a.starts_with("--ext-diff")
        });
        let ok = match bin.as_str() {
            "git" => {
                seg.args().first().is_some_and(|a| !a.starts_with('-'))
                    && matches!(
                        words.first().map(String::as_str),
                        Some("status" | "diff" | "log" | "show")
                    )
            }
            b => {
                READ_ONLY.contains(&b) && {
                    let (paths, unresolved) = target_paths(seg, &req.cwd);
                    self.roots.is_empty()
                        || (!unresolved
                            && self.in_project(&normalise_path(&req.cwd))
                            && paths.iter().all(|p| self.in_project(p)))
                }
            }
        };
        (ok && !unsafe_arg).then_some("builtin.read_only")
    }

    fn decide_segment(&self, req: &CommandRequest, seg: &Segment) -> Outcome {
        if let Some((g, reason)) = self.guardrail(req, seg) {
            return (
                AgentAction::Deny,
                Some(reason),
                format!("guardrail.{}", g.as_str()),
                None,
            );
        }
        let best = self
            .section
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| self.rule_matches(r, req, seg))
            .max_by_key(|(i, r)| (r.action.severity(), usize::MAX - i));
        if let Some((i, r)) = best {
            let reason = match r.action {
                AgentAction::Deny => Some(ReasonCode::RuleDeny),
                AgentAction::RequireHumanApproval => Some(ReasonCode::ApprovalRequired),
                _ => None,
            };
            return (r.action, reason, r.id.clone(), Some(i));
        }
        if let Some(id) = self.builtin_allows(req, seg) {
            return (AgentAction::Allow, None, id.to_owned(), None);
        }
        let a = self.section.default_action;
        let reason = match a {
            AgentAction::Deny => Some(ReasonCode::DefaultDeny),
            AgentAction::RequireHumanApproval => Some(ReasonCode::ApprovalRequired),
            _ => None,
        };
        (a, reason, "default".to_owned(), None)
    }

    /// The action, reason, deciding rule and binaries, without steering.
    fn decide(&self, req: &CommandRequest) -> (Outcome, Vec<String>) {
        let deny = |r: ReasonCode, id: &str| (AgentAction::Deny, Some(r), id.to_owned(), None);
        if self.blocklisted(req) {
            return (deny(ReasonCode::AgentBlocked, "blocklist"), Vec::new());
        }
        if req.depth > self.section.max_depth {
            return (
                deny(ReasonCode::DepthExceeded, "limit.max_depth"),
                Vec::new(),
            );
        }
        let mut x = Expansion::default();
        if expand(&req.command_line, 0, &mut x).is_none() {
            return (deny(ReasonCode::DepthExceeded, "limit.unwrap"), Vec::new());
        }
        let binaries = x.pipelines.iter().flatten().map(Segment::binary).collect();
        if x.pipelines.is_empty() {
            return (deny(ReasonCode::DefaultDeny, "default"), binaries);
        }
        // Piping a download into a shell is a property of the whole line.
        // It is relaxed only if a relaxing rule matches every command.
        let pipe_relaxed = x
            .pipelines
            .iter()
            .flatten()
            .all(|seg| self.relaxed(Guardrail::NoPipeToShell, req, seg));
        if x.pipe_to_shell && !pipe_relaxed {
            let id = format!("guardrail.{}", Guardrail::NoPipeToShell.as_str());
            return (deny(ReasonCode::PipeToShell, &id), binaries);
        }
        let mut worst: Option<Outcome> = None;
        for p in &x.pipelines {
            for seg in p {
                let o = self.decide_segment(req, seg);
                if worst
                    .as_ref()
                    .is_none_or(|w| o.0.severity() > w.0.severity())
                {
                    worst = Some(o);
                }
            }
        }
        (
            worst.unwrap_or_else(|| deny(ReasonCode::DefaultDeny, "default")),
            binaries,
        )
    }

    /// Decides a proposed command.
    #[must_use]
    pub fn evaluate(&self, req: &CommandRequest) -> AgentDecision {
        let ((action, reason, rule_id, rule_idx), binaries) = self.decide(req);
        let would_block = action.blocks();
        let steering = reason.filter(|_| would_block).map(|reason| {
            let rule = rule_idx.and_then(|i| self.section.rules.get(i));
            let template = rule
                .and_then(|r| r.steering.as_ref())
                .or(self.section.default_steering.as_ref());
            let alternatives = template
                .map(|t| {
                    t.alternatives
                        .iter()
                        .filter(|alt| {
                            let mut r = req.clone();
                            r.command_line.clone_from(alt);
                            !self.decide(&r).0.0.blocks()
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            let vars = SteeringVars {
                command: &req.command_line,
                rule_name: rule.map_or(rule_id.as_str(), |r| {
                    if r.name.is_empty() { &r.id } else { &r.name }
                }),
                agent: &req.agent_id,
                project_root: self
                    .section
                    .project_roots
                    .first()
                    .map_or("the project", String::as_str),
            };
            SteeringResponse::build(reason, &rule_id, template, alternatives, &vars)
        });
        let containment = (action == AgentAction::AllowContained).then(|| ContainmentProfile {
            write_roots: self.section.project_roots.clone(),
            network_allowlist: self.section.network_allowlist.clone(),
            deny_credential_reads: true,
        });
        AgentDecision {
            action,
            blocks: would_block && self.section.mode == PolicyMode::Enforce,
            would_block,
            reason: reason.filter(|_| would_block),
            rule_id,
            steering,
            containment,
            strip_elevation: true,
            binaries,
        }
    }
}
