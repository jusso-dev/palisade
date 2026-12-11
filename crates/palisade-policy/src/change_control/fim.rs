//! Real-time file integrity monitoring (#183).
//!
//! The minifilter (shared with #174) reports changes from post-operation
//! callbacks, so monitoring never blocks an operation. The agent puts each
//! change through [`IntegrityMonitor::evaluate`], and reports the ones it
//! selects as `fim.change` events with the object's state before and after.
//!
//! # Rules
//!
//! A [`MonitorRule`] is one of the console's rule tabs:
//!
//! - **path include** and **path exclude**: a file, folder or registry key.
//!   Wildcards are allowed only as whole components (`C:\Users\*\Desktop`,
//!   `C:\Data\**\Reports`), never inside one (`C:\Data\Rep*`).
//! - **extension include**: extensions with no leading dot (`ini`, `xml`).
//! - **program include** and **program exclude**: a partial (file name) or
//!   full image path, or an E02 identity.
//! - **user exclude**: a user name or SID.
//!
//! Advanced [`FilterExpr`] filters combine tests on any event field with
//! AND, OR and NOT.
//!
//! # Precedence
//!
//! The stages are consulted in this order, and the first that decides wins:
//!
//! 1. **Advanced filter**: the first filter whose expression matches
//!    includes or excludes the event.
//! 2. **Exclude**: a matching path exclude rule drops the event.
//! 3. **User**: a matching user exclude rule drops the event.
//! 4. **Program**: a matching program exclude rule drops the event; when
//!    there are program include rules, an event from any other program is
//!    dropped.
//! 5. **Extension**: when there are extension include rules, a file with
//!    any other extension is dropped.
//! 6. **Path**: among the matching path include rules the longest (most
//!    literal characters) wins, and the event is reported if its kind is
//!    one that rule (or, by default, the monitor) watches. No matching
//!    path rule drops the event.
//!
//! Account events have no path, so stages 2, 5 and 6 do not apply to them:
//! they are reported when their kind is enabled and no earlier stage drops
//! them.
//!
//! # Volume control
//!
//! The agent coalesces changes to one path within a
//! [`window`](VolumeControl::coalesce_window_ms) (2 s by default) into one
//! event, and above [`max_events_per_minute`](VolumeControl::max_events_per_minute)
//! drops events and reports how many in `fim.throttled` events.

use palisade_core::path::normalize;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::write_protect::lint_trusted;
use super::{Finding, Identity, ProcessFacts, Severity, TrustedProcess, is_registry_name};
use crate::containment_access::env::{Environment, expand};
use crate::containment_access::glob::{Glob, fold};
use crate::containment_access::registry::normalise_key;

/// What changed.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum FimEventKind {
    /// A file or folder was created.
    Create,
    /// File data changed.
    ModifyContent,
    /// The DACL or SACL changed.
    ModifyAcl,
    /// The owner (or primary group) changed.
    ModifyOwner,
    /// Attributes changed.
    ModifyAttr,
    /// A file or folder was deleted.
    Delete,
    /// A file or folder was renamed or moved.
    Rename,
    /// An alternate data stream was created.
    AdsCreate,
    /// An alternate data stream was written.
    AdsModify,
    /// An alternate data stream was deleted.
    AdsDelete,
    /// A registry key was created or a value set.
    RegistrySet,
    /// A registry key or value was deleted.
    RegistryDelete,
    /// A process started.
    ProcessStart,
    /// A process stopped.
    ProcessStop,
    /// A user logged on.
    AccountLogon,
    /// An account was created, enabled, disabled, deleted, changed, had its
    /// password reset, or had its group membership changed.
    AccountChange,
}

impl FimEventKind {
    /// Every kind.
    pub const ALL: [Self; 16] = [
        Self::Create,
        Self::ModifyContent,
        Self::ModifyAcl,
        Self::ModifyOwner,
        Self::ModifyAttr,
        Self::Delete,
        Self::Rename,
        Self::AdsCreate,
        Self::AdsModify,
        Self::AdsDelete,
        Self::RegistrySet,
        Self::RegistryDelete,
        Self::ProcessStart,
        Self::ProcessStop,
        Self::AccountLogon,
        Self::AccountChange,
    ];

    /// The file-system kinds monitored by default.
    pub const DEFAULT: [Self; 12] = [
        Self::Create,
        Self::ModifyContent,
        Self::ModifyAcl,
        Self::ModifyOwner,
        Self::ModifyAttr,
        Self::Delete,
        Self::Rename,
        Self::AdsCreate,
        Self::AdsModify,
        Self::AdsDelete,
        Self::RegistrySet,
        Self::RegistryDelete,
    ];

    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::ModifyContent => "modify_content",
            Self::ModifyAcl => "modify_acl",
            Self::ModifyOwner => "modify_owner",
            Self::ModifyAttr => "modify_attr",
            Self::Delete => "delete",
            Self::Rename => "rename",
            Self::AdsCreate => "ads_create",
            Self::AdsModify => "ads_modify",
            Self::AdsDelete => "ads_delete",
            Self::RegistrySet => "registry_set",
            Self::RegistryDelete => "registry_delete",
            Self::ProcessStart => "process_start",
            Self::ProcessStop => "process_stop",
            Self::AccountLogon => "account_logon",
            Self::AccountChange => "account_change",
        }
    }

    /// What the event's path names.
    #[must_use]
    pub const fn subject(self) -> Subject {
        match self {
            Self::RegistrySet | Self::RegistryDelete => Subject::Registry,
            Self::ProcessStart | Self::ProcessStop => Subject::Process,
            Self::AccountLogon | Self::AccountChange => Subject::Account,
            _ => Subject::File,
        }
    }
}

/// What an event is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A file, folder or stream.
    File,
    /// A registry key or value.
    Registry,
    /// A process image.
    Process,
    /// A user account.
    Account,
}

/// The Security log event IDs account monitoring ingests, and the kind each
/// becomes. Ingesting them needs the "Audit User Account Management",
/// "Audit Security Group Management" and "Audit Logon" advanced audit
/// policy subcategories enabled for success ([`ACCOUNT_AUDIT_PREREQUISITE`]).
pub const ACCOUNT_EVENT_IDS: &[(u32, FimEventKind)] = &[
    (4624, FimEventKind::AccountLogon),
    (4720, FimEventKind::AccountChange),
    (4722, FimEventKind::AccountChange),
    (4724, FimEventKind::AccountChange),
    (4725, FimEventKind::AccountChange),
    (4726, FimEventKind::AccountChange),
    (4732, FimEventKind::AccountChange),
    (4733, FimEventKind::AccountChange),
    (4738, FimEventKind::AccountChange),
];

/// The audit policy account monitoring depends on, for the console.
pub const ACCOUNT_AUDIT_PREREQUISITE: &str = "Enable success auditing for the advanced audit policy subcategories User Account Management, Security Group Management and Logon; without them the Security log has no account events to ingest.";

/// The kind a Security log event becomes, if it is one account monitoring
/// ingests.
#[must_use]
pub fn account_event_kind(event_id: u32) -> Option<FimEventKind> {
    ACCOUNT_EVENT_IDS
        .iter()
        .find(|(id, _)| *id == event_id)
        .map(|(_, k)| *k)
}

/// A program a rule names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProgramMatch {
    /// A file name (`notepad.exe`) or a full image path, with `*` and `?`.
    Path(String),
    /// An E02 identity.
    Identity(Identity),
}

impl ProgramMatch {
    fn matches(&self, p: &ProcessFacts) -> bool {
        match self {
            Self::Identity(id) => id.matches(p),
            Self::Path(pattern) => {
                let pattern = fold(pattern.trim());
                let image = normalise_image(&p.image_path);
                if pattern.contains('\\') {
                    Glob::new(&fold(normalize(&pattern).as_str())).matches(&image)
                } else {
                    let name = image.rsplit('\\').next().unwrap_or(&image);
                    Glob::new(&pattern).matches(name)
                }
            }
        }
    }
}

fn normalise_image(raw: &str) -> String {
    fold(normalize(raw.trim()).as_str())
}

/// One monitoring rule (one tab of the console).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MonitorRule {
    /// Monitor a file, folder or key, and (when `recursive`) everything
    /// below it.
    PathInclude {
        /// The path or key pattern.
        path: String,
        /// Whether everything below is included.
        #[serde(default = "yes")]
        recursive: bool,
        /// The kinds this rule reports; empty for the monitor's list.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        events: Vec<FimEventKind>,
    },
    /// Never monitor a file, folder or key, or anything below it.
    PathExclude {
        /// The path or key pattern.
        path: String,
    },
    /// Monitor only files with these extensions.
    ExtensionInclude {
        /// Extensions with no leading dot.
        extensions: Vec<String>,
    },
    /// Monitor only changes made by this program.
    ProgramInclude {
        /// The program.
        program: ProgramMatch,
    },
    /// Never monitor changes made by this program.
    ProgramExclude {
        /// The program.
        program: ProgramMatch,
    },
    /// Never monitor changes made by this user.
    UserExclude {
        /// A user name or SID.
        user: String,
    },
}

const fn yes() -> bool {
    true
}

impl MonitorRule {
    /// A recursive path include rule for every default kind.
    #[must_use]
    pub fn include(path: &str) -> Self {
        Self::PathInclude {
            path: path.to_owned(),
            recursive: true,
            events: Vec::new(),
        }
    }
}

/// A field of an event, for advanced filters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FilterField {
    /// The kind (`modify_acl`, ...).
    Kind,
    /// The path or key, normalised.
    Path,
    /// The rename destination.
    NewPath,
    /// The file extension.
    Extension,
    /// The stream name.
    Stream,
    /// The registry value name.
    RegistryValue,
    /// The acting image path.
    Program,
    /// The acting publisher.
    Publisher,
    /// The acting user.
    User,
    /// The size after the change, in bytes.
    Size,
    /// The account an account event is about.
    TargetAccount,
}

/// How a field is compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    /// Equal, case-insensitively.
    Equals,
    /// Not equal (also true when the field is absent).
    NotEquals,
    /// Contains, case-insensitively.
    Contains,
    /// Starts with, case-insensitively.
    StartsWith,
    /// Ends with, case-insensitively.
    EndsWith,
    /// Matches a wildcard pattern.
    Glob,
    /// Numerically greater than.
    GreaterThan,
    /// Numerically less than.
    LessThan,
}

/// An advanced filter expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FilterExpr {
    /// Every sub-expression matches (an empty list matches).
    All(Vec<FilterExpr>),
    /// Some sub-expression matches (an empty list does not).
    Any(Vec<FilterExpr>),
    /// The sub-expression does not match.
    Not(Box<FilterExpr>),
    /// A field test.
    Test {
        /// The field.
        field: FilterField,
        /// The comparison.
        op: FilterOp,
        /// The operand.
        value: String,
    },
}

impl FilterExpr {
    /// Whether the expression matches `e`.
    #[must_use]
    pub fn matches(&self, e: &FimEvent) -> bool {
        match self {
            Self::All(xs) => xs.iter().all(|x| x.matches(e)),
            Self::Any(xs) => xs.iter().any(|x| x.matches(e)),
            Self::Not(x) => !x.matches(e),
            Self::Test { field, op, value } => test(e.field(*field).as_deref(), *op, value),
        }
    }
}

fn test(have: Option<&str>, op: FilterOp, want: &str) -> bool {
    let Some(have) = have else {
        return op == FilterOp::NotEquals;
    };
    let (h, w) = (fold(have), fold(want));
    match op {
        FilterOp::Equals => h == w,
        FilterOp::NotEquals => h != w,
        FilterOp::Contains => h.contains(&w),
        FilterOp::StartsWith => h.starts_with(&w),
        FilterOp::EndsWith => h.ends_with(&w),
        FilterOp::Glob => Glob::new(&w).matches(&h),
        FilterOp::GreaterThan | FilterOp::LessThan => {
            match (have.trim().parse::<u64>(), want.trim().parse::<u64>()) {
                (Ok(a), Ok(b)) if op == FilterOp::GreaterThan => a > b,
                (Ok(a), Ok(b)) => a < b,
                _ => false,
            }
        }
    }
}

/// Include or exclude.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FilterAction {
    /// Report the event.
    #[default]
    Include,
    /// Drop the event.
    Exclude,
}

/// An advanced filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdvancedFilter {
    /// What a match does.
    #[serde(default)]
    pub action: FilterAction,
    /// The expression.
    pub when: FilterExpr,
}

/// A built-in rule pack ([`super::presets`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinPack {
    /// OS boot files, the hosts file, `drivers\etc`, the scheduled tasks
    /// folder, startup folders and the services key.
    MinimalSystem,
    /// The autostart registry locations (#174).
    Autostart,
    /// The hosts file, browser policy keys and extension install folders.
    BrowserProtection,
    /// Palisade's own files and keys.
    PalisadeSelf,
}

/// Coalescing and throttling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VolumeControl {
    /// Changes to one path within this many milliseconds become one event.
    #[serde(default = "default_coalesce_ms")]
    pub coalesce_window_ms: u32,
    /// Above this many events a minute, events are dropped and counted in
    /// `fim.throttled` events.
    #[serde(default = "default_max_per_minute")]
    pub max_events_per_minute: u32,
    /// The bound of the agent's event queue.
    #[serde(default = "default_queue")]
    pub queue_capacity: u32,
}

const fn default_coalesce_ms() -> u32 {
    2000
}
const fn default_max_per_minute() -> u32 {
    6000
}
const fn default_queue() -> u32 {
    4096
}

impl Default for VolumeControl {
    fn default() -> Self {
        Self {
            coalesce_window_ms: default_coalesce_ms(),
            max_events_per_minute: default_max_per_minute(),
            queue_capacity: default_queue(),
        }
    }
}

/// The `integrity_monitor` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntegrityMonitor {
    /// Rules.
    #[serde(default)]
    pub rules: Vec<MonitorRule>,
    /// Advanced filters.
    #[serde(default)]
    pub filters: Vec<AdvancedFilter>,
    /// The kinds reported by default.
    #[serde(default = "default_events")]
    pub events: Vec<FimEventKind>,
    /// Built-in packs to add to the rules.
    #[serde(default)]
    pub packs: Vec<BuiltinPack>,
    /// Hash files up to this size (KiB) before and after a content change.
    /// `None` never hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_max_size_kib: Option<u32>,
    /// Coalescing and throttling.
    #[serde(default)]
    pub volume: VolumeControl,
    /// Processes whose changes are never reported (for example a backup
    /// tool), in addition to program exclude rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub excluded_processes: Vec<TrustedProcess>,
}

fn default_events() -> Vec<FimEventKind> {
    FimEventKind::DEFAULT.to_vec()
}

impl Default for IntegrityMonitor {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            filters: Vec::new(),
            events: default_events(),
            packs: Vec::new(),
            hash_max_size_kib: None,
            volume: VolumeControl::default(),
            excluded_processes: Vec::new(),
        }
    }
}

/// The state of an object before or after a change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectState {
    /// The security descriptor's DACL and SACL, in SDDL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sddl: Option<String>,
    /// The owner SID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The file attributes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributes: Option<u32>,
    /// The size in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// The SHA-256 of the data, lowercase hex, when hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// One observed change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimEvent {
    /// What changed. `None` only in a default value.
    pub kind: Option<FimEventKind>,
    /// The path, key or image path, as reported.
    #[serde(default)]
    pub path: String,
    /// The rename destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_path: Option<String>,
    /// The registry value name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_value: Option<String>,
    /// The acting process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessFacts>,
    /// The acting user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// The account an account event is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_account: Option<String>,
    /// The Security log event ID of an account event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<u32>,
    /// The state before.
    #[serde(default)]
    pub before: ObjectState,
    /// The state after.
    #[serde(default)]
    pub after: ObjectState,
    /// When it happened, in milliseconds since the Unix epoch.
    #[serde(default)]
    pub at_ms: i64,
}

impl FimEvent {
    /// A change of `kind` to `path` at `at_ms`.
    #[must_use]
    pub fn new(kind: FimEventKind, path: &str, at_ms: i64) -> Self {
        Self {
            kind: Some(kind),
            path: path.to_owned(),
            at_ms,
            ..Self::default()
        }
    }

    /// The value of `field`, as text.
    #[must_use]
    pub fn field(&self, field: FilterField) -> Option<String> {
        let norm = || normalize(self.path.trim());
        match field {
            FilterField::Kind => self.kind.map(|k| k.as_str().to_owned()),
            FilterField::Path => Some(self.path.clone()),
            FilterField::NewPath => self.new_path.clone(),
            FilterField::Extension => norm().extension().map(str::to_owned),
            FilterField::Stream => norm().stream().map(str::to_owned),
            FilterField::RegistryValue => self.registry_value.clone(),
            FilterField::Program => self.process.as_ref().map(|p| p.image_path.clone()),
            FilterField::Publisher => self.process.as_ref().and_then(|p| p.publisher.clone()),
            FilterField::User => self.user.clone(),
            FilterField::Size => self.after.size.map(|s| s.to_string()),
            FilterField::TargetAccount => self.target_account.clone(),
        }
    }

    /// The changes worth showing: `(field, before, after)` for each of the
    /// SDDL, owner, attributes, size and hash that differ.
    #[must_use]
    pub fn changed_fields(&self) -> Vec<(&'static str, Option<String>, Option<String>)> {
        let mut out = Vec::new();
        let (b, a) = (&self.before, &self.after);
        let mut push = |name, x: Option<String>, y: Option<String>| {
            if x != y {
                out.push((name, x, y));
            }
        };
        push("sddl", b.sddl.clone(), a.sddl.clone());
        push("owner", b.owner.clone(), a.owner.clone());
        push(
            "attributes",
            b.attributes.map(|v| format!("0x{v:08x}")),
            a.attributes.map(|v| format!("0x{v:08x}")),
        );
        push(
            "size",
            b.size.map(|v| v.to_string()),
            a.size.map(|v| v.to_string()),
        );
        push("sha256", b.sha256.clone(), a.sha256.clone());
        out
    }
}

/// The stage that decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecidedBy {
    /// The advanced filter at this index.
    Filter(usize),
    /// The path exclude rule at this index of the effective rules.
    Exclude(usize),
    /// The user exclude rule at this index.
    User(usize),
    /// The program exclude rule at this index, or a missing program
    /// include match (`None`).
    Program(Option<usize>),
    /// An excluded process at this index.
    ExcludedProcess(usize),
    /// No extension include rule matched.
    Extension,
    /// The path include rule at this index (`None`: no path rule matched).
    Path(Option<usize>),
    /// The event's kind is not enabled.
    Kind,
}

/// Whether an event is reported, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimVerdict {
    /// Whether the event is reported.
    pub report: bool,
    /// The stage that decided.
    pub decided_by: DecidedBy,
}

impl FimVerdict {
    const fn new(report: bool, decided_by: DecidedBy) -> Self {
        Self { report, decided_by }
    }
}

/// A path rule compiled for one environment.
#[derive(Clone, Debug)]
struct CompiledPath {
    globs: Vec<Glob>,
    specificity: usize,
}

impl CompiledPath {
    fn new(pattern: &str, recursive: bool, env: &Environment) -> Option<Self> {
        let pattern = pattern.trim();
        let forms: Vec<String> = if is_registry_name(pattern) {
            let forms = crate::containment_access::registry::kernel_forms(
                pattern,
                env.user_sid.as_deref(),
                true,
            )
            .ok()?;
            forms.iter().filter_map(|f| normalise_key(f, env)).collect()
        } else {
            let expanded = expand(pattern, Some(env)).ok()?;
            vec![fold(normalize(&expanded).as_str())]
        };
        let mut globs = Vec::new();
        let mut specificity = 0;
        for f in &forms {
            let g = Glob::new(f);
            specificity = specificity.max(g.specificity());
            globs.push(g);
            if recursive {
                globs.push(Glob::new(&format!("{}\\**", f.trim_end_matches('\\'))));
            }
        }
        Some(Self { globs, specificity })
    }

    fn matches(&self, resource: &str) -> bool {
        self.globs.iter().any(|g| g.matches(resource))
    }
}

/// [`IntegrityMonitor`] compiled for one device and user, with the
/// built-in packs added.
#[derive(Clone, Debug)]
pub struct CompiledMonitor {
    rules: Vec<MonitorRule>,
    paths: Vec<Option<CompiledPath>>,
    filters: Vec<AdvancedFilter>,
    events: Vec<FimEventKind>,
    excluded_processes: Vec<TrustedProcess>,
    hash_max_size_kib: Option<u32>,
}

impl IntegrityMonitor {
    /// The rules with the built-in packs appended.
    #[must_use]
    pub fn effective_rules(&self) -> Vec<MonitorRule> {
        let mut rules = self.rules.clone();
        for pack in &self.packs {
            rules.extend(super::presets::pack_rules(*pack));
        }
        rules
    }

    /// Compiles the monitor for `env`. A path that cannot be expanded
    /// matches nothing.
    #[must_use]
    pub fn compile(&self, env: &Environment) -> CompiledMonitor {
        let rules = self.effective_rules();
        let paths = rules
            .iter()
            .map(|r| match r {
                MonitorRule::PathInclude {
                    path, recursive, ..
                } => CompiledPath::new(path, *recursive, env),
                MonitorRule::PathExclude { path } => CompiledPath::new(path, true, env),
                _ => None,
            })
            .collect();
        CompiledMonitor {
            rules,
            paths,
            filters: self.filters.clone(),
            events: self.events.clone(),
            excluded_processes: self.excluded_processes.clone(),
            hash_max_size_kib: self.hash_max_size_kib,
        }
    }

    /// Compiles for `env` and evaluates one event. Prefer
    /// [`compile`](Self::compile) once and [`CompiledMonitor::evaluate`]
    /// per event.
    #[must_use]
    pub fn evaluate(&self, event: &FimEvent, env: &Environment) -> FimVerdict {
        self.compile(env).evaluate(event, env)
    }

    /// The linter's findings.
    #[must_use]
    pub fn lint(&self) -> Vec<Finding> {
        let mut out = Vec::new();
        for (i, r) in self.rules.iter().enumerate() {
            let location = format!("integrity_monitor.rules[{i}]");
            match r {
                MonitorRule::PathInclude { path, .. } | MonitorRule::PathExclude { path } => {
                    if let Some(msg) = path_problem(path) {
                        out.push(Finding::new(
                            Severity::Error,
                            "invalid_monitor_path",
                            location,
                            msg.to_owned(),
                        ));
                    }
                }
                MonitorRule::ExtensionInclude { extensions } => {
                    if extensions
                        .iter()
                        .any(|e| e.trim().is_empty() || e.contains(['.', '\\', '*', '?']))
                    {
                        out.push(Finding::new(
                            Severity::Error,
                            "invalid_extension",
                            location,
                            "extensions are written without a leading dot or wildcards (`ini`, not `.ini`)".to_owned(),
                        ));
                    }
                }
                MonitorRule::ProgramInclude { program }
                | MonitorRule::ProgramExclude { program } => {
                    if matches!(program, ProgramMatch::Path(p) if p.trim().is_empty()) {
                        out.push(Finding::new(
                            Severity::Error,
                            "invalid_program",
                            location,
                            "the program path is empty".to_owned(),
                        ));
                    }
                }
                MonitorRule::UserExclude { user } => {
                    if user.trim().is_empty() {
                        out.push(Finding::new(
                            Severity::Error,
                            "invalid_user",
                            location,
                            "the user is empty".to_owned(),
                        ));
                    }
                }
            }
        }
        if self.volume.coalesce_window_ms == 0 || self.volume.max_events_per_minute == 0 {
            out.push(Finding::new(
                Severity::Warning,
                "fim_volume_control_disabled",
                "integrity_monitor.volume".to_owned(),
                "coalescing or throttling is off; an event flood can fill the spool".to_owned(),
            ));
        }
        if self.events.iter().any(|k| k.subject() == Subject::Account) {
            out.push(Finding::new(
                Severity::Warning,
                "account_audit_prerequisite",
                "integrity_monitor.events".to_owned(),
                ACCOUNT_AUDIT_PREREQUISITE.to_owned(),
            ));
        }
        lint_trusted(
            &self.excluded_processes,
            "integrity_monitor.excluded_processes",
            &mut out,
        );
        out
    }
}

/// Why a monitoring path is not usable, if it is not.
fn path_problem(path: &str) -> Option<&'static str> {
    let path = path.trim();
    if path.is_empty() {
        return Some("the path is empty");
    }
    if expand(path, None).is_err() {
        return Some("the path has an unknown or unterminated macro");
    }
    let bad_component = path
        .split('\\')
        .any(|c| c.contains(['*', '?']) && c != "*" && c != "**");
    if bad_component {
        return Some("wildcards are only allowed as whole components (`*` or `**`)");
    }
    None
}

impl CompiledMonitor {
    /// The normalised resource of `e` for path rules.
    fn resource(e: &FimEvent, env: &Environment) -> String {
        match e.kind.map(FimEventKind::subject) {
            Some(Subject::Registry) => {
                normalise_key(&e.path, env).unwrap_or_else(|| fold(e.path.trim()))
            }
            Some(Subject::Process) => normalise_image(&e.path),
            _ => super::normalise_path(&e.path),
        }
    }

    /// Whether `e` is reported. See the [module docs](self) for the order.
    #[must_use]
    pub fn evaluate(&self, e: &FimEvent, env: &Environment) -> FimVerdict {
        let Some(kind) = e.kind else {
            return FimVerdict::new(false, DecidedBy::Kind);
        };
        // 1. Advanced filters.
        if let Some((i, f)) = self
            .filters
            .iter()
            .enumerate()
            .find(|(_, f)| f.when.matches(e))
        {
            return FimVerdict::new(f.action == FilterAction::Include, DecidedBy::Filter(i));
        }
        let subject = kind.subject();
        let has_path = subject != Subject::Account;
        let resource = Self::resource(e, env);
        // 2. Path exclude.
        if has_path {
            for (i, r) in self.rules.iter().enumerate() {
                if matches!(r, MonitorRule::PathExclude { .. })
                    && self.paths[i].as_ref().is_some_and(|p| p.matches(&resource))
                {
                    return FimVerdict::new(false, DecidedBy::Exclude(i));
                }
            }
        }
        // 3. User exclude.
        if let Some(user) = &e.user {
            let user = fold(user);
            if let Some(i) = self.rules.iter().position(
                |r| matches!(r, MonitorRule::UserExclude { user: u } if fold(u.trim()) == user),
            ) {
                return FimVerdict::new(false, DecidedBy::User(i));
            }
        }
        // 4. Program.
        if let Some(v) = self.program_stage(e) {
            return v;
        }
        // 5. Extension.
        if subject == Subject::File && !self.extension_allowed(e) {
            return FimVerdict::new(false, DecidedBy::Extension);
        }
        // 6. Path (longest wins).
        if !has_path {
            return FimVerdict::new(self.events.contains(&kind), DecidedBy::Kind);
        }
        let best = self
            .rules
            .iter()
            .enumerate()
            .filter_map(|(i, r)| match r {
                MonitorRule::PathInclude { events, .. } => self.paths[i]
                    .as_ref()
                    .filter(|p| p.matches(&resource))
                    .map(|p| (p.specificity, i, events)),
                _ => None,
            })
            // The longest wins; the first listed breaks a tie.
            .min_by_key(|(spec, i, _)| (std::cmp::Reverse(*spec), *i));
        match best {
            None => FimVerdict::new(false, DecidedBy::Path(None)),
            Some((_, i, events)) => {
                let kinds = if events.is_empty() {
                    &self.events
                } else {
                    events
                };
                FimVerdict::new(kinds.contains(&kind), DecidedBy::Path(Some(i)))
            }
        }
    }

    fn program_stage(&self, e: &FimEvent) -> Option<FimVerdict> {
        let process = e.process.as_ref();
        if let Some(p) = process {
            let actor = super::Actor {
                process: p.clone(),
                ..super::Actor::default()
            };
            if let Some(i) = super::first_trusting(&self.excluded_processes, &actor) {
                return Some(FimVerdict::new(false, DecidedBy::ExcludedProcess(i)));
            }
            if let Some(i) = self.rules.iter().position(
                |r| matches!(r, MonitorRule::ProgramExclude { program } if program.matches(p)),
            ) {
                return Some(FimVerdict::new(false, DecidedBy::Program(Some(i))));
            }
        }
        let mut includes = self.rules.iter().filter_map(|r| match r {
            MonitorRule::ProgramInclude { program } => Some(program),
            _ => None,
        });
        let mut any = false;
        let mut hit = false;
        for program in includes.by_ref() {
            any = true;
            hit |= process.is_some_and(|p| program.matches(p));
        }
        (any && !hit).then_some(FimVerdict::new(false, DecidedBy::Program(None)))
    }

    fn extension_allowed(&self, e: &FimEvent) -> bool {
        let mut lists = self
            .rules
            .iter()
            .filter_map(|r| match r {
                MonitorRule::ExtensionInclude { extensions } => Some(extensions),
                _ => None,
            })
            .peekable();
        if lists.peek().is_none() {
            return true;
        }
        let Some(ext) = e.field(FilterField::Extension) else {
            return false;
        };
        let ext = fold(&ext);
        lists.flatten().any(|x| fold(x.trim()) == ext)
    }

    /// Whether a file of `size` bytes is hashed before and after a change.
    #[must_use]
    pub fn should_hash(&self, size: u64) -> bool {
        self.hash_max_size_kib
            .is_some_and(|kib| size <= u64::from(kib).saturating_mul(1024))
    }

    /// The effective rules (the policy's, then the packs').
    #[must_use]
    pub fn rules(&self) -> &[MonitorRule] {
        &self.rules
    }
}
