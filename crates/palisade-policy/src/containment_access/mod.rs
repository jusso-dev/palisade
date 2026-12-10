//! The `file`, `registry` and `process_access` sections of a containment
//! profile (#174, epic #14).
//!
//! A containment profile (#173) restricts what a contained process tree may
//! do. This module holds the three resource sections and their evaluators:
//!
//! - [`file`](mod@file): which files and folders the tree may read, write,
//!   delete or execute, on the organisation's monitored paths and extensions.
//! - [`registry`]: which keys and values it may change. Writes are denied
//!   unless an exception allows them (`deny_all_except`); reads are allowed
//!   unless an exception denies them.
//! - [`process`]: which rights it may hold on handles to other processes,
//!   with `strip` removing rights from the granted mask the way an object
//!   pre-operation callback does.
//!
//! Every evaluator is a pure function of the section, a request and an
//! [`Environment`] that the agent supplies (ADR 0003). The evaluators
//! return the enforce-mode [`Verdict`]; [`AccessDecision::in_mode`] applies
//! the effective [`Mode`], so audit mode produces the same decision with
//! the block turned into a would-block. Denials and would-block decisions
//! become `containment.decision` events in the agent.
//!
//! # Safety rails
//!
//! [`safety`] lists the processes that are never contained: the agent
//! itself, `System`, `smss`, `csrss`, `wininit`, `services` and `lsass`.
//! [`lint`] rejects a profile that targets one of them, and every
//! evaluator returns [`MatchedBy::CriticalExempt`] (allow) for an actor
//! that is one of them, whatever the profile says.
//!
//! # Precedence inside a section
//!
//! File and registry exceptions are not first-match: the most specific
//! matching pattern wins (the one with the most literal characters), a
//! deny wins a tie with an allow, and list order breaks a remaining tie.
//! So allow `{Documents}\*` with deny `{Documents}\accounting\*` denies the
//! accounting folder whichever order they are written in.

pub mod env;
pub mod exception;
pub mod file;
pub mod glob;
pub mod lint;
pub mod os_ids;
pub mod process;
pub mod registry;
pub mod safety;

#[cfg(test)]
mod tests;

use palisade_core::Mode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use env::Environment;
pub use file::{FileAccess, FileException, FileOperation, FileRequest, FileSection};
pub use process::{
    ProcessAccessRequest, ProcessAccessRule, ProcessAccessSection, ProcessRight, TargetGroup,
    TargetMatch,
};
pub use registry::{
    RegistryAccess, RegistryException, RegistryOperation, RegistryRequest, RegistrySection,
};

/// The file, registry and process-access sections of one containment
/// profile.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainmentAccess {
    /// File-system containment.
    #[serde(default)]
    pub file: FileSection,
    /// Registry containment.
    #[serde(default)]
    pub registry: RegistrySection,
    /// Process and thread handle containment.
    #[serde(default)]
    pub process_access: ProcessAccessSection,
}

/// Which section a decision came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// [`file`](mod@file).
    File,
    /// [`registry`].
    Registry,
    /// [`process`].
    ProcessAccess,
}

impl Section {
    /// The stable `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Registry => "registry",
            Self::ProcessAccess => "process_access",
        }
    }
}

/// What happens to the operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The operation goes ahead unchanged.
    Allow,
    /// The operation fails with access denied.
    Deny,
    /// The handle is granted with some rights removed
    /// ([`AccessDecision::granted_access`]).
    Strip,
    /// A directory listing inside a denied location succeeds but is empty
    /// (`hide_denied_listing`).
    HideListing,
}

impl Verdict {
    /// Whether the verdict changes the operation.
    #[must_use]
    pub const fn restricts(self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// What decided a verdict.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchedBy {
    /// The exception (or rule) at this index of the section's list.
    Exception(usize),
    /// The section's default stance.
    Default,
    /// A built-in protection: `deny_injection`.
    DenyInjection,
    /// The resource is not in a monitored location, so the section was
    /// not consulted.
    NotMonitored,
    /// The acting process is on the section's exclusion list.
    Excluded,
    /// The acting process is system-critical and never contained.
    CriticalExempt,
}

impl MatchedBy {
    /// The form an event reports: the exception index, or a word.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Exception(i) => i.to_string(),
            Self::Default => "default".to_owned(),
            Self::DenyInjection => "deny_injection".to_owned(),
            Self::NotMonitored => "not_monitored".to_owned(),
            Self::Excluded => "excluded".to_owned(),
            Self::CriticalExempt => "critical_exempt".to_owned(),
        }
    }
}

/// One containment decision, ready to report as `containment.decision`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AccessDecision {
    /// The section that decided.
    pub section: Section,
    /// The operation, as a `snake_case` token (`create`, `rename`,
    /// `set_value`, `open_process`, ...).
    pub operation: String,
    /// The resource, normalised: a folded path, a kernel registry key, or a
    /// target image path.
    pub resource: String,
    /// The second resource of a two-name operation: a rename or hard-link
    /// destination, or a registry value name.
    pub secondary: Option<String>,
    /// What was asked for, as `snake_case` access names.
    pub requested: Vec<String>,
    /// The access that was refused, as one of [`requested`](Self::requested)
    /// (`destination_write` when a rename or link was refused at its
    /// destination). `None` when nothing was refused or for a handle strip,
    /// which [`granted_access`](Self::granted_access) describes.
    pub denied: Option<String>,
    /// The raw access mask asked for, when the operation has one.
    pub requested_access: Option<u32>,
    /// The mask granted after a strip (or the limited mask a deny leaves).
    pub granted_access: Option<u32>,
    /// The enforce-mode verdict.
    pub verdict: Verdict,
    /// What decided it.
    pub matched: MatchedBy,
    /// The effective mode. Set by [`in_mode`](Self::in_mode); `enforce`
    /// until then.
    pub mode: Mode,
}

impl AccessDecision {
    /// Applies the effective mode. In `enforce` the verdict takes effect.
    /// In `monitor`, `audit` and `learning` the operation goes ahead, and
    /// [`would_block`](Self::would_block) reports what enforce mode would
    /// have done; the verdict itself is unchanged so audit and enforce
    /// decisions compare equal apart from the mode. `disabled` gives
    /// `None`: no decision.
    #[must_use]
    pub fn in_mode(mut self, mode: Mode) -> Option<Self> {
        if mode == Mode::Disabled {
            return None;
        }
        self.mode = mode;
        Some(self)
    }

    /// The verdict that takes effect: the verdict in `enforce`, otherwise
    /// [`Verdict::Allow`].
    #[must_use]
    pub fn effective(&self) -> Verdict {
        if self.mode == Mode::Enforce {
            self.verdict
        } else {
            Verdict::Allow
        }
    }

    /// The mask that takes effect for a handle operation.
    #[must_use]
    pub fn effective_access(&self) -> Option<u32> {
        if self.mode == Mode::Enforce {
            self.granted_access.or(self.requested_access)
        } else {
            self.requested_access
        }
    }

    /// Whether enforce mode would have restricted an operation that this
    /// mode lets through.
    #[must_use]
    pub fn would_block(&self) -> bool {
        self.mode != Mode::Enforce && self.verdict.restricts()
    }

    /// Whether the decision is reported as a `containment.decision` event:
    /// every restriction, applied or would-be.
    #[must_use]
    pub const fn reportable(&self) -> bool {
        self.verdict.restricts()
    }
}

/// The process whose operation is being decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Actor {
    /// The image path (a drive or device path).
    pub image_path: String,
    /// The process ID.
    pub pid: u32,
    /// The SID of the user the process runs as.
    pub user_sid: Option<String>,
}

impl Actor {
    /// An actor running `image_path`.
    #[must_use]
    pub fn new(image_path: &str) -> Self {
        Self {
            image_path: image_path.to_owned(),
            ..Self::default()
        }
    }

    /// Whether the actor is never contained ([`safety`]).
    #[must_use]
    pub fn is_critical(&self, env: &Environment) -> bool {
        safety::is_never_contained(&self.image_path, env)
    }
}

/// The decision for a critical actor: allowed, nothing evaluated.
pub(crate) fn critical_exempt(
    section: Section,
    operation: &str,
    resource: String,
    requested: Vec<String>,
    requested_access: Option<u32>,
) -> AccessDecision {
    AccessDecision {
        section,
        operation: operation.to_owned(),
        resource,
        secondary: None,
        requested,
        denied: None,
        requested_access,
        granted_access: None,
        verdict: Verdict::Allow,
        matched: MatchedBy::CriticalExempt,
        mode: Mode::Enforce,
    }
}
