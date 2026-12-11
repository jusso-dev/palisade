//! Child-process inheritance of an elevation (#154).
//!
//! A rule's `children` section says what token a child of an elevated
//! process gets. [`CompiledInheritance::decide`] applies it, in this order:
//!
//! 1. **Execution policy.** A child that execution control (E02) blocks is
//!    blocked. Inheritance never turns a block into an allow.
//! 2. **Benign hosts.** `conhost.exe` and `WerFault.exe`
//!    ([`BENIGN_CHILD_HOSTS`]) start with the requester's standard token and
//!    are never elevated or denied.
//! 3. **The mode.**
//!    - `reevaluate` (the default): the child is evaluated against the
//!      elevation rules on its own, with `launch_source: child_of_elevated`
//!      and the parent's elevation ID in its context.
//!    - `deny_children`: the child is not created, unless it is in
//!      `child_group` (or, with `negate`, outside it); such a child is
//!      re-evaluated. Without a `child_group` the OS enforces it natively
//!      (`CHILD_PROCESS_RESTRICTED`).
//!    - `inherit_all`, `inherit_matching` (children in `child_group`, or
//!      outside it with `negate`: "inherit except") and
//!      `inherit_if_required` (only children that require elevation
//!      themselves; others get the standard token) inherit the parent's
//!      token, subject to the **shell and LOLBin guard** (children in
//!      [`OS_SHELLS_AND_LOLBINS`] are re-evaluated unless the rule sets the
//!      audited `allow_shell_inheritance`) and to `max_depth` (unlimited for
//!      installers, 1 for other rules, unless set).

use core::fmt;

use serde::{Deserialize, Serialize};

use super::ElevationAction;
use crate::child_process::matcher::{CompiledImage, ImageFacts};
use crate::child_process::model::ImageMatch;

/// OS shells, script hosts and living-off-the-land binaries
/// (`os_shells_and_lolbins`). An inheriting child in this list is
/// re-evaluated unless the rule sets `allow_shell_inheritance`. Matched on
/// the image file name and on the version resource's original file name,
/// so a renamed copy is still caught when its version resource survives.
pub const OS_SHELLS_AND_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "powershell_ise.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "regedit.exe",
    "reg.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msbuild.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "forfiles.exe",
    "schtasks.exe",
    "at.exe",
    "sc.exe",
    "wmic.exe",
    "winrs.exe",
    "bash.exe",
    "wsl.exe",
    "hh.exe",
    "curl.exe",
    "explorer.exe",
];

/// Children the OS starts for its own purposes (the console host and the
/// error reporter). They always get the requester's standard token: never
/// elevated, never denied.
pub const BENIGN_CHILD_HOSTS: &[&str] = &["conhost.exe", "werfault.exe"];

fn in_list(list: &[&str], facts: &ImageFacts) -> bool {
    let original = facts.original_filename.as_deref().map(str::to_lowercase);
    [facts.name(), original]
        .iter()
        .flatten()
        .any(|n| list.contains(&n.as_str()))
}

/// Whether `facts` is an OS shell, script host or LOLBin.
#[must_use]
pub fn is_shell_or_lolbin(facts: &ImageFacts) -> bool {
    in_list(OS_SHELLS_AND_LOLBINS, facts)
}

/// Whether `facts` is a benign OS child host.
#[must_use]
pub fn is_benign_host(facts: &ImageFacts) -> bool {
    in_list(BENIGN_CHILD_HOSTS, facts)
}

/// What children of an elevated process get.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InheritanceMode {
    /// Children are evaluated against policy on their own. The default.
    #[default]
    Reevaluate,
    /// Every descendant gets the parent's token.
    InheritAll,
    /// Children in `child_group` (or outside it, with `negate`) inherit.
    InheritMatching,
    /// Children inherit only when they require elevation themselves.
    InheritIfRequired,
    /// Children are not created (except those `child_group` exempts).
    DenyChildren,
}

impl InheritanceMode {
    /// Whether children may get the parent's token in this mode.
    #[must_use]
    pub const fn inherits(self) -> bool {
        matches!(
            self,
            Self::InheritAll | Self::InheritMatching | Self::InheritIfRequired
        )
    }

    /// Whether the mode reads `child_group`.
    #[must_use]
    pub const fn uses_child_group(self) -> bool {
        matches!(self, Self::InheritMatching | Self::DenyChildren)
    }
}

/// A rule's `children` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChildInheritance {
    /// What children get.
    pub mode: InheritanceMode,
    /// The child group (E02 image match) for `inherit_matching` and
    /// `deny_children`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_group: Option<ImageMatch>,
    /// Inverts `child_group`: "inherit except" or "deny except".
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub negate: bool,
    /// The deepest descendant that inherits (`1`: children only). Unset:
    /// unlimited for installers, 1 for other rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<u32>,
    /// Let shells and LOLBins inherit too. Audited, with a lint warning.
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub allow_shell_inheritance: bool,
}

/// Why a `children` section does not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InheritanceError {
    /// `inherit_matching` without a `child_group`.
    MissingChildGroup,
    /// `negate` without a `child_group`.
    NegateWithoutChildGroup,
    /// A `child_group` the mode does not read.
    ChildGroupUnused(InheritanceMode),
    /// `max_depth: 0`.
    ZeroMaxDepth,
    /// The `child_group` match is invalid.
    ChildGroup(String),
}

impl fmt::Display for InheritanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingChildGroup => f.write_str("`inherit_matching` needs a `child_group`"),
            Self::NegateWithoutChildGroup => f.write_str("`negate` needs a `child_group`"),
            Self::ChildGroupUnused(mode) => write!(f, "mode `{mode:?}` does not use `child_group`"),
            Self::ZeroMaxDepth => f.write_str("`max_depth` must be at least 1"),
            Self::ChildGroup(e) => write!(f, "`child_group`: {e}"),
        }
    }
}

impl std::error::Error for InheritanceError {}

/// The verdict of execution control (E02) for the child, computed before
/// inheritance is applied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ExecutionVerdict {
    /// Execution policy allows the child.
    #[default]
    Allowed,
    /// Execution policy blocks the child.
    Blocked,
}

/// Where a launch came from, for rule evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchSource {
    /// The user started it.
    Direct,
    /// The user asked to elevate it.
    OnDemand,
    /// An elevated process started it.
    ChildOfElevated,
}

/// A child of an elevated process, as the agent reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChildLaunch {
    /// The elevation the parent runs under.
    pub parent_elevation_id: String,
    /// The child image.
    pub child: ImageFacts,
    /// How far below the elevated root the child is (`1`: a direct child).
    pub depth: u32,
    /// Whether the child requires elevation (manifest or heuristics).
    pub requires_elevation: bool,
    /// The execution-control verdict for the child.
    pub execution: ExecutionVerdict,
}

/// What happens to the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildOutcome {
    /// Runs with the parent's elevated token.
    Inherit,
    /// Evaluated against the elevation rules on its own, from the
    /// requester's standard token.
    Reevaluate,
    /// Runs with the requester's standard token.
    Standard,
    /// Not created (`deny_children`).
    Deny,
    /// Not created: execution control blocks it.
    Block,
}

/// Why, for the decision event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildReason {
    /// Execution control blocks the child.
    ExecutionBlocked,
    /// A benign OS host.
    BenignHost,
    /// The mode is `reevaluate`.
    ReevaluateMode,
    /// The child is not in the inheriting group.
    NotInChildGroup,
    /// `deny_children` exempts the child; it is re-evaluated.
    ExemptFromDeny,
    /// `deny_children`.
    DenyChildren,
    /// `inherit_if_required` and the child does not require elevation.
    ElevationNotRequired,
    /// Deeper than `max_depth`.
    DepthExceeded,
    /// A shell or LOLBin, re-evaluated by the guard.
    ShellGuard,
    /// A shell or LOLBin that inherits under `allow_shell_inheritance`.
    ShellInheritanceAllowed,
    /// The child inherits.
    Inherited,
}

/// The evaluation context a re-evaluated child carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildContext {
    /// Always [`LaunchSource::ChildOfElevated`].
    pub launch_source: LaunchSource,
    /// The elevation the parent runs under.
    pub parent_elevation_id: String,
}

/// The decision for one child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildDecision {
    /// What happens.
    pub outcome: ChildOutcome,
    /// Why.
    pub reason: ChildReason,
    /// The context for rule evaluation and the event.
    pub context: ChildContext,
    /// The decision is audited even though it allows the launch.
    pub audit: bool,
}

impl ChildDecision {
    /// Whether the child runs elevated.
    #[must_use]
    pub const fn elevated(&self) -> bool {
        matches!(self.outcome, ChildOutcome::Inherit)
    }

    /// Whether the child is created.
    #[must_use]
    pub const fn creates(&self) -> bool {
        !matches!(self.outcome, ChildOutcome::Deny | ChildOutcome::Block)
    }

    /// Whether the decision emits an event.
    #[must_use]
    pub const fn emits_event(&self) -> bool {
        self.audit || !self.creates()
    }
}

/// A compiled `children` section.
#[derive(Clone, Debug)]
pub struct CompiledInheritance {
    mode: InheritanceMode,
    group: Option<CompiledImage>,
    negate: bool,
    max_depth: Option<u32>,
    allow_shell_inheritance: bool,
}

impl CompiledInheritance {
    /// Checks and compiles `spec` for a rule with `action`.
    ///
    /// # Errors
    ///
    /// [`InheritanceError`] when the section is inconsistent.
    pub fn compile(
        spec: &ChildInheritance,
        action: ElevationAction,
    ) -> Result<Self, InheritanceError> {
        if spec.max_depth == Some(0) {
            return Err(InheritanceError::ZeroMaxDepth);
        }
        let group = match (&spec.child_group, spec.mode.uses_child_group()) {
            (Some(_), false) => return Err(InheritanceError::ChildGroupUnused(spec.mode)),
            (None, _) if spec.negate => return Err(InheritanceError::NegateWithoutChildGroup),
            (None, _) if spec.mode == InheritanceMode::InheritMatching => {
                return Err(InheritanceError::MissingChildGroup);
            }
            (None, _) => None,
            (Some(m), true) => {
                Some(CompiledImage::compile(m).map_err(InheritanceError::ChildGroup)?)
            }
        };
        let default_depth = if action.is_installer() { None } else { Some(1) };
        Ok(Self {
            mode: spec.mode,
            group,
            negate: spec.negate,
            max_depth: spec.max_depth.or(default_depth),
            allow_shell_inheritance: spec.allow_shell_inheritance,
        })
    }

    /// The mode.
    #[must_use]
    pub const fn mode(&self) -> InheritanceMode {
        self.mode
    }

    /// The effective inheritance depth limit; `None` is unlimited.
    #[must_use]
    pub const fn max_depth(&self) -> Option<u32> {
        self.max_depth
    }

    /// Whether `deny_children` can be enforced natively with the
    /// `CHILD_PROCESS_RESTRICTED` mitigation: no child is exempt.
    #[must_use]
    pub const fn native_child_restriction(&self) -> bool {
        matches!(self.mode, InheritanceMode::DenyChildren) && self.group.is_none()
    }

    fn in_group(&self, child: &ImageFacts) -> bool {
        self.group.as_ref().is_some_and(|g| g.matches(child)) != self.negate
    }

    /// Decides what `launch`'s child gets.
    #[must_use]
    pub fn decide(&self, launch: &ChildLaunch) -> ChildDecision {
        let (outcome, reason, audit) = self.outcome(launch);
        ChildDecision {
            outcome,
            reason,
            context: ChildContext {
                launch_source: LaunchSource::ChildOfElevated,
                parent_elevation_id: launch.parent_elevation_id.clone(),
            },
            audit,
        }
    }

    fn outcome(&self, launch: &ChildLaunch) -> (ChildOutcome, ChildReason, bool) {
        use ChildOutcome as O;
        use ChildReason as R;
        if launch.execution == ExecutionVerdict::Blocked {
            return (O::Block, R::ExecutionBlocked, false);
        }
        let child = &launch.child;
        if is_benign_host(child) {
            return (O::Standard, R::BenignHost, false);
        }
        match self.mode {
            InheritanceMode::Reevaluate => return (O::Reevaluate, R::ReevaluateMode, false),
            InheritanceMode::DenyChildren if self.group.is_some() && self.in_group(child) => {
                return (O::Reevaluate, R::ExemptFromDeny, false);
            }
            InheritanceMode::DenyChildren => return (O::Deny, R::DenyChildren, false),
            InheritanceMode::InheritMatching if !self.in_group(child) => {
                return (O::Reevaluate, R::NotInChildGroup, false);
            }
            InheritanceMode::InheritIfRequired if !launch.requires_elevation => {
                return (O::Standard, R::ElevationNotRequired, false);
            }
            _ => {}
        }
        if self.max_depth.is_some_and(|max| launch.depth > max) {
            return (O::Reevaluate, R::DepthExceeded, false);
        }
        if is_shell_or_lolbin(child) {
            return if self.allow_shell_inheritance {
                (O::Inherit, R::ShellInheritanceAllowed, true)
            } else {
                (O::Reevaluate, R::ShellGuard, false)
            };
        }
        (O::Inherit, R::Inherited, false)
    }
}
