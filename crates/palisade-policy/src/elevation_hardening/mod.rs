//! Child-process inheritance and elevated-process hardening (#154).
//!
//! An elevated process is a high-value target: if it can start a shell,
//! act as an elevated file manager through its File Open dialog, load a
//! planted DLL or be debugged by a standard-user process, per-process
//! elevation collapses into "the user is an administrator". Each elevation
//! rule therefore carries two sections:
//!
//! - `children` ([`inheritance`]): what token a child gets. The default is
//!   `reevaluate`: children never inherit elevation unless a rule matches
//!   them on their own. The shell and LOLBin guard and the execution-policy
//!   invariant apply in every mode.
//! - `hardening` ([`hardening`](mod@hardening)): the secure common dialog
//!   guard, DLL planting protection, protected-copy staging, persistence
//!   blocking, debugger-attach denial, process mitigations, expiry and the
//!   optional containment hand-off.
//!
//! [`lint`](mod@lint) warns about sections that weaken either.
//!
//! Everything here is pure policy logic (ADR 0003). The agent keeps the
//! process tree, correlates indirect launches, stages protected copies and
//! runs the expiry timers (`palisade-agent::lineage`).
//!
//! ```
//! use palisade_policy::child_process::ImageFacts;
//! use palisade_policy::elevation_hardening::{
//!     ChildLaunch, ChildOutcome, ElevationAction, ElevationRuleHardening,
//! };
//!
//! let rule = ElevationRuleHardening::new(ElevationAction::OnDemandElevate)
//!     .compile()
//!     .unwrap();
//! let d = rule.children.decide(&ChildLaunch {
//!     parent_elevation_id: "elev-1".to_owned(),
//!     child: ImageFacts::from_path(r"C:\Windows\System32\cmd.exe"),
//!     depth: 1,
//!     ..ChildLaunch::default()
//! });
//! assert_eq!(d.outcome, ChildOutcome::Reevaluate);
//! ```

#![forbid(unsafe_code)]

pub mod hardening;
pub mod inheritance;
pub mod lint;

#[cfg(test)]
mod tests;

use core::fmt;

use serde::{Deserialize, Serialize};

pub use hardening::{
    DEBUGGER_DENIED_ACCESS, DEFAULT_EXPIRY_WARNINGS, FileOperationKind, GuardVerdict,
    HandleDecision, HandleRequest, Hardening, HardeningError, HardeningFlags, ImageLoad,
    ImageLoadVerdict, LaunchPlan, LaunchTarget, MitigationPlan, MitigationPolicies,
    PROTECTED_PATH_PREFIXES, PersistenceAttempt, PersistenceKind, STAGING_ACL_SIDS,
    StagingPathError, is_protected_path, staging_dir,
};
pub use inheritance::{
    BENIGN_CHILD_HOSTS, ChildContext, ChildDecision, ChildInheritance, ChildLaunch, ChildOutcome,
    ChildReason, CompiledInheritance, ExecutionVerdict, InheritanceError, InheritanceMode,
    LaunchSource, OS_SHELLS_AND_LOLBINS, is_benign_host, is_shell_or_lolbin,
};
pub use lint::{LintCode, LintWarning, lint};

/// The elevation action a rule takes, which sets several defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationAction {
    /// Elevates every time, without asking.
    Always,
    /// Elevates when the user asks.
    OnDemandElevate,
    /// Elevates once an approval request is granted.
    Request,
    /// Elevates an installer (Windows Installer or a setup executable).
    Installer,
}

impl ElevationAction {
    /// Whether the rule targets an installer.
    #[must_use]
    pub const fn is_installer(self) -> bool {
        matches!(self, Self::Installer)
    }
}

/// Why a rule's sections do not compile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleHardeningError {
    /// The `children` section.
    Children(InheritanceError),
    /// The `hardening` section.
    Hardening(HardeningError),
}

impl fmt::Display for RuleHardeningError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Children(e) => write!(f, "children: {e}"),
            Self::Hardening(e) => write!(f, "hardening: {e}"),
        }
    }
}

impl std::error::Error for RuleHardeningError {}

/// An elevation rule's `children` and `hardening` sections.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElevationRuleHardening {
    /// The rule's action.
    pub action: ElevationAction,
    /// What children get.
    #[serde(default)]
    pub children: ChildInheritance,
    /// Hardening of the elevated process.
    #[serde(default)]
    pub hardening: HardeningFlags,
}

/// The compiled sections.
#[derive(Clone, Debug)]
pub struct CompiledRuleHardening {
    /// The rule's action.
    pub action: ElevationAction,
    /// Child-process inheritance.
    pub children: CompiledInheritance,
    /// Hardening.
    pub hardening: Hardening,
}

impl CompiledRuleHardening {
    /// The mitigations to apply when the elevated process is created.
    #[must_use]
    pub const fn mitigation_plan(&self) -> MitigationPlan {
        self.hardening.mitigation_plan(&self.children)
    }
}

impl ElevationRuleHardening {
    /// The defaults for `action`.
    #[must_use]
    pub fn new(action: ElevationAction) -> Self {
        Self {
            action,
            children: ChildInheritance::default(),
            hardening: HardeningFlags::default(),
        }
    }

    /// Compiles both sections.
    ///
    /// # Errors
    ///
    /// [`RuleHardeningError`] for the first section that is invalid.
    pub fn compile(&self) -> Result<CompiledRuleHardening, RuleHardeningError> {
        Ok(CompiledRuleHardening {
            action: self.action,
            children: CompiledInheritance::compile(&self.children, self.action)
                .map_err(RuleHardeningError::Children)?,
            hardening: Hardening::compile(&self.hardening, self.action)
                .map_err(RuleHardeningError::Hardening)?,
        })
    }

    /// Lints both sections.
    #[must_use]
    pub fn lint(&self) -> Vec<LintWarning> {
        lint(self.action, &self.children, &self.hardening)
    }
}
