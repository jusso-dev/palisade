//! System controls (#179): uninstall, service, event-log clear,
//! process-termination and protected-group controls that hold even
//! against local administrators.
//!
//! - [`model`]: [`SystemControls`] and its six controls, each with its own
//!   `off | audit | enforce` mode.
//! - [`evaluate`]: the pure decisions. Uninstall, service and event-log
//!   rules pick the most specific match, ties going to the most
//!   restrictive action. Process-termination protection plans which
//!   handle rights to strip. Application termination plans a warning,
//!   `WM_CLOSE`, wait and terminate sequence per process. Group protection
//!   decides whether a membership change is reverted.
//! - [`presets`]: the self-protection preset.
//!
//! # Overrides
//!
//! A refusal is relaxed only by an [`Override`] the server issued: a policy
//! exception, a maintenance window or an offline code (E09). There is no
//! local source; local administrator action cannot grant one.
//!
//! # Audit mode
//!
//! Every control has an audit mode: the decision is made and reported
//! (with `would_have_been`), but nothing is blocked, stripped, ended or
//! reverted. The agent's built-in self-protection of its own processes
//! is not affected by audit mode.
//!
//! Evaluation is pure: no clock, registry or process access. The agent
//! (`palisade_agent::sysctl`) collects the facts and applies the decisions.

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod model;
pub mod presets;

pub use evaluate::{
    ControlDecision, DetectedUninstall, EventLogActivity, EventLogAlert, GroupActor, GroupChange,
    GroupDecision, HandleRequest, InstalledProduct, InstalledProductRef, JobOutcome, JobStep,
    ProcessInfo, Reason, RevertOp, RunningProcess, RunningVerdict, ServiceRequest,
    TerminationCause, TerminationJob, TerminationPlan, UninstallRequest, UninstallVia, Verdict,
    events,
};
pub use model::{
    AppTerminationControl, BuiltinGroup, ControlKind, ControlMode, DefaultServiceOptions,
    EventLogAction, EventLogControl, EventLogRule, GroupProtectionMode, LocalGroupControl,
    Override, OverrideSource, ProcessMatch, ServiceAction, ServiceControl, ServiceDaclLevel,
    ServiceDaclPolicy, ServiceOperation, ServiceRule, SysctlError, SystemControls,
    TerminationControl, TerminationRule, TerminationTrigger, TerminationWarning, TriggerSettings,
    UninstallAction, UninstallControl, UninstallOperation, UninstallRule,
};

#[cfg(test)]
mod tests;
