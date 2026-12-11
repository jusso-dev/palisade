//! Developer privileges without standing admin (#169).
//!
//! - [`builtin_profiles`](mod@builtin_profiles): access token profiles as data, including the
//!   developer profiles (`dev_debugger`, `dev_debugger_high`,
//!   `dev_profiler`, `dev_symlink`, `dev_kernel_tools`).
//! - [`rules`]: developer elevation rules, the elevation linter, child
//!   process resolution and run-duration-bounded sessions.
//! - [`templates`]: the IDE, debugger and kernel-tooling rule templates and
//!   the brokered developer tasks (URL ACL reservation, dev certificates,
//!   service control), for the #171 template pack.
//! - [`os_features`]: governed toggles for OS developer mode, test signing,
//!   kernel and boot debugging and optional features, and the per-device
//!   posture report (E17).
//!
//! Everything here is pure data and logic (ADR 0003): the agent builds the
//! tokens and runs the brokered tasks.

pub mod builtin_profiles;
pub mod os_features;
pub mod rules;
pub mod templates;

#[cfg(test)]
mod tests;

pub use builtin_profiles::{
    ADMINISTRATORS_SID, BUILTIN_PROFILE_NAMES, DRIVER_DEV_GROUP, PERFORMANCE_LOG_USERS_SID,
    Privilege, PrivilegeState, ProfileRequirements, ProfileSet, TokenBase, TokenProfile, TokenSpec,
    builtin_profiles,
};
pub use os_features::{
    DevFeature, DevFeaturePosture, DevFeatureToggle, MAX_MFA_ONLY_TOGGLE_SECS, PostureFinding,
    PostureReport, PostureSetting, ToggleApproval, ToggleError, TogglePolicy, ToggleRequest,
    ToggleRequirements, ToggleState, assess_posture, effective_device_risk, is_dev_device,
};
pub use rules::{
    AppIdentity, AppMatcher, BlocklistExceptionHook, Catalogue, CatalogueEntry, Catalogues,
    ChildDecision, ChildFallback, ChildPolicy, ChildRule, DevElevationRule, ElevatedSession,
    ElevationMode, GrantContext, LintCode, LintFinding, LintSeverity, RuleTarget, StartError,
    is_publishable, lint_rule,
};
pub use templates::{
    CertStore, DEV_WILDCARD_PORT_MIN, DevTask, DevTaskError, DevTaskTemplate, ServiceOp,
    builtin_catalogues, builtin_rule_templates, builtin_task_templates, elevated_ide_session,
    ide_debugging, kernel_tools, standalone_debuggers,
};
