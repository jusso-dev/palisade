//! Developer subsystems, containers, and desktop hypervisors policy (#170).
//!
//! Linux subsystems, local container runtimes, and desktop virtual machines
//! execute code that is largely invisible to Windows host application control.
//! This module implements:
//!
//! - **Default baseline deny**: blocks Linux-subsystem launchers, hosts, and
//!   manager DLLs (ISM-1544 recommended blocklist alignment), container CLIs,
//!   and desktop hypervisor managers on non-developer devices.
//! - **Governed developer allow patterns**:
//!   - [`AllowLinuxSubsystem`]: requires an active ISM-1544 blocklist-exemption
//!     record, active developer mode (`require_dev_mode: true` by default),
//!     a containment profile restricting Windows-side children, credential
//!     stores, and `%USERPROFILE%\.ssh`, `/etc/wsl.conf` checks
//!     (`block_interop_exec`, `drvfs_mount_policy` requiring `metadata,noexec`),
//!     and an explicit invariant ensuring Windows binaries launched through
//!     interop remain subject to Windows application control.
//!   - [`AllowContainerRuntime`]: publisher+product allow for engine, service,
//!     and CLI with containment, plus a separate [`ContainerSiloPolicy`] rule
//!     set for process-isolated Windows container silos (`container_id`).
//!   - [`AllowDesktopHypervisor`]: publisher+product allow for hypervisor
//!     managers and VM consoles with compensating-control guidance.
//! - **Coexistence troubleshooting switch**: `ignore_container_io` (default
//!   `false`), which always emits a lint warning and requires an active
//!   exception record.
//! - **Optional-feature posture assessment**: [`assess_optional_features`]
//!   flags unauthorised optional features and recommends brokered reverts.
//!
//! All functions in this module are pure and deterministic (ADR 0003).

#![forbid(unsafe_code)]

pub mod evaluate;
pub mod model;

#[cfg(test)]
mod tests;

pub use evaluate::{
    DecisionReason, DecisionVerdict, SubsystemDecision, SubsystemRequest, assess_optional_features,
    check_wsl_conf, classify_component, evaluate_subsystem, validate_policy,
};
pub use model::{
    AllowContainerRuntime, AllowDesktopHypervisor, AllowLinuxSubsystem, CompensatingControls,
    ComponentKind, ContainerRegistryGuidance, ContainerSiloPolicy, DEFAULT_CONTAINER_CLIS,
    DEFAULT_HYPERVISOR_BINARIES, DEFAULT_LINUX_SUBSYSTEM_HOSTS, DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS,
    DEFAULT_LINUX_SUBSYSTEM_MANAGER_DLLS, DevSubsystemPolicy, DrvfsMountPolicy, FeatureAssessment,
    ISM_CONTROLS, LintCode, LintFinding, LintSeverity, OptionalFeatureKind, PolicyLintReport,
    SignedProductMatcher, SiloStance, SubsystemCategory, SubsystemContainmentProfile, WslConfCheck,
};
