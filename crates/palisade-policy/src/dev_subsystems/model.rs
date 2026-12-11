//! Policy data models for developer subsystems, containers, and desktop
//! hypervisors (#170).
//!
//! Defines:
//! - Default baseline deny entries aligned with the ISM-1544 recommended
//!   blocklist (Linux-subsystem launchers, hosts, and manager DLLs; container
//!   CLIs; desktop hypervisor managers).
//! - Governed developer-profile allow patterns ([`AllowLinuxSubsystem`],
//!   [`AllowContainerRuntime`], [`AllowDesktopHypervisor`]) with mandatory
//!   containment profiles, exception-register links, and compensating-control
//!   guidance.
//! - Process-isolated Windows container silo rule-set configuration
//!   ([`ContainerSiloPolicy`]).
//! - Troubleshooting coexistence settings (`ignore_container_io`, off by
//!   default, requiring an exception record and emitting a lint warning).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::exceptions::RiskLevel;

/// ISM control identifiers mapped to developer subsystem governance (#170).
pub const ISM_CONTROLS: &[&str] = &["ISM-1544", "ISM-1871", "ISM-0846"];

/// Default Linux-subsystem launcher and configuration executables blocked on
/// non-developer devices (ISM-1544 recommended blocklist alignment).
pub const DEFAULT_LINUX_SUBSYSTEM_LAUNCHERS: &[&str] =
    &["wsl.exe", "bash.exe", "wslconfig.exe", "wslg.exe"];

/// Default Linux-subsystem host executables blocked on non-developer devices
/// and recognised as parents of interop-launched Windows binaries.
pub const DEFAULT_LINUX_SUBSYSTEM_HOSTS: &[&str] =
    &["wslhost.exe", "wslservice.exe", "wslrelay.exe"];

/// Default Linux-subsystem manager DLLs blocked via image-load on
/// non-developer devices (ISM-1544 recommended blocklist alignment).
pub const DEFAULT_LINUX_SUBSYSTEM_MANAGER_DLLS: &[&str] = &["lxssmanager.dll", "wslapi.dll"];

/// Default OS-neutral container CLI / runtime executables blocked on
/// non-developer devices unless explicitly allowed.
pub const DEFAULT_CONTAINER_CLIS: &[&str] = &["containerd.exe", "ctr.exe", "crictl.exe"];

/// Default OS built-in hypervisor manager and VM console binaries blocked on
/// non-developer devices unless explicitly allowed.
pub const DEFAULT_HYPERVISOR_BINARIES: &[&str] =
    &["vmwp.exe", "vmconnect.exe", "vmms.exe", "virtmgmt.msc"];

/// High-level category of a developer subsystem or virtualisation component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubsystemCategory {
    /// Windows Linux subsystem (launchers, hosts, manager DLLs).
    LinuxSubsystem,
    /// Container engine, service, CLI, or process-isolated container silo.
    ContainerRuntime,
    /// Local desktop hypervisor manager, VM worker, or VM console.
    DesktopHypervisor,
}

/// Specific binary role matched by the developer-subsystem policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    /// Linux-subsystem launcher or configuration CLI (`wsl.exe`, `bash.exe`, `wslconfig.exe`, `wslg.exe`).
    LinuxLauncher,
    /// Linux-subsystem host or relay binary (`wslhost.exe`, `wslservice.exe`, `wslrelay.exe`).
    LinuxHost,
    /// Linux-subsystem manager DLL loaded into a process (`lxssmanager.dll`, `wslapi.dll`).
    LinuxManagerDll,
    /// Container runtime engine daemon.
    ContainerEngine,
    /// Container runtime background service.
    ContainerService,
    /// Container runtime CLI binary.
    ContainerCli,
    /// Desktop hypervisor management UI or CLI.
    HypervisorManager,
    /// Virtual machine console or worker process.
    VmConsole,
}

impl ComponentKind {
    /// Returns the parent [`SubsystemCategory`] for this component role.
    #[must_use]
    pub const fn category(self) -> SubsystemCategory {
        match self {
            Self::LinuxLauncher | Self::LinuxHost | Self::LinuxManagerDll => {
                SubsystemCategory::LinuxSubsystem
            }
            Self::ContainerEngine | Self::ContainerService | Self::ContainerCli => {
                SubsystemCategory::ContainerRuntime
            }
            Self::HypervisorManager | Self::VmConsole => SubsystemCategory::DesktopHypervisor,
        }
    }
}

/// Optional Windows features tracked for unmanaged execution environments (#170).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionalFeatureKind {
    /// Linux subsystem optional feature.
    LinuxSubsystem,
    /// OS hypervisor platform feature.
    HypervisorPlatform,
    /// Virtual machine platform feature.
    VirtualMachinePlatform,
    /// OS disposable sandbox feature.
    Sandbox,
    /// OS containers optional feature.
    Containers,
}

impl OptionalFeatureKind {
    /// All tracked optional features, in canonical report order.
    pub const ALL: [Self; 5] = [
        Self::LinuxSubsystem,
        Self::HypervisorPlatform,
        Self::VirtualMachinePlatform,
        Self::Sandbox,
        Self::Containers,
    ];

    /// Canonical snake-case name used in telemetry and reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxSubsystem => "linux_subsystem",
            Self::HypervisorPlatform => "hypervisor_platform",
            Self::VirtualMachinePlatform => "virtual_machine_platform",
            Self::Sandbox => "sandbox",
            Self::Containers => "containers",
        }
    }

    /// Corresponding [`SubsystemCategory`] whose allow pattern governs this feature.
    #[must_use]
    pub const fn category(self) -> SubsystemCategory {
        match self {
            Self::LinuxSubsystem => SubsystemCategory::LinuxSubsystem,
            Self::Containers => SubsystemCategory::ContainerRuntime,
            Self::HypervisorPlatform | Self::VirtualMachinePlatform | Self::Sandbox => {
                SubsystemCategory::DesktopHypervisor
            }
        }
    }
}

/// Signer publisher and PE product matcher for container runtimes and desktop
/// hypervisors.
///
/// Path-only matching is deliberately avoided so binaries moved or spoofed in
/// user-writable locations cannot inherit a developer allow pattern.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedProductMatcher {
    /// Exact trusted Authenticode publisher name (case-insensitive match).
    pub publisher: String,
    /// Exact PE `ProductName` (case-insensitive match).
    pub product: String,
    /// Permitted component roles for binaries matching this publisher+product.
    #[serde(default)]
    pub allowed_components: Vec<ComponentKind>,
}

impl SignedProductMatcher {
    /// Constructs a matcher for `publisher` and `product` covering `allowed_components`.
    #[must_use]
    pub fn new(
        publisher: impl Into<String>,
        product: impl Into<String>,
        allowed_components: Vec<ComponentKind>,
    ) -> Self {
        Self {
            publisher: publisher.into(),
            product: product.into(),
            allowed_components,
        }
    }

    /// Returns `true` when `publisher` and `product` are both non-empty and
    /// match case-insensitively, and (when `allowed_components` is non-empty)
    /// `component` is listed.
    #[must_use]
    pub fn matches(&self, publisher: &str, product: &str, component: ComponentKind) -> bool {
        let pub_ok = !self.publisher.trim().is_empty()
            && self.publisher.trim().eq_ignore_ascii_case(publisher.trim());
        let prod_ok = !self.product.trim().is_empty()
            && self.product.trim().eq_ignore_ascii_case(product.trim());
        let comp_ok =
            self.allowed_components.is_empty() || self.allowed_components.contains(&component);
        pub_ok && prod_ok && comp_ok
    }
}

/// Containment profile attached to allowed developer subsystem processes (E14).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemContainmentProfile {
    /// Stable containment profile identifier (for trace attribution).
    pub profile_id: String,
    /// Restrict Windows-side child processes spawned by the launcher/CLI.
    #[serde(default = "default_true")]
    pub restrict_windows_children: bool,
    /// Block access to Windows credential stores (Credential Manager, DPAPI, vaults).
    #[serde(default = "default_true")]
    pub block_credential_stores: bool,
    /// Block access to `%USERPROFILE%\.ssh` unless explicitly exempted.
    #[serde(default = "default_true")]
    pub block_user_ssh_dir: bool,
    /// Specific SSH paths exempted when `block_user_ssh_dir` is enabled.
    #[serde(default)]
    pub allowed_ssh_paths: Vec<String>,
    /// Restrict outbound network egress from the contained host process tree.
    #[serde(default)]
    pub restrict_network: bool,
    /// Allowed destination CIDRs when `restrict_network` is enabled.
    #[serde(default)]
    pub allowed_network_cidrs: Vec<String>,
}

impl SubsystemContainmentProfile {
    /// Recommended containment profile for Linux-subsystem launchers/hosts.
    #[must_use]
    pub fn linux_subsystem_default() -> Self {
        Self {
            profile_id: "dev.linux_subsystem.contained".to_owned(),
            restrict_windows_children: true,
            block_credential_stores: true,
            block_user_ssh_dir: true,
            allowed_ssh_paths: Vec::new(),
            restrict_network: false,
            allowed_network_cidrs: Vec::new(),
        }
    }

    /// Recommended containment profile for container runtime CLI trees.
    #[must_use]
    pub fn container_runtime_default() -> Self {
        Self {
            profile_id: "dev.container_runtime.contained".to_owned(),
            restrict_windows_children: true,
            block_credential_stores: true,
            block_user_ssh_dir: true,
            allowed_ssh_paths: Vec::new(),
            restrict_network: false,
            allowed_network_cidrs: Vec::new(),
        }
    }

    /// Recommended containment profile for desktop hypervisor managers/consoles.
    #[must_use]
    pub fn desktop_hypervisor_default() -> Self {
        Self {
            profile_id: "dev.desktop_hypervisor.contained".to_owned(),
            restrict_windows_children: true,
            block_credential_stores: true,
            block_user_ssh_dir: true,
            allowed_ssh_paths: Vec::new(),
            restrict_network: true,
            allowed_network_cidrs: Vec::new(),
        }
    }
}

/// Compensating-control guidance carried by every developer allow pattern (#170).
///
/// Embedded in policy templates and surfaced in E17 evidence reports so
/// assessors see unmanaged execution environments as governed exceptions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompensatingControls {
    /// Recommend Linux-side application allowlisting (`fapolicyd`-style) when
    /// E8-equivalent coverage inside Linux guests/subsystems is required.
    #[serde(default = "default_true")]
    pub linux_allowlisting_recommended: bool,
    /// Recommend endpoint detection and response (EDR) inside guests.
    #[serde(default = "default_true")]
    pub guest_edr_required: bool,
    /// Prohibit storing corporate credentials inside subsystems, containers, or VMs.
    #[serde(default = "default_true")]
    pub no_corporate_credentials: bool,
    /// Require a separate developer network segment isolated from corporate assets.
    #[serde(default = "default_true")]
    pub separate_dev_network_segment: bool,
    /// Human-readable guidance summary rendered in policy templates and reports.
    pub guidance_summary: String,
    /// Reference to the coverage-boundary documentation.
    pub coverage_boundary_doc: String,
}

impl CompensatingControls {
    /// Standard compensating-control guidance for Linux subsystems.
    #[must_use]
    pub fn for_linux_subsystem() -> Self {
        Self {
            linux_allowlisting_recommended: true,
            guest_edr_required: true,
            no_corporate_credentials: true,
            separate_dev_network_segment: true,
            guidance_summary: "Linux-side execution is outside Windows application control. \
                Apply fapolicyd-style allowlisting if E8-equivalent Linux coverage is required, \
                run EDR inside Linux environments where supported, store no corporate credentials \
                inside distributions, and place developer workstations on a separate dev network segment."
                .to_owned(),
            coverage_boundary_doc: "docs/coverage-boundaries.md".to_owned(),
        }
    }

    /// Standard compensating-control guidance for container runtimes.
    #[must_use]
    pub fn for_container_runtime() -> Self {
        Self {
            linux_allowlisting_recommended: true,
            guest_edr_required: true,
            no_corporate_credentials: true,
            separate_dev_network_segment: true,
            guidance_summary: "Container image pulls and Linux-container workloads are outside \
                Windows host application control. Enforce an internal container registry with \
                image signing and admission policy, run EDR/runtime monitoring where supported, \
                store no corporate credentials in images or volumes, and isolate dev networks."
                .to_owned(),
            coverage_boundary_doc: "docs/coverage-boundaries.md".to_owned(),
        }
    }

    /// Standard compensating-control guidance for desktop hypervisors.
    #[must_use]
    pub fn for_desktop_hypervisor() -> Self {
        Self {
            linux_allowlisting_recommended: true,
            guest_edr_required: true,
            no_corporate_credentials: true,
            separate_dev_network_segment: true,
            guidance_summary: "Guest VM execution is completely out of host application-control \
                scope. Enforce guest-OS application control (Windows or fapolicyd-style Linux), \
                deploy EDR inside guests, prohibit corporate credentials inside VMs, avoid VM \
                network bridging, and isolate developer workstations on a separate dev network segment."
                .to_owned(),
            coverage_boundary_doc: "docs/coverage-boundaries.md".to_owned(),
        }
    }
}

/// Policy for Windows drive mounts (`drvfs`) inside Linux subsystems.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrvfsMountPolicy {
    /// Require the `metadata` mount option in `/etc/wsl.conf` `[automount]`.
    #[serde(default = "default_true")]
    pub require_metadata: bool,
    /// Require the `noexec` mount option in `/etc/wsl.conf` `[automount]` so
    /// Windows-hosted files cannot be executed directly as Linux binaries.
    #[serde(default = "default_true")]
    pub require_noexec: bool,
}

impl Default for DrvfsMountPolicy {
    fn default() -> Self {
        Self {
            require_metadata: true,
            require_noexec: true,
        }
    }
}

/// Developer-profile allow pattern for the Windows Linux subsystem (#170).
///
/// Conflicts with the ISM-1544 recommended blocklist, so enabling it requires
/// an active, valid [`ExceptionRecord`](crate::exceptions::ExceptionRecord) in
/// the exception register.
///
/// Windows binaries launched from inside the Linux subsystem through interop
/// are **never** exempted by this pattern: they are normal Win32 processes
/// whose parent is the subsystem host (`wslhost.exe`/`wslrelay.exe`) and
/// remain subject to Windows application control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowLinuxSubsystem {
    /// Whether this allow pattern is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Exception record ID covering the ISM-1544 recommended-blocklist conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Require OS developer mode to be active on the device (default `true`).
    #[serde(default = "default_true")]
    pub require_dev_mode: bool,
    /// Permitted user SIDs or group names (empty permits any dev-profile user).
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    /// Containment profile restricting Windows-side children, credential stores,
    /// and `%USERPROFILE%\.ssh`.
    pub containment_profile: SubsystemContainmentProfile,
    /// Recommend disabling Linux-to-Windows interop execution via
    /// `/etc/wsl.conf` (`[interop] enabled=false`) through a brokered config push.
    #[serde(default = "default_true")]
    pub block_interop_exec: bool,
    /// `drvfs` automount check requiring `metadata,noexec` where possible.
    #[serde(default)]
    pub drvfs_mount_policy: DrvfsMountPolicy,
    /// Explicit invariant: Windows binaries launched through interop are always
    /// evaluated by Windows application control.
    #[serde(default = "default_true")]
    pub evaluate_interop_windows_binaries: bool,
    /// Compensating-control guidance embedded in the template.
    pub compensating_controls: CompensatingControls,
}

impl Default for AllowLinuxSubsystem {
    fn default() -> Self {
        Self {
            enabled: false,
            exception_id: None,
            require_dev_mode: true,
            allowed_principals: Vec::new(),
            containment_profile: SubsystemContainmentProfile::linux_subsystem_default(),
            block_interop_exec: true,
            drvfs_mount_policy: DrvfsMountPolicy::default(),
            evaluate_interop_windows_binaries: true,
            compensating_controls: CompensatingControls::for_linux_subsystem(),
        }
    }
}

/// Enforcement stance applied to processes running inside a process-isolated
/// Windows container silo (`container_id` present).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiloStance {
    /// Deny container-silo executions unless matched by an allowed publisher
    /// in the container rule set.
    #[default]
    DenyByDefault,
    /// Audit container-silo executions against the container rule set without blocking.
    AuditOnly,
    /// Allow any trusted signed binary inside the container silo; block unsigned.
    AllowSigned,
}

/// Separate container rule set evaluated when a process carries a
/// process-isolated Windows container `container_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerSiloPolicy {
    /// Identifier of the separate container rule set.
    pub rule_set_id: String,
    /// Default evaluation stance inside the container silo context.
    #[serde(default)]
    pub stance: SiloStance,
    /// Publishers explicitly allowed to run inside process-isolated container silos.
    #[serde(default)]
    pub allowed_publishers: Vec<String>,
}

impl Default for ContainerSiloPolicy {
    fn default() -> Self {
        Self {
            rule_set_id: "dev.container_silo.default".to_owned(),
            stance: SiloStance::DenyByDefault,
            allowed_publishers: Vec::new(),
        }
    }
}

/// Registry and image-integrity guidance for container runtimes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRegistryGuidance {
    /// Recommend pulling only from an internal organisation registry.
    #[serde(default = "default_true")]
    pub internal_registry_recommended: bool,
    /// Recommend cryptographic image signature verification.
    #[serde(default = "default_true")]
    pub image_signing_recommended: bool,
    /// Recommend admission/digest policy on container image pulls.
    #[serde(default = "default_true")]
    pub admission_policy_recommended: bool,
}

impl Default for ContainerRegistryGuidance {
    fn default() -> Self {
        Self {
            internal_registry_recommended: true,
            image_signing_recommended: true,
            admission_policy_recommended: true,
        }
    }
}

/// Developer-profile allow pattern for container runtimes (#170).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowContainerRuntime {
    /// Whether this allow pattern is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Exception record ID governing this container runtime allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Require OS developer mode on the device (default `true`).
    #[serde(default = "default_true")]
    pub require_dev_mode: bool,
    /// Permitted user SIDs or group names (empty permits any dev-profile user).
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    /// Allowed container engine, service, and CLI binaries matched by trusted
    /// publisher and product name.
    #[serde(default)]
    pub runtimes: Vec<SignedProductMatcher>,
    /// Containment profile attached to allowed container CLI process trees.
    pub containment_profile: SubsystemContainmentProfile,
    /// Separate container rule set used for process-isolated Windows container silos.
    #[serde(default)]
    pub silo_policy: ContainerSiloPolicy,
    /// Registry and image-signing guidance (image pulls are outside host app control).
    #[serde(default)]
    pub registry_guidance: ContainerRegistryGuidance,
    /// Compensating-control guidance embedded in the template.
    pub compensating_controls: CompensatingControls,
}

impl Default for AllowContainerRuntime {
    fn default() -> Self {
        Self {
            enabled: false,
            exception_id: None,
            require_dev_mode: true,
            allowed_principals: Vec::new(),
            runtimes: Vec::new(),
            containment_profile: SubsystemContainmentProfile::container_runtime_default(),
            silo_policy: ContainerSiloPolicy::default(),
            registry_guidance: ContainerRegistryGuidance::default(),
            compensating_controls: CompensatingControls::for_container_runtime(),
        }
    }
}

/// Developer-profile allow pattern for desktop hypervisors and VM consoles (#170).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowDesktopHypervisor {
    /// Whether this allow pattern is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// Exception record ID governing this desktop hypervisor allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Require OS developer mode on the device (default `true`).
    #[serde(default = "default_true")]
    pub require_dev_mode: bool,
    /// Permitted user SIDs or group names (empty permits any dev-profile user).
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    /// Allowed hypervisor manager and VM console binaries matched by trusted
    /// publisher and product name.
    #[serde(default)]
    pub hypervisors: Vec<SignedProductMatcher>,
    /// Whether VM network bridging is permitted (`false` by default; `true`
    /// emits a lint warning documenting the lateral-movement risk).
    #[serde(default)]
    pub allow_network_bridging: bool,
    /// Containment profile attached to allowed hypervisor manager/console trees.
    pub containment_profile: SubsystemContainmentProfile,
    /// Compensating-control guidance embedded in the template.
    pub compensating_controls: CompensatingControls,
}

impl Default for AllowDesktopHypervisor {
    fn default() -> Self {
        Self {
            enabled: false,
            exception_id: None,
            require_dev_mode: true,
            allowed_principals: Vec::new(),
            hypervisors: Vec::new(),
            allow_network_bridging: false,
            containment_profile: SubsystemContainmentProfile::desktop_hypervisor_default(),
            compensating_controls: CompensatingControls::for_desktop_hypervisor(),
        }
    }
}

/// Complete developer-subsystem policy section (#170).
///
/// By default ([`DevSubsystemPolicy::baseline`]), all Linux-subsystem
/// launchers/hosts/manager DLLs, container CLIs, and desktop hypervisors are
/// denied on non-developer devices, and all developer allow patterns and the
/// `ignore_container_io` troubleshooting switch are disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevSubsystemPolicy {
    /// Additional container CLI binary names blocked on non-developer devices
    /// (in addition to [`DEFAULT_CONTAINER_CLIS`]).
    #[serde(default)]
    pub extra_blocked_container_clis: Vec<String>,
    /// Additional desktop hypervisor binary names blocked on non-developer
    /// devices (in addition to [`DEFAULT_HYPERVISOR_BINARIES`]).
    #[serde(default)]
    pub extra_blocked_hypervisor_binaries: Vec<String>,
    /// Developer allow pattern for the Linux subsystem.
    #[serde(default)]
    pub allow_linux_subsystem: AllowLinuxSubsystem,
    /// Developer allow pattern for container runtimes.
    #[serde(default)]
    pub allow_container_runtime: AllowContainerRuntime,
    /// Developer allow pattern for desktop hypervisors.
    #[serde(default)]
    pub allow_desktop_hypervisor: AllowDesktopHypervisor,
    /// Troubleshooting coexistence switch to bypass container file-I/O hooks.
    ///
    /// Off by default (`false`). Enabling this always emits a lint warning and
    /// requires an active exception record (`ignore_container_io_exception_id`).
    #[serde(default)]
    pub ignore_container_io: bool,
    /// Exception record ID required when `ignore_container_io` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ignore_container_io_exception_id: Option<String>,
}

impl Default for DevSubsystemPolicy {
    fn default() -> Self {
        Self::baseline()
    }
}

impl DevSubsystemPolicy {
    /// Returns the baseline policy denying Linux subsystems, container CLIs,
    /// and desktop hypervisors on non-developer devices.
    #[must_use]
    pub fn baseline() -> Self {
        Self {
            extra_blocked_container_clis: Vec::new(),
            extra_blocked_hypervisor_binaries: Vec::new(),
            allow_linux_subsystem: AllowLinuxSubsystem::default(),
            allow_container_runtime: AllowContainerRuntime::default(),
            allow_desktop_hypervisor: AllowDesktopHypervisor::default(),
            ignore_container_io: false,
            ignore_container_io_exception_id: None,
        }
    }
}

/// Severity of a policy lint finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Informational note or guidance.
    Info,
    /// Non-blocking warning requiring operator awareness (e.g., `ignore_container_io`).
    Warning,
    /// Configuration error that fails policy validation (e.g., missing exception record).
    Error,
}

/// Machine-readable lint code for [`DevSubsystemPolicy`] validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintCode {
    /// An enabled allow pattern or switch lacks a valid, active exception record.
    MissingExceptionRecord,
    /// `allow_linux_subsystem` requires a blocklist-exemption record (ISM-1544).
    BlocklistExceptionKindRequired,
    /// `ignore_container_io` is enabled (troubleshooting only).
    IgnoreContainerIoEnabled,
    /// `allow_linux_subsystem.evaluate_interop_windows_binaries` cannot be disabled.
    InteropEvaluationDisabled,
    /// `allow_linux_subsystem.block_interop_exec` is disabled; interop risk noted.
    InteropExecNotBlocked,
    /// `allow_container_runtime` is enabled without any publisher+product matchers.
    EmptyContainerMatchers,
    /// `allow_desktop_hypervisor` is enabled without any publisher+product matchers.
    EmptyHypervisorMatchers,
    /// A publisher+product matcher has an empty publisher or product field.
    InvalidSignedProductMatcher,
    /// `allow_desktop_hypervisor.allow_network_bridging` is enabled.
    VmNetworkBridgingEnabled,
    /// `require_dev_mode` is disabled on a developer subsystem allow pattern.
    DevModeNotRequired,
}

/// One lint finding returned by [`crate::dev_subsystems::validate_policy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    /// Finding severity.
    pub severity: LintSeverity,
    /// Stable finding code.
    pub code: LintCode,
    /// Human-readable explanation and remediation guidance.
    pub message: String,
    /// Associated ISM controls.
    pub ism_controls: Vec<String>,
}

/// Result of validating a [`DevSubsystemPolicy`] against the exception register.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLintReport {
    /// All findings in deterministic order.
    pub findings: Vec<LintFinding>,
}

impl PolicyLintReport {
    /// Returns `true` when there are no [`LintSeverity::Error`] findings.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self
            .findings
            .iter()
            .any(|f| f.severity == LintSeverity::Error)
    }

    /// Returns `true` if any finding matches `code`.
    #[must_use]
    pub fn has_code(&self, code: LintCode) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }
}

/// Result of checking a Linux distribution's `/etc/wsl.conf` against
/// `block_interop_exec` and [`DrvfsMountPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslConfCheck {
    /// Whether `[interop] enabled=false` was found.
    pub interop_disabled: bool,
    /// Whether `[automount]` `options` includes `metadata`.
    pub drvfs_metadata: bool,
    /// Whether `[automount]` `options` includes `noexec`.
    pub drvfs_noexec: bool,
    /// Whether the config satisfies all required checks.
    pub compliant: bool,
    /// Specific gaps discovered in the configuration.
    pub issues: Vec<String>,
    /// Recommended `/etc/wsl.conf` snippet for brokered config push.
    pub recommended_snippet: String,
}

/// Policy assessment for an optional Windows feature detected on a device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureAssessment {
    /// The optional feature evaluated.
    pub feature: OptionalFeatureKind,
    /// Whether the feature is enabled on the device.
    pub enabled: bool,
    /// Whether this feature is authorised by policy on this device.
    pub authorised: bool,
    /// Recommended remediation when unauthorised (brokered revert task).
    pub recommend_brokered_revert: bool,
    /// Risk rating for E17 reporting.
    pub risk: RiskLevel,
    /// Human-readable explanation.
    pub reason: String,
}

const fn default_true() -> bool {
    true
}
