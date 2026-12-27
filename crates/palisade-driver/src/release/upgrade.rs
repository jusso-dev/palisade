//! Driver installation staging plans, reboot-swap `.sys` upgrade state
//! machine, and controlled E18 authorised-code uninstall flow (#112).

#![forbid(unsafe_code)]

use crate::release::DriverVersion;
use crate::release::hvci::{SigningRoute, TargetSku};
use crate::release::inf::{ServiceStartType, TargetArch};

/// Maximum steps in an install or uninstall plan.
pub const MAX_PLAN_STEPS: usize = 12;

/// OS API / mechanism used by the agent MSI to install and load the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallMechanism {
    /// `SetupCopyOEMInf` + service registration (`InfDefaultInstall`-equivalent).
    SetupCopyOemInf,
    /// `DiInstallDriver` from `newdev.dll`.
    DiInstallDriver,
    /// Direct minifilter load via `FilterLoad` after INF/service registration.
    FilterLoad,
}

/// Inputs required to build a driver installation staging plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallRequest {
    /// Target endpoint architecture.
    pub host_arch: TargetArch,
    /// Architecture of the staged driver binary.
    pub package_arch: TargetArch,
    /// Target deployment SKU.
    pub target_sku: TargetSku,
    /// Signing route of the staged driver binary.
    pub signing_route: SigningRoute,
    /// Whether static HVCI readiness checks passed.
    pub hvci_verified: bool,
    /// Whether the signing chain and EKU check passed.
    pub signature_verified: bool,
    /// Requested service start type (`System` or `Boot`).
    pub start_type: ServiceStartType,
    /// Preferred OS installation API.
    pub mechanism: InstallMechanism,
    /// Whether the optional ELAM component is also being installed.
    pub include_elam: bool,
}

/// One ordered step in a driver installation staging plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallStep {
    /// Verify the binary's Authenticode chain, EKU, and static HVCI readiness.
    VerifySignatureAndHvci,
    /// Confirm the boot kill-switch registry value (`Disabled`) is clear (`0`).
    VerifyKillSwitchClear,
    /// Stage the INF and signed catalog into the OS driver store (`SetupCopyOEMInf`).
    StageInfDriverStore,
    /// Register the minifilter service and `DefaultInstance`/altitude keys.
    RegisterMinifilterService,
    /// Configure SafeBoot Minimal/Network keys for `Start=0` boot-start enforcement.
    ConfigureSafeBootKeys,
    /// Install optional ELAM driver and register its certificate info (`InstallELAMCertificateInfo`).
    InstallOptionalElam,
    /// Invoke `DiInstallDriver` to install the driver package.
    InvokeDiInstallDriver,
    /// Attach and load the minifilter (`FilterLoad`) or mark ready for next boot.
    LoadMinifilter,
    /// Complete the initial ABI handshake with `palisade-agent`.
    VerifyAgentAbiHandshake,
}

/// Errors when building a driver installation plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallPlanError {
    /// Staged driver architecture does not match the endpoint architecture.
    ArchitectureMismatch {
        /// Host architecture.
        host: TargetArch,
        /// Package architecture.
        package: TargetArch,
    },
    /// Binary failed or skipped static HVCI verification.
    HvciNotVerified,
    /// Binary failed or skipped signing chain verification.
    SignatureNotVerified,
    /// Test-signed driver refused on a production SKU.
    LabDriverRefusedOnProductionSku,
}

/// Fixed-capacity ordered driver installation plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    steps: [Option<InstallStep>; MAX_PLAN_STEPS],
    len: usize,
    reboot_required: bool,
}

impl InstallPlan {
    /// Iterates over the planned steps in execution order.
    pub fn steps(&self) -> impl Iterator<Item = InstallStep> + '_ {
        self.steps.iter().take(self.len).filter_map(|s| *s)
    }

    /// Number of steps in the plan.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the plan contains no steps.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` when a reboot is required before the staged configuration
    /// takes full effect (e.g. `Start=0` boot-start or optional ELAM install).
    #[must_use]
    pub const fn reboot_required(&self) -> bool {
        self.reboot_required
    }

    fn push(&mut self, step: InstallStep) {
        if let Some(slot) = self.steps.get_mut(self.len) {
            *slot = Some(step);
            self.len += 1;
        }
    }
}

/// Builds a validated, deterministic MSI / `InfDefaultInstall` staging plan.
///
/// # Errors
///
/// Returns [`InstallPlanError`] if architecture, HVCI, signature, or SKU checks fail.
pub fn build_install_plan(req: &InstallRequest) -> Result<InstallPlan, InstallPlanError> {
    if req.host_arch != req.package_arch {
        return Err(InstallPlanError::ArchitectureMismatch {
            host: req.host_arch,
            package: req.package_arch,
        });
    }
    if !req.hvci_verified {
        return Err(InstallPlanError::HvciNotVerified);
    }
    if !req.signature_verified {
        return Err(InstallPlanError::SignatureNotVerified);
    }
    if req.signing_route == SigningRoute::LabTestSigned && req.target_sku != TargetSku::LabVm {
        return Err(InstallPlanError::LabDriverRefusedOnProductionSku);
    }

    let mut plan = InstallPlan {
        steps: [None; MAX_PLAN_STEPS],
        len: 0,
        reboot_required: req.start_type.loads_in_safe_mode() || req.include_elam,
    };

    plan.push(InstallStep::VerifySignatureAndHvci);
    plan.push(InstallStep::VerifyKillSwitchClear);
    match req.mechanism {
        InstallMechanism::SetupCopyOemInf => {
            plan.push(InstallStep::StageInfDriverStore);
            plan.push(InstallStep::RegisterMinifilterService);
        }
        InstallMechanism::DiInstallDriver => {
            plan.push(InstallStep::StageInfDriverStore);
            plan.push(InstallStep::InvokeDiInstallDriver);
        }
        InstallMechanism::FilterLoad => {
            plan.push(InstallStep::StageInfDriverStore);
            plan.push(InstallStep::RegisterMinifilterService);
        }
    }
    if req.start_type.loads_in_safe_mode() {
        plan.push(InstallStep::ConfigureSafeBootKeys);
    }
    if req.include_elam {
        plan.push(InstallStep::InstallOptionalElam);
    }
    plan.push(InstallStep::LoadMinifilter);
    plan.push(InstallStep::VerifyAgentAbiHandshake);
    Ok(plan)
}

/// State of a production driver upgrade where live unload is disabled (#112).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeState {
    /// Only the currently running driver version is installed and enforcing.
    Active {
        /// Running and enforcing driver version.
        running: DriverVersion,
    },
    /// A new `.sys` binary is staged; the old driver keeps enforcing and its
    /// version continues to be reported until the endpoint reboots.
    StagedAwaitingReboot {
        /// Currently running and enforcing driver version.
        running: DriverVersion,
        /// Staged target driver version waiting for reboot swap.
        staged: DriverVersion,
        /// SHA-256 digest of the staged `.sys` binary.
        staged_sha256: [u8; 32],
        /// Whether the boot-time file swap (`PendingFileRenameOperations`) is scheduled.
        swap_scheduled: bool,
    },
    /// Reboot completed and the staged driver is now active and enforcing.
    CompletedAfterReboot {
        /// Newly active driver version.
        running: DriverVersion,
        /// Previous driver version replaced at boot.
        previous: DriverVersion,
    },
    /// Reboot occurred, but the old binary booted instead of the staged target.
    RolledBack {
        /// Running driver version that remained active.
        running: DriverVersion,
        /// Target version whose swap did not take effect.
        failed_target: DriverVersion,
    },
    /// Reboot produced a binary whose SHA-256 did not match the staged digest
    /// or whose version was neither the staged target nor the expected prior
    /// version (for example an unauthorised downgrade or TOCTOU binary swap).
    TamperingDetected {
        /// Version reported by the booted driver.
        booted: DriverVersion,
        /// Previously enforcing version prior to reboot.
        expected_previous: DriverVersion,
        /// Target version that had been staged.
        staged_target: DriverVersion,
    },
}

/// Errors returned by [`DriverUpgradeMachine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpgradeError {
    /// Staged target version equals the already-running version.
    AlreadyAtVersion,
    /// Staged target version is older than the monotonic minimum version floor
    /// and downgrade was not permitted.
    DowngradeNotAllowed,
    /// Staged binary failed HVCI or Authenticode verification.
    UnverifiedCandidate,
    /// Staged binary digest was all zeroes.
    InvalidDigest,
    /// No upgrade is currently staged.
    NoUpgradeStaged,
    /// Boot swap was not scheduled before reboot completion was reported.
    SwapNotScheduled,
}

/// Reboot-swap `.sys` upgrade state machine (#112).
///
/// Production builds of `palisade-driver` do not support live driver unload,
/// so an upgrade stages the verified `.sys`, schedules a boot-time swap, keeps
/// enforcing with the old driver, and keeps reporting the old driver's version
/// until the endpoint reboots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverUpgradeMachine {
    state: UpgradeState,
    min_allowed_version: DriverVersion,
    allow_downgrade: bool,
}

impl DriverUpgradeMachine {
    /// Creates an upgrade state machine tracking an active driver at `running`.
    #[must_use]
    pub const fn new(running: DriverVersion) -> Self {
        Self {
            state: UpgradeState::Active { running },
            min_allowed_version: running,
            allow_downgrade: false,
        }
    }

    /// Monotonic minimum allowed driver version enforced when downgrades are disabled.
    #[must_use]
    pub const fn min_allowed_version(&self) -> DriverVersion {
        self.min_allowed_version
    }

    /// Configures whether authorised rollbacks to an older version may be staged.
    pub fn set_allow_downgrade(&mut self, allow: bool) {
        self.allow_downgrade = allow;
    }

    /// Current upgrade state.
    #[must_use]
    pub const fn state(&self) -> UpgradeState {
        self.state
    }

    /// Driver version currently enforcing policy in the kernel.
    ///
    /// Always remains the old version while an upgrade is staged awaiting reboot.
    #[must_use]
    pub const fn enforcing_version(&self) -> DriverVersion {
        match self.state {
            UpgradeState::Active { running }
            | UpgradeState::StagedAwaitingReboot { running, .. }
            | UpgradeState::CompletedAfterReboot { running, .. }
            | UpgradeState::RolledBack { running, .. } => running,
            UpgradeState::TamperingDetected { booted, .. } => booted,
        }
    }

    /// Driver version reported to the control plane in heartbeats and inventory.
    ///
    /// Matches [`Self::enforcing_version`] until the reboot swap actually takes effect.
    #[must_use]
    pub const fn reported_version(&self) -> DriverVersion {
        self.enforcing_version()
    }

    /// Staged target version awaiting reboot, if any.
    #[must_use]
    pub const fn staged_version(&self) -> Option<DriverVersion> {
        match self.state {
            UpgradeState::StagedAwaitingReboot { staged, .. } => Some(staged),
            _ => None,
        }
    }

    /// Returns `true` when an upgrade is staged and requires a reboot.
    #[must_use]
    pub const fn reboot_required(&self) -> bool {
        matches!(self.state, UpgradeState::StagedAwaitingReboot { .. })
    }

    /// Stages a verified `.sys` upgrade candidate without unloading the active driver.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError`] if verification failed, `staged_sha256` is all
    /// zeroes, versions match, or an unpermitted downgrade below the monotonic
    /// version floor is attempted.
    pub fn stage_upgrade(
        &mut self,
        target: DriverVersion,
        staged_sha256: [u8; 32],
        hvci_verified: bool,
        signature_verified: bool,
    ) -> Result<(), UpgradeError> {
        if !hvci_verified || !signature_verified {
            return Err(UpgradeError::UnverifiedCandidate);
        }
        if constant_time_eq_32(&staged_sha256, &[0u8; 32]) {
            return Err(UpgradeError::InvalidDigest);
        }
        let running = self.enforcing_version();
        if target == running {
            return Err(UpgradeError::AlreadyAtVersion);
        }
        let floor = if self.min_allowed_version > running {
            self.min_allowed_version
        } else {
            running
        };
        if target < floor && !self.allow_downgrade {
            return Err(UpgradeError::DowngradeNotAllowed);
        }
        self.state = UpgradeState::StagedAwaitingReboot {
            running,
            staged: target,
            staged_sha256,
            swap_scheduled: false,
        };
        Ok(())
    }

    /// Schedules the boot-time `.sys` replacement (`MoveFileEx` / `PendingFileRenameOperations`).
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError::NoUpgradeStaged`] if no upgrade is staged.
    pub fn schedule_boot_swap(&mut self) -> Result<(), UpgradeError> {
        match &mut self.state {
            UpgradeState::StagedAwaitingReboot { swap_scheduled, .. } => {
                *swap_scheduled = true;
                Ok(())
            }
            _ => Err(UpgradeError::NoUpgradeStaged),
        }
    }

    /// Cancels a staged upgrade before reboot, leaving the active driver untouched.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError::NoUpgradeStaged`] if no upgrade is staged.
    pub fn cancel_staged(&mut self) -> Result<(), UpgradeError> {
        match self.state {
            UpgradeState::StagedAwaitingReboot { running, .. } => {
                self.state = UpgradeState::Active { running };
                Ok(())
            }
            _ => Err(UpgradeError::NoUpgradeStaged),
        }
    }

    /// Reconciles the state machine after the endpoint reboots and reports
    /// `booted_version` and `booted_sha256`.
    ///
    /// Requires constant-time equality between `booted_sha256` and the staged
    /// digest before transitioning to [`UpgradeState::CompletedAfterReboot`],
    /// and never lowers [`Self::min_allowed_version`] on an unexpected or
    /// tampered boot.
    ///
    /// # Errors
    ///
    /// Returns [`UpgradeError::NoUpgradeStaged`] if nothing was staged, or
    /// [`UpgradeError::SwapNotScheduled`] if the swap was never armed.
    pub fn on_reboot_complete(
        &mut self,
        booted_version: DriverVersion,
        booted_sha256: [u8; 32],
    ) -> Result<UpgradeState, UpgradeError> {
        let UpgradeState::StagedAwaitingReboot {
            running,
            staged,
            staged_sha256,
            swap_scheduled,
        } = self.state
        else {
            return Err(UpgradeError::NoUpgradeStaged);
        };
        if !swap_scheduled {
            return Err(UpgradeError::SwapNotScheduled);
        }
        let digest_matches = constant_time_eq_32(&booted_sha256, &staged_sha256);
        self.state = if booted_version == staged && digest_matches {
            if staged > self.min_allowed_version {
                self.min_allowed_version = staged;
            }
            UpgradeState::CompletedAfterReboot {
                running: staged,
                previous: running,
            }
        } else if booted_version == running && booted_version != staged {
            UpgradeState::RolledBack {
                running,
                failed_target: staged,
            }
        } else {
            UpgradeState::TamperingDetected {
                booted: booted_version,
                expected_previous: running,
                staged_target: staged,
            }
        };
        Ok(self.state)
    }
}

/// Scope carried by an E18 authorisation code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthorisationScope {
    /// Permits stopping the service only (not uninstalling the driver).
    ServiceStop,
    /// Permits controlled removal of the Palisade driver and service (E18).
    DriverUninstall,
}

/// Single-use, time-bounded E18 uninstall authorisation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UninstallAuthorisation {
    /// Expected SHA-256 digest of the authorisation code issued by the control plane.
    expected_code_digest: [u8; 32],
    /// Scope granted by the code.
    scope: AuthorisationScope,
    /// Expiration timestamp in Unix seconds.
    expires_at_epoch_secs: u64,
    /// Whether this single-use authorisation has already been redeemed.
    consumed: bool,
}

impl UninstallAuthorisation {
    /// Creates a new single-use E18 authorisation record.
    #[must_use]
    pub const fn new(
        expected_code_digest: [u8; 32],
        scope: AuthorisationScope,
        expires_at_epoch_secs: u64,
    ) -> Self {
        Self {
            expected_code_digest,
            scope,
            expires_at_epoch_secs,
            consumed: false,
        }
    }

    /// Returns `true` if this authorisation code has already been used.
    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed
    }
}

/// Request to execute a controlled E18 driver uninstall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UninstallRequest {
    /// SHA-256 digest of the operator-supplied authorisation code.
    pub presented_code_digest: [u8; 32],
    /// Current wall-clock timestamp in Unix seconds (supplied by the platform clock).
    pub now_epoch_secs: u64,
    /// Whether the agent service is currently running as antimalware PPL.
    pub ppl_active: bool,
    /// Whether the optional ELAM driver is installed.
    pub elam_installed: bool,
}

/// One ordered step in a controlled E18 driver uninstall plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UninstallStep {
    /// Verify the single-use E18 authorisation code and mark its nonce consumed.
    ConsumeAuthorisationCode,
    /// Clear `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT` from inside the protected service.
    ClearServiceLaunchProtection,
    /// Stop the Palisade agent service cleanly.
    StopAgentService,
    /// Detach active minifilter instances where allowed and delete the driver service entry.
    DeleteDriverService,
    /// Schedule removal of `palisade.sys` on next reboot (live unload disabled in production).
    ScheduleSysDeletionOnReboot,
    /// Remove the optional ELAM driver strictly after the protected service is removed.
    RemoveElamDriver,
    /// Record an immutable E18 uninstall audit event.
    EmitUninstallAuditEvent,
}

/// Errors refusing an unauthorised or invalid driver uninstall attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UninstallError {
    /// Authorisation code has already been redeemed (replay rejected).
    CodeAlreadyConsumed,
    /// Authorisation code is past its expiration timestamp.
    CodeExpired,
    /// Authorisation code scope does not permit driver removal.
    WrongScope,
    /// Presented authorisation code digest did not match.
    InvalidAuthorisationCode,
}

/// Fixed-capacity ordered plan produced for an authorised E18 driver uninstall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UninstallPlan {
    steps: [Option<UninstallStep>; MAX_PLAN_STEPS],
    len: usize,
    reboot_required: bool,
}

impl UninstallPlan {
    /// Iterates over the uninstall steps in strict execution order.
    pub fn steps(&self) -> impl Iterator<Item = UninstallStep> + '_ {
        self.steps.iter().take(self.len).filter_map(|s| *s)
    }

    /// Number of steps in the uninstall plan.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the plan has no steps.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Always `true` for production builds because live driver unload is disabled.
    #[must_use]
    pub const fn reboot_required(&self) -> bool {
        self.reboot_required
    }

    fn push(&mut self, step: UninstallStep) {
        if let Some(slot) = self.steps.get_mut(self.len) {
            *slot = Some(step);
            self.len += 1;
        }
    }
}

/// Authorises and builds a controlled E18 uninstall plan (#112, ADR 0021).
///
/// Validates scope, single-use status, expiry, and constant-time code digest
/// match before consuming the authorisation and returning the ordered steps.
///
/// # Errors
///
/// Returns [`UninstallError`] if the code is consumed, expired, wrong-scoped,
/// or does not match.
pub fn authorise_uninstall(
    auth: &mut UninstallAuthorisation,
    req: &UninstallRequest,
) -> Result<UninstallPlan, UninstallError> {
    if auth.consumed {
        return Err(UninstallError::CodeAlreadyConsumed);
    }
    if req.now_epoch_secs > auth.expires_at_epoch_secs {
        return Err(UninstallError::CodeExpired);
    }
    if auth.scope != AuthorisationScope::DriverUninstall {
        return Err(UninstallError::WrongScope);
    }
    if !constant_time_eq_32(&auth.expected_code_digest, &req.presented_code_digest) {
        return Err(UninstallError::InvalidAuthorisationCode);
    }

    auth.consumed = true;

    let mut plan = UninstallPlan {
        steps: [None; MAX_PLAN_STEPS],
        len: 0,
        reboot_required: true,
    };
    plan.push(UninstallStep::ConsumeAuthorisationCode);
    if req.ppl_active {
        plan.push(UninstallStep::ClearServiceLaunchProtection);
    }
    plan.push(UninstallStep::StopAgentService);
    plan.push(UninstallStep::DeleteDriverService);
    plan.push(UninstallStep::ScheduleSysDeletionOnReboot);
    if req.elam_installed {
        plan.push(UninstallStep::RemoveElamDriver);
    }
    plan.push(UninstallStep::EmitUninstallAuditEvent);
    Ok(plan)
}

/// Constant-time 32-byte equality check without timing side channels.
#[must_use]
pub const fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}
