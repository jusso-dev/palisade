//! PowerShell WLDP / Constrained Language Mode (CLM), PowerShell v2 &
//! `.NET 3.5` downgrade protection, and custom `System.Management.Automation`
//! host detection (#94, ISM-1621, ISM-1622, ISM-1655).
//!
//! All OS reads and writes flow through [`SystemProbeBackend`], with a
//! deterministic in-memory implementation ([`InMemorySystemProbe`]) for
//! cross-platform testing and a safe registry-backed `WindowsSystemProbe` on
//! Windows (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use palisade_policy::scripts::{CustomPsHostAction, PowerShellLanguageMode, PowerShellSettings};
use serde::{Deserialize, Serialize};

use crate::profile::os_ids;

/// Known standard PowerShell host executable names allowed to load
/// `System.Management.Automation*.dll` (#94).
pub const KNOWN_POWERSHELL_HOSTS: &[&str] = &["powershell.exe", "pwsh.exe", "powershell_ise.exe"];

/// Machine environment variable used as the legacy CLM fallback (`__PSLockdownPolicy=4`, #94).
pub const PS_LOCKDOWN_ENV_VAR: &str = "__PSLockdownPolicy";
/// Value of `__PSLockdownPolicy` that enforces Constrained Language Mode.
pub const PS_LOCKDOWN_CLM_VALUE: &str = "4";
/// Filename prefix of PowerShell's legacy lockdown probe temp files (`__PSScriptPolicyTest_*`, #94).
pub const PS_POLICY_TEST_PROBE_PREFIX: &str = "__psscriptpolicytest_";

/// Observed Windows Lockdown Policy (WLDP / Code Integrity) state (#94).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WldpLockdownState {
    /// No system-wide lockdown policy active.
    None,
    /// Audit-mode user-mode code integrity / script enforcement active.
    Audit,
    /// Enforcing user-mode code integrity / script enforcement active.
    Enforce,
    /// Could not determine WLDP state on this platform or permission level.
    #[default]
    Unknown,
}

/// Effective or measured PowerShell session language mode (#94, ISM-1622).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveLanguageMode {
    /// Unrestricted `FullLanguage`.
    FullLanguage,
    /// `ConstrainedLanguage` (CLM — ISM-1622 compliant).
    ConstrainedLanguage,
    /// `RestrictedLanguage`.
    RestrictedLanguage,
    /// `NoLanguage`.
    NoLanguage,
    /// Could not be measured or derived.
    #[default]
    Unknown,
}

impl EffectiveLanguageMode {
    /// Parses `$ExecutionContext.SessionState.LanguageMode` probe output.
    #[must_use]
    pub fn parse_probe_output(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fulllanguage" => Self::FullLanguage,
            "constrainedlanguage" => Self::ConstrainedLanguage,
            "restrictedlanguage" => Self::RestrictedLanguage,
            "nolanguage" => Self::NoLanguage,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` when the language mode enforces CLM or stricter.
    #[must_use]
    pub const fn is_constrained_or_stricter(self) -> bool {
        matches!(
            self,
            Self::ConstrainedLanguage | Self::RestrictedLanguage | Self::NoLanguage
        )
    }
}

/// Optional feature installation state reported by [`SystemProbeBackend`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptionalFeatureState {
    /// Feature is installed and enabled.
    Enabled,
    /// Feature is disabled / absent.
    Disabled,
    /// Feature state could not be determined.
    #[default]
    Unknown,
}

/// One running process and the DLLs loaded into its address space (for custom SMA detection).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedProcessModules {
    /// Process ID.
    pub pid: u32,
    /// Full path or image name of the process.
    pub image_path: String,
    /// Loaded module paths or filenames.
    pub modules: Vec<String>,
}

/// Abstract system probe and remediation backend for PowerShell hardening (#94).
pub trait SystemProbeBackend: Send + Sync {
    /// Queries whether a Windows optional feature (e.g. `MicrosoftWindowsPowerShellV2`,
    /// `NetFx3`) is enabled.
    ///
    /// # Errors
    /// Returns an I/O error if querying feature state fails.
    fn query_optional_feature(&self, feature_name: &str) -> io::Result<OptionalFeatureState>;

    /// Disables a Windows optional feature (requires explicit admin approval before calling).
    ///
    /// # Errors
    /// Returns an I/O error if disabling the feature fails or is unsupported.
    fn disable_optional_feature(&mut self, feature_name: &str) -> io::Result<()>;

    /// Reads a string value under `HKLM\<subkey>\<value_name>`, or `Ok(None)` if absent.
    ///
    /// # Errors
    /// Returns an I/O error if registry access fails.
    fn read_hklm_string(&self, subkey: &str, value_name: &str) -> io::Result<Option<String>>;

    /// Reads a DWORD value under `HKLM\<subkey>\<value_name>`, or `Ok(None)` if absent.
    ///
    /// # Errors
    /// Returns an I/O error if registry access fails.
    fn read_hklm_dword(&self, subkey: &str, value_name: &str) -> io::Result<Option<u32>>;

    /// Writes a string value under `HKLM\<subkey>\<value_name>` (creating `subkey` if needed).
    ///
    /// # Errors
    /// Returns an I/O error if writing fails.
    fn write_hklm_string(&mut self, subkey: &str, value_name: &str, value: &str) -> io::Result<()>;

    /// Deletes a value under `HKLM\<subkey>\<value_name>` if present.
    ///
    /// # Errors
    /// Returns an I/O error if deletion fails.
    fn delete_hklm_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()>;

    /// Queries the host's WLDP / Code Integrity script lockdown state.
    ///
    /// # Errors
    /// Returns an I/O error if probing fails.
    fn query_wldp_state(&self) -> io::Result<WldpLockdownState>;

    /// Returns the last measured PowerShell language mode from a standard-user probe, if available.
    ///
    /// # Errors
    /// Returns an I/O error if probing fails.
    fn measure_language_mode(&self) -> io::Result<EffectiveLanguageMode>;

    /// Enumerates running processes with their loaded modules (for custom SMA host detection).
    ///
    /// # Errors
    /// Returns an I/O error if process enumeration fails.
    fn list_process_modules(&self) -> io::Result<Vec<LoadedProcessModules>>;
}

/// Deterministic in-memory [`SystemProbeBackend`] for cross-platform tests and simulation.
#[derive(Clone, Debug, Default)]
pub struct InMemorySystemProbe {
    /// Feature states keyed by lowercase feature name.
    pub features: BTreeMap<String, OptionalFeatureState>,
    /// String values under `HKLM` keyed by `(lowercase_subkey, lowercase_value_name)`.
    pub strings: BTreeMap<(String, String), String>,
    /// DWORD values under `HKLM` keyed by `(lowercase_subkey, lowercase_value_name)`.
    pub dwords: BTreeMap<(String, String), u32>,
    /// Reported WLDP lockdown state.
    pub wldp_state: WldpLockdownState,
    /// Measured language mode returned by the standard-user probe.
    pub measured_language_mode: EffectiveLanguageMode,
    /// Running processes and their loaded DLLs.
    pub processes: Vec<LoadedProcessModules>,
    /// Audit log of optional features disabled via `disable_optional_feature`.
    pub disabled_features_log: Vec<String>,
}

impl InMemorySystemProbe {
    /// Creates an empty in-memory probe with `WldpLockdownState::None`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            wldp_state: WldpLockdownState::None,
            measured_language_mode: EffectiveLanguageMode::Unknown,
            ..Self::default()
        }
    }

    /// Sets the state of an optional feature.
    pub fn set_feature(&mut self, name: &str, state: OptionalFeatureState) {
        self.features.insert(name.to_ascii_lowercase(), state);
    }

    /// Sets an `HKLM` string value.
    pub fn set_string(&mut self, subkey: &str, value_name: &str, value: impl Into<String>) {
        self.strings.insert(
            (subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()),
            value.into(),
        );
    }

    /// Sets an `HKLM` DWORD value.
    pub fn set_dword(&mut self, subkey: &str, value_name: &str, value: u32) {
        self.dwords.insert(
            (subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()),
            value,
        );
    }
}

impl SystemProbeBackend for InMemorySystemProbe {
    fn query_optional_feature(&self, feature_name: &str) -> io::Result<OptionalFeatureState> {
        Ok(self
            .features
            .get(&feature_name.to_ascii_lowercase())
            .copied()
            .unwrap_or(OptionalFeatureState::Disabled))
    }

    fn disable_optional_feature(&mut self, feature_name: &str) -> io::Result<()> {
        self.features.insert(
            feature_name.to_ascii_lowercase(),
            OptionalFeatureState::Disabled,
        );
        self.disabled_features_log.push(feature_name.to_owned());
        Ok(())
    }

    fn read_hklm_string(&self, subkey: &str, value_name: &str) -> io::Result<Option<String>> {
        Ok(self
            .strings
            .get(&(subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()))
            .cloned())
    }

    fn read_hklm_dword(&self, subkey: &str, value_name: &str) -> io::Result<Option<u32>> {
        Ok(self
            .dwords
            .get(&(subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()))
            .copied())
    }

    fn write_hklm_string(&mut self, subkey: &str, value_name: &str, value: &str) -> io::Result<()> {
        self.set_string(subkey, value_name, value);
        Ok(())
    }

    fn delete_hklm_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()> {
        self.strings
            .remove(&(subkey.to_ascii_lowercase(), value_name.to_ascii_lowercase()));
        Ok(())
    }

    fn query_wldp_state(&self) -> io::Result<WldpLockdownState> {
        Ok(self.wldp_state)
    }

    fn measure_language_mode(&self) -> io::Result<EffectiveLanguageMode> {
        Ok(self.measured_language_mode)
    }

    fn list_process_modules(&self) -> io::Result<Vec<LoadedProcessModules>> {
        Ok(self.processes.clone())
    }
}

/// Safe Windows [`SystemProbeBackend`] using `windows-registry` (zero `unsafe` code).
#[cfg(windows)]
#[derive(Clone, Debug, Default)]
pub struct WindowsSystemProbe;

#[cfg(windows)]
mod win_reg_err {
    use std::fmt;
    use std::io;

    /// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
    const NOT_FOUND: i32 = 0x8007_0002_u32.cast_signed();
    /// `HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)`.
    const PATH_NOT_FOUND: i32 = 0x8007_0003_u32.cast_signed();
    /// `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`.
    const ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();

    pub const fn is_not_found(code: i32) -> bool {
        matches!(code, NOT_FOUND | PATH_NOT_FOUND)
    }

    pub fn to_io_error(context: &str, code: i32, err: &impl fmt::Display) -> io::Error {
        let kind = match code {
            NOT_FOUND | PATH_NOT_FOUND => io::ErrorKind::NotFound,
            ACCESS_DENIED => io::ErrorKind::PermissionDenied,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, format!("{context}: {err} (HRESULT {code:#010x})"))
    }
}

#[cfg(windows)]
impl SystemProbeBackend for WindowsSystemProbe {
    fn query_optional_feature(&self, feature_name: &str) -> io::Result<OptionalFeatureState> {
        // Inspect well-known registry markers for PS v2 and NetFx3 without shelling out.
        if feature_name.eq_ignore_ascii_case(os_ids::PS_V2_FEATURE_NAME)
            || feature_name.eq_ignore_ascii_case(os_ids::PS_V2_ROOT_FEATURE_NAME)
        {
            return match self.read_hklm_string(os_ids::PS_ENGINE_V2_KEY, "PowerShellVersion")? {
                Some(v) if v.starts_with("2.") => Ok(OptionalFeatureState::Enabled),
                _ => Ok(OptionalFeatureState::Disabled),
            };
        }
        if feature_name.eq_ignore_ascii_case(os_ids::NETFX3_FEATURE_NAME) {
            return match self.read_hklm_dword(os_ids::NETFX3_SETUP_KEY, "Install")? {
                Some(1) => Ok(OptionalFeatureState::Enabled),
                _ => Ok(OptionalFeatureState::Disabled),
            };
        }
        Ok(OptionalFeatureState::Unknown)
    }

    fn disable_optional_feature(&mut self, feature_name: &str) -> io::Result<()> {
        // Disabling optional Windows features requires an elevated DISM servicing call;
        // surface Unsupported rather than silently mutating system packages.
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("optional feature disable for `{feature_name}` requires DISM servicing task"),
        ))
    }

    fn read_hklm_string(&self, subkey: &str, value_name: &str) -> io::Result<Option<String>> {
        let key = match windows_registry::LOCAL_MACHINE.open(subkey) {
            Ok(k) => k,
            Err(e) if win_reg_err::is_not_found(e.code().0) => return Ok(None),
            Err(e) => return Err(win_reg_err::to_io_error(subkey, e.code().0, &e)),
        };
        match key.get_string(value_name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if win_reg_err::is_not_found(e.code().0) => Ok(None),
            Err(e) => Err(win_reg_err::to_io_error(value_name, e.code().0, &e)),
        }
    }

    fn read_hklm_dword(&self, subkey: &str, value_name: &str) -> io::Result<Option<u32>> {
        let key = match windows_registry::LOCAL_MACHINE.open(subkey) {
            Ok(k) => k,
            Err(e) if win_reg_err::is_not_found(e.code().0) => return Ok(None),
            Err(e) => return Err(win_reg_err::to_io_error(subkey, e.code().0, &e)),
        };
        match key.get_u32(value_name) {
            Ok(v) => Ok(Some(v)),
            Err(e) if win_reg_err::is_not_found(e.code().0) => Ok(None),
            Err(e) => Err(win_reg_err::to_io_error(value_name, e.code().0, &e)),
        }
    }

    fn write_hklm_string(&mut self, subkey: &str, value_name: &str, value: &str) -> io::Result<()> {
        let key = windows_registry::LOCAL_MACHINE
            .create(subkey)
            .map_err(|e| win_reg_err::to_io_error(subkey, e.code().0, &e))?;
        key.set_string(value_name, value)
            .map_err(|e| win_reg_err::to_io_error(value_name, e.code().0, &e))
    }

    fn delete_hklm_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()> {
        let key = match windows_registry::LOCAL_MACHINE.create(subkey) {
            Ok(k) => k,
            Err(e) if win_reg_err::is_not_found(e.code().0) => return Ok(()),
            Err(e) => return Err(win_reg_err::to_io_error(subkey, e.code().0, &e)),
        };
        match key.remove_value(value_name) {
            Ok(()) => Ok(()),
            Err(e) if win_reg_err::is_not_found(e.code().0) => Ok(()),
            Err(e) => Err(win_reg_err::to_io_error(value_name, e.code().0, &e)),
        }
    }

    fn query_wldp_state(&self) -> io::Result<WldpLockdownState> {
        // Code Integrity policy status value under HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy.
        match self.read_hklm_dword(os_ids::CI_POLICY_KEY, "VerifiedAndReputablePolicyState")? {
            Some(2) => Ok(WldpLockdownState::Enforce),
            Some(1) => Ok(WldpLockdownState::Audit),
            Some(0) => Ok(WldpLockdownState::None),
            _ => Ok(WldpLockdownState::Unknown),
        }
    }

    fn measure_language_mode(&self) -> io::Result<EffectiveLanguageMode> {
        // Live standard-user session language mode must be measured by an
        // actual PowerShell session probe (`$ExecutionContext.SessionState.LanguageMode`),
        // not inferred from HKLM `__PSLockdownPolicy` or WLDP audit state alone.
        Ok(EffectiveLanguageMode::Unknown)
    }

    fn list_process_modules(&self) -> io::Result<Vec<LoadedProcessModules>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "live Windows process-module enumeration for custom SMA detection is not wired in WindowsSystemProbe",
        ))
    }
}

/// PowerShell v2 & `.NET Framework 3.5` downgrade attack-surface snapshot (#94).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradeSurface {
    /// State of optional feature `MicrosoftWindowsPowerShellV2`.
    pub ps_v2_feature: OptionalFeatureState,
    /// State of optional feature `MicrosoftWindowsPowerShellV2Root`.
    pub ps_v2_root_feature: OptionalFeatureState,
    /// Whether `PowerShell\1\PowerShellEngine` reports engine version `2.0`.
    pub ps_v2_engine_registered: bool,
    /// State of optional feature `NetFx3` (`.NET Framework 3.5`).
    pub netfx3_feature: OptionalFeatureState,
    /// Whether `NDP\v3.5\Install == 1`.
    pub netfx3_registry_installed: bool,
    /// `true` when PowerShell 2.0 downgrade is currently executable on this host.
    pub v2_downgrade_possible: bool,
}

/// Detection of an unmanaged/custom PowerShell host loading `System.Management.Automation*.dll` (#94).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomSmaFinding {
    /// PID of the non-standard host process.
    pub pid: u32,
    /// Executable image path of the process.
    pub image_path: String,
    /// Loaded `System.Management.Automation` module path or name.
    pub loaded_module: String,
    /// Policy-configured action (`audit` or `block`).
    pub policy_action: CustomPsHostAction,
}

/// Decision for PowerShell's legacy `__PSScriptPolicyTest_*.ps1/.psm1` probe temp files (#94).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeFileDecision {
    /// Not a PowerShell lockdown probe file.
    NotAProbe,
    /// Deny the probe so PowerShell concludes lockdown is active and enters CLM
    /// (agent-assisted path when no native CI policy is active).
    DenyToSignalClm,
    /// Do NOT interfere with the probe: native OS code integrity policy already owns WLDP semantics,
    /// or `signal_lockdown_via_probe` is off.
    DeferToNativeOrAllow,
}

/// Evaluates whether a file path is PowerShell's `__PSScriptPolicyTest_*` probe file and
/// returns the conflict-free decision per #94.
#[must_use]
pub fn evaluate_ps_policy_probe_file(
    file_path: &str,
    settings: &PowerShellSettings,
    native_ci_active: bool,
) -> ProbeFileDecision {
    let name = file_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(file_path)
        .to_ascii_lowercase();
    let is_probe = name.starts_with(PS_POLICY_TEST_PROBE_PREFIX)
        && (name.ends_with(".ps1") || name.ends_with(".psm1"));
    if !is_probe {
        return ProbeFileDecision::NotAProbe;
    }
    if settings.signal_lockdown_via_probe
        && !native_ci_active
        && matches!(
            settings.language_mode,
            PowerShellLanguageMode::ConstrainedForUntrusted
                | PowerShellLanguageMode::ConstrainedAlways
        )
    {
        ProbeFileDecision::DenyToSignalClm
    } else {
        ProbeFileDecision::DeferToNativeOrAllow
    }
}

/// Checks whether a process loading `loaded_modules` is a custom/unmanaged PowerShell host (#94).
#[must_use]
pub fn detect_custom_sma_hosts(
    processes: &[LoadedProcessModules],
    action: CustomPsHostAction,
) -> Vec<CustomSmaFinding> {
    let mut findings = Vec::new();
    for proc_entry in processes {
        let base = proc_entry
            .image_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(&proc_entry.image_path);
        let is_known_host = KNOWN_POWERSHELL_HOSTS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(base));
        if is_known_host {
            continue;
        }
        for module in &proc_entry.modules {
            let mod_base = module
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(module)
                .to_ascii_lowercase();
            if mod_base == os_ids::SMA_DLL_NAME.to_ascii_lowercase()
                || mod_base == os_ids::SMA_NI_DLL_NAME.to_ascii_lowercase()
                || (mod_base.starts_with("system.management.automation")
                    && mod_base.ends_with(".dll"))
            {
                findings.push(CustomSmaFinding {
                    pid: proc_entry.pid,
                    image_path: proc_entry.image_path.clone(),
                    loaded_module: module.clone(),
                    policy_action: action,
                });
            }
        }
    }
    findings
}

/// One planned remediation action to close PowerShell hardening drift (#94).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PowerShellRemediationAction {
    /// Disable a legacy Windows optional feature (`MicrosoftWindowsPowerShellV2*` / `NetFx3`).
    DisableOptionalFeature {
        /// Exact Windows optional feature name.
        feature_name: String,
        /// Requires explicit admin approval before execution.
        requires_approval: bool,
    },
    /// Set machine-wide `__PSLockdownPolicy=4` (legacy alternate control when opted in).
    SetLockdownEnvVar {
        /// Variable value (`"4"`).
        value: String,
    },
    /// Remove `__PSLockdownPolicy` when policy does not request the legacy fallback.
    ClearLockdownEnvVar,
    /// Deploy or enable native Code Integrity script enforcement for authoritative WLDP CLM.
    EnableNativeWldpScriptEnforcement,
    /// Alert or terminate an unmanaged custom `System.Management.Automation` host.
    HandleCustomSmaHost {
        /// PID of the host.
        pid: u32,
        /// Image path of the host.
        image_path: String,
        /// Policy action (`audit` or `block`).
        action: CustomPsHostAction,
    },
}

/// Complete PowerShell hardening compliance snapshot & remediation plan (#94).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerShellHardeningReport {
    /// Observed WLDP / Code Integrity lockdown state.
    pub wldp_state: WldpLockdownState,
    /// Measured standard-user PowerShell language mode.
    pub measured_language_mode: EffectiveLanguageMode,
    /// Policy-desired language mode posture.
    pub desired_language_mode: PowerShellLanguageMode,
    /// Current machine `__PSLockdownPolicy` environment value, if set.
    pub ps_lockdown_env: Option<String>,
    /// Whether CLM is effectively active on the endpoint (via WLDP or `__PSLockdownPolicy=4`).
    pub clm_effective: bool,
    /// Whether CLM relies solely on the weak `__PSLockdownPolicy=4` alternate control.
    pub clm_via_alternate_control_only: bool,
    /// PowerShell v2 & `.NET 3.5` downgrade surface.
    pub downgrade_surface: DowngradeSurface,
    /// Detected custom `System.Management.Automation` hosts.
    pub custom_sma_findings: Vec<CustomSmaFinding>,
    /// `true` when live process-module enumeration was unavailable (`Unsupported`)
    /// so custom SMA host detection is incomplete rather than guaranteed clean.
    #[serde(default)]
    pub custom_sma_scan_incomplete: bool,
    /// ISM-1621 compliance (`true` when PS v2 is absent/disabled and `-Version 2` blocking is on).
    pub ism_1621_compliant: bool,
    /// ISM-1622 compliance (`true` when measured/effective mode is CLM under constrained policy).
    pub ism_1622_compliant: bool,
    /// ISM-1655 compliance (`true` when `.NET 3.5` is absent/disabled).
    pub ism_1655_compliant: bool,
    /// Human-readable drift findings.
    pub drift_findings: Vec<String>,
    /// Ordered drift remediation plan.
    pub remediation_plan: Vec<PowerShellRemediationAction>,
}

/// Outcome of executing a [`PowerShellHardeningReport`]'s remediation plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerShellApplyReport {
    /// Actions successfully applied.
    pub applied: Vec<PowerShellRemediationAction>,
    /// Actions skipped (for example optional feature disable without explicit approval).
    pub skipped: Vec<String>,
    /// Errors encountered while applying actions.
    pub errors: Vec<String>,
}

/// Desired-state compliance planner and applier for PowerShell hardening (#94).
#[derive(Clone, Copy, Debug, Default)]
pub struct PowerShellHardeningPlanner;

impl PowerShellHardeningPlanner {
    /// Probes the endpoint via `backend` and builds a [`PowerShellHardeningReport`]
    /// comparing current posture against `settings`.
    ///
    /// # Errors
    /// Returns an I/O error if mandatory backend probes fail.
    pub fn assess(
        backend: &dyn SystemProbeBackend,
        settings: &PowerShellSettings,
        native_ci_active: bool,
    ) -> io::Result<PowerShellHardeningReport> {
        let ps_v2_feature = backend.query_optional_feature(os_ids::PS_V2_FEATURE_NAME)?;
        let ps_v2_root_feature = backend.query_optional_feature(os_ids::PS_V2_ROOT_FEATURE_NAME)?;
        let netfx3_feature = backend.query_optional_feature(os_ids::NETFX3_FEATURE_NAME)?;

        let ps_v2_engine_registered = backend
            .read_hklm_string(os_ids::PS_ENGINE_V2_KEY, "PowerShellVersion")?
            .is_some_and(|v| v.starts_with("2."));
        let netfx3_registry_installed =
            backend.read_hklm_dword(os_ids::NETFX3_SETUP_KEY, "Install")? == Some(1);

        let v2_downgrade_possible = ps_v2_feature == OptionalFeatureState::Enabled
            || ps_v2_root_feature == OptionalFeatureState::Enabled
            || (ps_v2_engine_registered
                && (netfx3_feature == OptionalFeatureState::Enabled || netfx3_registry_installed));

        let downgrade_surface = DowngradeSurface {
            ps_v2_feature,
            ps_v2_root_feature,
            ps_v2_engine_registered,
            netfx3_feature,
            netfx3_registry_installed,
            v2_downgrade_possible,
        };

        let wldp_state = backend.query_wldp_state()?;
        let measured_language_mode = backend.measure_language_mode()?;
        let ps_lockdown_env =
            backend.read_hklm_string(os_ids::ENVIRONMENT_MACHINE_KEY, PS_LOCKDOWN_ENV_VAR)?;
        let env_clm_active = ps_lockdown_env.as_deref() == Some(PS_LOCKDOWN_CLM_VALUE);

        let wldp_drives_clm = wldp_state == WldpLockdownState::Enforce
            || (native_ci_active && wldp_state == WldpLockdownState::Unknown);
        let clm_effective = measured_language_mode.is_constrained_or_stricter()
            || (measured_language_mode == EffectiveLanguageMode::Unknown
                && (wldp_drives_clm || env_clm_active));
        let clm_via_alternate_control_only = clm_effective && !wldp_drives_clm && env_clm_active;

        let (custom_sma_findings, custom_sma_scan_incomplete) = match backend.list_process_modules()
        {
            Ok(processes) => (
                detect_custom_sma_hosts(&processes, settings.custom_host),
                false,
            ),
            Err(err) if err.kind() == io::ErrorKind::Unsupported => (Vec::new(), true),
            Err(err) => return Err(err),
        };

        let mut drift_findings = Vec::new();
        let mut remediation_plan = Vec::new();
        let mut planned_features = BTreeSet::new();

        if custom_sma_scan_incomplete {
            drift_findings.push(
                "Custom System.Management.Automation host detection is incomplete (process module enumeration unavailable)."
                    .to_owned(),
            );
        }

        if ps_v2_feature == OptionalFeatureState::Enabled
            && planned_features.insert(os_ids::PS_V2_FEATURE_NAME)
        {
            drift_findings.push(
                "Windows PowerShell 2.0 optional feature is enabled (ISM-1621 downgrade surface)."
                    .to_owned(),
            );
            remediation_plan.push(PowerShellRemediationAction::DisableOptionalFeature {
                feature_name: os_ids::PS_V2_FEATURE_NAME.to_owned(),
                requires_approval: true,
            });
        } else if ps_v2_feature == OptionalFeatureState::Unknown {
            drift_findings.push(
                "Windows PowerShell 2.0 optional feature state is unknown (cannot attest ISM-1621)."
                    .to_owned(),
            );
        }
        if ps_v2_root_feature == OptionalFeatureState::Enabled
            && planned_features.insert(os_ids::PS_V2_ROOT_FEATURE_NAME)
        {
            drift_findings.push(
                "Windows PowerShell 2.0 Root optional feature is enabled (ISM-1621).".to_owned(),
            );
            remediation_plan.push(PowerShellRemediationAction::DisableOptionalFeature {
                feature_name: os_ids::PS_V2_ROOT_FEATURE_NAME.to_owned(),
                requires_approval: true,
            });
        } else if ps_v2_root_feature == OptionalFeatureState::Unknown {
            drift_findings.push(
                "Windows PowerShell 2.0 Root optional feature state is unknown (cannot attest ISM-1621)."
                    .to_owned(),
            );
        }
        if netfx3_feature == OptionalFeatureState::Enabled || netfx3_registry_installed {
            drift_findings.push(
                ".NET Framework 3.5 (NetFx3) is installed (enables PowerShell 2.0 runtime; ISM-1655)."
                    .to_owned(),
            );
            if netfx3_feature == OptionalFeatureState::Enabled
                && planned_features.insert(os_ids::NETFX3_FEATURE_NAME)
            {
                remediation_plan.push(PowerShellRemediationAction::DisableOptionalFeature {
                    feature_name: os_ids::NETFX3_FEATURE_NAME.to_owned(),
                    requires_approval: true,
                });
            }
        } else if netfx3_feature == OptionalFeatureState::Unknown {
            drift_findings.push(
                ".NET Framework 3.5 (NetFx3) optional feature state is unknown (cannot attest ISM-1655)."
                    .to_owned(),
            );
        }

        let clm_desired = matches!(
            settings.language_mode,
            PowerShellLanguageMode::ConstrainedForUntrusted
                | PowerShellLanguageMode::ConstrainedAlways
        );
        if clm_desired && !clm_effective {
            drift_findings.push(format!(
                "PowerShell CLM is required by policy ({:?}) but measured mode is {:?}.",
                settings.language_mode, measured_language_mode
            ));
            if !wldp_drives_clm {
                remediation_plan
                    .push(PowerShellRemediationAction::EnableNativeWldpScriptEnforcement);
            }
            if settings.legacy_env_lockdown_fallback && !env_clm_active {
                remediation_plan.push(PowerShellRemediationAction::SetLockdownEnvVar {
                    value: PS_LOCKDOWN_CLM_VALUE.to_owned(),
                });
            }
        } else if !settings.legacy_env_lockdown_fallback && env_clm_active && wldp_drives_clm {
            // Native enforcing WLDP already enforces CLM cleanly; remove redundant weak env var.
            remediation_plan.push(PowerShellRemediationAction::ClearLockdownEnvVar);
        }

        if settings.language_mode == PowerShellLanguageMode::Full
            && !settings.full_language_risk_acknowledged
        {
            drift_findings.push(
                "PowerShell language_mode=full configured without full_language_risk_acknowledged."
                    .to_owned(),
            );
        }

        for finding in &custom_sma_findings {
            drift_findings.push(format!(
                "Unmanaged PowerShell host PID {} (`{}`) loaded `{}`.",
                finding.pid, finding.image_path, finding.loaded_module
            ));
            remediation_plan.push(PowerShellRemediationAction::HandleCustomSmaHost {
                pid: finding.pid,
                image_path: finding.image_path.clone(),
                action: finding.policy_action,
            });
        }

        let ism_1621_compliant = ps_v2_feature == OptionalFeatureState::Disabled
            && ps_v2_root_feature == OptionalFeatureState::Disabled
            && !ps_v2_engine_registered
            && !v2_downgrade_possible
            && settings.block_v2_downgrade;
        let ism_1622_compliant = if clm_desired {
            measured_language_mode.is_constrained_or_stricter()
                || (measured_language_mode == EffectiveLanguageMode::Unknown && wldp_drives_clm)
        } else {
            false
        };
        let ism_1655_compliant =
            netfx3_feature == OptionalFeatureState::Disabled && !netfx3_registry_installed;

        Ok(PowerShellHardeningReport {
            wldp_state,
            measured_language_mode,
            desired_language_mode: settings.language_mode,
            ps_lockdown_env,
            clm_effective,
            clm_via_alternate_control_only,
            downgrade_surface,
            custom_sma_findings,
            custom_sma_scan_incomplete,
            ism_1621_compliant,
            ism_1622_compliant,
            ism_1655_compliant,
            drift_findings,
            remediation_plan,
        })
    }

    /// Executes applicable actions from `report.remediation_plan` against `backend`.
    ///
    /// Optional feature removals (`DisableOptionalFeature`) only execute when
    /// `approve_feature_disable` is `true` (requiring explicit admin approval, #94).
    #[must_use]
    pub fn apply_plan(
        backend: &mut dyn SystemProbeBackend,
        report: &PowerShellHardeningReport,
        approve_feature_disable: bool,
    ) -> PowerShellApplyReport {
        let mut out = PowerShellApplyReport::default();
        for action in &report.remediation_plan {
            match action {
                PowerShellRemediationAction::DisableOptionalFeature {
                    feature_name,
                    requires_approval,
                } => {
                    if *requires_approval && !approve_feature_disable {
                        out.skipped.push(format!(
                            "disable feature `{feature_name}` skipped: explicit admin approval required"
                        ));
                        continue;
                    }
                    match backend.disable_optional_feature(feature_name) {
                        Ok(()) => out.applied.push(action.clone()),
                        Err(e) => out.errors.push(format!(
                            "failed to disable optional feature `{feature_name}`: {e}"
                        )),
                    }
                }
                PowerShellRemediationAction::SetLockdownEnvVar { value } => {
                    match backend.write_hklm_string(
                        os_ids::ENVIRONMENT_MACHINE_KEY,
                        PS_LOCKDOWN_ENV_VAR,
                        value,
                    ) {
                        Ok(()) => out.applied.push(action.clone()),
                        Err(e) => out
                            .errors
                            .push(format!("failed to set {PS_LOCKDOWN_ENV_VAR}: {e}")),
                    }
                }
                PowerShellRemediationAction::ClearLockdownEnvVar => {
                    match backend
                        .delete_hklm_value(os_ids::ENVIRONMENT_MACHINE_KEY, PS_LOCKDOWN_ENV_VAR)
                    {
                        Ok(()) => out.applied.push(action.clone()),
                        Err(e) => out
                            .errors
                            .push(format!("failed to remove {PS_LOCKDOWN_ENV_VAR}: {e}")),
                    }
                }
                PowerShellRemediationAction::EnableNativeWldpScriptEnforcement => {
                    out.skipped.push(
                        "native WLDP script enforcement must be deployed via OS-native policy compiler"
                            .to_owned(),
                    );
                }
                PowerShellRemediationAction::HandleCustomSmaHost {
                    pid,
                    image_path,
                    action: host_action,
                } => {
                    out.skipped.push(format!(
                        "custom SMA host PID {pid} (`{image_path}`) flagged for runtime {host_action:?}"
                    ));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assesses_ps_v2_netfx3_clm_and_custom_sma_drift_and_applies_plan() {
        let mut probe = InMemorySystemProbe::new();
        probe.set_feature(os_ids::PS_V2_FEATURE_NAME, OptionalFeatureState::Enabled);
        probe.set_feature(
            os_ids::PS_V2_ROOT_FEATURE_NAME,
            OptionalFeatureState::Enabled,
        );
        probe.set_feature(os_ids::NETFX3_FEATURE_NAME, OptionalFeatureState::Enabled);
        probe.set_string(os_ids::PS_ENGINE_V2_KEY, "PowerShellVersion", "2.0");
        probe.set_dword(os_ids::NETFX3_SETUP_KEY, "Install", 1);
        probe.wldp_state = WldpLockdownState::None;
        probe.measured_language_mode = EffectiveLanguageMode::FullLanguage;
        probe.processes = vec![
            LoadedProcessModules {
                pid: 100,
                image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
                modules: vec![os_ids::SMA_DLL_NAME.to_owned()],
            },
            LoadedProcessModules {
                pid: 200,
                image_path: r"C:\Users\bob\Downloads\unmanaged_runner.exe".to_owned(),
                modules: vec![
                    r"C:\Windows\assembly\System.Management.Automation.ni.dll".to_owned(),
                ],
            },
        ];

        let settings = PowerShellSettings {
            legacy_env_lockdown_fallback: true,
            custom_host: CustomPsHostAction::Block,
            ..Default::default()
        };

        let report = PowerShellHardeningPlanner::assess(&probe, &settings, false).unwrap();
        assert!(report.downgrade_surface.v2_downgrade_possible);
        assert!(!report.clm_effective);
        assert!(!report.ism_1621_compliant);
        assert!(!report.ism_1622_compliant);
        assert!(!report.ism_1655_compliant);
        assert_eq!(report.custom_sma_findings.len(), 1);
        assert_eq!(report.custom_sma_findings[0].pid, 200);
        assert_eq!(
            report.custom_sma_findings[0].policy_action,
            CustomPsHostAction::Block
        );

        // Apply WITHOUT feature approval -> sets __PSLockdownPolicy=4, skips feature disables.
        let unapproved = PowerShellHardeningPlanner::apply_plan(&mut probe, &report, false);
        assert!(probe.disabled_features_log.is_empty());
        assert_eq!(
            probe
                .read_hklm_string(os_ids::ENVIRONMENT_MACHINE_KEY, PS_LOCKDOWN_ENV_VAR)
                .unwrap()
                .as_deref(),
            Some("4")
        );
        assert!(!unapproved.skipped.is_empty());

        // Apply WITH explicit admin approval -> disables PS v2 & NetFx3 features.
        let approved = PowerShellHardeningPlanner::apply_plan(&mut probe, &report, true);
        assert!(approved.errors.is_empty());
        assert_eq!(probe.disabled_features_log.len(), 3);
        assert_eq!(
            probe
                .query_optional_feature(os_ids::PS_V2_FEATURE_NAME)
                .unwrap(),
            OptionalFeatureState::Disabled
        );
    }

    #[test]
    fn compliant_host_with_native_wldp_passes_ism_checks() {
        let mut probe = InMemorySystemProbe::new();
        probe.wldp_state = WldpLockdownState::Enforce;
        probe.measured_language_mode = EffectiveLanguageMode::ConstrainedLanguage;

        let settings = PowerShellSettings::default();
        let report = PowerShellHardeningPlanner::assess(&probe, &settings, true).unwrap();
        assert!(report.clm_effective);
        assert!(!report.clm_via_alternate_control_only);
        assert!(report.ism_1621_compliant);
        assert!(report.ism_1622_compliant);
        assert!(report.ism_1655_compliant);
        assert!(report.drift_findings.is_empty());
    }

    #[test]
    fn probe_file_contract_avoids_conflict_with_native_ci() {
        let settings = PowerShellSettings::default();
        let probe_path = r"C:\Users\alice\AppData\Local\Temp\__PSScriptPolicyTest_abcd1234.ps1";
        assert_eq!(
            evaluate_ps_policy_probe_file(probe_path, &settings, false),
            ProbeFileDecision::DenyToSignalClm
        );
        assert_eq!(
            evaluate_ps_policy_probe_file(probe_path, &settings, true),
            ProbeFileDecision::DeferToNativeOrAllow
        );
        assert_eq!(
            evaluate_ps_policy_probe_file(r"C:\Scripts\normal.ps1", &settings, false),
            ProbeFileDecision::NotAProbe
        );
    }

    #[test]
    fn wldp_audit_does_not_count_as_enforcement_and_preserves_lockdown_env() {
        let mut probe = InMemorySystemProbe::new();
        probe.wldp_state = WldpLockdownState::Audit;
        probe.measured_language_mode = EffectiveLanguageMode::Unknown;
        probe.set_string(
            os_ids::ENVIRONMENT_MACHINE_KEY,
            PS_LOCKDOWN_ENV_VAR,
            PS_LOCKDOWN_CLM_VALUE,
        );

        let settings = PowerShellSettings {
            legacy_env_lockdown_fallback: false,
            ..Default::default()
        };
        let report = PowerShellHardeningPlanner::assess(&probe, &settings, true).unwrap();
        assert!(!report.ism_1622_compliant);
        assert!(report.clm_via_alternate_control_only);
        assert!(
            !report
                .remediation_plan
                .contains(&PowerShellRemediationAction::ClearLockdownEnvVar),
            "Audit-only WLDP must not clear __PSLockdownPolicy=4"
        );
    }

    #[test]
    fn unknown_optional_features_do_not_pass_ism_1621_or_1655() {
        let mut probe = InMemorySystemProbe::new();
        probe.set_feature(os_ids::PS_V2_FEATURE_NAME, OptionalFeatureState::Unknown);
        probe.set_feature(os_ids::NETFX3_FEATURE_NAME, OptionalFeatureState::Unknown);
        probe.wldp_state = WldpLockdownState::Enforce;
        probe.measured_language_mode = EffectiveLanguageMode::ConstrainedLanguage;

        let report =
            PowerShellHardeningPlanner::assess(&probe, &PowerShellSettings::default(), true)
                .unwrap();
        assert!(!report.ism_1621_compliant);
        assert!(!report.ism_1655_compliant);
        assert!(report.ism_1622_compliant);
        assert!(report.drift_findings.iter().any(|d| d.contains("ISM-1621")));
        assert!(report.drift_findings.iter().any(|d| d.contains("ISM-1655")));
    }

    #[test]
    fn unsupported_module_enumeration_records_incomplete_scan_without_aborting_assess() {
        struct UnsupportedModulesProbe(InMemorySystemProbe);

        impl SystemProbeBackend for UnsupportedModulesProbe {
            fn query_optional_feature(&self, name: &str) -> io::Result<OptionalFeatureState> {
                self.0.query_optional_feature(name)
            }
            fn disable_optional_feature(&mut self, name: &str) -> io::Result<()> {
                self.0.disable_optional_feature(name)
            }
            fn read_hklm_string(
                &self,
                subkey: &str,
                value_name: &str,
            ) -> io::Result<Option<String>> {
                self.0.read_hklm_string(subkey, value_name)
            }
            fn read_hklm_dword(&self, subkey: &str, value_name: &str) -> io::Result<Option<u32>> {
                self.0.read_hklm_dword(subkey, value_name)
            }
            fn write_hklm_string(
                &mut self,
                subkey: &str,
                value_name: &str,
                value: &str,
            ) -> io::Result<()> {
                self.0.write_hklm_string(subkey, value_name, value)
            }
            fn delete_hklm_value(&mut self, subkey: &str, value_name: &str) -> io::Result<()> {
                self.0.delete_hklm_value(subkey, value_name)
            }
            fn query_wldp_state(&self) -> io::Result<WldpLockdownState> {
                self.0.query_wldp_state()
            }
            fn measure_language_mode(&self) -> io::Result<EffectiveLanguageMode> {
                self.0.measure_language_mode()
            }
            fn list_process_modules(&self) -> io::Result<Vec<LoadedProcessModules>> {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "module enumeration unsupported in this test backend",
                ))
            }
        }

        let mut base = InMemorySystemProbe::new();
        base.wldp_state = WldpLockdownState::Enforce;
        base.measured_language_mode = EffectiveLanguageMode::ConstrainedLanguage;
        let probe = UnsupportedModulesProbe(base);

        let report =
            PowerShellHardeningPlanner::assess(&probe, &PowerShellSettings::default(), true)
                .expect("Unsupported module enumeration must not abort assessment");
        assert!(report.custom_sma_scan_incomplete);
        assert!(report.ism_1621_compliant);
        assert!(report.ism_1622_compliant);
        assert!(report.ism_1655_compliant);
        assert!(
            report
                .drift_findings
                .iter()
                .any(|d| d.contains("incomplete"))
        );
    }
}
