//! Inventory collector and E17 "Unmanaged execution environments" report
//! builder for developer subsystems, containers, and desktop hypervisors (#170).
//!
//! All operating-system queries sit behind the narrow [`SubsystemProbe`] trait
//! seam (and [`palisade_core::platform::Registry`] for registry-backed Linux
//! distribution enumeration) so every code path is deterministic and testable
//! on any OS.

#![forbid(unsafe_code)]

use core::fmt;

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_policy::dev_subsystems::{
    CompensatingControls, DevSubsystemPolicy, FeatureAssessment, ISM_CONTROLS, OptionalFeatureKind,
    WslConfCheck, assess_optional_features, check_wsl_conf,
};
use palisade_policy::exceptions::{ExceptionRecord, RiskLevel};
use palisade_policy::model::Timestamp;
use serde::{Deserialize, Serialize};

/// Coverage-boundary documentation path referenced in console evidence views.
pub const COVERAGE_BOUNDARY_DOC_REF: &str = "docs/coverage-boundaries.md";

/// Error returned by a [`SubsystemProbe`] method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeError {
    /// Human-readable description of why the probe failed.
    pub message: String,
}

impl ProbeError {
    /// Constructs a new probe error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProbeError {}

/// Observed installation/enablement state of an optional Windows feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureState {
    /// Feature is installed and enabled.
    Enabled,
    /// Feature is not enabled.
    Disabled,
    /// Feature was enabled and is waiting on a reboot to take effect.
    InstalledPendingReboot,
    /// Feature state could not be determined.
    Unknown,
}

impl FeatureState {
    /// Returns `true` when the feature is active or pending activation.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Enabled | Self::InstalledPendingReboot)
    }
}

/// One optional Windows feature observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptionalFeatureStatus {
    /// Canonical optional feature kind.
    pub feature: OptionalFeatureKind,
    /// Observed state.
    pub state: FeatureState,
    /// Raw OS feature identifier, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_feature_name: Option<String>,
}

/// Registered Linux distribution discovered for a Windows user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledLinuxDistro {
    /// Owning user SID.
    pub user_sid: String,
    /// Optional resolved username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Registered distribution name (e.g. `"Ubuntu-24.04"`, `"Debian"`).
    pub distro_name: String,
    /// Linux subsystem architecture version (`1` or `2`).
    pub version: u8,
    /// Base storage path on the host volume, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    /// Whether this distribution is the user's default distribution.
    #[serde(default)]
    pub default_distro: bool,
    /// Optional contents of `/etc/wsl.conf`, when observable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_conf_content: Option<String>,
}

/// Role of a detected container runtime binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeBinaryKind {
    /// Background container engine or daemon service.
    EngineService,
    /// User-invoked container CLI binary.
    Cli,
}

/// Container runtime detected on the endpoint by signer publisher and product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedContainerRuntime {
    /// Binary role (`engine_service` or `cli`).
    pub kind: RuntimeBinaryKind,
    /// Display name of the runtime binary.
    pub name: String,
    /// Authenticode signer publisher.
    pub publisher: String,
    /// PE `ProductName`.
    pub product: String,
    /// Optional product/file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Installed image path on the host.
    pub image_path: String,
    /// Whether the Authenticode signature verified as trusted.
    pub signer_trusted: bool,
    /// Whether the engine service is currently running.
    pub service_running: bool,
}

/// Desktop hypervisor detected on the endpoint by signer publisher and product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedDesktopHypervisor {
    /// Display name of the hypervisor manager or VM console.
    pub name: String,
    /// Authenticode signer publisher.
    pub publisher: String,
    /// PE `ProductName`.
    pub product: String,
    /// Optional product/file version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Installed image path on the host.
    pub image_path: String,
    /// Whether the Authenticode signature verified as trusted.
    pub signer_trusted: bool,
    /// Whether a hypervisor manager or VM worker process is currently running.
    pub running: bool,
}

/// Best-effort counts of running containers, VMs, and Linux distributions.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadCounts {
    /// Running container count (best-effort).
    pub running_containers: u32,
    /// Stopped container count (best-effort).
    pub stopped_containers: u32,
    /// Running desktop/local VM count (best-effort).
    pub running_vms: u32,
    /// Running Linux subsystem distribution count (best-effort).
    pub running_linux_distros: u32,
    /// `true` when counts come from best-effort public APIs or CLIs.
    pub best_effort: bool,
    /// Diagnostic notes about any unavailable workload probes.
    #[serde(default)]
    pub probe_notes: Vec<String>,
}

/// Trait seam abstracting all OS probes required to inventory developer
/// subsystems, container runtimes, desktop hypervisors, and running workloads.
pub trait SubsystemProbe {
    /// Probes optional Windows features (Linux subsystem, hypervisor platform,
    /// virtual machine platform, sandbox, containers).
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] if feature enumeration fails.
    fn probe_optional_features(&self) -> Result<Vec<OptionalFeatureStatus>, ProbeError>;

    /// Probes registered Linux distributions per user.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] if distribution enumeration fails.
    fn probe_linux_distros(&self) -> Result<Vec<InstalledLinuxDistro>, ProbeError>;

    /// Probes installed container runtimes (engine services and CLIs) by signer
    /// and product.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] if runtime enumeration fails.
    fn probe_container_runtimes(&self) -> Result<Vec<DetectedContainerRuntime>, ProbeError>;

    /// Probes installed desktop hypervisors by signer and product.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] if hypervisor enumeration fails.
    fn probe_desktop_hypervisors(&self) -> Result<Vec<DetectedDesktopHypervisor>, ProbeError>;

    /// Probes best-effort running container, VM, and Linux-distro counts.
    ///
    /// # Errors
    ///
    /// Returns [`ProbeError`] if workload counting fails.
    fn probe_workload_counts(&self) -> Result<WorkloadCounts, ProbeError>;
}

/// Default stub [`SubsystemProbe`] for non-Windows hosts or offline testing.
#[derive(Clone, Copy, Debug, Default)]
pub struct StubSubsystemProbe;

impl SubsystemProbe for StubSubsystemProbe {
    fn probe_optional_features(&self) -> Result<Vec<OptionalFeatureStatus>, ProbeError> {
        Ok(OptionalFeatureKind::ALL
            .iter()
            .copied()
            .map(|feature| OptionalFeatureStatus {
                feature,
                state: FeatureState::Unknown,
                os_feature_name: None,
            })
            .collect())
    }

    fn probe_linux_distros(&self) -> Result<Vec<InstalledLinuxDistro>, ProbeError> {
        Ok(Vec::new())
    }

    fn probe_container_runtimes(&self) -> Result<Vec<DetectedContainerRuntime>, ProbeError> {
        Ok(Vec::new())
    }

    fn probe_desktop_hypervisors(&self) -> Result<Vec<DetectedDesktopHypervisor>, ProbeError> {
        Ok(Vec::new())
    }

    fn probe_workload_counts(&self) -> Result<WorkloadCounts, ProbeError> {
        Ok(WorkloadCounts {
            best_effort: true,
            probe_notes: vec!["stub probe: no host virtualisation APIs queried".to_owned()],
            ..WorkloadCounts::default()
        })
    }
}

/// Reads registered Linux distributions for a user from a [`Registry`] hive
/// under `lxss_key_path` (for example `<SID>\Software\...\Lxss` under
/// [`Hive::Users`]).
///
/// Subkeys containing a string `DistributionName` value are returned as
/// [`InstalledLinuxDistro`] entries. Missing keys or read errors return an
/// empty list so partial user hives never abort collection.
#[must_use]
pub fn read_linux_distros_from_registry(
    registry: &dyn Registry,
    hive: Hive,
    lxss_key_path: &str,
    user_sid: &str,
    username: Option<&str>,
) -> Vec<InstalledLinuxDistro> {
    let default_guid = match registry.value(hive, lxss_key_path, "DefaultDistribution") {
        Ok(Some(RegistryValue::String(s))) => Some(s),
        _ => None,
    };
    let Ok(subkeys) = registry.subkeys(hive, lxss_key_path) else {
        return Vec::new();
    };
    let mut distros = Vec::new();
    for guid in subkeys {
        let sub_path = format!("{lxss_key_path}\\{guid}");
        let Ok(Some(RegistryValue::String(distro_name))) =
            registry.value(hive, &sub_path, "DistributionName")
        else {
            continue;
        };
        if distro_name.trim().is_empty() {
            continue;
        }
        let version = match registry.value(hive, &sub_path, "Version") {
            Ok(Some(RegistryValue::Dword(v))) => u8::try_from(v).unwrap_or(2),
            _ => 1,
        };
        let base_path = match registry.value(hive, &sub_path, "BasePath") {
            Ok(Some(RegistryValue::String(s) | RegistryValue::ExpandString(s))) => Some(s),
            _ => None,
        };
        let default_distro = default_guid
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case(&guid));
        distros.push(InstalledLinuxDistro {
            user_sid: user_sid.to_owned(),
            username: username.map(str::to_owned),
            distro_name,
            version,
            base_path,
            default_distro,
            wsl_conf_content: None,
        });
    }
    distros
}

/// Raw snapshot returned by [`SubsystemInventoryCollector::collect_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemInventorySnapshot {
    /// Device identifier.
    pub device_id: String,
    /// UTC timestamp in seconds when collection ran.
    pub collected_at_utc: i64,
    /// Optional Windows features observed.
    pub optional_features: Vec<OptionalFeatureStatus>,
    /// Installed Linux distributions per user.
    pub linux_distros: Vec<InstalledLinuxDistro>,
    /// Detected container runtimes (by signer and product).
    pub container_runtimes: Vec<DetectedContainerRuntime>,
    /// Detected desktop hypervisors (by signer and product).
    pub desktop_hypervisors: Vec<DetectedDesktopHypervisor>,
    /// Best-effort running workload counts.
    pub workload_counts: WorkloadCounts,
    /// Non-fatal probe warnings collected during best-effort inventory.
    pub probe_warnings: Vec<String>,
}

/// Category of an unmanaged execution environment entry in E17 evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnmanagedEnvironmentKind {
    /// Registered Linux subsystem distribution.
    LinuxDistribution,
    /// Installed container runtime engine or CLI.
    ContainerRuntime,
    /// Installed desktop hypervisor manager or VM console.
    DesktopHypervisor,
}

/// One row in the console "Unmanaged execution environments" view per device
/// and user (E17 evidence).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmanagedEnvironmentEntry {
    /// Kind of unmanaged execution environment.
    pub kind: UnmanagedEnvironmentKind,
    /// Owning user SID or `"machine"` for machine-wide runtimes/hypervisors.
    pub owner_user: String,
    /// Environment name (distribution name, runtime name, or hypervisor name).
    pub name: String,
    /// Optional publisher+product identifier (`"Publisher / Product"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_product: Option<String>,
    /// Whether this environment is covered by an active policy allow + exception.
    pub governed: bool,
    /// Covering exception record ID, if governed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Risk rating (`High` when ungoverned on non-dev; `Medium` when ungoverned on dev; `Low` when governed).
    pub risk: RiskLevel,
    /// Compensating-control guidance summary.
    pub compensating_controls_summary: String,
    /// Reference to the coverage-boundary documentation.
    pub coverage_boundary_doc_ref: String,
    /// Associated ISM control IDs.
    pub ism_controls: Vec<String>,
}

/// Audit result for a single Linux distribution's `/etc/wsl.conf`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroConfigAudit {
    /// Owning user SID.
    pub user_sid: String,
    /// Distribution name.
    pub distro_name: String,
    /// Configuration check outcome.
    pub check: WslConfCheck,
}

/// Complete E17 "Unmanaged execution environments" report payload for one
/// device, ready for upload to the server and rendering in the console.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmanagedEnvironmentReport {
    /// Device identifier.
    pub device_id: String,
    /// Whether the device is classified as a developer workstation.
    pub dev_device: bool,
    /// UTC timestamp in seconds when collected.
    pub collected_at_utc: i64,
    /// Reference to the coverage-boundary documentation linked by the console.
    pub coverage_boundary_doc_ref: String,
    /// Per-feature enablement assessments (including brokered-revert flags).
    pub feature_assessments: Vec<FeatureAssessment>,
    /// Optional features enabled without authorisation (brokered-revert candidates).
    pub unauthorised_features: Vec<OptionalFeatureKind>,
    /// Registered Linux distributions per user.
    pub linux_distros: Vec<InstalledLinuxDistro>,
    /// Detected container runtimes by signer and product.
    pub container_runtimes: Vec<DetectedContainerRuntime>,
    /// Detected desktop hypervisors by signer and product.
    pub desktop_hypervisors: Vec<DetectedDesktopHypervisor>,
    /// Best-effort counts of running containers, VMs, and Linux distributions.
    pub workload_counts: WorkloadCounts,
    /// `/etc/wsl.conf` compliance checks for distributions where config was observed.
    pub wsl_conf_audits: Vec<DistroConfigAudit>,
    /// Flattened E17 evidence rows per device and user.
    pub entries: Vec<UnmanagedEnvironmentEntry>,
    /// Non-fatal probe warnings encountered during inventory collection.
    pub probe_warnings: Vec<String>,
}

/// Collects subsystem inventory through a [`SubsystemProbe`] and builds E17
/// unmanaged-execution-environment report payloads.
#[derive(Debug)]
pub struct SubsystemInventoryCollector<P> {
    probe: P,
}

impl<P: SubsystemProbe> SubsystemInventoryCollector<P> {
    /// Creates a new inventory collector backed by `probe`.
    #[must_use]
    pub const fn new(probe: P) -> Self {
        Self { probe }
    }

    /// Runs all probes on a best-effort basis, recording any individual probe
    /// failures in [`SubsystemInventorySnapshot::probe_warnings`].
    #[must_use]
    pub fn collect_snapshot(
        &self,
        device_id: &str,
        collected_at_utc: i64,
    ) -> SubsystemInventorySnapshot {
        let mut warnings = Vec::new();

        let optional_features = match self.probe.probe_optional_features() {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("optional_features probe failed: {e}"));
                Vec::new()
            }
        };
        let linux_distros = match self.probe.probe_linux_distros() {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("linux_distros probe failed: {e}"));
                Vec::new()
            }
        };
        let container_runtimes = match self.probe.probe_container_runtimes() {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("container_runtimes probe failed: {e}"));
                Vec::new()
            }
        };
        let desktop_hypervisors = match self.probe.probe_desktop_hypervisors() {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("desktop_hypervisors probe failed: {e}"));
                Vec::new()
            }
        };
        let workload_counts = match self.probe.probe_workload_counts() {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("workload_counts probe failed: {e}"));
                WorkloadCounts {
                    best_effort: true,
                    probe_notes: vec![format!("workload count probe failed: {e}")],
                    ..WorkloadCounts::default()
                }
            }
        };

        SubsystemInventorySnapshot {
            device_id: device_id.to_owned(),
            collected_at_utc,
            optional_features,
            linux_distros,
            container_runtimes,
            desktop_hypervisors,
            workload_counts,
            probe_warnings: warnings,
        }
    }

    /// Collects inventory and evaluates it against `policy` and `exceptions`
    /// at trusted time `now` to build an [`UnmanagedEnvironmentReport`].
    #[must_use]
    pub fn build_report(
        &self,
        device_id: &str,
        dev_device: bool,
        policy: &DevSubsystemPolicy,
        exceptions: &[ExceptionRecord],
        now: Timestamp,
    ) -> UnmanagedEnvironmentReport {
        let snap = self.collect_snapshot(device_id, now.0);
        build_unmanaged_environment_report(&snap, dev_device, policy, exceptions, now)
    }
}

fn active_exception_id(
    wanted: Option<&str>,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> Option<String> {
    let id = wanted.map(str::trim).filter(|s| !s.is_empty())?;
    exceptions
        .iter()
        .find(|e| e.id == id && e.validate().is_ok() && e.is_active_at(now))
        .map(|e| e.id.clone())
}

fn risk_for_entry(dev_device: bool, governed: bool) -> RiskLevel {
    if governed {
        RiskLevel::Low
    } else if dev_device {
        RiskLevel::Medium
    } else {
        RiskLevel::High
    }
}

fn ism_controls_vec() -> Vec<String> {
    ISM_CONTROLS.iter().map(|s| (*s).to_owned()).collect()
}

/// Builds an [`UnmanagedEnvironmentReport`] from a previously collected
/// [`SubsystemInventorySnapshot`], policy, and exception register records.
#[must_use]
pub fn build_unmanaged_environment_report(
    snapshot: &SubsystemInventorySnapshot,
    dev_device: bool,
    policy: &DevSubsystemPolicy,
    exceptions: &[ExceptionRecord],
    now: Timestamp,
) -> UnmanagedEnvironmentReport {
    let observed_features: Vec<(OptionalFeatureKind, bool)> = snapshot
        .optional_features
        .iter()
        .map(|f| (f.feature, f.state.is_active()))
        .collect();
    let feature_assessments =
        assess_optional_features(policy, dev_device, &observed_features, exceptions, now);
    let unauthorised_features = feature_assessments
        .iter()
        .filter(|a| !a.authorised && a.enabled)
        .map(|a| a.feature)
        .collect();

    let linux_exc = if dev_device && policy.allow_linux_subsystem.enabled {
        active_exception_id(
            policy.allow_linux_subsystem.exception_id.as_deref(),
            exceptions,
            now,
        )
    } else {
        None
    };
    let container_exc = if dev_device && policy.allow_container_runtime.enabled {
        active_exception_id(
            policy.allow_container_runtime.exception_id.as_deref(),
            exceptions,
            now,
        )
    } else {
        None
    };
    let hypervisor_exc = if dev_device && policy.allow_desktop_hypervisor.enabled {
        active_exception_id(
            policy.allow_desktop_hypervisor.exception_id.as_deref(),
            exceptions,
            now,
        )
    } else {
        None
    };

    let mut entries = Vec::new();
    let mut wsl_conf_audits = Vec::new();
    let ism = ism_controls_vec();

    for distro in &snapshot.linux_distros {
        let governed = linux_exc.is_some();
        entries.push(UnmanagedEnvironmentEntry {
            kind: UnmanagedEnvironmentKind::LinuxDistribution,
            owner_user: distro
                .username
                .clone()
                .unwrap_or_else(|| distro.user_sid.clone()),
            name: distro.distro_name.clone(),
            signer_product: None,
            governed,
            exception_id: linux_exc.clone(),
            risk: risk_for_entry(dev_device, governed),
            compensating_controls_summary: CompensatingControls::for_linux_subsystem()
                .guidance_summary,
            coverage_boundary_doc_ref: COVERAGE_BOUNDARY_DOC_REF.to_owned(),
            ism_controls: ism.clone(),
        });
        if let Some(conf) = &distro.wsl_conf_content {
            let check = check_wsl_conf(
                conf,
                policy.allow_linux_subsystem.block_interop_exec,
                &policy.allow_linux_subsystem.drvfs_mount_policy,
            );
            wsl_conf_audits.push(DistroConfigAudit {
                user_sid: distro.user_sid.clone(),
                distro_name: distro.distro_name.clone(),
                check,
            });
        }
    }

    for rt in &snapshot.container_runtimes {
        let matcher_ok = rt.signer_trusted
            && policy.allow_container_runtime.runtimes.iter().any(|m| {
                m.publisher.trim().eq_ignore_ascii_case(rt.publisher.trim())
                    && m.product.trim().eq_ignore_ascii_case(rt.product.trim())
            });
        let governed = container_exc.is_some() && matcher_ok;
        entries.push(UnmanagedEnvironmentEntry {
            kind: UnmanagedEnvironmentKind::ContainerRuntime,
            owner_user: "machine".to_owned(),
            name: rt.name.clone(),
            signer_product: Some(format!("{} / {}", rt.publisher, rt.product)),
            governed,
            exception_id: governed.then(|| container_exc.clone()).flatten(),
            risk: risk_for_entry(dev_device, governed),
            compensating_controls_summary: CompensatingControls::for_container_runtime()
                .guidance_summary,
            coverage_boundary_doc_ref: COVERAGE_BOUNDARY_DOC_REF.to_owned(),
            ism_controls: ism.clone(),
        });
    }

    for hv in &snapshot.desktop_hypervisors {
        let matcher_ok = hv.signer_trusted
            && policy.allow_desktop_hypervisor.hypervisors.iter().any(|m| {
                m.publisher.trim().eq_ignore_ascii_case(hv.publisher.trim())
                    && m.product.trim().eq_ignore_ascii_case(hv.product.trim())
            });
        let governed = hypervisor_exc.is_some() && matcher_ok;
        entries.push(UnmanagedEnvironmentEntry {
            kind: UnmanagedEnvironmentKind::DesktopHypervisor,
            owner_user: "machine".to_owned(),
            name: hv.name.clone(),
            signer_product: Some(format!("{} / {}", hv.publisher, hv.product)),
            governed,
            exception_id: governed.then(|| hypervisor_exc.clone()).flatten(),
            risk: risk_for_entry(dev_device, governed),
            compensating_controls_summary: CompensatingControls::for_desktop_hypervisor()
                .guidance_summary,
            coverage_boundary_doc_ref: COVERAGE_BOUNDARY_DOC_REF.to_owned(),
            ism_controls: ism.clone(),
        });
    }

    UnmanagedEnvironmentReport {
        device_id: snapshot.device_id.clone(),
        dev_device,
        collected_at_utc: snapshot.collected_at_utc,
        coverage_boundary_doc_ref: COVERAGE_BOUNDARY_DOC_REF.to_owned(),
        feature_assessments,
        unauthorised_features,
        linux_distros: snapshot.linux_distros.clone(),
        container_runtimes: snapshot.container_runtimes.clone(),
        desktop_hypervisors: snapshot.desktop_hypervisors.clone(),
        workload_counts: snapshot.workload_counts.clone(),
        wsl_conf_audits,
        entries,
        probe_warnings: snapshot.probe_warnings.clone(),
    }
}
