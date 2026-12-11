//! Developer subsystems, container silos, and desktop virtualisation on the
//! endpoint agent (#170).
//!
//! - [`inventory`]: trait-seamed OS inventory collector reporting optional
//!   features, installed Linux distributions per user, container runtimes and
//!   desktop hypervisors by signer+product, running VM/container counts, and
//!   the E17 "Unmanaged execution environments" report payload.
//! - [`silo`]: container silo detector tagging evaluation requests and events
//!   with `container_id`, plus the default performance-exclusion rule for
//!   container layer storage (`windowsfilter` and layer folders) while still
//!   evaluating host executions from container layers.
//! - Events: [`EVENT_SUBSYSTEM_LAUNCHED`] (`devenv.subsystem_launched`),
//!   [`EVENT_CONTAINER_RUNTIME_STARTED`] (`devenv.container_runtime_started`),
//!   and [`EVENT_VM_STARTED`] (`devenv.vm_started`).

#![forbid(unsafe_code)]

pub mod inventory;
pub mod silo;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use palisade_proto::events::Outcome;
use serde::{Deserialize, Serialize};

pub use inventory::{
    COVERAGE_BOUNDARY_DOC_REF, DetectedContainerRuntime, DetectedDesktopHypervisor,
    DistroConfigAudit, FeatureState, InstalledLinuxDistro, OptionalFeatureStatus, ProbeError,
    RuntimeBinaryKind, StubSubsystemProbe, SubsystemInventoryCollector, SubsystemInventorySnapshot,
    SubsystemProbe, UnmanagedEnvironmentEntry, UnmanagedEnvironmentKind,
    UnmanagedEnvironmentReport, WorkloadCounts, build_unmanaged_environment_report,
    read_linux_distros_from_registry,
};
pub use silo::{
    ContainerIsolationMode, ContainerLayerExclusionConfig, ContainerPerfDecision,
    DEFAULT_CONTAINER_LAYER_SEGMENTS, LayerIoOperation, RawSiloInfo, SiloContext, SiloDetector,
    SiloProbe, SiloProbeError, SiloSource, StubSiloProbe, evaluate_layer_io,
    is_container_layer_path, tag_request_with_silo,
};

/// Canonical event type emitted when a Linux-subsystem launcher or host starts.
pub const EVENT_SUBSYSTEM_LAUNCHED: &str = "devenv.subsystem_launched";

/// Canonical event type emitted when a container runtime engine or CLI starts.
pub const EVENT_CONTAINER_RUNTIME_STARTED: &str = "devenv.container_runtime_started";

/// Canonical event type emitted when a desktop hypervisor or VM starts.
pub const EVENT_VM_STARTED: &str = "devenv.vm_started";

/// All developer-subsystem event types emitted by this module.
pub const ALL_EVENT_TYPES: &[&str] = &[
    EVENT_SUBSYSTEM_LAUNCHED,
    EVENT_CONTAINER_RUNTIME_STARTED,
    EVENT_VM_STARTED,
];

/// Structured event raised by the agent for developer-subsystem activity
/// before pipeline envelope stamping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevSubsystemEvent {
    /// Canonical event type (one of [`ALL_EVENT_TYPES`]).
    pub event_type: String,
    /// UTC timestamp in seconds from the agent clock.
    pub at_utc: i64,
    /// Decision outcome (`allowed`, `blocked`, `audited`, `info`, ...).
    pub outcome: Outcome,
    /// User SID or account name associated with the launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Process ID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Full image path of the launched binary or DLL.
    pub image_path: String,
    /// Authenticode signer publisher, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// PE `ProductName`, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    /// Linux distribution name (for `devenv.subsystem_launched`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro_name: Option<String>,
    /// Virtual machine name, when observable (for `devenv.vm_started`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_name: Option<String>,
    /// Process-isolated container silo identifier (`container_id`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// Exception record ID authorising the launch, if governed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Human-readable reason or Palisade message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Additional structured labels (including silo metadata when tagged).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl DevSubsystemEvent {
    /// Constructs a `devenv.subsystem_launched` event for a Linux-subsystem
    /// launcher or host process.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "event builder mirrors canonical event fields without hidden global state"
    )]
    pub fn subsystem_launched(
        at_utc: i64,
        outcome: Outcome,
        user: Option<String>,
        pid: Option<u32>,
        image_path: impl Into<String>,
        distro_name: Option<String>,
        exception_id: Option<String>,
        reason: Option<String>,
    ) -> Self {
        let mut labels = BTreeMap::new();
        if let Some(ref d) = distro_name {
            labels.insert("devenv.distro".to_owned(), d.clone());
        }
        Self {
            event_type: EVENT_SUBSYSTEM_LAUNCHED.to_owned(),
            at_utc,
            outcome,
            user,
            pid,
            image_path: image_path.into(),
            publisher: None,
            product: None,
            distro_name,
            vm_name: None,
            container_id: None,
            exception_id,
            reason,
            labels,
        }
    }

    /// Constructs a `devenv.container_runtime_started` event for a container
    /// engine service or CLI start.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "event builder mirrors canonical event fields without hidden global state"
    )]
    pub fn container_runtime_started(
        at_utc: i64,
        outcome: Outcome,
        user: Option<String>,
        pid: Option<u32>,
        image_path: impl Into<String>,
        publisher: Option<String>,
        product: Option<String>,
        exception_id: Option<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            event_type: EVENT_CONTAINER_RUNTIME_STARTED.to_owned(),
            at_utc,
            outcome,
            user,
            pid,
            image_path: image_path.into(),
            publisher,
            product,
            distro_name: None,
            vm_name: None,
            container_id: None,
            exception_id,
            reason,
            labels: BTreeMap::new(),
        }
    }

    /// Constructs a `devenv.vm_started` event when a desktop hypervisor or VM
    /// launch is observed.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "event builder mirrors canonical event fields without hidden global state"
    )]
    pub fn vm_started(
        at_utc: i64,
        outcome: Outcome,
        user: Option<String>,
        pid: Option<u32>,
        image_path: impl Into<String>,
        publisher: Option<String>,
        product: Option<String>,
        vm_name: Option<String>,
        exception_id: Option<String>,
        reason: Option<String>,
    ) -> Self {
        let mut labels = BTreeMap::new();
        if let Some(ref vm) = vm_name {
            labels.insert("devenv.vm_name".to_owned(), vm.clone());
        }
        Self {
            event_type: EVENT_VM_STARTED.to_owned(),
            at_utc,
            outcome,
            user,
            pid,
            image_path: image_path.into(),
            publisher,
            product,
            distro_name: None,
            vm_name,
            container_id: None,
            exception_id,
            reason,
            labels,
        }
    }

    /// Tags this event with container silo context (`container_id` and
    /// canonical `container.*` labels).
    pub fn attach_silo(&mut self, silo: &SiloContext) {
        self.container_id = Some(silo.container_id.clone());
        for (k, v) in silo.to_labels() {
            self.labels.insert(k, v);
        }
    }
}
