//! Container silo detection and container layer storage performance
//! exclusions (#170).
//!
//! - [`SiloDetector`] resolves whether a process runs inside a Windows server
//!   silo or process-isolated container via a narrow [`SiloProbe`] OS seam
//!   (modelling `IsProcessInJob` / server-silo queries and ETW container IDs)
//!   and attaches `container_id` to policy evaluation requests and events.
//! - [`evaluate_layer_io`] implements the default performance-exclusion rule
//!   for container layer storage (`windowsfilter` and layer folders): origin
//!   tracking and background hashing are skipped on layer paths by default,
//!   while **host executions from container layers are always evaluated**.

#![forbid(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use palisade_policy::dev_subsystems::SubsystemRequest;
use serde::{Deserialize, Serialize};

/// Default path fragments identifying container layer storage folders whose
/// high-churn file writes are excluded from origin tracking and background
/// hashing (#164 / #170).
pub const DEFAULT_CONTAINER_LAYER_SEGMENTS: &[&str] = &[
    "/windowsfilter/",
    "/containers/layers/",
    "/containerd/root/io.containerd.snapshotter",
    "/containerd/state/io.containerd.snapshotter",
    "/containers/storage/overlay/",
];

/// Error returned by a [`SiloProbe`] when querying a process silo fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiloProbeError {
    /// Human-readable error description.
    pub message: String,
}

impl SiloProbeError {
    /// Constructs a new probe error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SiloProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SiloProbeError {}

/// Isolation mode reported for a container silo.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerIsolationMode {
    /// Process-isolated Windows container sharing the host kernel (visible to host driver).
    ProcessIsolated,
    /// Hypervisor-isolated container running inside a lightweight utility VM.
    HypervisorIsolated,
    /// Isolation mode could not be determined.
    #[default]
    Unknown,
}

impl ContainerIsolationMode {
    /// Canonical snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessIsolated => "process_isolated",
            Self::HypervisorIsolated => "hypervisor_isolated",
            Self::Unknown => "unknown",
        }
    }
}

/// Telemetry or kernel mechanism that identified a container silo.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiloSource {
    /// Identified via Windows job / server-silo query (`IsProcessInJob` / silo API).
    ServerSiloJob,
    /// Identified via ETW process/container event container ID.
    EtwContainerId,
    /// Confirmed by both server-silo query and ETW container ID.
    Combined,
}

impl SiloSource {
    /// Canonical snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerSiloJob => "server_silo_job",
            Self::EtwContainerId => "etw_container_id",
            Self::Combined => "combined",
        }
    }
}

/// Raw silo observation returned by a [`SiloProbe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSiloInfo {
    /// Container identifier reported by the OS or runtime.
    pub container_id: String,
    /// Numeric server-silo handle/ID, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silo_id: Option<u64>,
    /// Container isolation mode.
    #[serde(default)]
    pub isolation_mode: ContainerIsolationMode,
}

/// Normalised container silo context attached to evaluation requests and events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiloContext {
    /// Normalised, non-empty container identifier (`container_id`).
    pub container_id: String,
    /// Optional server-silo identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silo_id: Option<u64>,
    /// Container isolation mode.
    pub isolation_mode: ContainerIsolationMode,
    /// Source that detected the silo.
    pub source: SiloSource,
}

impl SiloContext {
    /// Builds canonical key/value labels (`container.id`, `container.isolation`,
    /// `container.silo_source`, and optional `container.silo_id`) for event
    /// payloads.
    #[must_use]
    pub fn to_labels(&self) -> BTreeMap<String, String> {
        let mut labels = BTreeMap::new();
        labels.insert("container.id".to_owned(), self.container_id.clone());
        labels.insert(
            "container.isolation".to_owned(),
            self.isolation_mode.as_str().to_owned(),
        );
        labels.insert(
            "container.silo_source".to_owned(),
            self.source.as_str().to_owned(),
        );
        if let Some(sid) = self.silo_id {
            labels.insert("container.silo_id".to_owned(), sid.to_string());
        }
        labels
    }
}

/// Narrow OS probe seam for querying whether a process belongs to a server
/// silo or container.
pub trait SiloProbe {
    /// Queries the OS for container/silo membership of `pid`.
    ///
    /// Returns `Ok(None)` for ordinary host processes outside any container silo.
    ///
    /// # Errors
    ///
    /// Returns [`SiloProbeError`] if the OS query cannot be completed.
    fn query_process_silo(&self, pid: u32) -> Result<Option<RawSiloInfo>, SiloProbeError>;
}

/// No-op [`SiloProbe`] for non-Windows hosts or stub environments.
#[derive(Clone, Copy, Debug, Default)]
pub struct StubSiloProbe;

impl SiloProbe for StubSiloProbe {
    fn query_process_silo(&self, _pid: u32) -> Result<Option<RawSiloInfo>, SiloProbeError> {
        Ok(None)
    }
}

/// Resolves container silo context from an OS [`SiloProbe`] and optional ETW
/// `container_id` hints.
#[derive(Debug)]
pub struct SiloDetector<P> {
    probe: P,
}

impl<P: SiloProbe> SiloDetector<P> {
    /// Creates a new detector backed by `probe`.
    #[must_use]
    pub const fn new(probe: P) -> Self {
        Self { probe }
    }

    /// Detects container silo membership for `pid`, combining the OS silo
    /// probe with an optional `etw_container_id` hint.
    ///
    /// If the OS probe fails (for example, the process exited or access was
    /// denied) but a non-empty `etw_container_id` was supplied, the ETW hint
    /// is still preserved so events remain tagged.
    ///
    /// # Errors
    ///
    /// Returns [`SiloProbeError`] when the OS probe fails and no valid ETW
    /// container ID hint is available.
    pub fn detect(
        &self,
        pid: u32,
        etw_container_id: Option<&str>,
    ) -> Result<Option<SiloContext>, SiloProbeError> {
        let etw_clean = etw_container_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        match self.probe.query_process_silo(pid) {
            Ok(Some(raw)) => {
                let probed_id = raw.container_id.trim();
                if probed_id.is_empty() {
                    return Ok(etw_clean.map(|cid| SiloContext {
                        container_id: cid,
                        silo_id: raw.silo_id,
                        isolation_mode: raw.isolation_mode,
                        source: SiloSource::EtwContainerId,
                    }));
                }
                let source = if etw_clean.is_some() {
                    SiloSource::Combined
                } else {
                    SiloSource::ServerSiloJob
                };
                Ok(Some(SiloContext {
                    container_id: probed_id.to_owned(),
                    silo_id: raw.silo_id,
                    isolation_mode: raw.isolation_mode,
                    source,
                }))
            }
            Ok(None) => Ok(etw_clean.map(|cid| SiloContext {
                container_id: cid,
                silo_id: None,
                isolation_mode: ContainerIsolationMode::ProcessIsolated,
                source: SiloSource::EtwContainerId,
            })),
            Err(err) => {
                if let Some(cid) = etw_clean {
                    Ok(Some(SiloContext {
                        container_id: cid,
                        silo_id: None,
                        isolation_mode: ContainerIsolationMode::Unknown,
                        source: SiloSource::EtwContainerId,
                    }))
                } else {
                    Err(err)
                }
            }
        }
    }
}

/// Stamps `container_id` from `silo` onto a policy [`SubsystemRequest`] so
/// process-isolated Windows container executions evaluate under the separate
/// container rule set.
pub fn tag_request_with_silo(request: &mut SubsystemRequest, silo: Option<&SiloContext>) {
    request.container_id = silo.map(|s| s.container_id.clone());
}

/// File-system or execution operation tested against container layer
/// performance exclusions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LayerIoOperation {
    /// Tracking file origin metadata on layer creation/extraction.
    OriginTagging,
    /// Background cryptographic hashing of newly written container layer files.
    BackgroundHashing,
    /// General file-I/O write observation.
    FileWrite,
    /// Host process execution or image load originating from a container layer path.
    HostExecution,
}

/// Configuration for container layer storage performance exclusions (#170).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLayerExclusionConfig {
    /// Exclude container layer folders from origin tracking and background
    /// hashing by default (`true`).
    pub exclude_layer_tracking: bool,
    /// Troubleshooting coexistence switch mirroring `DevSubsystemPolicy::ignore_container_io`
    /// (default `false`). Never skips [`LayerIoOperation::HostExecution`].
    pub ignore_container_io: bool,
    /// Additional normalised path segments or roots treated as container layer storage.
    #[serde(default)]
    pub extra_layer_segments: Vec<String>,
}

impl Default for ContainerLayerExclusionConfig {
    fn default() -> Self {
        Self {
            exclude_layer_tracking: true,
            ignore_container_io: false,
            extra_layer_segments: Vec::new(),
        }
    }
}

/// Outcome of checking whether a path and operation are excluded for container
/// layer performance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerPerfDecision {
    /// Perform full agent evaluation/tracking.
    Evaluate,
    /// Skip origin tracking or background hashing on container layer storage.
    SkipForLayerPerf,
    /// Skip non-execution file-I/O hooks because troubleshooting `ignore_container_io` is on.
    SkipForTroubleshootingIo,
}

/// Normalises a Windows or POSIX path to lowercase forward-slash form for
/// case-insensitive container layer segment matching.
fn normalise_path_for_match(path: &str) -> String {
    let mut s = path.trim().replace('\\', "/").to_ascii_lowercase();
    if !s.ends_with('/') {
        s.push('/');
    }
    s
}

/// Returns `true` if `path` resides inside a container layer storage folder
/// (such as `windowsfilter` or an admin-configured layer root).
#[must_use]
pub fn is_container_layer_path(config: &ContainerLayerExclusionConfig, path: &str) -> bool {
    let norm = normalise_path_for_match(path);
    if DEFAULT_CONTAINER_LAYER_SEGMENTS
        .iter()
        .any(|seg| norm.contains(seg))
    {
        return true;
    }
    config.extra_layer_segments.iter().any(|seg| {
        let clean = seg.trim().replace('\\', "/").to_ascii_lowercase();
        !clean.is_empty() && norm.contains(&clean)
    })
}

/// Evaluates whether `op` on `path` should be evaluated or skipped under
/// `config`.
///
/// **Security invariant:** [`LayerIoOperation::HostExecution`] ALWAYS returns
/// [`ContainerPerfDecision::Evaluate`] — even on `windowsfilter` paths and
/// even when `ignore_container_io` is enabled.
#[must_use]
pub fn evaluate_layer_io(
    config: &ContainerLayerExclusionConfig,
    path: &str,
    op: LayerIoOperation,
) -> ContainerPerfDecision {
    if op == LayerIoOperation::HostExecution {
        return ContainerPerfDecision::Evaluate;
    }
    if !is_container_layer_path(config, path) {
        return ContainerPerfDecision::Evaluate;
    }
    match op {
        LayerIoOperation::OriginTagging | LayerIoOperation::BackgroundHashing => {
            if config.exclude_layer_tracking {
                ContainerPerfDecision::SkipForLayerPerf
            } else {
                ContainerPerfDecision::Evaluate
            }
        }
        LayerIoOperation::FileWrite => {
            if config.ignore_container_io {
                ContainerPerfDecision::SkipForTroubleshootingIo
            } else {
                ContainerPerfDecision::Evaluate
            }
        }
        LayerIoOperation::HostExecution => ContainerPerfDecision::Evaluate,
    }
}
