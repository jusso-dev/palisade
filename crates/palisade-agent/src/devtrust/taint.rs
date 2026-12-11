//! Builder-taint tracker for developer toolchains (#165).

use std::collections::BTreeMap;

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::devtrust::{
    ChildDecision, ChildEffect, ChildSpawnFacts, EvalContext, InstallScriptAction,
    InstallScriptCheck, InstallScriptContainment, LockfileIntegrity, OutputDecision, OutputFacts,
    OutputOrigin, OutputType, ProcessFacts, ReasonCode, Toolchain, TrustMode,
    check_install_script_action, evaluate_toolchain_child, evaluate_toolchain_output,
    normalize_win_path,
};
use serde::{Deserialize, Serialize};

/// Default maximum number of tracked processes held in [`BuilderTaintTracker`].
pub const DEFAULT_CAPACITY: usize = 100_000;

/// Default retention window for exited processes (10 minutes in microseconds).
pub const DEFAULT_EXITED_TTL_MICROS: i64 = 10 * 60 * 1_000_000;

/// Builder-taint state attached to a live (or recently exited) process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderTaint {
    /// Unique identifier for this root builder invocation.
    pub builder_id: String,
    /// Active toolchain policy identifier.
    pub toolchain_id: String,
    /// Root process key that originated this builder tree.
    pub root_process: ProcessKey,
    /// Current depth below the root builder (`0` for the root toolchain).
    pub depth: u8,
    /// Maximum allowed depth for [`TrustMode::ChainedBuilder`].
    pub max_depth: u8,
    /// Trust propagation mode of the owning toolchain.
    pub trust_mode: TrustMode,
    /// True once this process or any ancestor touched the network.
    pub network_touched: bool,
    /// Whether network activity forces written outputs to be tagged `fetched`.
    pub network_origin_guard: bool,
    /// Most recent observed network URL for registry validation, if any.
    pub last_network_url: Option<String>,
    /// Active E14 containment profile when this process is a contained install script.
    pub containment: Option<InstallScriptContainment>,
    /// Exit timestamp in microseconds since the Unix epoch, if exited.
    pub exited_at: Option<i64>,
}

/// Origin attribution recorded in the runtime origin table when a tracked process
/// writes an output artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileOriginTag {
    /// Locally built by a tracked toolchain within depth bounds.
    BuiltBy {
        /// Owning builder invocation identifier.
        builder_id: String,
        /// Owning toolchain policy identifier.
        toolchain_id: String,
        /// Depth of the writing process (`0` = root toolchain).
        depth: u8,
        /// Process that wrote the file.
        writer: ProcessKey,
    },
    /// Written after network activity or with an internet origin tag (`network_origin_guard`).
    Fetched {
        /// Owning builder invocation identifier.
        builder_id: String,
        /// Owning toolchain policy identifier.
        toolchain_id: String,
        /// Observed source URL, if captured.
        source_url: Option<String>,
        /// Process that wrote the file.
        writer: ProcessKey,
    },
    /// Written by a tracked process whose trust mode or depth does not confer output trust.
    Untrusted {
        /// Owning toolchain identifier.
        toolchain_id: String,
        /// Explanation why no trust tag was granted.
        reason: String,
    },
}

/// Recorded origin entry for a file written by a tracked toolchain process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrittenFileOrigin {
    /// Original observed file path.
    pub raw_path: String,
    /// Normalized lowercase lookup key.
    pub normalized_path: String,
    /// Recorded provenance tag (`BuiltBy`, `Fetched`, or `Untrusted`).
    pub tag: FileOriginTag,
    /// Artifact type of the written file.
    pub output_type: OutputType,
    /// SHA-256 digest of the written file, if computed.
    pub sha256: Option<String>,
    /// Timestamp when the write was recorded.
    pub recorded_at: UtcTime,
}

/// Process spawn event delivered to [`BuilderTaintTracker::on_process_spawn`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnEvent {
    /// PID-reuse-safe key of the newly spawned child process.
    pub child: ProcessKey,
    /// PID-reuse-safe key of the spawning parent process.
    pub parent: ProcessKey,
    /// Image path, signer, hash, and command line of the child process.
    pub child_facts: ProcessFacts,
    /// Parent executable path/name (used to suggest ignore-scripts flags).
    pub parent_image: String,
    /// True when the child is a package-manager lifecycle / install script.
    pub is_install_script: bool,
    /// Active project workspace root.
    pub project_root: String,
    /// Path of the executable being launched, used to check prior `Fetched` origin tags.
    pub executed_file_path: Option<String>,
}

/// Result of processing a tracked child spawn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnOutcome {
    /// Policy decision computed by [`evaluate_toolchain_child`].
    pub decision: ChildDecision,
    /// Builder taint assigned to the child process, if any.
    pub inherited_taint: Option<BuilderTaint>,
}

/// Diagnostic counters exposed by [`BuilderTaintTracker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaintMetrics {
    /// Number of root toolchain processes registered.
    pub roots_registered: u64,
    /// Number of child processes that inherited builder taint.
    pub taints_propagated: u64,
    /// Number of spawns denied because `max_depth` was exceeded.
    pub depth_denials: u64,
    /// Number of processes marked `network_touched`.
    pub network_taints_marked: u64,
    /// Number of written files tagged `BuiltBy`.
    pub files_tagged_built: u64,
    /// Number of written files tagged `Fetched`.
    pub files_tagged_fetched: u64,
    /// Number of written files tagged `Untrusted`.
    pub files_tagged_untrusted: u64,
    /// Number of package install scripts launched under containment.
    pub install_scripts_contained: u64,
    /// Number of package install scripts blocked.
    pub install_scripts_blocked: u64,
    /// Number of contained install-script actions denied at runtime.
    pub containment_actions_blocked: u64,
    /// Number of exited process entries evicted.
    pub evicted_exited: u64,
}

/// Runtime tracker propagating builder taint across process trees and recording
/// `built_by` vs `fetched` file origins (#165).
#[derive(Clone, Debug)]
pub struct BuilderTaintTracker {
    capacity: usize,
    exited_ttl_micros: i64,
    processes: BTreeMap<ProcessKey, BuilderTaint>,
    file_origins: BTreeMap<String, WrittenFileOrigin>,
    metrics: TaintMetrics,
}

impl BuilderTaintTracker {
    /// Creates a new tracker with explicit capacity and exited-process TTL bounds.
    #[must_use]
    pub fn new(capacity: usize, exited_ttl_micros: i64) -> Self {
        Self {
            capacity: capacity.max(1),
            exited_ttl_micros: exited_ttl_micros.max(0),
            processes: BTreeMap::new(),
            file_origins: BTreeMap::new(),
            metrics: TaintMetrics::default(),
        }
    }

    /// Creates a new tracker with default capacity ([`DEFAULT_CAPACITY`]) and
    /// exited retention ([`DEFAULT_EXITED_TTL_MICROS`]).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_CAPACITY, DEFAULT_EXITED_TTL_MICROS)
    }

    /// Registers a root approved toolchain process at depth `0`.
    pub fn register_root(
        &mut self,
        process: ProcessKey,
        builder_id: impl Into<String>,
        toolchain: &Toolchain,
    ) -> &BuilderTaint {
        self.evict_if_full();
        let taint = BuilderTaint {
            builder_id: builder_id.into(),
            toolchain_id: toolchain.id.clone(),
            root_process: process,
            depth: 0,
            max_depth: toolchain.max_depth,
            trust_mode: toolchain.trust_mode,
            network_touched: false,
            network_origin_guard: toolchain.network_origin_guard,
            last_network_url: None,
            containment: None,
            exited_at: None,
        };
        self.processes.insert(process, taint);
        self.metrics.roots_registered = self.metrics.roots_registered.saturating_add(1);
        // Key was just inserted immediately above.
        &self.processes[&process]
    }

    /// Marks `process` as having touched the network (monotonic: once set, all
    /// subsequent outputs and descendants inherit `network_touched = true`).
    ///
    /// Returns `true` if `process` is currently tracked.
    pub fn record_network_activity(
        &mut self,
        process: ProcessKey,
        destination_url: Option<String>,
    ) -> bool {
        let Some(entry) = self.processes.get_mut(&process) else {
            return false;
        };
        if !entry.network_touched {
            entry.network_touched = true;
            self.metrics.network_taints_marked =
                self.metrics.network_taints_marked.saturating_add(1);
        }
        if destination_url.is_some() {
            entry.last_network_url = destination_url;
        }
        true
    }

    /// Evaluates a child process spawn from a tracked parent and propagates
    /// builder taint or containment according to `ctx`.
    ///
    /// Returns `None` when `event.parent` is not tracked.
    pub fn on_process_spawn(
        &mut self,
        ctx: &EvalContext,
        event: &SpawnEvent,
    ) -> Option<SpawnOutcome> {
        let parent_taint = self.processes.get(&event.parent)?.clone();

        // If the launched binary itself was previously fetched over the network,
        // carry network taint forward into the child.
        let executed_fetched = event
            .executed_file_path
            .as_deref()
            .and_then(|p| self.lookup_file_origin(p))
            .is_some_and(|origin| matches!(origin.tag, FileOriginTag::Fetched { .. }));

        let effective_network_touched = parent_taint.network_touched || executed_fetched;

        let spawn_facts = ChildSpawnFacts {
            parent_toolchain_id: parent_taint.toolchain_id.clone(),
            parent_depth: parent_taint.depth,
            parent_network_touched: effective_network_touched,
            parent_image: event.parent_image.clone(),
            child: event.child_facts.clone(),
            is_install_script: event.is_install_script,
            project_root: event.project_root.clone(),
        };

        let decision = evaluate_toolchain_child(ctx, &spawn_facts);

        let inherited_taint = match decision.effect {
            ChildEffect::Allow => {
                self.evict_if_full();
                let child_taint = BuilderTaint {
                    builder_id: parent_taint.builder_id,
                    toolchain_id: parent_taint.toolchain_id,
                    root_process: parent_taint.root_process,
                    depth: decision.effective_depth,
                    max_depth: parent_taint.max_depth,
                    trust_mode: parent_taint.trust_mode,
                    network_touched: effective_network_touched,
                    network_origin_guard: parent_taint.network_origin_guard,
                    last_network_url: parent_taint.last_network_url,
                    containment: parent_taint.containment,
                    exited_at: None,
                };
                self.processes.insert(event.child, child_taint.clone());
                self.metrics.taints_propagated = self.metrics.taints_propagated.saturating_add(1);
                Some(child_taint)
            }
            ChildEffect::AllowContained => {
                self.evict_if_full();
                let child_taint = BuilderTaint {
                    builder_id: parent_taint.builder_id,
                    toolchain_id: parent_taint.toolchain_id,
                    root_process: parent_taint.root_process,
                    depth: decision.effective_depth,
                    max_depth: parent_taint.max_depth,
                    trust_mode: parent_taint.trust_mode,
                    network_touched: effective_network_touched,
                    network_origin_guard: parent_taint.network_origin_guard,
                    last_network_url: parent_taint.last_network_url,
                    containment: decision.containment.clone(),
                    exited_at: None,
                };
                self.processes.insert(event.child, child_taint.clone());
                self.metrics.install_scripts_contained =
                    self.metrics.install_scripts_contained.saturating_add(1);
                Some(child_taint)
            }
            ChildEffect::Deny => {
                if decision.reason == ReasonCode::ChainDepthExceeded {
                    self.metrics.depth_denials = self.metrics.depth_denials.saturating_add(1);
                } else if decision.reason == ReasonCode::InstallScriptsBlocked {
                    self.metrics.install_scripts_blocked =
                        self.metrics.install_scripts_blocked.saturating_add(1);
                }
                None
            }
            ChildEffect::Reevaluate => None,
        };

        Some(SpawnOutcome {
            decision,
            inherited_taint,
        })
    }

    /// Records a file written by `writer`, tagging it `BuiltBy`, `Fetched`, or `Untrusted`
    /// based on builder taint, `network_origin_guard`, and internet MOTW status.
    ///
    /// Returns `None` when `writer` is not tracked.
    pub fn on_file_write(
        &mut self,
        writer: ProcessKey,
        path: &str,
        output_type: OutputType,
        sha256: Option<String>,
        has_internet_motw: bool,
        now: UtcTime,
    ) -> Option<WrittenFileOrigin> {
        let taint = self.processes.get(&writer)?.clone();
        let normalized = normalize_win_path(path);

        let tag = if taint.network_origin_guard && (taint.network_touched || has_internet_motw) {
            self.metrics.files_tagged_fetched = self.metrics.files_tagged_fetched.saturating_add(1);
            FileOriginTag::Fetched {
                builder_id: taint.builder_id,
                toolchain_id: taint.toolchain_id,
                source_url: taint.last_network_url,
                writer,
            }
        } else if matches!(
            taint.trust_mode,
            TrustMode::RunOnly | TrustMode::ChildrenReevaluate
        ) {
            self.metrics.files_tagged_untrusted =
                self.metrics.files_tagged_untrusted.saturating_add(1);
            FileOriginTag::Untrusted {
                toolchain_id: taint.toolchain_id,
                reason: format!(
                    "trust_mode `{}` does not grant output trust",
                    taint.trust_mode.as_str()
                ),
            }
        } else if taint.trust_mode == TrustMode::ChainedBuilder && taint.depth > taint.max_depth {
            self.metrics.files_tagged_untrusted =
                self.metrics.files_tagged_untrusted.saturating_add(1);
            FileOriginTag::Untrusted {
                toolchain_id: taint.toolchain_id,
                reason: format!(
                    "writer depth {} exceeds max_depth {}",
                    taint.depth, taint.max_depth
                ),
            }
        } else {
            self.metrics.files_tagged_built = self.metrics.files_tagged_built.saturating_add(1);
            FileOriginTag::BuiltBy {
                builder_id: taint.builder_id,
                toolchain_id: taint.toolchain_id,
                depth: taint.depth,
                writer,
            }
        };

        let record = WrittenFileOrigin {
            raw_path: path.to_owned(),
            normalized_path: normalized.clone(),
            tag,
            output_type,
            sha256,
            recorded_at: now,
        };
        self.file_origins.insert(normalized, record.clone());
        Some(record)
    }

    /// Evaluates execution trust for a previously written file using its recorded origin.
    #[must_use]
    pub fn evaluate_written_file(
        &self,
        ctx: &EvalContext,
        path: &str,
        signer_publisher: Option<String>,
        in_dev_folder: bool,
        lockfile_entries: Vec<LockfileIntegrity>,
    ) -> Option<OutputDecision> {
        let record = self.lookup_file_origin(path)?;
        let (toolchain_id, origin, network_touched, created_by_matches) = match &record.tag {
            FileOriginTag::BuiltBy {
                builder_id,
                toolchain_id,
                depth,
                ..
            } => (
                toolchain_id.clone(),
                OutputOrigin::Built {
                    builder_id: builder_id.clone(),
                    depth: *depth,
                },
                false,
                true,
            ),
            FileOriginTag::Fetched {
                toolchain_id,
                source_url,
                ..
            } => (
                toolchain_id.clone(),
                OutputOrigin::Fetched {
                    source_url: source_url.clone(),
                },
                true,
                true,
            ),
            FileOriginTag::Untrusted { toolchain_id, .. } => (
                toolchain_id.clone(),
                OutputOrigin::Built {
                    builder_id: String::new(),
                    depth: 0,
                },
                false,
                false,
            ),
        };

        let facts = OutputFacts {
            toolchain_id,
            path: record.raw_path.clone(),
            output_type: record.output_type,
            sha256: record.sha256.clone(),
            signer_publisher,
            origin,
            network_touched,
            created_by_matches,
            in_dev_folder,
            lockfile_entries,
        };
        Some(evaluate_toolchain_output(ctx, &facts))
    }

    /// Evaluates a runtime action attempted by a contained install-script process.
    ///
    /// Returns `None` when `process` is not running under an install-script containment profile.
    pub fn enforce_contained_action(
        &mut self,
        process: ProcessKey,
        action: &InstallScriptAction,
    ) -> Option<InstallScriptCheck> {
        let containment = self.processes.get(&process)?.containment.as_ref()?;
        let result = check_install_script_action(containment, action);
        if !result.allowed {
            self.metrics.containment_actions_blocked =
                self.metrics.containment_actions_blocked.saturating_add(1);
        }
        Some(result)
    }

    /// Marks `process` as exited at `at`. It remains queryable until [`Self::sweep`]
    /// evicts entries past `exited_ttl_micros`.
    pub fn on_process_exit(&mut self, process: ProcessKey, at: UtcTime) {
        if let Some(entry) = self.processes.get_mut(&process)
            && entry.exited_at.is_none()
        {
            entry.exited_at = Some(at.0);
        }
    }

    /// Evicts exited process entries older than `exited_ttl_micros`. Returns evicted count.
    pub fn sweep(&mut self, now: UtcTime) -> usize {
        let ttl = self.exited_ttl_micros;
        let before = self.processes.len();
        self.processes
            .retain(|_, t| t.exited_at.is_none_or(|ex| now.0.saturating_sub(ex) < ttl));
        let removed = before.saturating_sub(self.processes.len());
        self.metrics.evicted_exited = self
            .metrics
            .evicted_exited
            .saturating_add(u64::try_from(removed).unwrap_or(u64::MAX));
        removed
    }

    /// Looks up the current builder taint of `process`.
    #[must_use]
    pub fn taint(&self, process: ProcessKey) -> Option<&BuilderTaint> {
        self.processes.get(&process)
    }

    /// Looks up the recorded origin of a written file by path.
    #[must_use]
    pub fn lookup_file_origin(&self, path: &str) -> Option<&WrittenFileOrigin> {
        let key = normalize_win_path(path);
        self.file_origins.get(&key)
    }

    /// Returns diagnostic counters for this tracker.
    #[must_use]
    pub const fn metrics(&self) -> TaintMetrics {
        self.metrics
    }

    /// Number of currently held process taint entries.
    #[must_use]
    pub fn tracked_process_count(&self) -> usize {
        self.processes.len()
    }

    fn evict_if_full(&mut self) {
        if self.processes.len() < self.capacity {
            return;
        }
        // Prefer evicting the earliest exited entry; fall back to the oldest entry.
        let exited_victim = self
            .processes
            .iter()
            .filter_map(|(k, v)| v.exited_at.map(|ts| (ts, *k)))
            .min()
            .map(|(_, k)| k);
        if let Some(victim) = exited_victim {
            self.processes.remove(&victim);
            self.metrics.evicted_exited = self.metrics.evicted_exited.saturating_add(1);
        } else if let Some((&oldest, _)) = self.processes.iter().next() {
            self.processes.remove(&oldest);
        }
    }
}
