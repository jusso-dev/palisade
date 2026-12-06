//! Agent-side LOLBin runtime guard, spoof-aware creator & logical-parent lineage
//! tracker, and protected-descendant enforcement (#100, ISM-1544, ISM-1667, ISM-1670).
//!
//! Wires `palisade_policy::scripts::LolbinPack`, `ChildProcessRule` templates,
//! and `ProtectedDescendantConfig` into a live agent process-creation guard with:
//! - PID-reuse-safe lineage tracking keyed by `(pid, start_time_ms)`,
//! - `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` parent-spoofing detection (`creator`
//!   vs `declared_parent`),
//! - out-of-tree logical-parent correlation (WMI `wmiprvse.exe`, COM `svchost.exe`,
//!   Task Scheduler `taskeng.exe`/`taskhostw.exe`, DCOM),
//! - mandatory **blocklist-always-wins** enforcement reporting `suppressed_relaxations`,
//!   and
//! - scoped, time-limited per-entry pack exemptions.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use palisade_core::Uuid7;
use palisade_core::path::VolumeMap;
use palisade_policy::context::{
    EvaluationContext, MAX_ANCESTOR_DEPTH, ProcessAncestor, ProcessContext,
};
use palisade_policy::decision::TraceId;
use palisade_policy::engine::{Engine, EngineConfig};
use palisade_policy::evaluate::Subject;
use palisade_policy::exceptions::blocklist::{
    BlocklistEntryRef, BlocklistExemption, BlocklistExemptionError, ExemptionScope,
    IdentityNarrowing, TwoPersonApproval,
};
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::{Connectivity, DeviceState};
use palisade_policy::model::{
    ControlLevel, Metadata, Mode, ObjectType, Policy, PolicyDocument, PolicyId, PolicySettings,
    PrecedenceModel, RuleSet, RuleSetId, Timestamp,
};
use palisade_policy::schema;
use palisade_policy::scripts::child_process::DescendantFlexibility;
use palisade_policy::scripts::{
    ChildProcessRule, LOLBIN_PACK_ID, LOLBIN_PACK_VERSION, LolbinPack, LolbinSubPackId,
    ProtectedDescendantConfig, builtin_child_process_rule_set, builtin_child_process_templates,
};
use serde::{Deserialize, Serialize};

/// Default exited-process retention grace period in milliseconds (5 minutes, #100).
pub const DEFAULT_EXIT_GRACE_MS: i64 = 300_000;
/// Default maximum nodes retained in [`LineageTracker`].
pub const DEFAULT_MAX_LINEAGE_NODES: usize = 65_536;
/// Maximum allowed duration for a [`LolbinPackExemption`] (365 days in ms, #100/#125).
pub const MAX_EXEMPTION_DURATION_MS: i64 = 365 * 86_400 * 1000;

/// Known out-of-tree broker host image names where logical-parent correlation applies (#100).
pub const OUT_OF_TREE_BROKERS: &[&str] = &[
    "wmiprvse.exe",
    "svchost.exe",
    "taskeng.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "mmc.exe",
];

/// PID-reuse-safe process instance key (#100).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProcessLineageKey {
    /// Operating-system process identifier.
    pub pid: u32,
    /// Process creation timestamp in Unix milliseconds.
    pub start_time_ms: i64,
}

/// Process record stored in [`LineageTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedProcess {
    /// Unique `(pid, start_time_ms)` key.
    pub key: ProcessLineageKey,
    /// Full normalised image path.
    pub image_path: String,
    /// On-disk file name (derived from `image_path` if empty).
    pub file_name: String,
    /// PE `OriginalFileName`, if known.
    pub original_filename: Option<String>,
    /// PE `ProductName`, if known.
    pub product_name: Option<String>,
    /// PE `FileVersion`, if known.
    pub file_version: Option<String>,
    /// Image SHA-256 hex digest, if known.
    pub sha256: Option<String>,
    /// Verified leaf signer publisher, if known.
    pub publisher: Option<String>,
    /// Whether the image is trusted by signer/origin/explicit allow (for protected-descendant checks).
    pub is_trusted: bool,
    /// Declared parent (`InheritedFromUniqueProcessId` / `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
    pub declared_parent: Option<ProcessLineageKey>,
    /// Real creating process supplied by kernel create-notify.
    pub creator: Option<ProcessLineageKey>,
    /// Correlated out-of-tree logical parent (for WMI/COM/TaskScheduler launches).
    pub logical_parent: Option<ProcessLineageKey>,
    /// Exit timestamp in Unix milliseconds (`None` while running).
    pub exited_at_ms: Option<i64>,
}

impl TrackedProcess {
    /// Converts this node into a `palisade_policy::context::ProcessAncestor`.
    #[must_use]
    pub fn to_ancestor(&self) -> ProcessAncestor {
        ProcessAncestor {
            path: Some(self.image_path.clone()),
            file_name: Some(self.file_name.clone()),
            sha256: self.sha256.clone(),
            publisher: self.publisher.clone(),
        }
    }
}

/// Resolved lineage snapshot for a process launch.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLineage {
    /// Declared immediate parent.
    pub declared_parent: Option<String>,
    /// Real creating process.
    pub creator: Option<String>,
    /// Out-of-tree logical parent (when correlated across WMI/COM/TaskScheduler).
    pub logical_parent: Option<String>,
    /// `true` when `creator` and `declared_parent` refer to different process instances.
    pub parent_spoof_detected: bool,
    /// `true` when a distinct `creator` key was recorded on the process but is no longer
    /// present in [`LineageTracker`] (declared parent is intentionally NOT substituted).
    #[serde(default)]
    pub unresolved_creator: bool,
    /// `true` when the child process itself was not present in [`LineageTracker`]
    /// (for example rejected when all `max_nodes` slots were live).
    #[serde(default)]
    pub untracked: bool,
    /// Ordered ancestor image-name chain from immediate parent/creator up to root (max 16).
    pub ancestor_chain: Vec<String>,
}

/// PID-reuse-safe process tree tracking declared parent, real creator, and logical parent (#100).
#[derive(Clone, Debug)]
pub struct LineageTracker {
    nodes: HashMap<ProcessLineageKey, TrackedProcess>,
    /// Most recently started live process per PID (for convenience lookups).
    live_by_pid: HashMap<u32, ProcessLineageKey>,
    /// Newest known generation per PID (including retained exited records) so
    /// out-of-order late starts for older PID instances never displace newer
    /// generations or remain perpetually live.
    newest_by_pid: HashMap<u32, ProcessLineageKey>,
    max_nodes: usize,
    exit_grace_ms: i64,
    rejected_count: u64,
}

impl Default for LineageTracker {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_LINEAGE_NODES, DEFAULT_EXIT_GRACE_MS)
    }
}

impl LineageTracker {
    /// Creates a bounded [`LineageTracker`].
    #[must_use]
    pub fn new(max_nodes: usize, exit_grace_ms: i64) -> Self {
        Self {
            nodes: HashMap::new(),
            live_by_pid: HashMap::new(),
            newest_by_pid: HashMap::new(),
            max_nodes: max_nodes.max(16),
            exit_grace_ms: exit_grace_ms.max(0),
            rejected_count: 0,
        }
    }

    /// Registers a newly created process instance.
    ///
    /// Returns `true` if the record was stored, or `false` if the tracker is at
    /// `max_nodes` capacity with no exited processes available to evict.
    pub fn record_start(&mut self, mut proc_node: TrackedProcess) -> bool {
        if proc_node.file_name.is_empty() {
            proc_node.file_name = proc_node
                .image_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&proc_node.image_path)
                .to_owned();
        }
        let key = proc_node.key;

        // Compare against the newest known generation for this PID (including
        // retained exited records), separate from `live_by_pid`.
        let mut is_newest_generation = true;
        if let Some(&prev_newest) = self.newest_by_pid.get(&key.pid)
            && prev_newest != key
        {
            if key.start_time_ms > prev_newest.start_time_ms {
                if let Some(prev_node) = self.nodes.get_mut(&prev_newest) {
                    prev_node.exited_at_ms = prev_node.exited_at_ms.or(Some(key.start_time_ms));
                }
            } else {
                // Out-of-order late start for an older PID generation: mark it retired
                // using the newer start time (preserving any existing exit time) so it
                // can be pruned or evicted and never replaces a newer live instance.
                is_newest_generation = false;
                proc_node.exited_at_ms = proc_node.exited_at_ms.or(Some(prev_newest.start_time_ms));
            }
        }

        // Strictly enforce `max_nodes`: prefer evicting the oldest exited node;
        // if all records are live, reject insertion and keep all indexes consistent.
        if !self.nodes.contains_key(&key) && self.nodes.len() >= self.max_nodes {
            if let Some(evict_key) = self
                .nodes
                .iter()
                .filter(|(_, n)| n.exited_at_ms.is_some())
                .min_by_key(|(_, n)| n.exited_at_ms.unwrap_or(i64::MAX))
                .map(|(k, _)| *k)
            {
                self.remove_node_and_update_indexes(evict_key);
            } else {
                self.rejected_count = self.rejected_count.saturating_add(1);
                return false;
            }
        }

        if is_newest_generation {
            self.newest_by_pid.insert(key.pid, key);
            if proc_node.exited_at_ms.is_none() {
                self.live_by_pid.insert(key.pid, key);
            } else if self.live_by_pid.get(&key.pid) == Some(&key) {
                self.live_by_pid.remove(&key.pid);
            }
        }
        self.nodes.insert(key, proc_node);
        true
    }

    fn remove_node_and_update_indexes(&mut self, key: ProcessLineageKey) {
        self.nodes.remove(&key);
        if self.live_by_pid.get(&key.pid) == Some(&key) {
            self.live_by_pid.remove(&key.pid);
        }
        if self.newest_by_pid.get(&key.pid) == Some(&key) {
            let replacement = self
                .nodes
                .keys()
                .filter(|k| k.pid == key.pid)
                .max_by_key(|k| k.start_time_ms)
                .copied();
            if let Some(next) = replacement {
                self.newest_by_pid.insert(key.pid, next);
            } else {
                self.newest_by_pid.remove(&key.pid);
            }
        }
    }

    /// Number of `record_start` insertions rejected because all `max_nodes` slots were live.
    #[must_use]
    pub const fn rejected_count(&self) -> u64 {
        self.rejected_count
    }

    /// Marks `key` as exited at `exited_at_ms` (retained for `exit_grace_ms` for late correlation).
    pub fn record_exit(&mut self, key: ProcessLineageKey, exited_at_ms: i64) {
        if let Some(node) = self.nodes.get_mut(&key) {
            node.exited_at_ms = Some(exited_at_ms);
        }
        if self.live_by_pid.get(&key.pid) == Some(&key) {
            self.live_by_pid.remove(&key.pid);
        }
    }

    /// Attaches an out-of-tree `logical_parent` (for example from WMI-Activity or
    /// TaskScheduler ETW correlation) to `child`.
    pub fn attach_logical_parent(
        &mut self,
        child: ProcessLineageKey,
        logical_parent: ProcessLineageKey,
    ) {
        if let Some(node) = self.nodes.get_mut(&child) {
            node.logical_parent = Some(logical_parent);
        }
    }

    /// Prunes exited processes older than `exit_grace_ms` at `now_ms`.
    pub fn prune_exited(&mut self, now_ms: i64) -> usize {
        let to_remove: Vec<ProcessLineageKey> = self
            .nodes
            .iter()
            .filter(|(_, n)| {
                n.exited_at_ms
                    .is_some_and(|t| now_ms.saturating_sub(t) >= self.exit_grace_ms)
            })
            .map(|(k, _)| *k)
            .collect();
        let count = to_remove.len();
        for k in to_remove {
            self.remove_node_and_update_indexes(k);
        }
        count
    }

    /// Looks up a tracked process by exact `(pid, start_time_ms)` key.
    #[must_use]
    pub fn get(&self, key: ProcessLineageKey) -> Option<&TrackedProcess> {
        self.nodes.get(&key)
    }

    /// Looks up the currently live process key for `pid`.
    #[must_use]
    pub fn live_key_for_pid(&self, pid: u32) -> Option<ProcessLineageKey> {
        self.live_by_pid.get(&pid).copied()
    }

    /// Number of tracked process records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when no processes are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Builds a [`ProcessContext`], [`ResolvedLineage`], and any overflow broker logical
    /// parents that did not fit into the 16-slot physical `pctx.ancestors` vector.
    fn resolve_process_context_with_logical(
        &self,
        child_key: ProcessLineageKey,
        command_line: &str,
    ) -> (ProcessContext, ResolvedLineage, Vec<ProcessAncestor>) {
        let child = self.nodes.get(&child_key);
        let image_hint = child.and_then(|c| {
            c.original_filename
                .as_deref()
                .or(Some(c.file_name.as_str()))
        });
        let mut pctx = ProcessContext::with_command_line_for_image(command_line, image_hint);
        let mut lineage = ResolvedLineage::default();

        let Some(node) = child else {
            lineage.untracked = true;
            return (pctx, lineage, Vec::new());
        };

        let declared_node = node.declared_parent.and_then(|k| self.nodes.get(&k));
        // Fall back to `declared_parent` ONLY when no creator key was supplied;
        // if a creator key was supplied but cannot be resolved, do NOT substitute
        // the (potentially spoofed) declared parent as the creator.
        let creator_node = match node.creator {
            Some(cr_key) => self.nodes.get(&cr_key),
            None => declared_node,
        };
        if node.creator.is_some() && creator_node.is_none() {
            lineage.unresolved_creator = true;
        }
        let logical_node = node.logical_parent.and_then(|k| self.nodes.get(&k));

        if let Some(dp) = declared_node {
            pctx.parent = dp.to_ancestor();
            lineage.declared_parent = Some(dp.file_name.clone());
        }
        if let Some(cr) = creator_node {
            pctx.creator = cr.to_ancestor();
            lineage.creator = Some(cr.file_name.clone());
        }
        if let Some(lp) = logical_node {
            pctx.logical_parent = lp.to_ancestor();
            lineage.logical_parent = Some(lp.file_name.clone());
        }

        if let (Some(dp_key), Some(cr_key)) = (node.declared_parent, node.creator) {
            lineage.parent_spoof_detected = dp_key != cr_key;
        }

        // Walk physical creator chain (falling back to declared_parent only when creator is None)
        // up to MAX_ANCESTOR_DEPTH (16). Collect broker logical-parent annotations separately so
        // they NEVER consume physical-ancestor slots or truncate the physical walk.
        let mut cursor_key = match node.creator {
            Some(cr_key) => self.nodes.contains_key(&cr_key).then_some(cr_key),
            None => node.declared_parent,
        };
        let mut physical_visited = BTreeSet::new();
        physical_visited.insert(child_key);
        let mut logical_extras: Vec<(ProcessLineageKey, ProcessAncestor, String)> = Vec::new();
        let mut depth = 0usize;
        while let Some(ak) = cursor_key
            && depth < MAX_ANCESTOR_DEPTH
            && physical_visited.insert(ak)
        {
            let Some(ancestor) = self.nodes.get(&ak) else {
                break;
            };
            if depth == 1 {
                pctx.grandparent = ancestor.to_ancestor();
            }
            pctx.ancestors.push(ancestor.to_ancestor());
            lineage.ancestor_chain.push(ancestor.file_name.clone());
            // Record broker logical parent separately without consuming physical capacity.
            if let Some(lp_key) = ancestor.logical_parent
                && OUT_OF_TREE_BROKERS
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(&ancestor.file_name))
                && let Some(lp_node) = self.nodes.get(&lp_key)
            {
                if pctx.logical_parent == ProcessAncestor::EMPTY {
                    pctx.logical_parent = lp_node.to_ancestor();
                    lineage.logical_parent = Some(lp_node.file_name.clone());
                }
                logical_extras.push((lp_key, lp_node.to_ancestor(), lp_node.file_name.clone()));
            }
            cursor_key = match ancestor.creator {
                Some(cr_key) => self.nodes.contains_key(&cr_key).then_some(cr_key),
                None => ancestor.declared_parent,
            };
            depth += 1;
        }

        // Append broker logical parents not already emitted as physical ancestors so
        // `AllDescendants` sees both all 16 physical ancestors and broker logical parents,
        // and return any broker logical parents that did not fit into the 16-slot physical
        // `pctx.ancestors` separately so child-process `AnyAncestor*` rules still see them.
        let mut emitted = physical_visited;
        let mut overflow_logical_ancestors = Vec::new();
        for (lp_key, lp_ancestor, lp_name) in logical_extras {
            if emitted.insert(lp_key) {
                lineage.ancestor_chain.push(lp_name);
                if pctx.ancestors.len() < MAX_ANCESTOR_DEPTH {
                    pctx.ancestors.push(lp_ancestor);
                } else {
                    overflow_logical_ancestors.push(lp_ancestor);
                }
            }
        }

        (pctx, lineage, overflow_logical_ancestors)
    }

    /// Resolves full spoof-aware [`ProcessContext`] and human-readable [`ResolvedLineage`]
    /// for `child_key`.
    #[must_use]
    pub fn resolve_process_context(
        &self,
        child_key: ProcessLineageKey,
        command_line: &str,
    ) -> (ProcessContext, ResolvedLineage) {
        let (pctx, lineage, _) = self.resolve_process_context_with_logical(child_key, command_line);
        (pctx, lineage)
    }
}

/// Error returned when registering a [`LolbinPackExemption`] fails governance validation (#100, #125).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LolbinExemptionError {
    /// Named LOLBin entry slug does not exist in the loaded pack.
    UnknownEntry(String),
    /// Exemption violated a `#125` [`BlocklistExemption`] invariant (two-person approval,
    /// non-tenant scope, exception register linkage, justification, or 365-day maximum lifetime).
    Invalid(BlocklistExemptionError),
}

impl fmt::Display for LolbinExemptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEntry(id) => write!(f, "unknown LOLBin pack entry `{id}`"),
            Self::Invalid(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for LolbinExemptionError {}

/// Scoped, time-limited per-entry exemption for a LOLBin pack entry (#100, #125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LolbinPackExemption {
    /// Exemption identifier.
    pub id: String,
    /// Linked critical record ID in the exception register (#124/#125).
    pub register_id: String,
    /// Specific LOLBin entry slug (e.g. `rec.msbuild`), never a whole pack.
    pub entry_id: String,
    /// Optional targeted device hostnames / endpoint IDs.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Optional targeted device group IDs / SIDs.
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// Optional user SID narrowing (`None` = requires endpoint/group scope).
    pub user_sid: Option<String>,
    /// Optional SHA-256 identity narrowing (64 hex chars).
    pub sha256: Option<String>,
    /// Approval completion timestamp in Unix milliseconds.
    pub approved_at_ms: i64,
    /// Expiration timestamp in Unix milliseconds (`<= approved_at_ms + 365d`).
    pub expires_at_ms: i64,
    /// First approver identity recorded in the exception register.
    pub approved_by: String,
    /// Second, distinct approver identity required for two-person approval (#125).
    pub second_approver: String,
    /// Justification text.
    pub justification: String,
}

impl LolbinPackExemption {
    /// Converts this entry-scoped LOLBin exemption into a governed
    /// [`BlocklistExemption`] targeting `(rule_set_id, rule_id)`.
    #[must_use]
    pub fn to_blocklist_exemption(
        &self,
        rule_set_id: RuleSetId,
        rule_id: palisade_policy::model::RuleId,
    ) -> BlocklistExemption {
        let users: Vec<String> = self.user_sid.iter().cloned().collect();
        let identity_narrowing = self.sha256.as_ref().map(|sha| IdentityNarrowing {
            sha256: Some(sha.clone()),
            file_version: None,
            path_prefix: None,
        });
        let approved_secs = self.approved_at_ms.div_euclid(1_000);
        let raw_expires_secs = self.expires_at_ms.div_euclid(1_000);
        let expires_secs = if raw_expires_secs > approved_secs {
            raw_expires_secs
        } else if self.expires_at_ms > self.approved_at_ms {
            approved_secs.saturating_add(1)
        } else {
            raw_expires_secs
        };
        BlocklistExemption {
            id: self.id.clone(),
            entry_ref: BlocklistEntryRef {
                rule_set_id,
                rule_id,
            },
            scope: ExemptionScope::Targeted {
                endpoints: self.endpoints.clone(),
                device_groups: self.device_groups.clone(),
                users,
            },
            identity_narrowing,
            register_id: self.register_id.clone(),
            justification: self.justification.clone(),
            approval: TwoPersonApproval {
                first_approver: self.approved_by.clone(),
                second_approver: self.second_approver.clone(),
                approved_at: Timestamp(approved_secs),
            },
            created_at: Timestamp(approved_secs),
            expires_at: Timestamp(expires_secs),
        }
    }

    /// Returns `true` if this exemption is active at `now_ms` and matches the process/entry.
    #[must_use]
    pub fn applies_to(
        &self,
        entry_id: &str,
        user_sid: Option<&str>,
        sha256: Option<&str>,
        now_ms: i64,
    ) -> bool {
        if now_ms < self.approved_at_ms || now_ms >= self.expires_at_ms {
            return false;
        }
        if !self.entry_id.eq_ignore_ascii_case(entry_id) {
            return false;
        }
        if let Some(ref want_user) = self.user_sid
            && user_sid.is_none_or(|u| !u.eq_ignore_ascii_case(want_user))
        {
            return false;
        }
        if let Some(ref want_sha) = self.sha256
            && sha256.is_none_or(|s| !s.eq_ignore_ascii_case(want_sha))
        {
            return false;
        }
        true
    }

    /// Returns `true` if this exemption is active at `now_ms` (exact millisecond bounds)
    /// and matches the event's device scope (when configured), user SID (when configured),
    /// and optional SHA-256 narrowing.
    ///
    /// When both a device scope (`endpoints` / `device_groups`) AND `user_sid` are configured,
    /// **both** must match (conjunction).
    #[must_use]
    pub fn matches_event(&self, event: &ProcessCreationEvent) -> bool {
        if event.now_ms < self.approved_at_ms || event.now_ms >= self.expires_at_ms {
            return false;
        }
        let has_device_scope = !self.endpoints.is_empty() || !self.device_groups.is_empty();
        if has_device_scope {
            let endpoint_hit = event
                .device_hostname
                .as_deref()
                .is_some_and(|host| self.endpoints.iter().any(|e| e.eq_ignore_ascii_case(host)));
            let group_hit = event.device_groups.iter().any(|grp| {
                self.device_groups
                    .iter()
                    .any(|dg| dg.eq_ignore_ascii_case(grp))
            });
            if !endpoint_hit && !group_hit {
                return false;
            }
        }
        if let Some(ref want_user) = self.user_sid
            && event
                .user_sid
                .as_deref()
                .is_none_or(|u| !u.eq_ignore_ascii_case(want_user))
        {
            return false;
        }
        if let Some(ref want_sha) = self.sha256
            && event
                .process
                .sha256
                .as_deref()
                .is_none_or(|s| !s.eq_ignore_ascii_case(want_sha))
        {
            return false;
        }
        true
    }
}

/// Outcome of [`LolbinRuntimeGuard::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LolbinGuardOutcome {
    /// No LOLBin pack, child-process rule, or protected-descendant restriction triggered.
    Allow,
    /// Explicitly exempted by a valid, non-expired [`LolbinPackExemption`].
    Exempted,
    /// Audited (`would_block`) under an audit-mode sub-pack or rule.
    AuditWouldBlock,
    /// Blocked unconditionally (mandatory LOLBin pack, child-process deny, or untrusted protected descendant).
    Block,
}

/// Structured evaluation input to [`LolbinRuntimeGuard::evaluate`].
#[derive(Clone, Debug)]
pub struct ProcessCreationEvent {
    /// Newly created process record (must also be inserted into [`LineageTracker`]).
    pub process: TrackedProcess,
    /// Raw command line of the newly created process.
    pub command_line: String,
    /// User SID launching the process.
    pub user_sid: Option<String>,
    /// Whether the launching user is a local administrator.
    pub is_admin: bool,
    /// Optional device hostname / endpoint ID (for endpoint-scoped [`BlocklistExemption`]s).
    pub device_hostname: Option<String>,
    /// Optional device group IDs / SIDs (for group-scoped [`BlocklistExemption`]s).
    pub device_groups: Vec<String>,
    /// Current wall-clock timestamp in Unix milliseconds (for exemption expiry).
    pub now_ms: i64,
    /// Labels of any active relaxation / override sessions (e.g. `otp_session/abc`,
    /// `maintenance_window/w1`) so mandatory blocklists record `suppressed_relaxations` (#125).
    pub active_relaxations: Vec<String>,
}

/// Full structured verdict returned by [`LolbinRuntimeGuard::evaluate`] (#100, #125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LolbinGuardVerdict {
    /// Enforcement outcome.
    pub outcome: LolbinGuardOutcome,
    /// Attribution source (e.g. `lolbin_pack/rec.msbuild`, `child_process_rule/office_to_script_hosts`,
    /// `protected_descendant/winword.exe`).
    pub blocked_by: Option<String>,
    /// Human-readable rule name / explanation.
    pub reason: String,
    /// Applied LOLBin pack version (`palisade.builtin.lolbin@1.0.0`).
    pub pack_version: String,
    /// Matched sub-pack ID, when a LOLBin pack entry fired.
    pub sub_pack: Option<LolbinSubPackId>,
    /// MITRE ATT&CK technique tags.
    pub mitre_tags: Vec<String>,
    /// Essential Eight / ISM control references.
    pub ism_refs: Vec<String>,
    /// Resolved spoof-aware process lineage snapshot.
    pub lineage: ResolvedLineage,
    /// Active relaxations (OTP, windows, allow rules) overridden by a mandatory blocklist (#125).
    pub suppressed_relaxations: Vec<String>,
    /// Exemption ID used if `outcome == LolbinGuardOutcome::Exempted`.
    pub applied_exemption_id: Option<String>,
}

/// Agent-side runtime guard combining `LolbinPack`, `ChildProcessRule` templates,
/// and `ProtectedDescendantConfig` (#100).
#[derive(Debug)]
pub struct LolbinRuntimeGuard {
    pack: LolbinPack,
    lolbin_rule_set_id: RuleSetId,
    child_process_templates: Vec<ChildProcessRule>,
    /// Compiled Enforce-mode LOLBin sub-packs (evaluated first so Audit entries never hide Enforce).
    lolbin_enforce_engine: Engine,
    /// Compiled Audit-mode LOLBin sub-packs.
    lolbin_audit_engine: Engine,
    child_process_engine: Engine,
    child_process_mode: ControlLevel,
    protected_descendants: Vec<ProtectedDescendantConfig>,
    pack_exemptions: Vec<(LolbinPackExemption, BlocklistExemption)>,
    direct_exemptions: Vec<BlocklistExemption>,
    variables: PathVariables,
    volumes: VolumeMap,
}

impl LolbinRuntimeGuard {
    /// Builds a guard wired with `LolbinPack::builtin()`, built-in child-process rules,
    /// per-sub-pack modes, and protected-descendant configs.
    ///
    /// # Errors
    /// Returns a build error string if the built-in rule sets fail to compile.
    pub fn new(
        sub_pack_modes: BTreeMap<LolbinSubPackId, ControlLevel>,
        child_process_mode: ControlLevel,
        protected_descendants: Vec<ProtectedDescendantConfig>,
    ) -> Result<Self, String> {
        let pack = LolbinPack::builtin();

        // Partition sub-packs strictly by effective mode into Enforce vs Audit engines
        // so an Audit sub-pack match can NEVER shadow an Enforce sub-pack block.
        let mut enforce_modes: BTreeMap<String, ControlLevel> = BTreeMap::new();
        let mut audit_modes: BTreeMap<String, ControlLevel> = BTreeMap::new();
        for sp in &pack.sub_packs {
            let eff = sub_pack_modes
                .get(&sp.id)
                .copied()
                .unwrap_or(sp.default_mode);
            match eff {
                ControlLevel::Enforce => {
                    enforce_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Enforce);
                    audit_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Off);
                }
                ControlLevel::Audit => {
                    enforce_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Off);
                    audit_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Audit);
                }
                ControlLevel::Off => {
                    enforce_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Off);
                    audit_modes.insert(sp.id.as_str().to_owned(), ControlLevel::Off);
                }
            }
        }
        let enforce_rs = pack.to_mandatory_rule_set(&enforce_modes);
        let lolbin_rule_set_id = enforce_rs.id;
        let lolbin_enforce_engine = compile_single_ruleset(enforce_rs, 1)?;
        let audit_rs = pack.to_mandatory_rule_set(&audit_modes);
        let lolbin_audit_engine = compile_single_ruleset(audit_rs, 3)?;

        let child_process_templates = builtin_child_process_templates();
        let cp_rs = builtin_child_process_rule_set();
        let child_process_engine = compile_single_ruleset(cp_rs, 2)?;

        Ok(Self {
            pack,
            lolbin_rule_set_id,
            child_process_templates,
            lolbin_enforce_engine,
            lolbin_audit_engine,
            child_process_engine,
            child_process_mode,
            protected_descendants,
            pack_exemptions: Vec::new(),
            direct_exemptions: Vec::new(),
            variables: PathVariables::new(),
            volumes: VolumeMap::default(),
        })
    }

    /// Validates and registers a scoped, time-limited, two-person-approved
    /// per-entry pack exemption (#100, #125).
    ///
    /// # Errors
    /// Returns [`LolbinExemptionError`] if `exemption.entry_id` is unknown or
    /// fails [`BlocklistExemption::validate`].
    pub fn add_exemption(
        &mut self,
        exemption: LolbinPackExemption,
    ) -> Result<(), LolbinExemptionError> {
        let Some(entry) = self
            .pack
            .sub_packs
            .iter()
            .flat_map(|sp| sp.entries.iter())
            .find(|e| e.id.eq_ignore_ascii_case(&exemption.entry_id))
        else {
            return Err(LolbinExemptionError::UnknownEntry(exemption.entry_id));
        };
        let lifetime_ms = exemption
            .expires_at_ms
            .checked_sub(exemption.approved_at_ms)
            .ok_or(LolbinExemptionError::Invalid(
                BlocklistExemptionError::ExpiryExceeds365Days,
            ))?;
        if lifetime_ms <= 0 {
            return Err(LolbinExemptionError::Invalid(
                BlocklistExemptionError::ExpiryNotAfterApproval,
            ));
        }
        if lifetime_ms > MAX_EXEMPTION_DURATION_MS {
            return Err(LolbinExemptionError::Invalid(
                BlocklistExemptionError::ExpiryExceeds365Days,
            ));
        }
        let blocklist_ex = exemption.to_blocklist_exemption(self.lolbin_rule_set_id, entry.rule_id);
        blocklist_ex
            .validate()
            .map_err(LolbinExemptionError::Invalid)?;
        self.pack_exemptions.push((exemption, blocklist_ex));
        Ok(())
    }

    /// Validates and registers a pre-constructed [`BlocklistExemption`] directly (#125).
    ///
    /// # Errors
    /// Returns [`BlocklistExemptionError`] if validation fails.
    pub fn add_blocklist_exemption(
        &mut self,
        exemption: BlocklistExemption,
    ) -> Result<(), BlocklistExemptionError> {
        exemption.validate()?;
        self.direct_exemptions.push(exemption);
        Ok(())
    }

    /// Returns the applied LOLBin pack and sub-pack versions for ISM-1544 reporting (#100).
    #[must_use]
    pub fn applied_pack_versions(&self) -> BTreeMap<String, String> {
        self.pack.applied_versions()
    }

    /// Evaluates a newly created process against:
    /// 1. `palisade.builtin.lolbin` (Enforce sub-packs via `evaluate_screened`, then Audit sub-packs),
    /// 2. built-in child-process rules (spoof-aware creator & logical-parent lineage), and
    /// 3. `ProtectedDescendantConfig` ("trusted application protection").
    ///
    /// Non-blocking outcomes (`Exempted`, `AuditWouldBlock`) are held as candidates
    /// rather than returning early so every independent enforcement stage still runs.
    #[must_use]
    pub fn evaluate(
        &self,
        tracker: &LineageTracker,
        event: &ProcessCreationEvent,
        trace_id: TraceId,
    ) -> LolbinGuardVerdict {
        let pack_ver_label = format!("{LOLBIN_PACK_ID}@{LOLBIN_PACK_VERSION}");
        let (pctx, lineage, overflow_logical_ancestors) =
            tracker.resolve_process_context_with_logical(event.process.key, &event.command_line);

        let mut facts = ObjectFacts::new();
        facts = facts.with_path(PathFact::new(&event.process.image_path, &self.volumes));
        if let Some(ref orig) = event.process.original_filename {
            facts.set(palisade_policy::model::Field::MetaOriginalFilename, orig);
        }
        if let Some(ref prod) = event.process.product_name {
            facts.set(palisade_policy::model::Field::MetaProductName, prod);
        }
        if let Some(ref ver) = event.process.file_version {
            facts.set(palisade_policy::model::Field::MetaFileVersion, ver);
        }
        if let Some(ref sha) = event.process.sha256 {
            facts.set(palisade_policy::model::Field::HashSha256, sha);
        }
        if let Some(ref pub_name) = event.process.publisher {
            let mut sf = SignerFact::new(SignerStatus::Valid, SignatureSource::Embedded);
            sf.publisher = Some(pub_name.clone());
            facts = facts.with_signers(vec![sf]);
        }

        let mut eval_ctx = EvaluationContext::new();
        eval_ctx.process = pctx;
        eval_ctx.user.sid = event.user_sid.clone();
        eval_ctx.user.is_admin = Some(event.is_admin);
        eval_ctx.device.hostname = event.device_hostname.clone();
        if !event.device_groups.is_empty() {
            eval_ctx.device.groups = Some(event.device_groups.clone());
        }

        let subject = Subject {
            object_type: ObjectType::Executable,
            facts: &facts,
            variables: &self.variables,
            context: &eval_ctx,
        };
        let enforce_state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };
        let now_ts = Timestamp(event.now_ms.div_euclid(1_000));

        // Build per-event effective exemptions:
        // - `direct_exemptions` keep their exact second-based BlocklistExemption contract.
        // - `pack_exemptions` enforce exact millisecond approval/expiry bounds AND require
        //   conjunction (AND) when both device scope (`endpoints`/`device_groups`) and
        //   `user_sid` are configured.
        let mut effective_exemptions: Vec<BlocklistExemption> =
            Vec::with_capacity(self.direct_exemptions.len() + self.pack_exemptions.len());
        effective_exemptions.extend(self.direct_exemptions.iter().cloned());
        for (pack_ex, bl_ex) in &self.pack_exemptions {
            if pack_ex.matches_event(event) {
                let mut active = bl_ex.clone();
                // Millisecond bounds were already verified above; widen second window
                // around `now_ts` so sub-second flooring never rejects an active exemption.
                active.approval.approved_at = Timestamp(now_ts.0.saturating_sub(1));
                active.created_at = active.approval.approved_at;
                active.expires_at = Timestamp(now_ts.0.saturating_add(1));
                effective_exemptions.push(active);
            }
        }

        // Candidate non-blocking verdict (`AuditWouldBlock` outranks `Exempted`).
        let mut audit_candidate: Option<LolbinGuardVerdict> = None;
        let mut exempted_candidate: Option<LolbinGuardVerdict> = None;

        // Stage 1a: Enforce-mode LOLBin sub-packs via `evaluate_screened`, which
        // filters exempted entries BEFORE choosing the winning block so any
        // remaining unexempted Enforce entry still blocks!
        let enforce_snap = self.lolbin_enforce_engine.snapshot();
        if let Some(screened) = enforce_snap.evaluator().evaluate_screened(
            &subject,
            &enforce_state,
            trace_id,
            &effective_exemptions,
            Some(now_ts),
        ) {
            if screened.decision().outcome().stops()
                && let Some(matched) = screened.decision().matched_rule()
            {
                let matched_entry = self.find_lolbin_entry(matched.rule_id);
                let entry_slug =
                    matched_entry.map_or_else(|| matched.rule_id.to_string(), |e| e.id.clone());
                let entry_name =
                    matched_entry.map_or_else(|| entry_slug.clone(), |e| e.name.clone());
                let sub_pack = matched_entry.map(|e| e.sub_pack);
                return LolbinGuardVerdict {
                    outcome: LolbinGuardOutcome::Block,
                    blocked_by: Some(format!("lolbin_pack/{entry_slug}")),
                    reason: format!("Matched mandatory LOLBin pack rule `{entry_name}`."),
                    pack_version: pack_ver_label,
                    sub_pack,
                    mitre_tags: matched_entry.map_or_else(Vec::new, |e| e.mitre.clone()),
                    ism_refs: vec!["ISM-1544".to_owned()],
                    lineage,
                    suppressed_relaxations: event.active_relaxations.clone(),
                    applied_exemption_id: None,
                };
            }
            if let Some(ex_id) = screened.applied_exemption() {
                exempted_candidate =
                    Some(self.build_exemption_verdict(ex_id, &pack_ver_label, &lineage));
            }
        }

        // Stage 1b: Audit-mode LOLBin sub-packs (held as candidate so Stage 2 & 3 still run).
        let audit_snap = self.lolbin_audit_engine.snapshot();
        if let Some(screened) = audit_snap.evaluator().evaluate_screened(
            &subject,
            &enforce_state,
            trace_id,
            &effective_exemptions,
            Some(now_ts),
        ) {
            if (screened.decision().outcome().stops()
                || screened.decision().would_have_been().stops())
                && let Some(matched) = screened.decision().matched_rule()
            {
                let matched_entry = self.find_lolbin_entry(matched.rule_id);
                let entry_slug =
                    matched_entry.map_or_else(|| matched.rule_id.to_string(), |e| e.id.clone());
                let entry_name =
                    matched_entry.map_or_else(|| entry_slug.clone(), |e| e.name.clone());
                let sub_pack = matched_entry.map(|e| e.sub_pack);
                audit_candidate = Some(LolbinGuardVerdict {
                    outcome: LolbinGuardOutcome::AuditWouldBlock,
                    blocked_by: Some(format!("lolbin_pack/{entry_slug}")),
                    reason: format!("Matched audit-mode LOLBin pack rule `{entry_name}`."),
                    pack_version: pack_ver_label.clone(),
                    sub_pack,
                    mitre_tags: matched_entry.map_or_else(Vec::new, |e| e.mitre.clone()),
                    ism_refs: vec!["ISM-1544".to_owned()],
                    lineage: lineage.clone(),
                    suppressed_relaxations: Vec::new(),
                    applied_exemption_id: None,
                });
            } else if exempted_candidate.is_none()
                && let Some(ex_id) = screened.applied_exemption()
            {
                exempted_candidate =
                    Some(self.build_exemption_verdict(ex_id, &pack_ver_label, &lineage));
            }
        }

        // Stage 2: Child-process rules (creator / logical_parent / ancestor lineage).
        // Evaluate physical ancestors first; if no stopping rule matched and overflow
        // broker logical parents exist beyond the 16 physical slots, also evaluate
        // them against `AnyAncestor*` criteria so broker logical parents are never hidden.
        let cp_snap = self.child_process_engine.snapshot();
        if self.child_process_mode != ControlLevel::Off {
            let mut cp_match = cp_snap
                .evaluator()
                .evaluate_in(&subject, &enforce_state, trace_id)
                .filter(|dec| dec.outcome().stops() && dec.matched_rule().is_some());
            if cp_match.is_none() && !overflow_logical_ancestors.is_empty() {
                for chunk in overflow_logical_ancestors.chunks(MAX_ANCESTOR_DEPTH) {
                    let mut logical_ctx = eval_ctx.clone();
                    logical_ctx.process.ancestors = chunk.to_vec();
                    let logical_subject = Subject {
                        object_type: ObjectType::Executable,
                        facts: &facts,
                        variables: &self.variables,
                        context: &logical_ctx,
                    };
                    if let Some(dec) = cp_snap
                        .evaluator()
                        .evaluate_in(&logical_subject, &enforce_state, trace_id)
                        .filter(|dec| dec.outcome().stops() && dec.matched_rule().is_some())
                    {
                        cp_match = Some(dec);
                        break;
                    }
                }
            }
            if let Some(dec) = cp_match
                && let Some(matched) = dec.matched_rule()
            {
                let tpl = self
                    .child_process_templates
                    .iter()
                    .find(|t| t.rule_id == matched.rule_id);
                let rule_slug = tpl.map_or_else(|| matched.rule_id.to_string(), |t| t.id.clone());
                let rule_name = tpl.map_or_else(|| rule_slug.clone(), |t| t.name.clone());
                let ism_refs = tpl.map_or_else(
                    || vec!["ISM-1667".to_owned(), "ISM-1670".to_owned()],
                    |t| t.ism_refs.clone(),
                );
                let cp_verdict = LolbinGuardVerdict {
                    outcome: match self.child_process_mode {
                        ControlLevel::Enforce => LolbinGuardOutcome::Block,
                        ControlLevel::Audit => LolbinGuardOutcome::AuditWouldBlock,
                        ControlLevel::Off => LolbinGuardOutcome::Allow,
                    },
                    blocked_by: Some(format!("child_process_rule/{rule_slug}")),
                    reason: format!("Child-process rule matched: {rule_name}"),
                    pack_version: pack_ver_label.clone(),
                    sub_pack: None,
                    mitre_tags: Vec::new(),
                    ism_refs,
                    lineage: lineage.clone(),
                    suppressed_relaxations: Vec::new(),
                    applied_exemption_id: None,
                };
                if cp_verdict.outcome == LolbinGuardOutcome::Block {
                    return cp_verdict;
                }
                if cp_verdict.outcome == LolbinGuardOutcome::AuditWouldBlock
                    && audit_candidate.is_none()
                {
                    audit_candidate = Some(cp_verdict);
                }
            }
        }

        // Stage 3: Protected-descendant ("trusted application protection") enforcement.
        // Always runs when no earlier stage blocked, even if an earlier stage was
        // AuditWouldBlock or Exempted!
        if !event.process.is_trusted {
            for cfg in &self.protected_descendants {
                if !cfg.enabled {
                    continue;
                }
                let matched_protected_parent = match cfg.flexibility {
                    DescendantFlexibility::DirectChildren => {
                        if lineage.unresolved_creator {
                            None
                        } else {
                            lineage
                                .creator
                                .as_deref()
                                .or(lineage.declared_parent.as_deref())
                                .filter(|p| {
                                    cfg.protected_apps
                                        .iter()
                                        .any(|app| app.eq_ignore_ascii_case(p))
                                })
                                .map(str::to_owned)
                        }
                    }
                    DescendantFlexibility::AllDescendants => lineage
                        .logical_parent
                        .iter()
                        .chain(lineage.ancestor_chain.iter())
                        .find(|ancestor| {
                            cfg.protected_apps
                                .iter()
                                .any(|app| app.eq_ignore_ascii_case(ancestor))
                        })
                        .cloned(),
                };
                if let Some(protected_app) = matched_protected_parent {
                    let mut reason = format!(
                        "Untrusted descendant `{}` launched under protected application `{protected_app}`.",
                        event.process.file_name
                    );
                    if let Some(ref audit) = audit_candidate
                        && let Some(ref audit_src) = audit.blocked_by
                    {
                        reason.push_str(&format!(" (Also matched audit control `{audit_src}`.)"));
                    } else if let Some(ref ex) = exempted_candidate
                        && let Some(ref ex_id) = ex.applied_exemption_id
                    {
                        reason.push_str(&format!(
                            " (Pack exemption `{ex_id}` does not waive protected-descendant enforcement.)"
                        ));
                    }
                    return LolbinGuardVerdict {
                        outcome: LolbinGuardOutcome::Block,
                        blocked_by: Some(format!(
                            "protected_descendant/{}",
                            protected_app.to_ascii_lowercase()
                        )),
                        reason,
                        pack_version: pack_ver_label,
                        sub_pack: None,
                        mitre_tags: vec!["T1204".to_owned()],
                        ism_refs: vec!["ISM-1667".to_owned(), "ISM-1670".to_owned()],
                        lineage,
                        suppressed_relaxations: Vec::new(),
                        applied_exemption_id: None,
                    };
                }
            }
        }

        if let Some(audit) = audit_candidate {
            return audit;
        }
        if let Some(exempted) = exempted_candidate {
            return exempted;
        }

        LolbinGuardVerdict {
            outcome: LolbinGuardOutcome::Allow,
            blocked_by: None,
            reason: "No LOLBin or child-process restriction matched.".to_owned(),
            pack_version: pack_ver_label,
            sub_pack: None,
            mitre_tags: Vec::new(),
            ism_refs: Vec::new(),
            lineage,
            suppressed_relaxations: Vec::new(),
            applied_exemption_id: None,
        }
    }

    fn build_exemption_verdict(
        &self,
        ex_id: &str,
        pack_ver_label: &str,
        lineage: &ResolvedLineage,
    ) -> LolbinGuardVerdict {
        let ex_entry = self
            .pack_exemptions
            .iter()
            .map(|(_, bl)| bl)
            .chain(self.direct_exemptions.iter())
            .find(|e| e.id == ex_id)
            .and_then(|e| self.find_lolbin_entry(e.entry_ref.rule_id));
        let entry_slug = ex_entry.map_or_else(|| "unknown".to_owned(), |e| e.id.clone());
        LolbinGuardVerdict {
            outcome: LolbinGuardOutcome::Exempted,
            blocked_by: Some(format!("lolbin_pack/{entry_slug}")),
            reason: format!(
                "LOLBin entry `{entry_slug}` exempted by approved register entry `{ex_id}`."
            ),
            pack_version: pack_ver_label.to_owned(),
            sub_pack: ex_entry.map(|e| e.sub_pack),
            mitre_tags: ex_entry.map_or_else(Vec::new, |e| e.mitre.clone()),
            ism_refs: vec!["ISM-1544".to_owned()],
            lineage: lineage.clone(),
            suppressed_relaxations: Vec::new(),
            applied_exemption_id: Some(ex_id.to_owned()),
        }
    }

    fn find_lolbin_entry(
        &self,
        rule_id: palisade_policy::model::RuleId,
    ) -> Option<&palisade_policy::scripts::LolbinEntry> {
        self.pack
            .sub_packs
            .iter()
            .flat_map(|sp| sp.entries.iter())
            .find(|e| e.rule_id == rule_id)
    }
}

fn compile_single_ruleset(rs: RuleSet, seq: u32) -> Result<Engine, String> {
    let [b0, b1, b2, b3] = seq.to_be_bytes();
    let policy_uuid = Uuid7::from_bytes([
        0x01, 0x94, 0x82, 0x00, 0x00, 0x00, 0x70, 0x01, 0x80, 0x00, 0x00, 0x00, b0, b1, b2, b3,
    ])
    .ok_or_else(|| "failed to construct policy UUID".to_owned())?;

    let rs_id = rs.id;
    let doc = PolicyDocument {
        schema_version: schema::CURRENT,
        policy: Policy {
            id: PolicyId::from(policy_uuid),
            name: rs.name.clone(),
            description: rs.description.clone(),
            revision: 1,
            precedence_model: PrecedenceModel::DenyWins,
            precedence_options: Default::default(),
            mode: Mode::Enforce,
            mode_options: Default::default(),
            settings: PolicySettings::default(),
            unknown: Default::default(),
            governance: Default::default(),
            perf: Default::default(),
            exclusions: Default::default(),
            rule_sets: vec![rs_id],
            scope: None,
            rule_set_scopes: Vec::new(),
            location_profiles: Vec::new(),
            confirm_permit_all: None,
            metadata: Metadata::default(),
        },
        rule_sets: vec![rs],
    };
    let validated = doc
        .validate()
        .map_err(|e| format!("policy validation failed: {e:?}"))?;
    Engine::new(validated, EngineConfig::default())
        .map_err(|e| format!("policy compile failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_node(
        pid: u32,
        start_ms: i64,
        image: &str,
        orig: Option<&str>,
        declared_parent: Option<ProcessLineageKey>,
        creator: Option<ProcessLineageKey>,
    ) -> TrackedProcess {
        let fname = image.rsplit(['\\', '/']).next().unwrap_or(image).to_owned();
        TrackedProcess {
            key: ProcessLineageKey {
                pid,
                start_time_ms: start_ms,
            },
            image_path: image.to_owned(),
            file_name: fname,
            original_filename: orig.map(str::to_owned),
            product_name: None,
            file_version: None,
            sha256: None,
            publisher: None,
            is_trusted: false,
            declared_parent,
            creator,
            logical_parent: None,
            exited_at_ms: None,
        }
    }

    #[test]
    fn detects_spoofed_parent_winword_to_powershell_and_blocks() {
        let mut tracker = LineageTracker::default();
        let explorer = proc_node(100, 1000, r"C:\Windows\explorer.exe", None, None, None);
        let winword = proc_node(
            200,
            2000,
            r"C:\Program Files\Office\WINWORD.EXE",
            Some("WINWORD.EXE"),
            Some(explorer.key),
            Some(explorer.key),
        );
        // Spoofed launch: declared parent is explorer.exe, real creator is WINWORD.EXE!
        let ps = proc_node(
            300,
            3000,
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("PowerShell.EXE"),
            Some(explorer.key),
            Some(winword.key),
        );
        tracker.record_start(explorer);
        tracker.record_start(winword);
        tracker.record_start(ps.clone());

        let guard = LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Enforce, Vec::new())
            .expect("guard compiles");
        let verdict = guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: ps,
                command_line: r"powershell.exe -NoProfile -Command whoami".to_owned(),
                user_sid: Some("S-1-5-21-1001".to_owned()),
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 3500,
                active_relaxations: Vec::new(),
            },
            TraceId([7; 16]),
        );

        assert_eq!(verdict.outcome, LolbinGuardOutcome::Block);
        assert!(verdict.lineage.parent_spoof_detected);
        assert_eq!(verdict.lineage.creator.as_deref(), Some("WINWORD.EXE"));
        assert_eq!(
            verdict.lineage.declared_parent.as_deref(),
            Some("explorer.exe")
        );
        assert!(
            verdict
                .blocked_by
                .as_deref()
                .unwrap()
                .starts_with("child_process_rule/")
        );
    }

    #[test]
    fn lolbin_pack_overrides_otp_relaxations_unless_scoped_exemption_matches() {
        let mut tracker = LineageTracker::default();
        let msbuild = proc_node(
            400,
            4000,
            r"C:\Windows\DotNet\MSBuild.exe",
            Some("MSBuild.exe"),
            None,
            None,
        );
        tracker.record_start(msbuild.clone());

        let mut guard = LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Enforce, Vec::new())
            .expect("guard compiles");
        assert!(!guard.applied_pack_versions().is_empty());

        let event = ProcessCreationEvent {
            process: msbuild,
            command_line: r"MSBuild.exe C:\Temp\inline.csproj".to_owned(),
            user_sid: Some("S-1-5-21-1001".to_owned()),
            is_admin: false,
            device_hostname: Some("BUILD-01".to_owned()),
            device_groups: vec!["grp-ci".to_owned()],
            now_ms: 5000,
            active_relaxations: vec!["otp_session/sess-42".to_owned()],
        };
        let blocked = guard.evaluate(&tracker, &event, TraceId([8; 16]));
        assert_eq!(blocked.outcome, LolbinGuardOutcome::Block);
        assert_eq!(blocked.suppressed_relaxations, vec!["otp_session/sess-42"]);

        // Adding an invalid exemption (same approver twice or >365d) is rejected!
        let entry_id = blocked
            .blocked_by
            .as_deref()
            .unwrap()
            .strip_prefix("lolbin_pack/")
            .unwrap()
            .to_owned();
        assert!(
            guard
                .add_exemption(LolbinPackExemption {
                    id: "ex-bad".to_owned(),
                    register_id: "reg-1".to_owned(),
                    entry_id: entry_id.clone(),
                    endpoints: Vec::new(),
                    device_groups: Vec::new(),
                    user_sid: Some("S-1-5-21-1001".to_owned()),
                    sha256: None,
                    approved_at_ms: 1_000,
                    expires_at_ms: 100_000,
                    approved_by: "sec-admin".to_owned(),
                    second_approver: "sec-admin".to_owned(),
                    justification: "Self-approval must fail".to_owned(),
                })
                .is_err()
        );

        // Endpoint-scoped exemption (no user_sid) works via device_hostname!
        guard
            .add_exemption(LolbinPackExemption {
                id: "ex-dev-1".to_owned(),
                register_id: "reg-dev-1".to_owned(),
                entry_id,
                endpoints: vec!["BUILD-01".to_owned()],
                device_groups: Vec::new(),
                user_sid: None,
                sha256: None,
                approved_at_ms: 1_000,
                expires_at_ms: 100_000,
                approved_by: "sec-admin-1".to_owned(),
                second_approver: "sec-admin-2".to_owned(),
                justification: "Build workstation".to_owned(),
            })
            .expect("valid endpoint-scoped two-person exemption");
        let exempted = guard.evaluate(&tracker, &event, TraceId([9; 16]));
        assert_eq!(exempted.outcome, LolbinGuardOutcome::Exempted);
        assert_eq!(exempted.applied_exemption_id.as_deref(), Some("ex-dev-1"));
    }

    #[test]
    fn exemption_and_audit_match_do_not_bypass_protected_descendant_enforcement() {
        let mut tracker = LineageTracker::default();
        let word = proc_node(510, 1_000, r"C:\Office\winword.exe", None, None, None);
        let msbuild = proc_node(
            511,
            2_000,
            r"C:\Windows\DotNet\MSBuild.exe",
            Some("MSBuild.exe"),
            Some(word.key),
            Some(word.key),
        );
        tracker.record_start(word);
        tracker.record_start(msbuild.clone());

        let protected = vec![ProtectedDescendantConfig {
            enabled: true,
            flexibility: DescendantFlexibility::DirectChildren,
            protected_apps: vec!["winword.exe".to_owned()],
            block_untrusted_dll_loads: true,
        }];
        let mut modes = BTreeMap::new();
        modes.insert(LolbinSubPackId::RecommendedBlocklist, ControlLevel::Audit);
        let mut guard =
            LolbinRuntimeGuard::new(modes, ControlLevel::Audit, protected).expect("guard compiles");
        guard
            .add_exemption(LolbinPackExemption {
                id: "ex-ms".to_owned(),
                register_id: "reg-ms".to_owned(),
                entry_id: "rec.msbuild".to_owned(),
                endpoints: Vec::new(),
                device_groups: Vec::new(),
                user_sid: Some("S-1-5-21-1001".to_owned()),
                sha256: None,
                approved_at_ms: 1_000,
                expires_at_ms: 100_000,
                approved_by: "admin-a".to_owned(),
                second_approver: "admin-b".to_owned(),
                justification: "Dev build".to_owned(),
            })
            .expect("valid exemption");

        let verdict = guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: msbuild,
                command_line: r"MSBuild.exe C:\Temp\evil.csproj".to_owned(),
                user_sid: Some("S-1-5-21-1001".to_owned()),
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 5_000,
                active_relaxations: Vec::new(),
            },
            TraceId([11; 16]),
        );
        assert_eq!(verdict.outcome, LolbinGuardOutcome::Block);
        assert_eq!(
            verdict.blocked_by.as_deref(),
            Some("protected_descendant/winword.exe")
        );
    }

    #[test]
    fn unresolved_creator_and_direct_logical_parent_and_capacity_are_enforced() {
        // 1. Unresolved creator must NOT fall back to declared parent in DirectChildren either.
        let mut tracker = LineageTracker::new(16, 5_000);
        let word_declared = proc_node(10, 1_000, r"C:\Office\winword.exe", None, None, None);
        let evicted_creator = ProcessLineageKey {
            pid: 99,
            start_time_ms: 1_500,
        };
        let child = proc_node(
            20,
            2_000,
            r"C:\Temp\child.exe",
            None,
            Some(word_declared.key),
            Some(evicted_creator),
        );
        assert!(tracker.record_start(word_declared));
        assert!(tracker.record_start(child.clone()));
        let (_pctx, lineage) = tracker.resolve_process_context(child.key, "child.exe");
        assert!(lineage.parent_spoof_detected);
        assert!(lineage.unresolved_creator);
        assert!(lineage.creator.is_none());
        assert_eq!(lineage.declared_parent.as_deref(), Some("winword.exe"));

        let direct_guard = LolbinRuntimeGuard::new(
            BTreeMap::new(),
            ControlLevel::Off,
            vec![ProtectedDescendantConfig {
                enabled: true,
                flexibility: DescendantFlexibility::DirectChildren,
                protected_apps: vec!["winword.exe".to_owned()],
                block_untrusted_dll_loads: true,
            }],
        )
        .unwrap();
        let direct_verdict = direct_guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: child,
                command_line: "child.exe".to_owned(),
                user_sid: None,
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 3_000,
                active_relaxations: Vec::new(),
            },
            TraceId([13; 16]),
        );
        assert_eq!(direct_verdict.outcome, LolbinGuardOutcome::Allow);

        // 2. Direct logical_parent on the child is checked by AllDescendants.
        let word = proc_node(30, 1_100, r"C:\Office\winword.exe", None, None, None);
        let orphan = proc_node(40, 2_100, r"C:\Temp\payload.exe", None, None, None);
        assert!(tracker.record_start(word.clone()));
        assert!(tracker.record_start(orphan.clone()));
        tracker.attach_logical_parent(orphan.key, word.key);

        let guard = LolbinRuntimeGuard::new(
            BTreeMap::new(),
            ControlLevel::Off,
            vec![ProtectedDescendantConfig {
                enabled: true,
                flexibility: DescendantFlexibility::AllDescendants,
                protected_apps: vec!["winword.exe".to_owned()],
                block_untrusted_dll_loads: true,
            }],
        )
        .unwrap();
        let verdict = guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: orphan,
                command_line: "payload.exe".to_owned(),
                user_sid: None,
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 3_000,
                active_relaxations: Vec::new(),
            },
            TraceId([12; 16]),
        );
        assert_eq!(verdict.outcome, LolbinGuardOutcome::Block);
        assert_eq!(
            verdict.blocked_by.as_deref(),
            Some("protected_descendant/winword.exe")
        );

        // 3. Strictly enforces max_nodes when all records are live.
        let mut full_tracker = LineageTracker::new(16, 5_000);
        for i in 0..16_u32 {
            assert!(full_tracker.record_start(proc_node(
                1000 + i,
                10_000 + i64::from(i),
                r"C:\Apps\live.exe",
                None,
                None,
                None,
            )));
        }
        let overflow = proc_node(2000, 20_000, r"C:\Apps\overflow.exe", None, None, None);
        assert!(!full_tracker.record_start(overflow.clone()));
        assert_eq!(full_tracker.len(), 16);
        assert_eq!(full_tracker.rejected_count(), 1);
        let (_p, lin) = full_tracker.resolve_process_context(overflow.key, "overflow.exe");
        assert!(lin.untracked);

        // 4. Late start for older PID instance is retired using newer generation's start time
        //    even after the newer generation has exited.
        let mut reuse = LineageTracker::new(16, 5_000);
        let newer = proc_node(500, 2_000, r"C:\Apps\new.exe", None, None, None);
        let late_older = proc_node(500, 1_000, r"C:\Apps\old.exe", None, None, None);
        assert!(reuse.record_start(newer.clone()));
        reuse.record_exit(newer.key, 2_500);
        assert!(reuse.record_start(late_older.clone()));
        assert_eq!(reuse.get(late_older.key).unwrap().exited_at_ms, Some(2_000));
        assert!(reuse.live_key_for_pid(500).is_none());
    }

    #[test]
    fn deep_physical_ancestors_stay_visible_alongside_broker_logical_parent_and_audit_subpack() {
        // Build 16 physical ancestors with `winword.exe` at depth 16 and an out-of-tree
        // broker (`wmiprvse.exe`) at depth 1 carrying a distinct logical parent.
        let mut tracker = LineageTracker::new(64, 5_000);
        let logical = proc_node(999, 500, r"C:\Apps\trigger.exe", None, None, None);
        tracker.record_start(logical.clone());

        let root_word = proc_node(1, 1_000, r"C:\Office\winword.exe", None, None, None);
        tracker.record_start(root_word.clone());
        let mut prev_key = root_word.key;
        for depth in 2..=15_u32 {
            let hop = proc_node(
                depth,
                1_000 + i64::from(depth),
                &format!(r"C:\Apps\hop{depth}.exe"),
                None,
                Some(prev_key),
                Some(prev_key),
            );
            tracker.record_start(hop.clone());
            prev_key = hop.key;
        }
        let broker = proc_node(
            16,
            2_000,
            r"C:\Windows\System32\wbem\wmiprvse.exe",
            None,
            Some(prev_key),
            Some(prev_key),
        );
        tracker.record_start(broker.clone());
        tracker.attach_logical_parent(broker.key, logical.key);

        let leaf = proc_node(
            17,
            2_100,
            r"C:\Temp\drop.exe",
            None,
            Some(broker.key),
            Some(broker.key),
        );
        tracker.record_start(leaf.clone());

        let guard = LolbinRuntimeGuard::new(
            BTreeMap::new(),
            ControlLevel::Off,
            vec![ProtectedDescendantConfig {
                enabled: true,
                flexibility: DescendantFlexibility::AllDescendants,
                protected_apps: vec!["winword.exe".to_owned()],
                block_untrusted_dll_loads: true,
            }],
        )
        .unwrap();
        let verdict = guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: leaf,
                command_line: "drop.exe".to_owned(),
                user_sid: None,
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 3_000,
                active_relaxations: Vec::new(),
            },
            TraceId([14; 16]),
        );
        assert_eq!(verdict.outcome, LolbinGuardOutcome::Block);
        assert_eq!(
            verdict.blocked_by.as_deref(),
            Some("protected_descendant/winword.exe")
        );

        // Audit-mode LOLBin sub-pack returns AuditWouldBlock (not Allow).
        let mut audit_modes = BTreeMap::new();
        audit_modes.insert(LolbinSubPackId::RecommendedBlocklist, ControlLevel::Audit);
        let audit_guard =
            LolbinRuntimeGuard::new(audit_modes, ControlLevel::Off, Vec::new()).unwrap();
        let msbuild = proc_node(
            80,
            3_000,
            r"C:\Windows\DotNet\MSBuild.exe",
            Some("MSBuild.exe"),
            None,
            None,
        );
        tracker.record_start(msbuild.clone());
        let audit_verdict = audit_guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: msbuild,
                command_line: "MSBuild.exe a.csproj".to_owned(),
                user_sid: None,
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 3_100,
                active_relaxations: Vec::new(),
            },
            TraceId([15; 16]),
        );
        assert_eq!(audit_verdict.outcome, LolbinGuardOutcome::AuditWouldBlock);
    }

    #[test]
    fn logical_parent_and_protected_descendant_enforce_across_wmi_broker() {
        let mut tracker = LineageTracker::default();
        let word = proc_node(500, 1000, r"C:\Office\winword.exe", None, None, None);
        let wmi = proc_node(
            600,
            1100,
            r"C:\Windows\System32\wbem\wmiprvse.exe",
            None,
            None,
            None,
        );
        let child = proc_node(
            700,
            1200,
            r"C:\Users\bob\Downloads\dropper.exe",
            None,
            Some(wmi.key),
            Some(wmi.key),
        );
        tracker.record_start(word.clone());
        tracker.record_start(wmi.clone());
        tracker.attach_logical_parent(wmi.key, word.key);
        tracker.record_start(child.clone());

        let protected = vec![ProtectedDescendantConfig {
            enabled: true,
            flexibility: DescendantFlexibility::AllDescendants,
            protected_apps: vec!["winword.exe".to_owned()],
            block_untrusted_dll_loads: true,
        }];
        let guard = LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Off, protected)
            .expect("guard compiles");

        let verdict = guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: child,
                command_line: r"dropper.exe".to_owned(),
                user_sid: None,
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 2000,
                active_relaxations: Vec::new(),
            },
            TraceId([10; 16]),
        );
        assert_eq!(verdict.outcome, LolbinGuardOutcome::Block);
        assert_eq!(
            verdict.lineage.logical_parent.as_deref(),
            Some("winword.exe")
        );
        assert_eq!(
            verdict.blocked_by.as_deref(),
            Some("protected_descendant/winword.exe")
        );
    }

    #[test]
    fn pid_reuse_and_exit_grace_pruning_do_not_conflate_ancestry() {
        let mut tracker = LineageTracker::new(64, 5_000);
        let old_parent = proc_node(888, 1_000, r"C:\Office\winword.exe", None, None, None);
        tracker.record_start(old_parent.clone());
        tracker.record_exit(old_parent.key, 2_000);

        // Same PID 888 reused at t=3_000 by benign app
        let new_parent = proc_node(888, 3_000, r"C:\Apps\benign.exe", None, None, None);
        tracker.record_start(new_parent.clone());
        assert_eq!(tracker.live_key_for_pid(888), Some(new_parent.key));
        assert_eq!(tracker.len(), 2);

        // Prune at t=8_000 removes only old_parent (exited at 2_000, grace 5_000)
        assert_eq!(tracker.prune_exited(8_000), 1);
        assert!(tracker.get(old_parent.key).is_none());
        assert!(tracker.get(new_parent.key).is_some());
    }

    #[test]
    fn regression_broker_logical_parent_overflow_ms_exemption_bounds_and_device_sid_conjunction() {
        // 1. In a 16-hop physical chain where only the broker's logical parent is `winlogon.exe`,
        //    BOTH Stage 2 child-process policy (`winlogon_to_shell`) AND Stage 3 protected-descendant
        //    enforcement must block `cmd.exe`.
        let mut tracker = LineageTracker::new(64, 10_000);
        let winlogon = proc_node(
            9000,
            100,
            r"C:\Windows\System32\winlogon.exe",
            None,
            None,
            None,
        );
        tracker.record_start(winlogon.clone());
        let mut prev_key = None;
        for i in 0..16u32 {
            let pid = 9010 + i;
            let is_broker = i == 15;
            let path = if is_broker {
                r"C:\Windows\System32\wbem\wmiprvse.exe"
            } else {
                r"C:\Windows\System32\svchost.exe"
            };
            let lp = is_broker.then_some(winlogon.key);
            let mut n = proc_node(pid, 200 + i64::from(i) * 10, path, None, prev_key, prev_key);
            n.logical_parent = lp;
            prev_key = Some(n.key);
            tracker.record_start(n);
        }
        let shell = proc_node(
            9100,
            500,
            r"C:\Windows\System32\cmd.exe",
            None,
            prev_key,
            prev_key,
        );
        tracker.record_start(shell.clone());

        let cp_only_guard =
            LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Enforce, Vec::new()).unwrap();
        let cp_verdict = cp_only_guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: shell.clone(),
                command_line: "cmd.exe /c whoami".to_owned(),
                user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 600,
                active_relaxations: Vec::new(),
            },
            TraceId([22; 16]),
        );
        assert_eq!(cp_verdict.outcome, LolbinGuardOutcome::Block);
        assert!(
            cp_verdict
                .blocked_by
                .as_deref()
                .is_some_and(|b| b.contains("winlogon_to_shell")),
            "16-hop physical chain must still match broker logical parent winlogon_to_shell: {cp_verdict:?}"
        );

        let prot_guard = LolbinRuntimeGuard::new(
            BTreeMap::new(),
            ControlLevel::Off,
            vec![ProtectedDescendantConfig {
                enabled: true,
                flexibility: DescendantFlexibility::AllDescendants,
                protected_apps: vec!["winlogon.exe".to_owned()],
                block_untrusted_dll_loads: false,
            }],
        )
        .unwrap();
        let prot_verdict = prot_guard.evaluate(
            &tracker,
            &ProcessCreationEvent {
                process: shell,
                command_line: "cmd.exe /c whoami".to_owned(),
                user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                is_admin: false,
                device_hostname: None,
                device_groups: Vec::new(),
                now_ms: 600,
                active_relaxations: Vec::new(),
            },
            TraceId([23; 16]),
        );
        assert_eq!(prot_verdict.outcome, LolbinGuardOutcome::Block);
        assert_eq!(
            prot_verdict.blocked_by.as_deref(),
            Some("protected_descendant/winlogon.exe")
        );

        // 2. Millisecond approval/expiry bounds AND device+SID conjunction on LolbinPackExemption.
        let mut ex_guard =
            LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Off, Vec::new()).unwrap();
        ex_guard
            .add_exemption(LolbinPackExemption {
                id: "ex-combo-ms".to_owned(),
                register_id: "REG-999".to_owned(),
                entry_id: "rec.msbuild".to_owned(),
                endpoints: vec!["BUILD-01".to_owned()],
                device_groups: Vec::new(),
                user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
                sha256: None,
                approved_at_ms: 1_999,
                expires_at_ms: 10_500,
                approved_by: "alice".to_owned(),
                second_approver: "bob".to_owned(),
                justification: "Build agent exemption".to_owned(),
            })
            .unwrap();

        let mut msbuild_tracker = LineageTracker::new(16, 10_000);
        let msbuild = TrackedProcess {
            key: ProcessLineageKey {
                pid: 9200,
                start_time_ms: 1_000,
            },
            image_path: r"C:\Windows\DotNet\Framework64\v4.0.30319\MSBuild.exe".to_owned(),
            file_name: "MSBuild.exe".to_owned(),
            original_filename: Some("MSBuild.exe".to_owned()),
            product_name: None,
            file_version: None,
            sha256: None,
            publisher: None,
            is_trusted: false,
            declared_parent: None,
            creator: None,
            logical_parent: None,
            exited_at_ms: None,
        };
        msbuild_tracker.record_start(msbuild.clone());

        let eval_msbuild = |host: Option<&str>, sid: Option<&str>, now_ms: i64| {
            ex_guard.evaluate(
                &msbuild_tracker,
                &ProcessCreationEvent {
                    process: msbuild.clone(),
                    command_line: "MSBuild.exe app.csproj".to_owned(),
                    user_sid: sid.map(str::to_owned),
                    is_admin: false,
                    device_hostname: host.map(str::to_owned),
                    device_groups: Vec::new(),
                    now_ms,
                    active_relaxations: Vec::new(),
                },
                TraceId([24; 16]),
            )
        };

        // Pre-approval within same second (1_000 < 1_999): MUST BLOCK.
        assert_eq!(
            eval_msbuild(Some("BUILD-01"), Some("S-1-5-21-1-2-3-1001"), 1_000).outcome,
            LolbinGuardOutcome::Block
        );
        // Active within millisecond tail (10_200 < 10_500): MUST EXEMPT (no early flooring).
        assert_eq!(
            eval_msbuild(Some("BUILD-01"), Some("S-1-5-21-1-2-3-1001"), 10_200).outcome,
            LolbinGuardOutcome::Exempted
        );
        // At exact millisecond expiry (10_500): MUST BLOCK.
        assert_eq!(
            eval_msbuild(Some("BUILD-01"), Some("S-1-5-21-1-2-3-1001"), 10_500).outcome,
            LolbinGuardOutcome::Block
        );
        // Right device, WRONG user: MUST BLOCK (device target must NOT exempt other users).
        assert_eq!(
            eval_msbuild(Some("BUILD-01"), Some("S-1-5-21-1-2-3-2002"), 5_000).outcome,
            LolbinGuardOutcome::Block
        );
        // WRONG device, right user: MUST BLOCK (user SID must NOT apply across devices).
        assert_eq!(
            eval_msbuild(Some("OTHER-02"), Some("S-1-5-21-1-2-3-1001"), 5_000).outcome,
            LolbinGuardOutcome::Block
        );
    }
}
