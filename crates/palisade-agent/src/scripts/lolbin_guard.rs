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

use std::collections::{BTreeMap, HashMap};

use palisade_core::Uuid7;
use palisade_core::path::VolumeMap;
use palisade_policy::context::{
    EvaluationContext, MAX_ANCESTOR_DEPTH, ProcessAncestor, ProcessContext,
};
use palisade_policy::decision::TraceId;
use palisade_policy::engine::{Engine, EngineConfig};
use palisade_policy::evaluate::Subject;
use palisade_policy::facts::{
    ObjectFacts, PathFact, PathVariables, SignatureSource, SignerFact, SignerStatus,
};
use palisade_policy::mode::{Connectivity, DeviceState};
use palisade_policy::model::{
    ControlLevel, Metadata, Mode, ObjectType, Policy, PolicyDocument, PolicyId, PolicySettings,
    PrecedenceModel, RuleSet,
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
    /// Ordered ancestor image-name chain from immediate parent/creator up to root (max 16).
    pub ancestor_chain: Vec<String>,
}

/// PID-reuse-safe process tree tracking declared parent, real creator, and logical parent (#100).
#[derive(Clone, Debug)]
pub struct LineageTracker {
    nodes: HashMap<ProcessLineageKey, TrackedProcess>,
    /// Most recently started live process per PID (for convenience lookups).
    live_by_pid: HashMap<u32, ProcessLineageKey>,
    max_nodes: usize,
    exit_grace_ms: i64,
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
            max_nodes: max_nodes.max(16),
            exit_grace_ms: exit_grace_ms.max(0),
        }
    }

    /// Registers a newly created process instance.
    pub fn record_start(&mut self, mut proc_node: TrackedProcess) {
        if proc_node.file_name.is_empty() {
            proc_node.file_name = proc_node
                .image_path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&proc_node.image_path)
                .to_owned();
        }
        // Evict oldest exited node if at capacity.
        if self.nodes.len() >= self.max_nodes
            && let Some(evict_key) = self
                .nodes
                .iter()
                .filter(|(_, n)| n.exited_at_ms.is_some())
                .min_by_key(|(_, n)| n.exited_at_ms.unwrap_or(i64::MAX))
                .map(|(k, _)| *k)
        {
            self.nodes.remove(&evict_key);
        }
        let key = proc_node.key;
        self.live_by_pid.insert(key.pid, key);
        self.nodes.insert(key, proc_node);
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
            self.nodes.remove(&k);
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

    /// Builds a [`ProcessContext`] and [`ResolvedLineage`] for `child_key` and `command_line`.
    #[must_use]
    pub fn resolve_process_context(
        &self,
        child_key: ProcessLineageKey,
        command_line: &str,
    ) -> (ProcessContext, ResolvedLineage) {
        let child = self.nodes.get(&child_key);
        let image_hint = child.and_then(|c| {
            c.original_filename
                .as_deref()
                .or(Some(c.file_name.as_str()))
        });
        let mut pctx = ProcessContext::with_command_line_for_image(command_line, image_hint);
        let mut lineage = ResolvedLineage::default();

        let Some(node) = child else {
            return (pctx, lineage);
        };

        let declared_node = node.declared_parent.and_then(|k| self.nodes.get(&k));
        let creator_node = node
            .creator
            .and_then(|k| self.nodes.get(&k))
            .or(declared_node);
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

        // Walk creator chain (falling back to declared_parent) up to MAX_ANCESTOR_DEPTH (16).
        let mut cursor_key = node.creator.or(node.declared_parent);
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(child_key);
        let mut depth = 0usize;
        while let Some(ak) = cursor_key
            && depth < MAX_ANCESTOR_DEPTH
            && visited.insert(ak)
        {
            let Some(ancestor) = self.nodes.get(&ak) else {
                break;
            };
            if depth == 1 {
                pctx.grandparent = ancestor.to_ancestor();
            }
            pctx.ancestors.push(ancestor.to_ancestor());
            lineage.ancestor_chain.push(ancestor.file_name.clone());
            // If an out-of-tree broker has a logical parent, include it in ancestor walk too!
            if let Some(lp_key) = ancestor.logical_parent
                && OUT_OF_TREE_BROKERS
                    .iter()
                    .any(|b| b.eq_ignore_ascii_case(&ancestor.file_name))
                && visited.insert(lp_key)
                && let Some(lp_node) = self.nodes.get(&lp_key)
            {
                if pctx.logical_parent == ProcessAncestor::EMPTY {
                    pctx.logical_parent = lp_node.to_ancestor();
                    lineage.logical_parent = Some(lp_node.file_name.clone());
                }
                if pctx.ancestors.len() < MAX_ANCESTOR_DEPTH {
                    pctx.ancestors.push(lp_node.to_ancestor());
                    lineage.ancestor_chain.push(lp_node.file_name.clone());
                }
            }
            cursor_key = ancestor.creator.or(ancestor.declared_parent);
            depth += 1;
        }

        (pctx, lineage)
    }
}

/// Scoped, time-limited per-entry exemption for a LOLBin pack entry (#100, #125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LolbinPackExemption {
    /// Exception register identifier.
    pub id: String,
    /// Specific LOLBin entry slug (e.g. `rec.msbuild`), never a whole pack.
    pub entry_id: String,
    /// Optional user SID narrowing (`None` = any user on the scoped device).
    pub user_sid: Option<String>,
    /// Optional SHA-256 identity narrowing.
    pub sha256: Option<String>,
    /// Expiration timestamp in Unix milliseconds (`<= created_at + 365d`).
    pub expires_at_ms: i64,
    /// Approver identity recorded in the exception register.
    pub approved_by: String,
    /// Justification text.
    pub justification: String,
}

impl LolbinPackExemption {
    /// Returns `true` if this exemption is active at `now_ms` and matches the process/entry.
    #[must_use]
    pub fn applies_to(
        &self,
        entry_id: &str,
        user_sid: Option<&str>,
        sha256: Option<&str>,
        now_ms: i64,
    ) -> bool {
        if now_ms >= self.expires_at_ms {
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
    child_process_templates: Vec<ChildProcessRule>,
    sub_pack_modes: BTreeMap<LolbinSubPackId, ControlLevel>,
    lolbin_engine: Engine,
    child_process_engine: Engine,
    child_process_mode: ControlLevel,
    protected_descendants: Vec<ProtectedDescendantConfig>,
    exemptions: Vec<LolbinPackExemption>,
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
        let mut mode_strings: BTreeMap<String, ControlLevel> = BTreeMap::new();
        for (sp, lvl) in &sub_pack_modes {
            mode_strings.insert(sp.as_str().to_owned(), *lvl);
        }
        let lolbin_rs = pack.to_mandatory_rule_set(&mode_strings);
        let lolbin_engine = compile_single_ruleset(lolbin_rs, 1)?;

        let child_process_templates = builtin_child_process_templates();
        let cp_rs = builtin_child_process_rule_set();
        let child_process_engine = compile_single_ruleset(cp_rs, 2)?;

        Ok(Self {
            pack,
            child_process_templates,
            sub_pack_modes,
            lolbin_engine,
            child_process_engine,
            child_process_mode,
            protected_descendants,
            exemptions: Vec::new(),
            variables: PathVariables::new(),
            volumes: VolumeMap::default(),
        })
    }

    /// Registers a scoped, time-limited per-entry pack exemption (#100, #125).
    pub fn add_exemption(&mut self, exemption: LolbinPackExemption) {
        self.exemptions.push(exemption);
    }

    /// Returns the applied LOLBin pack and sub-pack versions for ISM-1544 reporting (#100).
    #[must_use]
    pub fn applied_pack_versions(&self) -> BTreeMap<String, String> {
        self.pack.applied_versions()
    }

    /// Evaluates a newly created process against:
    /// 1. `palisade.builtin.lolbin` (mandatory blocklist-always-wins),
    /// 2. built-in child-process rules (spoof-aware creator & logical-parent lineage), and
    /// 3. `ProtectedDescendantConfig` ("trusted application protection").
    #[must_use]
    pub fn evaluate(
        &self,
        tracker: &LineageTracker,
        event: &ProcessCreationEvent,
        trace_id: TraceId,
    ) -> LolbinGuardVerdict {
        let pack_ver_label = format!("{LOLBIN_PACK_ID}@{LOLBIN_PACK_VERSION}");
        let (pctx, lineage) =
            tracker.resolve_process_context(event.process.key, &event.command_line);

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

        // Stage 1: Mandatory LOLBin pack (blocklist always wins over relaxations!)
        let lolbin_snap = self.lolbin_engine.snapshot();
        if let Some(dec) = lolbin_snap
            .evaluator()
            .evaluate_in(&subject, &enforce_state, trace_id)
            && dec.outcome().stops()
            && let Some(matched) = dec.matched_rule()
        {
            let matched_entry = self.find_lolbin_entry(matched.rule_id);
            let entry_slug =
                matched_entry.map_or_else(|| matched.rule_id.to_string(), |e| e.id.clone());
            let entry_name = matched_entry.map_or_else(|| entry_slug.clone(), |e| e.name.clone());
            let sub_pack = matched_entry.map(|e| e.sub_pack);
            let sub_pack_mode = sub_pack.map_or(ControlLevel::Enforce, |sp| {
                self.sub_pack_modes
                    .get(&sp)
                    .copied()
                    .unwrap_or_else(|| self.default_mode_for_subpack(sp))
            });

            // Check scoped, non-expired per-entry exemption (never whole-pack).
            if let Some(ex) = self.exemptions.iter().find(|ex| {
                ex.applies_to(
                    &entry_slug,
                    event.user_sid.as_deref(),
                    event.process.sha256.as_deref(),
                    event.now_ms,
                )
            }) {
                return LolbinGuardVerdict {
                    outcome: LolbinGuardOutcome::Exempted,
                    blocked_by: Some(format!("lolbin_pack/{entry_slug}")),
                    reason: format!(
                        "LOLBin entry `{entry_slug}` exempted by approved register entry `{}`.",
                        ex.id
                    ),
                    pack_version: pack_ver_label,
                    sub_pack,
                    mitre_tags: matched_entry.map_or_else(Vec::new, |e| e.mitre.clone()),
                    ism_refs: vec!["ISM-1544".to_owned()],
                    lineage,
                    suppressed_relaxations: Vec::new(),
                    applied_exemption_id: Some(ex.id.clone()),
                };
            }

            let outcome = match sub_pack_mode {
                ControlLevel::Enforce => LolbinGuardOutcome::Block,
                ControlLevel::Audit => LolbinGuardOutcome::AuditWouldBlock,
                ControlLevel::Off => LolbinGuardOutcome::Allow,
            };
            if outcome != LolbinGuardOutcome::Allow {
                return LolbinGuardVerdict {
                    outcome,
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
        }

        // Stage 2: Child-process rules (creator / logical_parent / ancestor lineage)
        let cp_snap = self.child_process_engine.snapshot();
        if self.child_process_mode != ControlLevel::Off
            && let Some(dec) = cp_snap
                .evaluator()
                .evaluate_in(&subject, &enforce_state, trace_id)
            && dec.outcome().stops()
            && let Some(matched) = dec.matched_rule()
        {
            let outcome = match self.child_process_mode {
                ControlLevel::Enforce => LolbinGuardOutcome::Block,
                ControlLevel::Audit => LolbinGuardOutcome::AuditWouldBlock,
                ControlLevel::Off => LolbinGuardOutcome::Allow,
            };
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
            return LolbinGuardVerdict {
                outcome,
                blocked_by: Some(format!("child_process_rule/{rule_slug}")),
                reason: format!("Child-process rule matched: {rule_name}"),
                pack_version: pack_ver_label,
                sub_pack: None,
                mitre_tags: Vec::new(),
                ism_refs,
                lineage,
                suppressed_relaxations: Vec::new(),
                applied_exemption_id: None,
            };
        }

        // Stage 3: Protected-descendant ("trusted application protection") enforcement
        if !event.process.is_trusted {
            for cfg in &self.protected_descendants {
                if !cfg.enabled {
                    continue;
                }
                let matched_protected_parent = match cfg.flexibility {
                    DescendantFlexibility::DirectChildren => lineage
                        .creator
                        .as_deref()
                        .or(lineage.declared_parent.as_deref())
                        .filter(|p| {
                            cfg.protected_apps
                                .iter()
                                .any(|app| app.eq_ignore_ascii_case(p))
                        })
                        .map(str::to_owned),
                    DescendantFlexibility::AllDescendants => lineage
                        .ancestor_chain
                        .iter()
                        .find(|ancestor| {
                            cfg.protected_apps
                                .iter()
                                .any(|app| app.eq_ignore_ascii_case(ancestor))
                        })
                        .cloned(),
                };
                if let Some(protected_app) = matched_protected_parent {
                    return LolbinGuardVerdict {
                        outcome: LolbinGuardOutcome::Block,
                        blocked_by: Some(format!(
                            "protected_descendant/{}",
                            protected_app.to_ascii_lowercase()
                        )),
                        reason: format!(
                            "Untrusted descendant `{}` launched under protected application `{protected_app}`.",
                            event.process.file_name
                        ),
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

    fn default_mode_for_subpack(&self, sp_id: LolbinSubPackId) -> ControlLevel {
        self.pack
            .sub_packs
            .iter()
            .find(|sp| sp.id == sp_id)
            .map_or(ControlLevel::Enforce, |sp| sp.default_mode)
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
            now_ms: 5000,
            active_relaxations: vec!["otp_session/sess-42".to_owned()],
        };
        let blocked = guard.evaluate(&tracker, &event, TraceId([8; 16]));
        assert_eq!(blocked.outcome, LolbinGuardOutcome::Block);
        assert_eq!(blocked.suppressed_relaxations, vec!["otp_session/sess-42"]);

        // Adding a scoped, non-expired per-entry exemption for rec.msbuild permits it
        let entry_id = blocked
            .blocked_by
            .as_deref()
            .unwrap()
            .strip_prefix("lolbin_pack/")
            .unwrap()
            .to_owned();
        guard.add_exemption(LolbinPackExemption {
            id: "ex-dev-1".to_owned(),
            entry_id,
            user_sid: Some("S-1-5-21-1001".to_owned()),
            sha256: None,
            expires_at_ms: 100_000,
            approved_by: "sec-admin".to_owned(),
            justification: "Build workstation".to_owned(),
        });
        let exempted = guard.evaluate(&tracker, &event, TraceId([9; 16]));
        assert_eq!(exempted.outcome, LolbinGuardOutcome::Exempted);
        assert_eq!(exempted.applied_exemption_id.as_deref(), Some("ex-dev-1"));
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
}
