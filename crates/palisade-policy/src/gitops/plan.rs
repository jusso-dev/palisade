//! Declarative dependency-ordered reconciliation planner, ownership tracking,
//! stale-revision protection, detailed exit codes, drift detection, and patch
//! export (#193).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// Metadata annotation recording which GitOps source owns an object.
pub const MANAGED_BY_ANNOTATION: &str = "palisade.dev/managed-by";
/// Prefix used in [`MANAGED_BY_ANNOTATION`] values (`gitops:<repo-id>`).
pub const MANAGED_BY_PREFIX: &str = "gitops:";

/// Formats the canonical ownership annotation value for `repo_id`.
#[must_use]
pub fn managed_by_value(repo_id: &str) -> String {
    format!("{MANAGED_BY_PREFIX}{repo_id}")
}

/// Returns the owning `repo_id` when `annotations` carries a `gitops:<repo-id>`
/// ownership marker.
#[must_use]
pub fn managed_by_owner(annotations: &BTreeMap<String, String>) -> Option<&str> {
    annotations
        .get(MANAGED_BY_ANNOTATION)
        .and_then(|v| v.strip_prefix(MANAGED_BY_PREFIX))
        .filter(|id| !id.is_empty())
}

/// Returns `true` if `annotations` is owned by `repo_id`.
#[must_use]
pub fn is_managed_by(annotations: &BTreeMap<String, String>, repo_id: &str) -> bool {
    managed_by_owner(annotations) == Some(repo_id)
}

/// Documented CLI exit codes for GitOps plan/apply and CI gates (#193).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum GitOpsExitCode {
    /// No changes required and all checks passed.
    NoChanges = 0,
    /// Server revision changed since the plan file was created.
    StalePlan = 6,
    /// Policy linter reported blocking findings.
    LintFailed = 10,
    /// Policy test suite reported failures.
    TestsFailed = 12,
    /// Plan contains pending changes (returned with `--detailed-exitcode`).
    ChangesPresent = 13,
    /// Simulation impact exceeded configured thresholds.
    ImpactThresholdExceeded = 14,
}

impl GitOpsExitCode {
    /// Numeric process exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Selects the highest-priority exit code from CI gate and planner outcomes.
#[must_use]
pub const fn evaluate_gate_exit_code(
    stale: bool,
    lint_failed: bool,
    tests_failed: bool,
    impact_exceeded: bool,
    has_changes: bool,
    detailed_exitcode: bool,
) -> GitOpsExitCode {
    if stale {
        GitOpsExitCode::StalePlan
    } else if lint_failed {
        GitOpsExitCode::LintFailed
    } else if tests_failed {
        GitOpsExitCode::TestsFailed
    } else if impact_exceeded {
        GitOpsExitCode::ImpactThresholdExceeded
    } else if has_changes && detailed_exitcode {
        GitOpsExitCode::ChangesPresent
    } else {
        GitOpsExitCode::NoChanges
    }
}

/// Supported Palisade GitOps resource kinds, ordered by apply dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// Reusable rule groups (applied first so policies can reference them).
    RuleGroup,
    /// Managed policies.
    Policy,
    /// Computer groups (applied before assignment rules).
    Group,
    /// Dynamic computer group assignment rules.
    Assignment,
    /// End-user prompt/block messages.
    Message,
    /// Self-service / application catalogue definitions.
    Catalogue,
    /// Policy exceptions.
    Exception,
    /// Blocklist subscriptions and definitions.
    Blocklist,
}

impl ResourceKind {
    /// Dependency rank for apply ordering (creates/updates run ascending;
    /// prune deletions run descending).
    #[must_use]
    pub const fn dependency_rank(self) -> u8 {
        match self {
            Self::RuleGroup => 0,
            Self::Policy => 1,
            Self::Group => 2,
            Self::Assignment => 3,
            Self::Message => 4,
            Self::Catalogue => 5,
            Self::Exception => 6,
            Self::Blocklist => 7,
        }
    }

    /// Stable canonical string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuleGroup => "rule_group",
            Self::Policy => "policy",
            Self::Group => "group",
            Self::Assignment => "assignment",
            Self::Message => "message",
            Self::Catalogue => "catalogue",
            Self::Exception => "exception",
            Self::Blocklist => "blocklist",
        }
    }

    /// Maps a canonical repository directory name to its [`ResourceKind`].
    #[must_use]
    pub fn from_dir(dir: &str) -> Option<Self> {
        match dir {
            "rule-groups" => Some(Self::RuleGroup),
            "policies" => Some(Self::Policy),
            "groups" => Some(Self::Group),
            "assignments" => Some(Self::Assignment),
            "messages" => Some(Self::Message),
            "catalogue" => Some(Self::Catalogue),
            "exceptions" => Some(Self::Exception),
            "blocklists" => Some(Self::Blocklist),
            _ => None,
        }
    }
}

impl fmt::Display for ResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable composite key `"{kind}:{id}"` used in revision maps and locks.
#[must_use]
pub fn object_key(kind: ResourceKind, id: &str) -> String {
    format!("{kind}:{id}")
}

/// A desired (from Git) or live (from server) Palisade configuration object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedObject {
    /// Resource kind.
    pub kind: ResourceKind,
    /// Stable object identifier (UUID or slug).
    pub id: String,
    /// Human-readable object name.
    pub name: String,
    /// Optional owning tenant ID or slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Current server revision (`0` for desired objects loaded from Git).
    #[serde(default)]
    pub revision: u64,
    /// Object metadata annotations (including `palisade.dev/managed-by`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    /// Canonical JSON specification body.
    pub spec: Value,
}

impl ManagedObject {
    /// Returns the composite key `"{kind}:{id}"`.
    #[must_use]
    pub fn key(&self) -> String {
        object_key(self.kind, &self.id)
    }
}

/// One field-level difference between two JSON specifications.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDiff {
    /// RFC 6901 JSON Pointer of the changed field.
    pub path: String,
    /// Value on the server before reconciliation (`None` when added).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// Desired value after reconciliation (`None` when removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Computes a deterministic recursive field-level diff between `before` and
/// `after`, sorted by JSON Pointer.
#[must_use]
pub fn diff_json_values(before: &Value, after: &Value) -> Vec<FieldDiff> {
    let mut diffs = Vec::new();
    diff_recursive("", before, after, &mut diffs);
    diffs
}

fn diff_recursive(prefix: &str, before: &Value, after: &Value, out: &mut Vec<FieldDiff>) {
    if before == after {
        return;
    }
    match (before, after) {
        (Value::Object(bm), Value::Object(am)) => {
            let mut keys: Vec<&String> = bm.keys().chain(am.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let escaped = key.replace('~', "~0").replace('/', "~1");
                let path = format!("{prefix}/{escaped}");
                match (bm.get(key), am.get(key)) {
                    (Some(bv), Some(av)) => diff_recursive(&path, bv, av, out),
                    (Some(bv), None) => out.push(FieldDiff {
                        path,
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, Some(av)) => out.push(FieldDiff {
                        path,
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (None, None) => unreachable!(),
                }
            }
        }
        (Value::Array(ba), Value::Array(aa)) => {
            let max_len = ba.len().max(aa.len());
            for i in 0..max_len {
                let path = format!("{prefix}/{i}");
                match (ba.get(i), aa.get(i)) {
                    (Some(bv), Some(av)) => diff_recursive(&path, bv, av, out),
                    (Some(bv), None) => out.push(FieldDiff {
                        path,
                        before: Some(bv.clone()),
                        after: None,
                    }),
                    (None, Some(av)) => out.push(FieldDiff {
                        path,
                        before: None,
                        after: Some(av.clone()),
                    }),
                    (None, None) => unreachable!(),
                }
            }
        }
        _ => out.push(FieldDiff {
            path: if prefix.is_empty() {
                "/".to_owned()
            } else {
                prefix.to_owned()
            },
            before: Some(before.clone()),
            after: Some(after.clone()),
        }),
    }
}

/// Reconciliation action determined for one object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanActionKind {
    /// Object does not exist on the server and will be created.
    Create,
    /// Managed object differs from Git and will be updated.
    Update,
    /// Unmanaged object will be adopted under `--adopt` (`adopt: true`).
    Adopt,
    /// Managed object no longer exists in Git and will be deleted (`prune: true`).
    Delete,
    /// Server object is unmanaged (or owned by another repo) and will not be touched.
    SkipUnmanaged,
    /// Managed object already matches Git.
    Noop,
}

/// One planned reconciliation step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanAction {
    /// Resource kind.
    pub kind: ResourceKind,
    /// Object identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Owning tenant ID or slug, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Planned action.
    pub action: PlanActionKind,
    /// Server revision observed when planning (`None` for creates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_server_revision: Option<u64>,
    /// Field-level differences for updates and adoptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_diffs: Vec<FieldDiff>,
    /// Desired spec to send on create/update/adopt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_spec: Option<Value>,
    /// Ownership annotation value (`gitops:<repo-id>`) stamped by apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_by: Option<String>,
}

/// Input options controlling reconciliation planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanOptions {
    /// Stable GitOps repository identifier used in `palisade.dev/managed-by`.
    pub repo_id: String,
    /// Target environment name (for example `staging`, `prod`).
    pub env: String,
    /// Git commit SHA being planned.
    pub commit_sha: String,
    /// RFC 3339 UTC creation timestamp supplied by the caller's clock.
    pub created_at: String,
    /// Delete server objects owned by `repo_id` that are absent from Git.
    pub prune: bool,
    /// Adopt unmanaged objects that collide with desired objects in Git.
    pub adopt: bool,
}

/// Summary counters for a [`PlanFile`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanSummary {
    /// Objects to create.
    pub creates: usize,
    /// Objects to update.
    pub updates: usize,
    /// Unmanaged objects to adopt.
    pub adopts: usize,
    /// Managed objects to prune/delete.
    pub deletes: usize,
    /// Unmanaged or foreign-owned objects left untouched.
    pub skipped_unmanaged: usize,
    /// Managed objects already in sync.
    pub unchanged: usize,
}

/// Serialisable plan artefact (`--out plan.json`) shared by CLI and server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFile {
    /// Plan format schema version (`"1.0.0"`).
    pub schema_version: String,
    /// GitOps repository identifier.
    pub repo_id: String,
    /// Target environment name.
    pub env: String,
    /// Git commit SHA the plan was computed from.
    pub commit_sha: String,
    /// Deterministic SHA-256 hex digest of the desired bundle.
    pub bundle_hash: String,
    /// RFC 3339 UTC timestamp when the plan was generated.
    pub created_at: String,
    /// Server revision recorded per `"{kind}:{id}"` at plan time (`0` for creates).
    pub server_revisions: BTreeMap<String, u64>,
    /// Dependency-ordered reconciliation actions.
    pub actions: Vec<PlanAction>,
    /// Aggregate action counts.
    pub summary: PlanSummary,
}

/// Errors serialising or deserialising a [`PlanFile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanError(pub String);

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "plan error: {}", self.0)
    }
}

impl std::error::Error for PlanError {}

impl PlanFile {
    /// Returns `true` if applying this plan will mutate at least one object.
    #[must_use]
    pub const fn has_changes(&self) -> bool {
        self.summary.creates > 0
            || self.summary.updates > 0
            || self.summary.adopts > 0
            || self.summary.deletes > 0
    }

    /// Serialises the plan to pretty JSON.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError`] if serialisation fails.
    pub fn to_json(&self) -> Result<String, PlanError> {
        serde_json::to_string_pretty(self).map_err(|e| PlanError(e.to_string()))
    }

    /// Parses a plan from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`PlanError`] if the JSON is malformed.
    pub fn from_json(raw: &str) -> Result<Self, PlanError> {
        serde_json::from_str(raw).map_err(|e| PlanError(e.to_string()))
    }
}

/// Computes a deterministic SHA-256 hex digest over sorted desired objects.
#[must_use]
pub fn compute_bundle_hash(objects: &[ManagedObject]) -> String {
    let mut sorted: Vec<&ManagedObject> = objects.iter().collect();
    sorted.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
    let mut hasher = Sha256::new();
    for obj in sorted {
        hasher.update(obj.kind.as_str().as_bytes());
        hasher.update(b":");
        hasher.update(obj.id.as_bytes());
        hasher.update(b":");
        if let Some(tid) = &obj.tenant_id {
            hasher.update(tid.as_bytes());
        }
        hasher.update(b":");
        let canonical = canonical_json(&obj.spec);
        hasher.update(canonical.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    hex_lower(&digest)
}

fn canonical_json(value: &Value) -> String {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> =
                map.iter().map(|(k, v)| (k, canonical_value(v))).collect();
            serde_json::to_string(&sorted).unwrap_or_default()
        }
        _ => serde_json::to_string(&canonical_value(value)).unwrap_or_default(),
    }
}

fn canonical_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            let mut pairs: Vec<(&String, &Value)> = map.iter().collect();
            pairs.sort_by_key(|(k, _)| *k);
            for (k, v) in pairs {
                out.insert(k.clone(), canonical_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes a dependency-ordered reconciliation plan between `desired` (from
/// Git) and `current` (from the management server).
#[must_use]
pub fn compute_plan(
    desired: &[ManagedObject],
    current: &[ManagedObject],
    opts: &PlanOptions,
) -> PlanFile {
    let bundle_hash = compute_bundle_hash(desired);
    let managed_marker = managed_by_value(&opts.repo_id);

    let mut current_map: BTreeMap<(ResourceKind, String), &ManagedObject> = BTreeMap::new();
    for obj in current {
        current_map.insert((obj.kind, obj.id.clone()), obj);
    }

    let mut desired_sorted: Vec<&ManagedObject> = desired.iter().collect();
    desired_sorted.sort_by(|a, b| {
        a.kind
            .dependency_rank()
            .cmp(&b.kind.dependency_rank())
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut desired_keys = BTreeMap::new();
    let mut server_revisions = BTreeMap::new();
    let mut actions = Vec::new();
    let mut summary = PlanSummary::default();

    for want in desired_sorted {
        let key = (want.kind, want.id.clone());
        desired_keys.insert(key.clone(), ());
        let composite_key = want.key();

        match current_map.get(&key) {
            None => {
                server_revisions.insert(composite_key, 0);
                summary.creates += 1;
                actions.push(PlanAction {
                    kind: want.kind,
                    id: want.id.clone(),
                    name: want.name.clone(),
                    tenant_id: want.tenant_id.clone(),
                    action: PlanActionKind::Create,
                    expected_server_revision: None,
                    field_diffs: Vec::new(),
                    desired_spec: Some(want.spec.clone()),
                    managed_by: Some(managed_marker.clone()),
                });
            }
            Some(live) => {
                server_revisions.insert(composite_key, live.revision);
                let owner = managed_by_owner(&live.annotations);
                match owner {
                    Some(o) if o == opts.repo_id => {
                        let diffs = diff_json_values(&live.spec, &want.spec);
                        if diffs.is_empty() && live.name == want.name {
                            summary.unchanged += 1;
                            actions.push(PlanAction {
                                kind: want.kind,
                                id: want.id.clone(),
                                name: want.name.clone(),
                                tenant_id: want.tenant_id.clone(),
                                action: PlanActionKind::Noop,
                                expected_server_revision: Some(live.revision),
                                field_diffs: Vec::new(),
                                desired_spec: None,
                                managed_by: Some(managed_marker.clone()),
                            });
                        } else {
                            summary.updates += 1;
                            actions.push(PlanAction {
                                kind: want.kind,
                                id: want.id.clone(),
                                name: want.name.clone(),
                                tenant_id: want.tenant_id.clone(),
                                action: PlanActionKind::Update,
                                expected_server_revision: Some(live.revision),
                                field_diffs: diffs,
                                desired_spec: Some(want.spec.clone()),
                                managed_by: Some(managed_marker.clone()),
                            });
                        }
                    }
                    None if opts.adopt => {
                        let diffs = diff_json_values(&live.spec, &want.spec);
                        summary.adopts += 1;
                        actions.push(PlanAction {
                            kind: want.kind,
                            id: want.id.clone(),
                            name: want.name.clone(),
                            tenant_id: want.tenant_id.clone(),
                            action: PlanActionKind::Adopt,
                            expected_server_revision: Some(live.revision),
                            field_diffs: diffs,
                            desired_spec: Some(want.spec.clone()),
                            managed_by: Some(managed_marker.clone()),
                        });
                    }
                    _ => {
                        summary.skipped_unmanaged += 1;
                        actions.push(PlanAction {
                            kind: want.kind,
                            id: want.id.clone(),
                            name: live.name.clone(),
                            tenant_id: live.tenant_id.clone(),
                            action: PlanActionKind::SkipUnmanaged,
                            expected_server_revision: Some(live.revision),
                            field_diffs: Vec::new(),
                            desired_spec: None,
                            managed_by: live.annotations.get(MANAGED_BY_ANNOTATION).cloned(),
                        });
                    }
                }
            }
        }
    }

    // Prune deletions only touch objects owned by this repo and run in reverse
    // dependency order (dependents before dependencies).
    if opts.prune {
        let mut to_delete: Vec<&ManagedObject> = current
            .iter()
            .filter(|live| {
                is_managed_by(&live.annotations, &opts.repo_id)
                    && !desired_keys.contains_key(&(live.kind, live.id.clone()))
            })
            .collect();
        to_delete.sort_by(|a, b| {
            b.kind
                .dependency_rank()
                .cmp(&a.kind.dependency_rank())
                .then_with(|| a.id.cmp(&b.id))
        });
        for live in to_delete {
            server_revisions.insert(live.key(), live.revision);
            summary.deletes += 1;
            actions.push(PlanAction {
                kind: live.kind,
                id: live.id.clone(),
                name: live.name.clone(),
                tenant_id: live.tenant_id.clone(),
                action: PlanActionKind::Delete,
                expected_server_revision: Some(live.revision),
                field_diffs: Vec::new(),
                desired_spec: None,
                managed_by: Some(managed_marker.clone()),
            });
        }
    }

    PlanFile {
        schema_version: "1.0.0".to_owned(),
        repo_id: opts.repo_id.clone(),
        env: opts.env.clone(),
        commit_sha: opts.commit_sha.clone(),
        bundle_hash,
        created_at: opts.created_at.clone(),
        server_revisions,
        actions,
        summary,
    }
}

/// One revision mismatch found when verifying a [`PlanFile`] before apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleRevisionConflict {
    /// Composite object key `"{kind}:{id}"`.
    pub object_key: String,
    /// Server revision recorded in the plan (`0` means absent when planned).
    pub planned_revision: u64,
    /// Live revision observed at apply time (`0` means currently absent).
    pub current_revision: u64,
}

/// Error returned when any server revision changed since the plan was computed
/// (exit code 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StalePlanError {
    /// Every mismatched object revision.
    pub conflicts: Vec<StaleRevisionConflict>,
    /// Process exit code (`GitOpsExitCode::StalePlan` == `6`).
    pub exit_code: GitOpsExitCode,
}

impl fmt::Display for StalePlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "plan is stale (exit {}): {} server revision(s) changed since plan creation",
            self.exit_code.code(),
            self.conflicts.len()
        )
    }
}

impl std::error::Error for StalePlanError {}

/// Checks that every object revision recorded in `plan` still matches
/// `live_revisions`. Missing entries in `live_revisions` are treated as `0`.
///
/// # Errors
///
/// Returns [`StalePlanError`] with exit code `6` when one or more revisions
/// changed.
pub fn check_stale_revisions(
    plan: &PlanFile,
    live_revisions: &BTreeMap<String, u64>,
) -> Result<(), StalePlanError> {
    let mut conflicts = Vec::new();
    for (key, &planned_revision) in &plan.server_revisions {
        let current_revision = live_revisions.get(key).copied().unwrap_or(0);
        if current_revision != planned_revision {
            conflicts.push(StaleRevisionConflict {
                object_key: key.clone(),
                planned_revision,
                current_revision,
            });
        }
    }
    if conflicts.is_empty() {
        Ok(())
    } else {
        Err(StalePlanError {
            conflicts,
            exit_code: GitOpsExitCode::StalePlan,
        })
    }
}

/// One managed object whose live server state diverges from Git HEAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftItem {
    /// Resource kind.
    pub kind: ResourceKind,
    /// Object identifier.
    pub id: String,
    /// Object display name.
    pub name: String,
    /// Live server revision.
    pub live_revision: u64,
    /// Field-level differences (Git desired -> live server).
    pub field_diffs: Vec<FieldDiff>,
    /// Full live server specification (used for patch export).
    pub live_spec: Value,
}

/// Drift detection summary for one GitOps source or environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftReport {
    /// GitOps repository identifier.
    pub repo_id: String,
    /// Environment name.
    pub env: String,
    /// Git commit SHA compared against.
    pub commit_sha: String,
    /// Managed objects currently drifted from Git.
    pub drifted: Vec<DriftItem>,
    /// Managed objects matching Git.
    pub in_sync_count: usize,
}

impl DriftReport {
    /// Returns `true` when at least one managed object has drifted.
    #[must_use]
    pub const fn is_drifted(&self) -> bool {
        !self.drifted.is_empty()
    }
}

/// Compares desired objects from Git HEAD against live server objects managed
/// by `repo_id` and reports per-object field differences.
#[must_use]
pub fn detect_drift(
    desired: &[ManagedObject],
    live: &[ManagedObject],
    repo_id: &str,
    env: &str,
    commit_sha: &str,
) -> DriftReport {
    let mut live_map: BTreeMap<(ResourceKind, String), &ManagedObject> = BTreeMap::new();
    for obj in live {
        if is_managed_by(&obj.annotations, repo_id) {
            live_map.insert((obj.kind, obj.id.clone()), obj);
        }
    }

    let mut desired_sorted: Vec<&ManagedObject> = desired.iter().collect();
    desired_sorted.sort_by(|a, b| {
        a.kind
            .dependency_rank()
            .cmp(&b.kind.dependency_rank())
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut drifted = Vec::new();
    let mut in_sync_count = 0usize;

    for want in desired_sorted {
        let Some(actual) = live_map.get(&(want.kind, want.id.clone())) else {
            drifted.push(DriftItem {
                kind: want.kind,
                id: want.id.clone(),
                name: want.name.clone(),
                live_revision: 0,
                field_diffs: vec![FieldDiff {
                    path: "/".to_owned(),
                    before: Some(want.spec.clone()),
                    after: None,
                }],
                live_spec: Value::Null,
            });
            continue;
        };
        let diffs = diff_json_values(&want.spec, &actual.spec);
        if diffs.is_empty() {
            in_sync_count += 1;
        } else {
            drifted.push(DriftItem {
                kind: want.kind,
                id: want.id.clone(),
                name: actual.name.clone(),
                live_revision: actual.revision,
                field_diffs: diffs,
                live_spec: actual.spec.clone(),
            });
        }
    }

    DriftReport {
        repo_id: repo_id.to_owned(),
        env: env.to_owned(),
        commit_sha: commit_sha.to_owned(),
        drifted,
        in_sync_count,
    }
}

/// Exports drifted server state as canonical YAML `PolicyPatch` documents that
/// an administrator can commit back to Git (`pal policy export --drifted`).
#[must_use]
pub fn export_drift_patch(drift: &DriftReport) -> String {
    if drift.drifted.is_empty() {
        return "# No drifted managed objects.\n".to_owned();
    }
    let mut docs = Vec::with_capacity(drift.drifted.len());
    for item in &drift.drifted {
        let mut lines = vec![
            format!("# Drifted {}:{} ({})", item.kind, item.id, item.name),
            format!("target_id: {}", item.id),
            format!("target_kind: {}", item.kind),
        ];
        if let Some(mode) = item.live_spec.get("mode").and_then(Value::as_str) {
            lines.push(format!("set_mode: {mode}"));
        }
        if let Value::Object(obj) = &item.live_spec {
            let mut field_lines = Vec::new();
            let mut pairs: Vec<(&String, &Value)> = obj.iter().collect();
            pairs.sort_by_key(|(k, _)| *k);
            for (key, val) in pairs {
                if key == "mode" {
                    continue;
                }
                let encoded = serde_json::to_string(val).unwrap_or_default();
                field_lines.push(format!("  {key}: {encoded}"));
            }
            if !field_lines.is_empty() {
                lines.push("patch_fields:".to_owned());
                lines.extend(field_lines);
            }
        }
        docs.push(lines.join("\n"));
    }
    format!("{}\n", docs.join("\n---\n"))
}

/// A console-approved rule addition queued for GitOps export (`pal policy export --suggested`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedRulePatch {
    /// Unique suggestion ID.
    pub id: String,
    /// Target managed policy ID.
    pub policy_id: String,
    /// Rule ID being proposed.
    pub rule_id: String,
    /// Canonical JSON rule definition.
    pub rule: Value,
    /// Reason recorded during console approval.
    pub reason: String,
    /// Principal who approved the rule in the console.
    pub approved_by: String,
    /// RFC 3339 timestamp when queued.
    pub created_at: String,
}

/// Exports queued console-approved rules as YAML `PolicyPatch` documents ready
/// to commit (`pal policy export --suggested`).
#[must_use]
pub fn export_suggested_patch(patches: &[SuggestedRulePatch]) -> String {
    if patches.is_empty() {
        return "# No suggested patches queued.\n".to_owned();
    }
    let mut grouped: BTreeMap<&str, Vec<&SuggestedRulePatch>> = BTreeMap::new();
    for patch in patches {
        grouped
            .entry(patch.policy_id.as_str())
            .or_default()
            .push(patch);
    }
    let mut docs = Vec::with_capacity(grouped.len());
    for (policy_id, items) in grouped {
        let mut lines = vec![
            format!(
                "# Suggested console approval patch for policy {policy_id} ({} rule(s))",
                items.len()
            ),
            format!("target_id: {policy_id}"),
            "target_kind: policy".to_owned(),
            "add_rules:".to_owned(),
        ];
        for item in items {
            let encoded = serde_json::to_string(&item.rule).unwrap_or_default();
            lines.push(format!(
                "  # approved_by: {} | reason: {}",
                item.approved_by, item.reason
            ));
            lines.push(format!("  - {encoded}"));
        }
        docs.push(lines.join("\n"));
    }
    format!("{}\n", docs.join("\n---\n"))
}
