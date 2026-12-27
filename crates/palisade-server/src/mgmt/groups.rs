//! Computer groups, hierarchy, built-in groups, ordered dynamic assignment
//! rules with move preview, and effective policy (RSoP) summary (#129).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::PoisonError;

use palisade_proto::events::Uuid7;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::fleet::retention::RetentionHoldSet;
use super::pql::{self, PqlDomain};
use super::rbac::PermSet;

/// Seconds in one calendar day for inventory retention cutoff arithmetic.
const SECS_PER_DAY: i64 = 86_400;

/// Starts the assignment reason of a computer that an assignment rule placed.
pub const PLACED_BY_RULE: &str = "rule: ";

/// Maximum depth of a computer group hierarchy (#129).
pub const MAX_GROUP_DEPTH: usize = 5;

/// Group membership model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GroupKind {
    /// Manual static membership.
    #[default]
    Static,
    /// Dynamic PQL query membership.
    Dynamic,
    /// Directory-mirrored OU or security group.
    Directory,
}

/// Target operating system platform.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// Windows workstations.
    #[default]
    Windows,
    /// Windows Server.
    WindowsServer,
    /// Any supported platform.
    Any,
}

/// Enforcement mode for a group or effective policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    /// Pass-through (unmanaged).
    PassThrough = 0,
    /// Audit mode (log only).
    #[default]
    Audit = 1,
    /// Enforce mode (strictest).
    Enforce = 2,
}

/// Computer group entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ComputerGroup {
    /// Group UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Optional parent group ID within the same tenant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Unique group name among siblings (1..=100 chars).
    pub name: String,
    /// Description.
    pub description: String,
    /// Kind (`static`, `dynamic`, `directory`).
    pub kind: GroupKind,
    /// Platform target.
    pub platform: Platform,
    /// Whether this is a protected built-in group (`Default`, `Unmanaged`,
    /// `Staging`, `Relays`).
    pub built_in: bool,
    /// Hidden staging group (cannot hold computers).
    pub staging_only: bool,
    /// Group enforcement mode.
    pub mode: EnforcementMode,
    /// Poll interval in seconds (60..=604800).
    pub poll_interval_secs: u32,
    /// Allow automatic assignment rules to move computers INTO this group.
    pub allow_auto_in: bool,
    /// Allow automatic assignment rules to move computers OUT OF this group.
    pub allow_auto_out: bool,
    /// Auto-deploy newly published revisions (default true in Audit, false in Enforce).
    pub auto_deploy_on_publish: bool,
    /// Directly assigned policy IDs.
    #[serde(default)]
    pub assigned_policy_ids: Vec<String>,
    /// Optional dynamic membership PQL query (when `kind == Dynamic`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership_query: Option<String>,
    /// Why the group enforces without evidence that its rules cover what its
    /// computers run. Cleared when it stops enforcing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_override: Option<ReadinessOverride>,
    /// Optimistic concurrency revision.
    pub revision: i64,
}

/// A decision to enforce without a readiness report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadinessOverride {
    /// The reason given.
    pub reason: String,
    /// Who decided.
    pub actor_id: String,
    /// When, in epoch seconds.
    pub at_secs: i64,
}

/// An ordered dynamic assignment rule (#129).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AssignmentRule {
    /// Rule UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Evaluation order (lower runs first).
    pub priority: i32,
    /// Human-readable rule name.
    pub name: String,
    /// PQL condition over the `computer` domain (`""` for the catch-all rule).
    pub condition_expr: String,
    /// Target group ID when matched.
    pub target_group_id: String,
    /// Whether active.
    pub enabled: bool,
    /// Undeletable bottom catch-all rule (`[all others] -> Default`).
    pub is_catchall: bool,
}

/// What an enrolled device last reported, for a computer that is one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DeviceStatus {
    /// `online`, `polling`, `offline` or `stale`.
    pub connectivity: String,
    /// When it last checked in, as RFC 3339 UTC. Absent before the first check-in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checkin: Option<String>,
    /// When it enrolled, as RFC 3339 UTC.
    pub enrolled_at: String,
    /// `healthy`, `degraded` or `unhealthy`, as the agent reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<String>,
    /// Why the agent is degraded, as it reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_reasons: Vec<String>,
    /// Whether the mode was reported by the agent, rather than assumed.
    pub mode_reported: bool,
    /// The policy version the agent runs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<i64>,
    /// The policy version it should run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired_policy_version: Option<i64>,
    /// Whether it runs exactly the bundle it should.
    pub policy_current: bool,
    /// Isolated by an administrator, or as a suspected duplicate.
    pub quarantined: bool,
    /// Another device may share its identity.
    pub duplicate_suspected: bool,
}

/// Tracked managed computer record for assignment previews, RSoP, and rollouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ManagedComputer {
    /// Computer UUIDv7.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Primary group ID.
    pub primary_group_id: String,
    /// Additional policy group IDs (contribute policy only).
    #[serde(default)]
    pub additional_group_ids: Vec<String>,
    /// Hostname.
    pub hostname: String,
    /// Active Directory domain (`"none"` if standalone).
    pub domain: String,
    /// Active Directory OU distinguished name.
    pub ou: String,
    /// Machine type (`workstation`, `server`, `dc`).
    pub machine_type: String,
    /// OS build number.
    pub os_build: i64,
    /// OS edition (e.g. `"Windows 11 Enterprise"`, `"Windows Server 2022"`).
    #[serde(default)]
    pub os_edition: String,
    /// Installed Palisade agent version string.
    #[serde(default)]
    pub agent_version: String,
    /// IP address.
    pub ip_address: String,
    /// Arbitrary tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// When true, exempt from automatic assignment moves.
    pub assignment_locked: bool,
    /// Reason or rule name that placed this computer in its current group.
    pub assignment_reason: String,
    /// Desired policy revision set (`policy_id -> revision_no`).
    #[serde(default)]
    pub desired_revisions: BTreeMap<String, i64>,
    /// Applied policy revision set reported by agent.
    #[serde(default)]
    pub applied_revisions: BTreeMap<String, i64>,
    /// Current agent enforcement mode.
    pub mode: EnforcementMode,
    /// Whether agent is disabled/unmanaged.
    pub disabled: bool,
    /// SMBIOS system UUID reported by the agent, used to map osquery
    /// companion nodes to this computer (#370).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_uuid: Option<String>,
    /// System serial number reported by the agent (#370).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_serial: Option<String>,
    /// The enrolled device's status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceStatus>,
}

impl ManagedComputer {
    /// Whether it still runs an older policy than it should.
    #[must_use]
    pub fn policy_outdated(&self) -> bool {
        self.device.as_ref().map_or_else(
            || self.desired_revisions != self.applied_revisions,
            |d| d.desired_policy_version.is_some() && !d.policy_current,
        )
    }

    /// Converts this computer's attributes into a JSON map for PQL evaluation.
    #[must_use]
    pub fn to_pql_map(&self) -> Map<String, Value> {
        let mode_str = match self.mode {
            EnforcementMode::PassThrough => "pass_through",
            EnforcementMode::Audit => "audit",
            EnforcementMode::Enforce => "enforce",
        };
        let val = json!({
            "hostname": self.hostname,
            "name": self.hostname,
            "domain": self.domain,
            "ou": self.ou,
            "group": self.primary_group_id,
            "tenant_id": self.tenant_id,
            "os_build": self.os_build,
            "os_edition": self.os_edition,
            "agent_version": self.agent_version,
            "machine_type": self.machine_type,
            "source_ip": self.ip_address,
            "ip_address": self.ip_address,
            "tags": self.tags,
            "mode": mode_str,
        });
        match val {
            Value::Object(m) => m,
            _ => Map::new(),
        }
    }
}

/// One proposed computer move produced by [`GroupStore::preview_assignment_rules`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AssignmentMovePreview {
    /// Computer ID.
    pub computer_id: String,
    /// Hostname.
    pub hostname: String,
    /// Current primary group ID.
    pub from_group_id: String,
    /// Proposed new primary group ID.
    pub to_group_id: String,
    /// Name of the rule that matched.
    pub matched_rule: String,
}

/// Source layer of a rule in an effective policy (RSoP) view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EffectivePolicySource {
    /// Layer (`global`, `global_prefix`, `tenant`, `group_chain`, `additional_group`, `computer`).
    pub layer: String,
    /// Source group or tenant ID.
    pub source_id: String,
    /// Policy ID.
    pub policy_id: String,
    /// Active revision number (if published).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_no: Option<i64>,
    /// Whether inherited read-only from an ancestor.
    pub inherited: bool,
    /// Mode contributed by this layer.
    pub mode: EnforcementMode,
}

/// Policy sync state comparing desired vs applied revisions (#129, #135).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PolicySyncState {
    /// Applied revisions match desired revisions.
    InSync,
    /// Agent has not yet applied the latest desired revisions.
    AwaitingLatest,
    /// Newly enrolled computer with no applied policy yet.
    NewlyAdded,
    /// Desired policy is missing.
    PolicyMissing,
    /// Agent is disabled.
    AgentDisabled,
}

/// Resultant Set of Policy (RSoP) summary for a computer (#129).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EffectivePolicySummary {
    /// Computer ID.
    pub computer_id: String,
    /// Hostname.
    pub hostname: String,
    /// Primary group ID.
    pub primary_group_id: String,
    /// Explanation of why this computer is in its group.
    pub assignment_reason: String,
    /// Strictest effective enforcement mode across all contributing groups.
    pub effective_mode: EnforcementMode,
    /// Desired vs applied policy sync status.
    pub sync_state: PolicySyncState,
    /// Contributing policy layers in precedence order.
    pub sources: Vec<EffectivePolicySource>,
    /// Desired revision set.
    pub desired_revisions: BTreeMap<String, i64>,
    /// Applied revision set.
    pub applied_revisions: BTreeMap<String, i64>,
}

/// Errors from group and assignment rule operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupError {
    /// Validation failure.
    Validation(String),
    /// Entity not found.
    NotFound(String),
    /// Conflict (duplicate name, built-in deletion, cycle, or in-use).
    Conflict(String),
    /// Revision mismatch.
    PreconditionFailed {
        /// Current server revision.
        current_revision: i64,
    },
}

impl std::fmt::Display for GroupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Validation(m) | Self::NotFound(m) | Self::Conflict(m) => f.write_str(m),
            Self::PreconditionFailed { current_revision } => {
                write!(
                    f,
                    "revision mismatch; current revision is {current_revision}"
                )
            }
        }
    }
}

/// Specification for creating one computer group in an atomic batch.
#[derive(Debug, Clone)]
pub struct NewGroupSpec {
    /// New group UUIDv7.
    pub id: Uuid7,
    /// Optional parent group ID within the tenant.
    pub parent_id: Option<String>,
    /// Display name (unique among siblings).
    pub name: String,
    /// Optional description.
    pub description: String,
    /// Group kind (`static`, `dynamic`, `directory`).
    pub kind: GroupKind,
    /// Target platform.
    pub platform: Platform,
    /// Enforcement mode.
    pub mode: EnforcementMode,
    /// Optional PQL membership query.
    pub membership_query: Option<String>,
}

#[derive(Debug, Default)]
struct GroupInner {
    groups: BTreeMap<String, ComputerGroup>,
    assignment_rules: BTreeMap<String, Vec<AssignmentRule>>,
    computers: BTreeMap<String, ManagedComputer>,
}

impl GroupInner {
    fn check_deletable(&self, tenant_id: &str, group_id: &str) -> Result<(), GroupError> {
        let Some(g) = self
            .groups
            .get(group_id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(GroupError::NotFound(format!(
                "group '{group_id}' not found"
            )));
        };
        if g.built_in {
            return Err(GroupError::Conflict(format!(
                "built-in group '{}' cannot be deleted",
                g.name
            )));
        }
        let has_children = self
            .groups
            .values()
            .any(|c| c.tenant_id == tenant_id && c.parent_id.as_deref() == Some(group_id));
        if has_children {
            return Err(GroupError::Conflict(
                "group has child groups; delete or re-parent children first".to_owned(),
            ));
        }
        let referenced_by_rule = self
            .assignment_rules
            .get(tenant_id)
            .is_some_and(|rules| rules.iter().any(|r| r.target_group_id == group_id));
        if referenced_by_rule {
            return Err(GroupError::Conflict(
                "group is targeted by an assignment rule; remove or retarget the rule first"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Thread-safe in-memory store for computer groups, assignment rules, and
/// managed computers.
#[derive(Debug, Default)]
pub struct GroupStore {
    inner: Tracked<GroupInner>,
    /// Enrolled devices, read from the enrolment tables. Never stored as
    /// management state.
    enrolled: std::sync::RwLock<BTreeMap<String, ManagedComputer>>,
}

impl GroupStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.inner, "group", groups, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.inner, "assignment_rules", assignment_rules, |k, _| {
                Some(k.clone())
            })
            .readable(),
            part!(self.inner, "computer", computers, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, GroupInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enrolled(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<String, ManagedComputer>> {
        self.enrolled.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the enrolled devices with what the enrolment tables hold now.
    pub(crate) fn set_enrolled(&self, computers: BTreeMap<String, ManagedComputer>) {
        *self
            .enrolled
            .write()
            .unwrap_or_else(PoisonError::into_inner) = computers;
    }

    /// Seeds the four built-in groups (`Default`, `Unmanaged`, `Staging`,
    /// `Relays`) and the undeletable catch-all assignment rule for `tenant_id`.
    pub fn seed_builtins_for_tenant(&self, tenant_id: &str, ids: [Uuid7; 5]) -> Vec<ComputerGroup> {
        let mut guard = self.lock();
        if guard
            .groups
            .values()
            .any(|g| g.tenant_id == tenant_id && g.built_in && g.name == "Default")
        {
            return guard
                .groups
                .values()
                .filter(|g| g.tenant_id == tenant_id)
                .cloned()
                .collect();
        }
        let default_id = ids[0].to_string();
        let specs = [
            (
                ids[0],
                "Default",
                "Catch-all group for new or unmatched computers.",
                false,
                EnforcementMode::Audit,
                true,
            ),
            (
                ids[1],
                "Unmanaged",
                "Agents removed from active management.",
                false,
                EnforcementMode::PassThrough,
                false,
            ),
            (
                ids[2],
                "Staging",
                "Hidden staging group for building and testing policies.",
                true,
                EnforcementMode::Audit,
                false,
            ),
            (
                ids[3],
                "Relays",
                "Relay and distribution server nodes.",
                false,
                EnforcementMode::Audit,
                false,
            ),
        ];
        let mut created = Vec::new();
        for (id, name, desc, staging, mode, auto_deploy) in specs {
            let g = ComputerGroup {
                id: id.to_string(),
                tenant_id: tenant_id.to_owned(),
                parent_id: None,
                name: name.to_owned(),
                description: desc.to_owned(),
                kind: GroupKind::Static,
                platform: Platform::Any,
                built_in: true,
                staging_only: staging,
                mode,
                poll_interval_secs: 300,
                allow_auto_in: !staging,
                allow_auto_out: !staging,
                auto_deploy_on_publish: auto_deploy,
                assigned_policy_ids: Vec::new(),
                membership_query: None,
                readiness_override: None,
                revision: 1,
            };
            guard.groups.insert(g.id.clone(), g.clone());
            created.push(g);
        }

        // Undeletable bottom catch-all rule: [all others] -> Default.
        guard
            .assignment_rules
            .entry(tenant_id.to_owned())
            .or_default()
            .push(AssignmentRule {
                id: ids[4].to_string(),
                tenant_id: tenant_id.to_owned(),
                priority: i32::MAX,
                name: "[all others]".to_owned(),
                condition_expr: String::new(),
                target_group_id: default_id,
                enabled: true,
                is_catchall: true,
            });

        created
    }

    /// Creates a new computer group inside `tenant_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_group(
        &self,
        id: Uuid7,
        tenant_id: String,
        parent_id: Option<String>,
        name: String,
        description: String,
        kind: GroupKind,
        platform: Platform,
        mode: EnforcementMode,
        membership_query: Option<String>,
    ) -> Result<ComputerGroup, GroupError> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(GroupError::Validation(
                "group name must be 1..=100 characters".to_owned(),
            ));
        }
        if let Some(ref q) = membership_query {
            pql::parse_and_validate(q, PqlDomain::Computer, &PermSet::all())
                .map_err(|e| GroupError::Validation(format!("invalid dynamic query: {e}")))?;
        }
        let mut guard = self.lock();
        if let Some(ref pid) = parent_id {
            let parent = guard
                .groups
                .get(pid)
                .filter(|g| g.tenant_id == tenant_id)
                .ok_or_else(|| GroupError::NotFound(format!("parent group '{pid}' not found")))?;
            if parent.staging_only {
                return Err(GroupError::Validation(
                    "cannot create child group under Staging".to_owned(),
                ));
            }
            let depth = group_depth(&guard.groups, pid) + 1;
            if depth >= MAX_GROUP_DEPTH {
                return Err(GroupError::Validation(format!(
                    "group hierarchy depth exceeds maximum of {MAX_GROUP_DEPTH}"
                )));
            }
        }
        if guard.groups.values().any(|g| {
            g.tenant_id == tenant_id
                && g.parent_id == parent_id
                && g.name.eq_ignore_ascii_case(&name)
        }) {
            return Err(GroupError::Conflict(format!(
                "sibling group '{name}' already exists"
            )));
        }
        let auto_deploy = mode == EnforcementMode::Audit;
        let group = ComputerGroup {
            id: id.to_string(),
            tenant_id,
            parent_id,
            name,
            description,
            kind,
            platform,
            built_in: false,
            staging_only: false,
            mode,
            poll_interval_secs: 300,
            allow_auto_in: true,
            allow_auto_out: true,
            auto_deploy_on_publish: auto_deploy,
            assigned_policy_ids: Vec::new(),
            membership_query,
            readiness_override: None,
            revision: 1,
        };
        guard.groups.insert(group.id.clone(), group.clone());
        Ok(group)
    }

    /// Validates and creates all groups in `items` atomically under one lock.
    /// If any item fails validation or conflicts, zero groups are committed and
    /// per-index errors are returned.
    pub fn create_groups_batch_atomic(
        &self,
        tenant_id: &str,
        items: Vec<NewGroupSpec>,
    ) -> Result<Vec<ComputerGroup>, Vec<Option<GroupError>>> {
        let mut guard = self.lock();
        let mut staged = guard.groups.clone();
        let mut created = Vec::with_capacity(items.len());
        let mut errors: Vec<Option<GroupError>> = vec![None; items.len()];
        let mut any_error = false;

        for (idx, spec) in items.into_iter().enumerate() {
            let NewGroupSpec {
                id,
                parent_id,
                name,
                description,
                kind,
                platform,
                mode,
                membership_query,
            } = spec;
            let trimmed = name.trim().to_owned();
            if trimmed.is_empty() || trimmed.chars().count() > 100 {
                errors[idx] = Some(GroupError::Validation(
                    "group name must be 1..=100 characters".to_owned(),
                ));
                any_error = true;
                continue;
            }
            if let Some(ref q) = membership_query
                && let Err(e) = pql::parse_and_validate(q, PqlDomain::Computer, &PermSet::all())
            {
                errors[idx] = Some(GroupError::Validation(format!(
                    "invalid dynamic query: {e}"
                )));
                any_error = true;
                continue;
            }
            if let Some(ref pid) = parent_id {
                let Some(parent) = staged.get(pid).filter(|g| g.tenant_id == tenant_id) else {
                    errors[idx] = Some(GroupError::NotFound(format!(
                        "parent group '{pid}' not found"
                    )));
                    any_error = true;
                    continue;
                };
                if parent.staging_only {
                    errors[idx] = Some(GroupError::Validation(
                        "cannot create child group under Staging".to_owned(),
                    ));
                    any_error = true;
                    continue;
                }
                let depth = group_depth(&staged, pid) + 1;
                if depth >= MAX_GROUP_DEPTH {
                    errors[idx] = Some(GroupError::Validation(format!(
                        "group hierarchy depth exceeds maximum of {MAX_GROUP_DEPTH}"
                    )));
                    any_error = true;
                    continue;
                }
            }
            if staged.values().any(|g| {
                g.tenant_id == tenant_id
                    && g.parent_id == parent_id
                    && g.name.eq_ignore_ascii_case(&trimmed)
            }) {
                errors[idx] = Some(GroupError::Conflict(format!(
                    "sibling group '{trimmed}' already exists"
                )));
                any_error = true;
                continue;
            }
            let auto_deploy = mode == EnforcementMode::Audit;
            let group = ComputerGroup {
                id: id.to_string(),
                tenant_id: tenant_id.to_owned(),
                parent_id,
                name: trimmed,
                description,
                kind,
                platform,
                built_in: false,
                staging_only: false,
                mode,
                poll_interval_secs: 300,
                allow_auto_in: true,
                allow_auto_out: true,
                auto_deploy_on_publish: auto_deploy,
                assigned_policy_ids: Vec::new(),
                membership_query,
                readiness_override: None,
                revision: 1,
            };
            staged.insert(group.id.clone(), group.clone());
            created.push(group);
        }

        if any_error {
            return Err(errors);
        }
        guard.groups = staged;
        Ok(created)
    }

    /// Every group of every tenant.
    pub(crate) fn all_groups(&self) -> Vec<ComputerGroup> {
        self.lock().groups.values().cloned().collect()
    }

    /// The tenant that owns `group_id`.
    pub(crate) fn group_tenant(&self, group_id: &str) -> Option<String> {
        self.lock()
            .groups
            .get(group_id)
            .map(|g| g.tenant_id.clone())
    }

    /// Adds a group that already exists in the enrolment tables. Its name
    /// gets a suffix if a sibling has it.
    pub(crate) fn adopt_group(
        &self,
        id: Uuid7,
        tenant_id: &str,
        parent_id: Option<String>,
        name: &str,
    ) {
        let mut guard = self.lock();
        let parent_id = parent_id.filter(|p| {
            guard
                .groups
                .get(p)
                .is_some_and(|g| g.tenant_id == tenant_id)
        });
        let base: String = name.chars().take(80).collect();
        let mut unique = base.clone();
        let mut n = 2_u32;
        while guard.groups.values().any(|g| {
            g.tenant_id == tenant_id
                && g.parent_id == parent_id
                && g.name.eq_ignore_ascii_case(&unique)
        }) {
            unique = format!("{base} ({n})");
            n = n.saturating_add(1);
        }
        let group = ComputerGroup {
            id: id.to_string(),
            tenant_id: tenant_id.to_owned(),
            parent_id,
            name: unique,
            description: "Created before the console managed enrolment groups.".to_owned(),
            kind: GroupKind::Static,
            platform: Platform::Any,
            built_in: false,
            staging_only: false,
            mode: EnforcementMode::Audit,
            poll_interval_secs: 300,
            allow_auto_in: true,
            allow_auto_out: true,
            auto_deploy_on_publish: true,
            assigned_policy_ids: Vec::new(),
            membership_query: None,
            readiness_override: None,
            revision: 1,
        };
        guard.groups.insert(group.id.clone(), group);
    }

    /// Lists all groups in `tenant_id`.
    #[must_use]
    pub fn list_groups(&self, tenant_id: &str) -> Vec<ComputerGroup> {
        self.lock()
            .groups
            .values()
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Looks up one group inside `tenant_id`.
    #[must_use]
    pub fn get_group(&self, tenant_id: &str, group_id: &str) -> Option<ComputerGroup> {
        self.lock()
            .groups
            .get(group_id)
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
    }

    /// Updates a group's attributes or assigned policies.
    #[allow(clippy::too_many_arguments)]
    pub fn update_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        name: Option<String>,
        description: Option<String>,
        mode: Option<EnforcementMode>,
        assigned_policy_ids: Option<Vec<String>>,
        allow_auto_in: Option<bool>,
        allow_auto_out: Option<bool>,
        expected_revision: Option<i64>,
    ) -> Result<ComputerGroup, GroupError> {
        let mut guard = self.lock();
        let g = guard
            .groups
            .get_mut(group_id)
            .filter(|g| g.tenant_id == tenant_id)
            .ok_or_else(|| GroupError::NotFound(format!("group '{group_id}' not found")))?;
        if let Some(exp) = expected_revision
            && g.revision != exp
        {
            return Err(GroupError::PreconditionFailed {
                current_revision: g.revision,
            });
        }
        if let Some(n) = name {
            let (is_built_in, parent_id) = {
                let g = guard
                    .groups
                    .get(group_id)
                    .filter(|g| g.tenant_id == tenant_id)
                    .ok_or_else(|| GroupError::NotFound(format!("group '{group_id}' not found")))?;
                (g.built_in, g.parent_id.clone())
            };
            if is_built_in {
                return Err(GroupError::Conflict(
                    "built-in group cannot be renamed".to_owned(),
                ));
            }
            let trimmed = n.trim().to_owned();
            if trimmed.is_empty() || trimmed.chars().count() > 100 {
                return Err(GroupError::Validation(
                    "group name must be 1..=100 characters".to_owned(),
                ));
            }
            let collision = guard.groups.values().any(|other| {
                other.id != group_id
                    && other.tenant_id == tenant_id
                    && other.parent_id == parent_id
                    && other.name.eq_ignore_ascii_case(&trimmed)
            });
            if collision {
                return Err(GroupError::Conflict(format!(
                    "sibling group '{trimmed}' already exists"
                )));
            }
            if let Some(g) = guard.groups.get_mut(group_id) {
                g.name = trimmed;
            }
        }
        let g = guard
            .groups
            .get_mut(group_id)
            .filter(|g| g.tenant_id == tenant_id)
            .ok_or_else(|| GroupError::NotFound(format!("group '{group_id}' not found")))?;
        if let Some(d) = description {
            g.description = d;
        }
        if let Some(m) = mode {
            g.mode = m;
            if m != EnforcementMode::Enforce {
                g.readiness_override = None;
            }
        }
        if let Some(p) = assigned_policy_ids {
            g.assigned_policy_ids = p;
        }
        if let Some(v) = allow_auto_in {
            g.allow_auto_in = v;
        }
        if let Some(v) = allow_auto_out {
            g.allow_auto_out = v;
        }
        g.revision += 1;
        Ok(g.clone())
    }

    /// Records why a group enforces without a readiness report.
    pub fn set_readiness_override(
        &self,
        tenant_id: &str,
        group_id: &str,
        decision: ReadinessOverride,
    ) {
        if let Some(g) = self
            .lock()
            .groups
            .get_mut(group_id)
            .filter(|g| g.tenant_id == tenant_id)
        {
            g.readiness_override = Some(decision);
        }
    }

    /// Whether the group may be deleted once it has no computers.
    ///
    /// # Errors
    ///
    /// The reason it may not.
    pub fn check_deletable(&self, tenant_id: &str, group_id: &str) -> Result<(), GroupError> {
        self.lock().check_deletable(tenant_id, group_id)
    }

    /// Deletes a group; refuses built-in groups or groups with members unless
    /// `force` is true (which moves members to `Default`).
    pub fn delete_group(
        &self,
        tenant_id: &str,
        group_id: &str,
        force: bool,
    ) -> Result<(), GroupError> {
        let mut guard = self.lock();
        guard.check_deletable(tenant_id, group_id)?;
        let enrolled = self
            .enrolled()
            .values()
            .filter(|c| c.tenant_id == tenant_id && c.primary_group_id == group_id)
            .count();
        if enrolled > 0 {
            return Err(GroupError::Conflict(format!(
                "group has {enrolled} enrolled computer(s); move them first, or pass force=true \
                 to move them to Default"
            )));
        }
        let member_ids: Vec<String> = guard
            .computers
            .values()
            .filter(|c| c.tenant_id == tenant_id && c.primary_group_id == group_id)
            .map(|c| c.id.clone())
            .collect();
        if !member_ids.is_empty() && !force {
            return Err(GroupError::Conflict(format!(
                "group has {} computer member(s); pass force=true to reassign to Default",
                member_ids.len()
            )));
        }
        if !member_ids.is_empty() {
            let default_id = guard
                .groups
                .values()
                .find(|g| g.tenant_id == tenant_id && g.built_in && g.name == "Default")
                .map(|g| g.id.clone())
                .unwrap_or_default();
            for cid in member_ids {
                if let Some(c) = guard.computers.get_mut(&cid) {
                    c.primary_group_id = default_id.clone();
                }
            }
        }
        guard.groups.remove(group_id);
        Ok(())
    }

    /// Clones a template tenant's groups into `dest_tenant_id`, preserving
    /// parent hierarchy and stripping the `Template-` prefix per #128.
    pub fn clone_template_groups(
        &self,
        template_tenant_id: &str,
        dest_tenant_id: &str,
        mut next_id: impl FnMut() -> Uuid7,
    ) -> Vec<ComputerGroup> {
        let mut guard = self.lock();
        let source: Vec<ComputerGroup> = guard
            .groups
            .values()
            .filter(|g| g.tenant_id == template_tenant_id && !g.built_in)
            .cloned()
            .collect();
        // Pre-allocate destination IDs for every source group so parent links
        // remain intact regardless of iteration order.
        let id_map: BTreeMap<String, String> = source
            .iter()
            .map(|src| (src.id.clone(), next_id().to_string()))
            .collect();
        let mut cloned = Vec::with_capacity(source.len());
        for src in source {
            let new_id = id_map
                .get(&src.id)
                .cloned()
                .unwrap_or_else(|| next_id().to_string());
            let new_parent = src
                .parent_id
                .as_ref()
                .and_then(|pid| id_map.get(pid).cloned());
            let base_name = src
                .name
                .strip_prefix("Template-")
                .unwrap_or(&src.name)
                .to_owned();
            // Ensure unique sibling name under the mapped parent.
            let mut new_name = base_name.clone();
            let mut suffix = 2_u32;
            while guard.groups.values().any(|g| {
                g.tenant_id == dest_tenant_id
                    && g.parent_id == new_parent
                    && g.name.eq_ignore_ascii_case(&new_name)
            }) {
                new_name = format!("{base_name}-{suffix}");
                suffix = suffix.saturating_add(1);
            }
            let g = ComputerGroup {
                id: new_id,
                tenant_id: dest_tenant_id.to_owned(),
                parent_id: new_parent,
                name: new_name,
                description: src.description,
                kind: src.kind,
                platform: src.platform,
                built_in: false,
                staging_only: src.staging_only,
                mode: src.mode,
                poll_interval_secs: src.poll_interval_secs,
                allow_auto_in: src.allow_auto_in,
                allow_auto_out: src.allow_auto_out,
                auto_deploy_on_publish: src.auto_deploy_on_publish,
                assigned_policy_ids: Vec::new(),
                membership_query: src.membership_query,
                readiness_override: None,
                revision: 1,
            };
            guard.groups.insert(g.id.clone(), g.clone());
            cloned.push(g);
        }
        cloned
    }

    /// Registers or updates a managed computer for testing and runtime tracking.
    pub fn upsert_computer(&self, computer: ManagedComputer) {
        self.lock().computers.insert(computer.id.clone(), computer);
    }

    /// Lists all computers in `tenant_id`.
    #[must_use]
    pub fn list_computers(&self, tenant_id: &str) -> Vec<ManagedComputer> {
        let mut all: Vec<ManagedComputer> = self
            .lock()
            .computers
            .values()
            .filter(|c| c.tenant_id == tenant_id)
            .cloned()
            .collect();
        all.extend(
            self.enrolled()
                .values()
                .filter(|c| c.tenant_id == tenant_id)
                .cloned(),
        );
        all
    }

    /// Returns one computer in `tenant_id`.
    #[must_use]
    pub fn get_computer(&self, tenant_id: &str, computer_id: &str) -> Option<ManagedComputer> {
        let stored = self.lock().computers.get(computer_id).cloned();
        stored
            .or_else(|| self.enrolled().get(computer_id).cloned())
            .filter(|c| c.tenant_id == tenant_id)
    }

    /// Prunes stale, offline, or disabled managed-computer inventory entries in
    /// `tenant_id` whose freshness timestamp (`last_checkin`, falling back to
    /// `enrolled_at` when never checked in) is strictly older than
    /// `retention_days` at `now_secs`.
    ///
    /// - `retention_days == 0` is treated as disabled and prunes nothing.
    /// - Active devices (`!disabled` with `connectivity` in `"online"` /
    ///   `"polling"`), entries without a [`DeviceStatus`] timestamp, and
    ///   entries with unparseable timestamps are NEVER pruned.
    /// - Any device covered by `holds` (tenant hold, active user hold, direct
    ///   device ID/hostname hold, or direct/ancestor group hold on primary or
    ///   additional groups) is NEVER pruned.
    pub(crate) fn prune_stale_computers(
        &self,
        tenant_id: &str,
        retention_days: u32,
        now_secs: i64,
        holds: &RetentionHoldSet,
    ) -> usize {
        if retention_days == 0 || holds.hold_all || holds.has_user_hold {
            return 0;
        }
        let cutoff_secs =
            now_secs.saturating_sub(i64::from(retention_days).saturating_mul(SECS_PER_DAY));
        let mut guard = self.lock();
        // Immutable scan first so `Tracked` does not mark the store dirty on no-op sweeps.
        let to_remove: Vec<String> = guard
            .computers
            .iter()
            .filter(|(_, c)| {
                c.tenant_id == tenant_id && is_prunable_computer(c, cutoff_secs, holds)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if to_remove.is_empty() {
            return 0;
        }
        for id in &to_remove {
            guard.computers.remove(id);
        }
        to_remove.len()
    }

    /// Sets every non-disabled group and computer in `tenant_id` to `Enforce`
    /// (for emergency lockdown), returning a snapshot of their exact previous
    /// modes so restore can revert cleanly (#135).
    pub fn apply_lockdown_snapshot(
        &self,
        tenant_id: &str,
    ) -> (
        BTreeMap<String, EnforcementMode>,
        BTreeMap<String, EnforcementMode>,
    ) {
        let mut guard = self.lock();
        let mut group_modes = BTreeMap::new();
        let mut computer_modes = BTreeMap::new();
        for g in guard.groups.values_mut() {
            if g.tenant_id == tenant_id && g.mode != EnforcementMode::PassThrough {
                group_modes.insert(g.id.clone(), g.mode);
                g.mode = EnforcementMode::Enforce;
                g.revision += 1;
            }
        }
        for c in guard.computers.values_mut() {
            if c.tenant_id == tenant_id && !c.disabled {
                computer_modes.insert(c.id.clone(), c.mode);
                c.mode = EnforcementMode::Enforce;
            }
        }
        (group_modes, computer_modes)
    }

    /// Restores exact pre-lockdown group and computer modes (#135).
    pub fn restore_lockdown_snapshot(
        &self,
        tenant_id: &str,
        group_modes: &BTreeMap<String, EnforcementMode>,
        computer_modes: &BTreeMap<String, EnforcementMode>,
    ) {
        let mut guard = self.lock();
        for (gid, &mode) in group_modes {
            if let Some(g) = guard
                .groups
                .get_mut(gid)
                .filter(|g| g.tenant_id == tenant_id)
            {
                g.mode = mode;
                g.revision += 1;
            }
        }
        for (cid, &mode) in computer_modes {
            if let Some(c) = guard
                .computers
                .get_mut(cid)
                .filter(|c| c.tenant_id == tenant_id)
            {
                c.mode = mode;
            }
        }
    }

    /// Lists ordered assignment rules for `tenant_id`.
    #[must_use]
    pub fn list_assignment_rules(&self, tenant_id: &str) -> Vec<AssignmentRule> {
        let mut rules = self
            .lock()
            .assignment_rules
            .get(tenant_id)
            .cloned()
            .unwrap_or_default();
        rules.sort_by_key(|r| (r.is_catchall, r.priority));
        rules
    }

    /// Replaces non-catchall assignment rules for `tenant_id` (always preserving
    /// the undeletable bottom catch-all rule). Validates every PQL expression
    /// and target group first.
    pub fn replace_assignment_rules(
        &self,
        tenant_id: &str,
        rules: Vec<AssignmentRule>,
    ) -> Result<Vec<AssignmentRule>, GroupError> {
        for r in &rules {
            if !r.is_catchall && !r.condition_expr.trim().is_empty() {
                pql::parse_and_validate(&r.condition_expr, PqlDomain::Computer, &PermSet::all())
                    .map_err(|e| {
                        GroupError::Validation(format!("rule '{}' invalid PQL: {e}", r.name))
                    })?;
            }
        }
        let mut guard = self.lock();
        for r in &rules {
            let Some(g) = guard
                .groups
                .get(&r.target_group_id)
                .filter(|g| g.tenant_id == tenant_id)
            else {
                return Err(GroupError::NotFound(format!(
                    "target group '{}' not found",
                    r.target_group_id
                )));
            };
            if g.staging_only {
                return Err(GroupError::Validation(
                    "assignment rule cannot target Staging group".to_owned(),
                ));
            }
        }
        let existing_catchall = guard
            .assignment_rules
            .get(tenant_id)
            .and_then(|list| list.iter().find(|r| r.is_catchall).cloned());

        let mut next_rules: Vec<AssignmentRule> =
            rules.into_iter().filter(|r| !r.is_catchall).collect();
        next_rules.sort_by_key(|r| r.priority);
        if let Some(catchall) = existing_catchall {
            next_rules.push(catchall);
        }
        guard
            .assignment_rules
            .insert(tenant_id.to_owned(), next_rules.clone());
        Ok(next_rules)
    }

    /// Simulates a proposed ordered list of assignment rules against all
    /// computers in `tenant_id` and returns the exact list of computers that
    /// would move (respecting `assignment_locked`, `allow_auto_out`, and
    /// `allow_auto_in`).
    pub fn preview_assignment_rules(
        &self,
        tenant_id: &str,
        proposed_rules: &[AssignmentRule],
        now_secs: i64,
    ) -> Result<Vec<AssignmentMovePreview>, GroupError> {
        let mut compiled = Vec::new();
        let mut ordered = proposed_rules.to_vec();
        ordered.sort_by_key(|r| (r.is_catchall, r.priority));

        for rule in ordered {
            if !rule.enabled {
                continue;
            }
            let expr = if rule.is_catchall || rule.condition_expr.trim().is_empty() {
                None
            } else {
                let q = pql::parse_and_validate(
                    &rule.condition_expr,
                    PqlDomain::Computer,
                    &PermSet::all(),
                )
                .map_err(|e| {
                    GroupError::Validation(format!("rule '{}' invalid PQL: {e}", rule.name))
                })?;
                q.filter
            };
            compiled.push((rule, expr));
        }

        let computers = self.list_computers(tenant_id);
        let guard = self.lock();
        // Validate every proposed rule's target group exists in `tenant_id`
        // (matching `replace_assignment_rules` validation).
        for (rule, _) in &compiled {
            let target_ok = guard
                .groups
                .get(&rule.target_group_id)
                .is_some_and(|g| g.tenant_id == tenant_id);
            if !target_ok {
                return Err(GroupError::NotFound(format!(
                    "target group '{}' not found in tenant",
                    rule.target_group_id
                )));
            }
        }
        let mut moves = Vec::new();
        for computer in &computers {
            if computer.assignment_locked {
                continue;
            }
            let src_allows_out = guard
                .groups
                .get(&computer.primary_group_id)
                .is_none_or(|g| g.allow_auto_out);
            if !src_allows_out {
                continue;
            }
            let record = computer.to_pql_map();
            for (rule, expr) in &compiled {
                let matched = match expr {
                    Some(e) => pql::eval_expr(e, &record, now_secs),
                    None => true,
                };
                if matched {
                    // "All others" collects computers a rule placed and no
                    // longer matches. One that enrolled into its group, or
                    // that somebody moved there, stays.
                    if rule.is_catchall
                        && computer.device.is_some()
                        && !computer.assignment_reason.starts_with(PLACED_BY_RULE)
                    {
                        break;
                    }
                    if rule.target_group_id != computer.primary_group_id {
                        let dst_allows_in = guard
                            .groups
                            .get(&rule.target_group_id)
                            .is_some_and(|g| g.allow_auto_in && !g.staging_only);
                        if dst_allows_in {
                            moves.push(AssignmentMovePreview {
                                computer_id: computer.id.clone(),
                                hostname: computer.hostname.clone(),
                                from_group_id: computer.primary_group_id.clone(),
                                to_group_id: rule.target_group_id.clone(),
                                matched_rule: rule.name.clone(),
                            });
                        }
                    }
                    break;
                }
            }
        }
        Ok(moves)
    }

    /// Computes the Resultant Set of Policy (RSoP) summary for a computer,
    /// combining global/prefix policies, parent group chain, primary group,
    /// and additional groups with "strictest mode wins" (#129).
    pub fn effective_policy(
        &self,
        tenant_id: &str,
        computer_id: &str,
        global_policies: &[(String, String, Option<i64>, Option<String>)],
    ) -> Result<EffectivePolicySummary, GroupError> {
        let computer = self
            .get_computer(tenant_id, computer_id)
            .ok_or_else(|| GroupError::NotFound(format!("computer '{computer_id}' not found")))?;
        let guard = self.lock();

        let mut sources = Vec::new();
        // An enrolled device reports the mode its policy gave it.
        let mut strictest = if computer.device.is_some() {
            EnforcementMode::PassThrough
        } else {
            computer.mode
        };

        // Collect parent chain from root group down to primary group.
        let mut chain = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cur = Some(computer.primary_group_id.clone());
        while let Some(gid) = cur {
            if !seen.insert(gid.clone()) {
                break;
            }
            if let Some(g) = guard.groups.get(&gid) {
                chain.push(g.clone());
                cur = g.parent_id.clone();
            } else {
                break;
            }
        }
        chain.reverse();

        let primary_name_lower = chain
            .last()
            .map(|g| g.name.to_ascii_lowercase())
            .unwrap_or_default();

        // 1. Global & global-prefix policies from ancestor tenants.
        for (src_tenant, pol_id, rev, prefix) in global_policies {
            match prefix {
                None => sources.push(EffectivePolicySource {
                    layer: "global".to_owned(),
                    source_id: src_tenant.clone(),
                    policy_id: pol_id.clone(),
                    revision_no: *rev,
                    inherited: true,
                    mode: EnforcementMode::Enforce,
                }),
                Some(pfx) if primary_name_lower.starts_with(&pfx.to_ascii_lowercase()) => {
                    sources.push(EffectivePolicySource {
                        layer: "global_prefix".to_owned(),
                        source_id: src_tenant.clone(),
                        policy_id: pol_id.clone(),
                        revision_no: *rev,
                        inherited: true,
                        mode: EnforcementMode::Enforce,
                    });
                }
                _ => {}
            }
        }

        // 2. Group chain (ancestors inherited, primary direct).
        let chain_len = chain.len();
        for (idx, g) in chain.iter().enumerate() {
            if g.mode > strictest {
                strictest = g.mode;
            }
            let inherited = idx + 1 < chain_len;
            for pol_id in &g.assigned_policy_ids {
                sources.push(EffectivePolicySource {
                    layer: if inherited {
                        "group_chain".to_owned()
                    } else {
                        "primary_group".to_owned()
                    },
                    source_id: g.id.clone(),
                    policy_id: pol_id.clone(),
                    revision_no: computer.desired_revisions.get(pol_id).copied(),
                    inherited,
                    mode: g.mode,
                });
            }
        }

        // 3. Additional policy groups (strictest mode wins).
        for ag_id in &computer.additional_group_ids {
            if let Some(g) = guard.groups.get(ag_id) {
                if g.mode > strictest {
                    strictest = g.mode;
                }
                for pol_id in &g.assigned_policy_ids {
                    sources.push(EffectivePolicySource {
                        layer: "additional_group".to_owned(),
                        source_id: g.id.clone(),
                        policy_id: pol_id.clone(),
                        revision_no: computer.desired_revisions.get(pol_id).copied(),
                        inherited: false,
                        mode: g.mode,
                    });
                }
            }
        }

        let sync_state = if computer.disabled {
            PolicySyncState::AgentDisabled
        } else if computer.desired_revisions.is_empty() && computer.applied_revisions.is_empty() {
            PolicySyncState::PolicyMissing
        } else if computer.applied_revisions.is_empty() {
            PolicySyncState::NewlyAdded
        } else if computer.applied_revisions == computer.desired_revisions {
            PolicySyncState::InSync
        } else {
            PolicySyncState::AwaitingLatest
        };

        Ok(EffectivePolicySummary {
            computer_id: computer.id.clone(),
            hostname: computer.hostname.clone(),
            primary_group_id: computer.primary_group_id.clone(),
            assignment_reason: computer.assignment_reason.clone(),
            effective_mode: strictest,
            sync_state,
            sources,
            desired_revisions: computer.desired_revisions.clone(),
            applied_revisions: computer.applied_revisions.clone(),
        })
    }
}

fn is_prunable_computer(c: &ManagedComputer, cutoff_secs: i64, holds: &RetentionHoldSet) -> bool {
    if holds.holds_device_or_groups(
        &c.id,
        Some(&c.hostname),
        Some(&c.primary_group_id),
        &c.additional_group_ids,
    ) {
        return false;
    }
    let Some(status) = c.device.as_ref() else {
        return false;
    };
    if !c.disabled && matches!(status.connectivity.as_str(), "online" | "polling") {
        return false;
    }
    if !c.disabled && !matches!(status.connectivity.as_str(), "stale" | "offline") {
        return false;
    }
    let freshness_secs = match status.last_checkin.as_deref() {
        Some(ts) => match parse_rfc3339_secs(ts) {
            Some(secs) => secs,
            None => return false,
        },
        None => match parse_rfc3339_secs(&status.enrolled_at) {
            Some(secs) => secs,
            None => return false,
        },
    };
    freshness_secs < cutoff_secs
}

fn parse_rfc3339_secs(raw: &str) -> Option<i64> {
    raw.trim()
        .parse::<jiff::Timestamp>()
        .ok()
        .map(jiff::Timestamp::as_second)
}

fn group_depth(groups: &BTreeMap<String, ComputerGroup>, start_id: &str) -> usize {
    let mut depth = 0usize;
    let mut cur = groups.get(start_id).and_then(|g| g.parent_id.as_deref());
    while let Some(pid) = cur {
        depth += 1;
        if depth > MAX_GROUP_DEPTH + 2 {
            break;
        }
        cur = groups.get(pid).and_then(|g| g.parent_id.as_deref());
    }
    depth
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_uuid(n: u8) -> Uuid7 {
        let mut bytes = [n; 16];
        bytes[6] = 0x70 | (n & 0x0f);
        bytes[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(bytes).unwrap()
    }

    #[test]
    fn assignment_rules_preview_and_rsop_strictest_mode_wins() {
        let store = GroupStore::default();
        let builtins = store.seed_builtins_for_tenant(
            "t1",
            [
                test_uuid(1),
                test_uuid(2),
                test_uuid(3),
                test_uuid(4),
                test_uuid(5),
            ],
        );
        let default_id = builtins[0].id.clone();

        // Built-in group cannot be deleted.
        assert!(matches!(
            store.delete_group("t1", &default_id, true),
            Err(GroupError::Conflict(_))
        ));

        let finance = store
            .create_group(
                test_uuid(10),
                "t1".to_owned(),
                None,
                "Finance WS".to_owned(),
                "Finance workstations".to_owned(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let strict_addon = store
            .create_group(
                test_uuid(11),
                "t1".to_owned(),
                None,
                "High Risk".to_owned(),
                "Strict addon".to_owned(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Enforce,
                None,
            )
            .unwrap();

        store.upsert_computer(ManagedComputer {
            id: "c1".to_owned(),
            tenant_id: "t1".to_owned(),
            primary_group_id: default_id.clone(),
            additional_group_ids: vec![strict_addon.id.clone()],
            hostname: "FIN-PC-01".to_owned(),
            domain: "corp.example".to_owned(),
            ou: "OU=Finance,OU=Workstations,DC=corp,DC=example".to_owned(),
            machine_type: "workstation".to_owned(),
            os_build: 26100,
            os_edition: "Windows 11 Enterprise".to_owned(),
            agent_version: "1.0.0".to_owned(),
            ip_address: "10.0.1.5".to_owned(),
            tags: vec!["finance".to_owned()],
            assignment_locked: false,
            assignment_reason: "initial".to_owned(),
            desired_revisions: BTreeMap::from([("pol-1".to_owned(), 2)]),
            applied_revisions: BTreeMap::from([("pol-1".to_owned(), 1)]),
            mode: EnforcementMode::Audit,
            disabled: false,
            hardware_uuid: None,
            hardware_serial: None,
            device: None,
        });

        let proposed = vec![AssignmentRule {
            id: "r1".to_owned(),
            tenant_id: "t1".to_owned(),
            priority: 10,
            name: "Finance OU".to_owned(),
            condition_expr: r#"computer.ou CONTAINS "OU=Finance""#.to_owned(),
            target_group_id: finance.id.clone(),
            enabled: true,
            is_catchall: false,
        }];
        let preview = store
            .preview_assignment_rules("t1", &proposed, 1_700_000_000)
            .unwrap();
        assert_eq!(preview.len(), 1);
        assert_eq!(preview[0].to_group_id, finance.id);
        assert_eq!(preview[0].matched_rule, "Finance OU");

        // RSoP merges additional group's Enforce mode over primary Audit mode.
        let rsop = store.effective_policy("t1", "c1", &[]).unwrap();
        assert_eq!(rsop.effective_mode, EnforcementMode::Enforce);
        assert_eq!(rsop.sync_state, PolicySyncState::AwaitingLatest);
    }

    #[test]
    fn group_atomic_batch_rollback_rename_collision_and_assignment_rule_delete_guard() {
        let store = GroupStore::default();
        store.seed_builtins_for_tenant(
            "t1",
            [
                test_uuid(1),
                test_uuid(2),
                test_uuid(3),
                test_uuid(4),
                test_uuid(5),
            ],
        );

        // Atomic batch with one invalid parent rolls back ALL items.
        let err = store
            .create_groups_batch_atomic(
                "t1",
                vec![
                    NewGroupSpec {
                        id: test_uuid(10),
                        parent_id: None,
                        name: "ValidFirst".to_owned(),
                        description: String::new(),
                        kind: GroupKind::Static,
                        platform: Platform::Windows,
                        mode: EnforcementMode::Audit,
                        membership_query: None,
                    },
                    NewGroupSpec {
                        id: test_uuid(11),
                        parent_id: Some("missing-parent".to_owned()),
                        name: "BadSecond".to_owned(),
                        description: String::new(),
                        kind: GroupKind::Static,
                        platform: Platform::Windows,
                        mode: EnforcementMode::Audit,
                        membership_query: None,
                    },
                ],
            )
            .unwrap_err();
        assert!(err[0].is_none());
        assert!(matches!(err[1], Some(GroupError::NotFound(_))));
        assert!(
            !store
                .list_groups("t1")
                .iter()
                .any(|g| g.name == "ValidFirst"),
            "atomic batch must not partially commit"
        );

        // Rename collision among siblings is rejected case-insensitively.
        let g1 = store
            .create_group(
                test_uuid(12),
                "t1".to_owned(),
                None,
                "Alpha".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        let g2 = store
            .create_group(
                test_uuid(13),
                "t1".to_owned(),
                None,
                "Beta".to_owned(),
                String::new(),
                GroupKind::Static,
                Platform::Windows,
                EnforcementMode::Audit,
                None,
            )
            .unwrap();
        assert!(matches!(
            store.update_group(
                "t1",
                &g2.id,
                Some("alpha".to_owned()),
                None,
                None,
                None,
                None,
                None,
                None,
            ),
            Err(GroupError::Conflict(_))
        ));

        // Assignment rule referencing g1 blocks deletion of g1.
        store
            .replace_assignment_rules(
                "t1",
                vec![AssignmentRule {
                    id: test_uuid(14).to_string(),
                    tenant_id: "t1".to_owned(),
                    priority: 10,
                    name: "Route to Alpha".to_owned(),
                    condition_expr: r#"computer.name = "PC1""#.to_owned(),
                    target_group_id: g1.id.clone(),
                    enabled: true,
                    is_catchall: false,
                }],
            )
            .unwrap();
        assert!(matches!(
            store.delete_group("t1", &g1.id, false),
            Err(GroupError::Conflict(_))
        ));
    }
}
