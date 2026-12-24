//! Base, supplemental, and multi-policy composition planner and versioning (#83).
//!
//! Decomposes Palisade policy hierarchies into Windows OS-native code integrity
//! policy units (`Base` and `Supplemental`), enforcing:
//! - the 32-active-policy slot budget on capped OS builds,
//! - deterministic GUID allocation and `BasePolicyID` linkage,
//! - strict `VersionEx` monotonicity (blocking signed-policy downgrades),
//! - supplemental deny prohibition (OS Code Integrity ignores Deny rules inside
//!   supplemental policies; denies are automatically hoisted to the base policy,
//!   routed to a standalone deny base, or rejected per configuration),
//! - supplemental option filtering and automatic Option 17 enablement on bases,
//! - PFN exclusivity across base + supplemental sets,
//! - down-level `SingleLegacy` (`SiPolicy.p7b`) folding, and
//! - deterministic plan diffing (`plan_diff`).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::codeintegrity::{LEGACY_ENTERPRISE_POLICY_TYPE_ID, RuleOption, VersionEx};
use palisade_core::{Guid, Mode, RuleId};
use serde::{Deserialize, Serialize};

use crate::model::{Action, PolicyDocument, Rule, RuleSet};
use crate::native::ci::ir::{
    CiPolicy, FileRule, FileRuleKind, Origin, PolicyFormat, PolicyType, SCENARIO_KERNEL,
    SCENARIO_USER, deterministic_guid,
};
use crate::native::ci::translate::{
    FileIdentityStore, OnUntranslatable, TargetProfile, TranslateOptions, TranslationProfile,
    translate_policy,
};
use crate::native::ci::xml::merge_policies;

/// Default maximum number of active code integrity policies on OS builds that
/// have not lifted the active policy limit (#83, #91).
pub const DEFAULT_ACTIVE_POLICY_CAP: usize = 32;

/// Code of the [`PlanDiagnostic`] for a rule the native policy leaves out.
pub const RULE_NOT_ENFORCED: &str = "rule_not_enforced_natively";

/// Canonical filename for legacy single-policy format (`SiPolicy.p7b`).
pub const LEGACY_POLICY_FILENAME: &str = "SiPolicy.p7b";

/// High-level kind of a compiled native policy unit (#83).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyUnitKind {
    /// Base policy (bases intersect on the endpoint).
    Base,
    /// Supplemental policy (unions with its parent base policy).
    Supplemental,
}

/// Specific operational role of a compiled native policy unit (#83).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyUnitRole {
    /// Primary allowlist base policy.
    AllowlistBase,
    /// Standalone deny/blocklist base policy (carries `Allow FileName="*"` in both scenarios).
    BlocklistBase,
    /// Supplemental policy widening a specific parent base.
    Supplemental,
    /// AppID tagging policy.
    AppIdTagging,
}

/// Multi-policy decomposition strategy (#83).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum PlanStrategy {
    /// Merge every layer into a single base policy (required for `SingleLegacy` and GPO).
    SingleBase,
    /// One org-wide allowlist base plus one supplemental per child layer/group (default).
    #[default]
    BasePlusSupplementals,
    /// Multiple intersecting bases (advanced; checks reachability across bases).
    LayeredBases,
}

/// Action taken when a supplemental policy layer contains Deny rules (#83).
///
/// OS Code Integrity ignores Deny rules inside supplemental policies.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum OnSupplementalDeny {
    /// Automatically move Deny rules (and referenced signers/EKUs) into the parent base policy.
    #[default]
    HoistToBase,
    /// Route supplemental Deny rules into a dedicated standalone blocklist base policy.
    SeparateDenyBase,
    /// Fail planning with [`PlanError::SupplementalContainsDeny`].
    Error,
}

/// Severity of a planner diagnostic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// Hard condition recorded when strict failure is disabled or informational error.
    Error,
    /// Operational or semantic warning (for example hoisted deny or mode mismatch).
    Warning,
    /// Informational planner note.
    Info,
}

/// One diagnostic emitted during multi-policy planning (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDiagnostic {
    /// Diagnostic severity.
    pub severity: DiagnosticSeverity,
    /// Stable machine code.
    pub code: String,
    /// Related policy unit name, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_name: Option<String>,
    /// The Palisade rule it is about, if it is about one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<RuleId>,
    /// Human-readable diagnostic explanation.
    pub message: String,
}

impl PlanDiagnostic {
    fn error(code: &'static str, unit_name: Option<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code: code.to_owned(),
            unit_name,
            rule_id: None,
            message: message.into(),
        }
    }

    fn warning(code: &'static str, unit_name: Option<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            code: code.to_owned(),
            unit_name,
            rule_id: None,
            message: message.into(),
        }
    }

    fn info(code: &'static str, unit_name: Option<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Info,
            code: code.to_owned(),
            unit_name,
            rule_id: None,
            message: message.into(),
        }
    }
}

/// Active-policy slot accounting for an endpoint target (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePolicyBudget {
    /// Number of Palisade-managed units in this plan.
    pub palisade_units: usize,
    /// Number of OS inbox policies active on the endpoint.
    pub inbox_policies: usize,
    /// Number of non-Palisade, non-inbox foreign policies reported on the endpoint.
    pub foreign_policies: usize,
    /// Total active policies (`palisade_units + inbox_policies + foreign_policies`).
    pub total_active: usize,
    /// Slot cap (`Some(32)` on capped builds, `None` when unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_limit: Option<usize>,
    /// Number of policies exceeding `slot_limit` (`0` when within budget).
    pub overflow: usize,
    /// Remaining available slots (`None` when unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_slots: Option<usize>,
}

impl ActivePolicyBudget {
    /// Computes slot usage for `palisade_units`, `inbox_policies`, `foreign_policies`,
    /// and an optional slot cap.
    #[must_use]
    pub fn compute(
        palisade_units: usize,
        inbox_policies: usize,
        foreign_policies: usize,
        slot_limit: Option<usize>,
    ) -> Self {
        let total_active = palisade_units
            .saturating_add(inbox_policies)
            .saturating_add(foreign_policies);
        let (overflow, remaining_slots) = match slot_limit {
            Some(cap) => (
                total_active.saturating_sub(cap),
                Some(cap.saturating_sub(total_active)),
            ),
            None => (0, None),
        };
        Self {
            palisade_units,
            inbox_policies,
            foreign_policies,
            total_active,
            slot_limit,
            overflow,
            remaining_slots,
        }
    }
}

/// One compiled policy unit inside a [`MultiPolicyPlan`] (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyUnit {
    /// `Base` or `Supplemental`.
    pub kind: PolicyUnitKind,
    /// Specific operational role (`AllowlistBase`, `BlocklistBase`, `Supplemental`, `AppIdTagging`).
    pub role: PolicyUnitRole,
    /// Logical unit name (for example `org-base` or `supplemental-engineering`).
    pub name: String,
    /// Compiled code integrity policy IR.
    pub policy: CiPolicy,
    /// Effective enforcement mode (`Audit` or `Enforce`).
    pub mode: Mode,
    /// Whether this unit is intended to be cryptographically signed (#85).
    pub signed: bool,
    /// Target deployment filename (`{GUID}.cip` or `SiPolicy.p7b`).
    pub filename: String,
    /// Whether deploying/activating this unit requires an endpoint reboot.
    pub requires_reboot: bool,
    /// Target OS capability profile this unit was planned for.
    pub target_profile: TargetProfile,
}

impl PolicyUnit {
    /// Returns the expected deployment filename for a [`CiPolicy`].
    #[must_use]
    pub fn canonical_filename(policy: &CiPolicy) -> String {
        match policy.format {
            PolicyFormat::SingleLegacy => LEGACY_POLICY_FILENAME.to_owned(),
            PolicyFormat::Multiple => format!("{}.cip", policy.policy_id.to_braced_upper()),
        }
    }
}

/// Complete multi-policy deployment plan produced by [`MultiPolicyPlanner`] (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiPolicyPlan {
    /// Strategy used to produce this plan.
    pub strategy: PlanStrategy,
    /// Target OS capability profile.
    pub target: TargetProfile,
    /// Ordered policy units (bases first, then supplementals).
    pub units: Vec<PolicyUnit>,
    /// Active-policy slot accounting.
    pub slot_usage: ActivePolicyBudget,
    /// Diagnostics emitted during planning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<PlanDiagnostic>,
    /// True if any unit in the plan requires a reboot to activate.
    pub requires_reboot: bool,
}

impl MultiPolicyPlan {
    /// Iterates over all base units in this plan.
    pub fn base_units(&self) -> impl Iterator<Item = &PolicyUnit> {
        self.units.iter().filter(|u| u.kind == PolicyUnitKind::Base)
    }

    /// Iterates over all supplemental units in this plan.
    pub fn supplemental_units(&self) -> impl Iterator<Item = &PolicyUnit> {
        self.units
            .iter()
            .filter(|u| u.kind == PolicyUnitKind::Supplemental)
    }

    /// Returns `true` if the active policy slot budget is exceeded.
    #[must_use]
    pub fn has_slot_overflow(&self) -> bool {
        self.slot_usage.overflow > 0
    }

    /// Looks up a policy unit by its `PolicyID` GUID.
    #[must_use]
    pub fn unit_by_id(&self, policy_id: Guid) -> Option<&PolicyUnit> {
        self.units.iter().find(|u| u.policy.policy_id == policy_id)
    }

    /// Computes a deterministic diff between `self` (old plan) and `new` (#83).
    #[must_use]
    pub fn diff(&self, new: &Self) -> PlanDiff {
        plan_diff(self, new)
    }
}

/// Change kind for one unit inside [`PlanDiff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitChangeKind {
    /// Newly added policy unit.
    Added,
    /// Removed policy unit.
    Removed,
    /// Existing policy unit whose version, options, or rules changed.
    Modified,
    /// Existing policy unit unchanged.
    Unchanged,
}

/// Diff entry for a single policy unit (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitDiff {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Unit name.
    pub name: String,
    /// Kind of change.
    pub change: UnitChangeKind,
    /// Previous version, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_version: Option<VersionEx>,
    /// New version, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_version: Option<VersionEx>,
    /// Count of added file rules.
    pub file_rules_added: usize,
    /// Count of removed file rules.
    pub file_rules_removed: usize,
    /// Count of added signers.
    pub signers_added: usize,
    /// Count of removed signers.
    pub signers_removed: usize,
    /// Whether this unit transition requires a reboot.
    pub requires_reboot: bool,
}

/// Structural diff between two [`MultiPolicyPlan`] snapshots (#83).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanDiff {
    /// Per-unit changes sorted by `PolicyID`.
    pub units: Vec<UnitDiff>,
    /// True if any added, modified, or removed unit requires a reboot.
    pub requires_reboot: bool,
}

/// Persistent version floor tracker preventing `VersionEx` downgrades (#83, #85).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionFloorRegistry {
    /// Highest deployed version per `PolicyID` GUID.
    pub floors: BTreeMap<Guid, VersionEx>,
}

impl VersionFloorRegistry {
    /// Creates an empty version floor registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `version` as the floor for `policy_id` if higher than any existing floor.
    pub fn record_deployed(&mut self, policy_id: Guid, version: VersionEx) {
        self.floors
            .entry(policy_id)
            .and_modify(|cur| {
                if version > *cur {
                    *cur = version;
                }
            })
            .or_insert(version);
    }

    /// Returns the highest recorded version for `policy_id`, if any.
    #[must_use]
    pub fn floor_for(&self, policy_id: Guid) -> Option<VersionEx> {
        self.floors.get(&policy_id).copied()
    }

    /// Verifies that `candidate` is strictly greater than any recorded floor for
    /// `policy_id` (or equal when `allow_equal` is `true` for unsigned policies).
    pub fn check_monotonic(
        &self,
        policy_id: Guid,
        candidate: VersionEx,
        signed: bool,
    ) -> Result<(), PlanError> {
        if let Some(floor) = self.floor_for(policy_id) {
            let violated = if signed {
                candidate <= floor
            } else {
                candidate < floor
            };
            if violated {
                return Err(PlanError::VersionRollback {
                    policy_id,
                    candidate,
                    highest_deployed: floor,
                    signed,
                });
            }
        }
        Ok(())
    }
}

/// Maps a Palisade policy major version and monotonic build counter onto a
/// four-part Windows `VersionEx` (`10.<major>.<counter_hi>.<counter_lo>`, #83).
#[must_use]
pub const fn map_palisade_version(palisade_major: u16, build_counter: u32) -> VersionEx {
    let build = ((build_counter >> 16) & 0xFFFF) as u16;
    let revision = (build_counter & 0xFFFF) as u16;
    VersionEx::new(10, palisade_major, build, revision)
}

/// One additional policy layer (child group, app bundle, or blocklist layer)
/// fed into [`MultiPolicyPlanner::plan_hierarchy`].
#[derive(Clone, Debug)]
pub struct PolicyLayerInput {
    /// Logical layer name (for example `engineering` or `blocklist-drivers`).
    pub name: String,
    /// Optional pre-compiled `CiPolicy` IR (used directly if present).
    pub ci_policy: Option<CiPolicy>,
    /// Optional Palisade policy document (translated when `ci_policy` is `None`).
    pub document: Option<PolicyDocument>,
    /// Desired enforcement mode for this layer (note: supplementals inherit base mode).
    pub mode: Mode,
    /// True if this layer is a standalone deny/blocklist base.
    pub is_blocklist_base: bool,
}

impl PolicyLayerInput {
    /// Creates a layer input backed by a Palisade [`PolicyDocument`].
    #[must_use]
    pub fn from_document(name: impl Into<String>, document: PolicyDocument, mode: Mode) -> Self {
        Self {
            name: name.into(),
            ci_policy: None,
            document: Some(document),
            mode,
            is_blocklist_base: false,
        }
    }

    /// Creates a layer input backed by an already-compiled [`CiPolicy`].
    #[must_use]
    pub fn from_ci_policy(
        name: impl Into<String>,
        ci_policy: CiPolicy,
        mode: Mode,
        is_blocklist_base: bool,
    ) -> Self {
        Self {
            name: name.into(),
            ci_policy: Some(ci_policy),
            document: None,
            mode,
            is_blocklist_base,
        }
    }
}

/// Configuration for [`MultiPolicyPlanner`].
#[derive(Clone, Debug)]
pub struct PlannerConfig {
    /// Tenant identifier used in deterministic GUID derivation.
    pub tenant_id: String,
    /// Multi-policy composition strategy.
    pub strategy: PlanStrategy,
    /// Target OS capability profile.
    pub target: TargetProfile,
    /// Enforcement mode for base policies.
    pub mode: Mode,
    /// Translation profile for Palisade documents.
    pub translation_profile: TranslationProfile,
    /// Untranslatable rule handling.
    pub on_untranslatable: OnUntranslatable,
    /// How to handle Deny rules discovered in supplemental layers.
    pub on_supplemental_deny: OnSupplementalDeny,
    /// Whether generated units are intended to be signed (#85).
    pub signed: bool,
    /// Enable Option 16 (rebootless update) where supported.
    pub update_no_reboot: bool,
    /// Palisade major version component for `VersionEx`.
    pub palisade_major: u16,
    /// Monotonic build counter component for `VersionEx`.
    pub build_counter: u32,
    /// Number of OS inbox policies active on the target endpoint.
    pub inbox_policy_count: usize,
    /// Number of foreign non-Palisade policies active on the target endpoint.
    pub foreign_policy_count: usize,
    /// If `true` (default), return `Err(PlanError::ActivePolicyLimitExceeded)` on overflow;
    /// if `false`, return the plan with `slot_usage.overflow > 0` and an error diagnostic.
    pub fail_on_slot_overflow: bool,
    /// Optional explicit version floor registry for monotonicity checks.
    pub version_floors: VersionFloorRegistry,
    /// When `true`, partition a single [`PolicyDocument`] by rule group/scope tags
    /// into base + supplemental units when calling [`MultiPolicyPlanner::plan_document`].
    pub partition_by_scope_tag: bool,
}

impl Default for PlannerConfig {
    fn default() -> Self {
        Self {
            tenant_id: "default-tenant".to_owned(),
            strategy: PlanStrategy::BasePlusSupplementals,
            target: TargetProfile::win11_24h2(),
            mode: Mode::Audit,
            translation_profile: TranslationProfile::default_standard(),
            on_untranslatable: OnUntranslatable::SkipAndWarn,
            on_supplemental_deny: OnSupplementalDeny::HoistToBase,
            signed: false,
            update_no_reboot: true,
            palisade_major: 1,
            build_counter: 1,
            inbox_policy_count: 1,
            foreign_policy_count: 0,
            fail_on_slot_overflow: true,
            version_floors: VersionFloorRegistry::new(),
            partition_by_scope_tag: true,
        }
    }
}

/// Errors returned by [`MultiPolicyPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// Active policy count exceeds the target OS cap (32 on capped builds).
    ActivePolicyLimitExceeded {
        /// Total active policies required.
        total_active: usize,
        /// Maximum supported on target.
        cap: usize,
        /// Number of Palisade units in the plan.
        palisade_units: usize,
    },
    /// Supplemental layer contained Deny rules while `OnSupplementalDeny::Error` was configured.
    SupplementalContainsDeny {
        /// Name of the supplemental layer.
        layer_name: String,
        /// Number of deny rules or denied signers found.
        deny_count: usize,
    },
    /// `VersionEx` monotonicity check failed (downgrade or equal version on signed policy).
    VersionRollback {
        /// Policy GUID.
        policy_id: Guid,
        /// Candidate version.
        candidate: VersionEx,
        /// Highest previously deployed version.
        highest_deployed: VersionEx,
        /// Whether the policy is signed.
        signed: bool,
    },
    /// Underlying translation or merge failure.
    CompileFailed(String),
    /// Layer input provided neither a `PolicyDocument` nor a `CiPolicy`.
    EmptyLayerInput(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActivePolicyLimitExceeded {
                total_active,
                cap,
                palisade_units,
            } => write!(
                f,
                "active policy count ({total_active}, including {palisade_units} Palisade units) exceeds the target OS cap of {cap}; merge supplementals into fewer units"
            ),
            Self::SupplementalContainsDeny {
                layer_name,
                deny_count,
            } => write!(
                f,
                "supplemental layer `{layer_name}` contains {deny_count} deny rule(s); OS code integrity ignores deny rules in supplemental policies"
            ),
            Self::VersionRollback {
                policy_id,
                candidate,
                highest_deployed,
                signed,
            } => write!(
                f,
                "{} policy {} version {} violates monotonicity (highest deployed: {})",
                if *signed { "signed" } else { "unsigned" },
                policy_id.to_braced_upper(),
                candidate,
                highest_deployed
            ),
            Self::CompileFailed(msg) => write!(f, "multi-policy compilation failed: {msg}"),
            Self::EmptyLayerInput(name) => {
                write!(
                    f,
                    "layer `{name}` has neither a PolicyDocument nor a CiPolicy"
                )
            }
        }
    }
}

impl std::error::Error for PlanError {}

/// Multi-policy planner decomposing Palisade policies into OS-native units (#83).
#[derive(Clone, Debug)]
pub struct MultiPolicyPlanner {
    config: PlannerConfig,
}

impl MultiPolicyPlanner {
    /// Creates a new planner with the given configuration.
    #[must_use]
    pub fn new(config: PlannerConfig) -> Self {
        Self { config }
    }

    /// Plans a single Palisade [`PolicyDocument`], automatically partitioning
    /// rules tagged with a scope/group suffix (for example `supplemental:<name>`
    /// or `group:<name>` in rule tags) into supplemental policy units while
    /// keeping all Deny rules in the base policy.
    pub fn plan_document(
        &self,
        doc: &PolicyDocument,
        store: &dyn FileIdentityStore,
    ) -> Result<MultiPolicyPlan, PlanError> {
        if !self.config.partition_by_scope_tag
            || self.config.strategy == PlanStrategy::SingleBase
            || self.config.target.single_legacy
        {
            return self.plan_hierarchy(doc, &[], store);
        }

        // Every rule stays in its own rule set: the set's scope and mode apply
        // to it, and a set the policy does not reference stays unused.
        let bucket = |name: Option<&str>| -> Vec<RuleSet> {
            doc.rule_sets
                .iter()
                .map(|rs| {
                    let mut rs = rs.clone();
                    rs.rules
                        .retain(|r| supplemental_bucket_tag(r).as_deref() == name);
                    rs
                })
                .collect()
        };
        let bucket_names: BTreeSet<String> = doc
            .rule_sets
            .iter()
            .filter(|rs| doc.policy.rule_sets.contains(&rs.id))
            .flat_map(|rs| &rs.rules)
            .filter_map(supplemental_bucket_tag)
            .collect();

        if bucket_names.is_empty() {
            return self.plan_hierarchy(doc, &[], store);
        }

        let mut base_doc = doc.clone();
        base_doc.rule_sets = bucket(None);

        let mut layers = Vec::with_capacity(bucket_names.len());
        for bucket_name in bucket_names {
            let mut layer_doc = doc.clone();
            layer_doc.policy.name = format!("{} ({bucket_name})", doc.policy.name);
            layer_doc.rule_sets = bucket(Some(&bucket_name));
            layers.push(PolicyLayerInput::from_document(
                bucket_name,
                layer_doc,
                self.config.mode,
            ));
        }

        self.plan_hierarchy(&base_doc, &layers, store)
    }

    /// Plans an explicit hierarchy consisting of a primary base [`PolicyDocument`]
    /// plus zero or more child/blocklist [`PolicyLayerInput`] layers (#83).
    pub fn plan_hierarchy(
        &self,
        base_doc: &PolicyDocument,
        layers: &[PolicyLayerInput],
        store: &dyn FileIdentityStore,
    ) -> Result<MultiPolicyPlan, PlanError> {
        let mut diagnostics = Vec::new();
        let version = map_palisade_version(self.config.palisade_major, self.config.build_counter);
        let base_id_str = base_doc.policy.id.0.to_string();
        let base_guid = self.allocate_guid(
            &base_id_str,
            PolicyUnitRole::AllowlistBase,
            self.config.mode,
        );

        let mut base_policy = self.translate_doc(
            base_doc,
            PolicyType::Base,
            base_guid,
            base_guid,
            self.config.mode,
            version,
            store,
            &mut diagnostics,
        )?;
        base_policy.friendly_name = base_doc.policy.name.clone();
        base_policy.set_policy_info(
            &base_policy.friendly_name.clone(),
            &base_guid.to_braced_upper(),
        );

        // SingleLegacy / SingleBase folding path
        if self.config.target.single_legacy || self.config.strategy == PlanStrategy::SingleBase {
            return self.plan_single_folded(
                base_policy,
                &base_doc.policy.name,
                layers,
                version,
                store,
                diagnostics,
            );
        }

        let mut extra_bases: Vec<(String, PolicyUnitRole, Mode, CiPolicy)> = Vec::new();
        let mut supplementals: Vec<(String, CiPolicy)> = Vec::new();
        let mut hoisted_deny_policies: Vec<CiPolicy> = Vec::new();

        for layer in layers {
            if layer.is_blocklist_base {
                let block_guid =
                    self.allocate_guid(&layer.name, PolicyUnitRole::BlocklistBase, layer.mode);
                let mut block_ci = self.compile_layer(
                    layer,
                    PolicyType::Base,
                    block_guid,
                    block_guid,
                    layer.mode,
                    version,
                    store,
                    &mut diagnostics,
                )?;
                ensure_allow_all_for_blocklist_base(&mut block_ci);
                block_ci.version = version;
                block_ci.policy_id = block_guid;
                block_ci.base_policy_id = block_guid;
                block_ci.policy_type = PolicyType::Base;
                extra_bases.push((
                    layer.name.clone(),
                    PolicyUnitRole::BlocklistBase,
                    layer.mode,
                    block_ci,
                ));
                continue;
            }

            match self.config.strategy {
                PlanStrategy::BasePlusSupplementals => {
                    if layer.mode != self.config.mode {
                        diagnostics.push(PlanDiagnostic::warning(
                            "supplemental_mode_inherited",
                            Some(layer.name.clone()),
                            format!(
                                "supplemental layer `{}` requested mode {:?}, but OS supplementals inherit their base policy's mode ({:?})",
                                layer.name, layer.mode, self.config.mode
                            ),
                        ));
                    }
                    let supp_guid = self.allocate_guid(
                        &layer.name,
                        PolicyUnitRole::Supplemental,
                        self.config.mode,
                    );
                    let mut supp_ci = self.compile_layer(
                        layer,
                        PolicyType::Supplemental,
                        supp_guid,
                        base_guid,
                        self.config.mode,
                        version,
                        store,
                        &mut diagnostics,
                    )?;
                    supp_ci.policy_type = PolicyType::Supplemental;
                    supp_ci.policy_id = supp_guid;
                    supp_ci.base_policy_id = base_guid;
                    supp_ci.version = version;

                    // Extract any Deny rules or denied signers from supplemental
                    let (extracted_denies, deny_count) =
                        extract_denies_from_supplemental(&mut supp_ci);
                    if deny_count > 0 {
                        match self.config.on_supplemental_deny {
                            OnSupplementalDeny::Error => {
                                return Err(PlanError::SupplementalContainsDeny {
                                    layer_name: layer.name.clone(),
                                    deny_count,
                                });
                            }
                            OnSupplementalDeny::HoistToBase => {
                                if let Some(deny_pol) = extracted_denies {
                                    base_policy = merge_policies(&[base_policy, deny_pol])
                                        .map_err(|e| PlanError::CompileFailed(e.to_string()))?;
                                }
                                diagnostics.push(PlanDiagnostic::warning(
                                    "supplemental_deny_hoisted",
                                    Some(layer.name.clone()),
                                    format!(
                                        "hoisted {deny_count} deny rule(s) from supplemental `{}` into base policy (OS code integrity ignores denies in supplemental policies)",
                                        layer.name
                                    ),
                                ));
                            }
                            OnSupplementalDeny::SeparateDenyBase => {
                                if let Some(deny_pol) = extracted_denies {
                                    hoisted_deny_policies.push(deny_pol);
                                }
                                diagnostics.push(PlanDiagnostic::warning(
                                    "supplemental_deny_routed_to_deny_base",
                                    Some(layer.name.clone()),
                                    format!(
                                        "routed {deny_count} deny rule(s) from supplemental `{}` into a standalone blocklist base policy",
                                        layer.name
                                    ),
                                ));
                            }
                        }
                    }

                    // Filter options to supplemental-allowed set only
                    let stripped = filter_supplemental_options(&mut supp_ci);
                    if !stripped.is_empty() {
                        diagnostics.push(PlanDiagnostic::info(
                            "supplemental_options_filtered",
                            Some(layer.name.clone()),
                            format!(
                                "removed {} base-only option(s) from supplemental `{}`",
                                stripped.len(),
                                layer.name
                            ),
                        ));
                    }

                    // Only emit non-empty supplemental (if all its rules were denies hoisted out, note it)
                    let has_any_allow = supp_ci
                        .file_rules
                        .iter()
                        .any(|r| r.kind == FileRuleKind::Allow)
                        || supp_ci.scenarios.iter().any(|s| {
                            !s.product_signers.allowed_signers.is_empty()
                                || !s.product_signers.file_rules_ref.is_empty()
                        });
                    if has_any_allow {
                        supplementals.push((layer.name.clone(), supp_ci));
                    } else {
                        diagnostics.push(PlanDiagnostic::info(
                            "empty_supplemental_omitted",
                            Some(layer.name.clone()),
                            format!(
                                "supplemental `{}` had no remaining allow rules after hoisting denies and was omitted",
                                layer.name
                            ),
                        ));
                    }
                }
                PlanStrategy::LayeredBases => {
                    let layer_guid =
                        self.allocate_guid(&layer.name, PolicyUnitRole::AllowlistBase, layer.mode);
                    let mut layer_ci = self.compile_layer(
                        layer,
                        PolicyType::Base,
                        layer_guid,
                        layer_guid,
                        layer.mode,
                        version,
                        store,
                        &mut diagnostics,
                    )?;
                    layer_ci.policy_type = PolicyType::Base;
                    layer_ci.policy_id = layer_guid;
                    layer_ci.base_policy_id = layer_guid;
                    layer_ci.version = version;
                    extra_bases.push((
                        layer.name.clone(),
                        PolicyUnitRole::AllowlistBase,
                        layer.mode,
                        layer_ci,
                    ));
                }
                PlanStrategy::SingleBase => unreachable!("handled above"),
            }
        }

        // If SeparateDenyBase collected hoisted denies, build one merged standalone deny base
        if !hoisted_deny_policies.is_empty() {
            let deny_guid = self.allocate_guid(
                &format!("{}-hoisted-denies", base_id_str),
                PolicyUnitRole::BlocklistBase,
                self.config.mode,
            );
            let mut merged_deny = merge_policies(&hoisted_deny_policies)
                .map_err(|e| PlanError::CompileFailed(e.to_string()))?;
            merged_deny.policy_type = PolicyType::Base;
            merged_deny.format = PolicyFormat::Multiple;
            merged_deny.policy_id = deny_guid;
            merged_deny.base_policy_id = deny_guid;
            merged_deny.version = version;
            merged_deny.friendly_name = format!("{} Hoisted Blocklist", base_doc.policy.name);
            merged_deny.set_policy_info(
                &merged_deny.friendly_name.clone(),
                &deny_guid.to_braced_upper(),
            );
            apply_base_mode_options(
                &mut merged_deny,
                self.config.mode,
                self.config.signed,
                self.config.update_no_reboot,
            );
            ensure_allow_all_for_blocklist_base(&mut merged_deny);
            extra_bases.push((
                "hoisted-deny-base".to_owned(),
                PolicyUnitRole::BlocklistBase,
                self.config.mode,
                merged_deny,
            ));
        }

        // Ensure base sets Option 17 when supplementals exist
        if !supplementals.is_empty() {
            base_policy
                .options
                .insert(RuleOption::EnabledAllowSupplementalPolicies);
        }

        // PFN exclusivity check across base + all supplementals (#83)
        check_pfn_exclusivity_across_family(&base_policy, &supplementals, &mut diagnostics);

        // LayeredBases reachability check (#83)
        if self.config.strategy == PlanStrategy::LayeredBases {
            let allow_bases: Vec<(&str, &CiPolicy)> =
                std::iter::once((base_doc.policy.name.as_str(), &base_policy))
                    .chain(
                        extra_bases
                            .iter()
                            .filter(|(_, role, _, _)| *role == PolicyUnitRole::AllowlistBase)
                            .map(|(n, _, _, p)| (n.as_str(), p)),
                    )
                    .collect();
            if allow_bases.len() > 1 {
                check_layered_base_reachability(&allow_bases, &mut diagnostics);
            }
        }

        // Build final unit list and enforce version monotonicity
        let mut units = Vec::new();
        let primary_unit = self.finalize_unit(
            PolicyUnitKind::Base,
            PolicyUnitRole::AllowlistBase,
            base_doc.policy.name.clone(),
            base_policy,
            self.config.mode,
        )?;
        units.push(primary_unit);

        for (name, role, mode, pol) in extra_bases {
            let unit = self.finalize_unit(PolicyUnitKind::Base, role, name, pol, mode)?;
            units.push(unit);
        }
        for (name, pol) in supplementals {
            let unit = self.finalize_unit(
                PolicyUnitKind::Supplemental,
                PolicyUnitRole::Supplemental,
                name,
                pol,
                self.config.mode,
            )?;
            units.push(unit);
        }

        self.finish_plan(units, diagnostics)
    }

    fn plan_single_folded(
        &self,
        mut base_policy: CiPolicy,
        base_name: &str,
        layers: &[PolicyLayerInput],
        version: VersionEx,
        store: &dyn FileIdentityStore,
        mut diagnostics: Vec<PlanDiagnostic>,
    ) -> Result<MultiPolicyPlan, PlanError> {
        let mut to_merge = vec![base_policy.clone()];
        for layer in layers {
            let mut layer_ci = self.compile_layer(
                layer,
                PolicyType::Base,
                base_policy.policy_id,
                base_policy.policy_id,
                self.config.mode,
                version,
                store,
                &mut diagnostics,
            )?;
            if layer.is_blocklist_base {
                // Strip allow-all rules before folding a blocklist into an allowlist base (#83, #87)
                strip_allow_all_rules(&mut layer_ci);
            }
            to_merge.push(layer_ci);
        }

        if to_merge.len() > 1 {
            base_policy =
                merge_policies(&to_merge).map_err(|e| PlanError::CompileFailed(e.to_string()))?;
        }

        if self.config.target.single_legacy {
            base_policy.format = PolicyFormat::SingleLegacy;
            base_policy.policy_type = PolicyType::Base;
            base_policy.policy_id = LEGACY_ENTERPRISE_POLICY_TYPE_ID;
            base_policy.base_policy_id = LEGACY_ENTERPRISE_POLICY_TYPE_ID;
            base_policy.legacy_policy_type_id = Some(LEGACY_ENTERPRISE_POLICY_TYPE_ID);
            base_policy
                .options
                .remove(&RuleOption::EnabledAllowSupplementalPolicies);
            if !layers.is_empty() {
                diagnostics.push(PlanDiagnostic::info(
                    "single_legacy_folded",
                    Some(base_name.to_owned()),
                    format!(
                        "folded {} layer(s) into a single legacy SiPolicy.p7b for down-level target `{}`",
                        layers.len(),
                        self.config.target.name
                    ),
                ));
            }
        }

        base_policy.version = version;
        let unit = self.finalize_unit(
            PolicyUnitKind::Base,
            PolicyUnitRole::AllowlistBase,
            base_name.to_owned(),
            base_policy,
            self.config.mode,
        )?;

        self.finish_plan(vec![unit], diagnostics)
    }

    fn finish_plan(
        &self,
        units: Vec<PolicyUnit>,
        mut diagnostics: Vec<PlanDiagnostic>,
    ) -> Result<MultiPolicyPlan, PlanError> {
        let slot_limit = if self.config.target.supports_unlimited_policies {
            None
        } else {
            Some(DEFAULT_ACTIVE_POLICY_CAP)
        };
        let slot_usage = ActivePolicyBudget::compute(
            units.len(),
            self.config.inbox_policy_count,
            self.config.foreign_policy_count,
            slot_limit,
        );

        if slot_usage.overflow > 0 {
            if self.config.fail_on_slot_overflow {
                return Err(PlanError::ActivePolicyLimitExceeded {
                    total_active: slot_usage.total_active,
                    cap: slot_limit.unwrap_or(DEFAULT_ACTIVE_POLICY_CAP),
                    palisade_units: slot_usage.palisade_units,
                });
            }
            diagnostics.push(PlanDiagnostic::error(
                "active_policy_slot_overflow",
                None,
                format!(
                    "active policy count ({}) exceeds OS cap ({}) by {} slot(s); merge supplementals",
                    slot_usage.total_active,
                    slot_limit.unwrap_or(DEFAULT_ACTIVE_POLICY_CAP),
                    slot_usage.overflow
                ),
            ));
        }

        let requires_reboot = units.iter().any(|u| u.requires_reboot);
        Ok(MultiPolicyPlan {
            strategy: self.config.strategy,
            target: self.config.target.clone(),
            units,
            slot_usage,
            diagnostics,
            requires_reboot,
        })
    }

    fn finalize_unit(
        &self,
        kind: PolicyUnitKind,
        role: PolicyUnitRole,
        name: String,
        mut policy: CiPolicy,
        mode: Mode,
    ) -> Result<PolicyUnit, PlanError> {
        if self.config.signed {
            policy.options.remove(&RuleOption::EnabledUnsignedPolicy);
        } else {
            policy.options.insert(RuleOption::EnabledUnsignedPolicy);
        }
        self.config.version_floors.check_monotonic(
            policy.policy_id,
            policy.version,
            self.config.signed,
        )?;

        let filename = PolicyUnit::canonical_filename(&policy);
        let requires_reboot =
            unit_requires_reboot(&policy, self.config.signed, &self.config.target);

        Ok(PolicyUnit {
            kind,
            role,
            name,
            policy,
            mode,
            signed: self.config.signed,
            filename,
            requires_reboot,
            target_profile: self.config.target.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_layer(
        &self,
        layer: &PolicyLayerInput,
        policy_type: PolicyType,
        policy_id: Guid,
        base_policy_id: Guid,
        mode: Mode,
        version: VersionEx,
        store: &dyn FileIdentityStore,
        diagnostics: &mut Vec<PlanDiagnostic>,
    ) -> Result<CiPolicy, PlanError> {
        if let Some(ci) = &layer.ci_policy {
            let mut pol = ci.clone();
            pol.policy_type = policy_type;
            pol.policy_id = policy_id;
            pol.base_policy_id = base_policy_id;
            pol.version = version;
            return Ok(pol);
        }
        if let Some(doc) = &layer.document {
            return self.translate_doc(
                doc,
                policy_type,
                policy_id,
                base_policy_id,
                mode,
                version,
                store,
                diagnostics,
            );
        }
        Err(PlanError::EmptyLayerInput(layer.name.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn translate_doc(
        &self,
        doc: &PolicyDocument,
        policy_type: PolicyType,
        policy_id: Guid,
        base_policy_id: Guid,
        mode: Mode,
        version: VersionEx,
        store: &dyn FileIdentityStore,
        diagnostics: &mut Vec<PlanDiagnostic>,
    ) -> Result<CiPolicy, PlanError> {
        let opts = TranslateOptions {
            mode,
            profile: self.config.translation_profile.clone(),
            target: self.config.target.clone(),
            on_untranslatable: self.config.on_untranslatable,
            policy_id: Some(policy_id),
            base_policy_id: Some(base_policy_id),
            policy_type,
            unsigned_policy: !self.config.signed,
            update_no_reboot: self.config.update_no_reboot,
            ..TranslateOptions::default()
        };
        let (mut ci, report) = translate_policy(doc, store, &opts)
            .map_err(|e| PlanError::CompileFailed(e.to_string()))?;
        // A rule the native policy leaves out must show in the plan (ADR 0002).
        diagnostics.extend(report.untranslatable.iter().map(|r| {
            let mut diagnostic = PlanDiagnostic::warning(
                RULE_NOT_ENFORCED,
                Some(doc.policy.name.clone()),
                format!(
                    "rule {} is not in the native policy: {}; {}",
                    r.palisade_rule_id, r.reason, r.suggestion
                ),
            );
            diagnostic.rule_id = Some(r.palisade_rule_id);
            diagnostic
        }));
        ci.version = version;
        Ok(ci)
    }

    fn allocate_guid(&self, logical_id: &str, role: PolicyUnitRole, mode: Mode) -> Guid {
        let role_str = match role {
            PolicyUnitRole::AllowlistBase => "base",
            PolicyUnitRole::BlocklistBase => "blocklist_base",
            PolicyUnitRole::Supplemental => "supplemental",
            PolicyUnitRole::AppIdTagging => "appid_tagging",
        };
        let mode_str = match mode {
            Mode::Enforce => "enforce",
            _ => "audit",
        };
        deterministic_guid(&format!(
            "palisade:native:unit:{}:{}:{}:{}",
            self.config.tenant_id, logical_id, role_str, mode_str
        ))
    }
}

/// Computes a structural diff between `old` and `new` plans (#83).
#[must_use]
pub fn plan_diff(old: &MultiPolicyPlan, new: &MultiPolicyPlan) -> PlanDiff {
    let old_map: BTreeMap<Guid, &PolicyUnit> =
        old.units.iter().map(|u| (u.policy.policy_id, u)).collect();
    let new_map: BTreeMap<Guid, &PolicyUnit> =
        new.units.iter().map(|u| (u.policy.policy_id, u)).collect();

    let mut all_ids: BTreeSet<Guid> = old_map.keys().copied().collect();
    all_ids.extend(new_map.keys().copied());

    let mut units = Vec::with_capacity(all_ids.len());
    for id in all_ids {
        match (old_map.get(&id), new_map.get(&id)) {
            (None, Some(n)) => {
                units.push(UnitDiff {
                    policy_id: id,
                    name: n.name.clone(),
                    change: UnitChangeKind::Added,
                    old_version: None,
                    new_version: Some(n.policy.version),
                    file_rules_added: n.policy.file_rules.len(),
                    file_rules_removed: 0,
                    signers_added: n.policy.signers.len(),
                    signers_removed: 0,
                    requires_reboot: n.requires_reboot || n.signed,
                });
            }
            (Some(o), None) => {
                units.push(UnitDiff {
                    policy_id: id,
                    name: o.name.clone(),
                    change: UnitChangeKind::Removed,
                    old_version: Some(o.policy.version),
                    new_version: None,
                    file_rules_added: 0,
                    file_rules_removed: o.policy.file_rules.len(),
                    signers_added: 0,
                    signers_removed: o.policy.signers.len(),
                    requires_reboot: o.signed || o.policy.format == PolicyFormat::SingleLegacy,
                });
            }
            (Some(o), Some(n)) => {
                let added_rules = n
                    .policy
                    .file_rules
                    .iter()
                    .filter(|nr| !o.policy.file_rules.iter().any(|or| or.semantically_eq(nr)))
                    .count();
                let removed_rules = o
                    .policy
                    .file_rules
                    .iter()
                    .filter(|or| !n.policy.file_rules.iter().any(|nr| nr.semantically_eq(or)))
                    .count();
                let added_signers = n
                    .policy
                    .signers
                    .iter()
                    .filter(|ns| !o.policy.signers.iter().any(|os| os.same_identity(ns)))
                    .count();
                let removed_signers = o
                    .policy
                    .signers
                    .iter()
                    .filter(|os| !n.policy.signers.iter().any(|ns| ns.same_identity(os)))
                    .count();

                let modified = o.policy.version != n.policy.version
                    || o.policy.options != n.policy.options
                    || added_rules > 0
                    || removed_rules > 0
                    || added_signers > 0
                    || removed_signers > 0;
                let change = if modified {
                    UnitChangeKind::Modified
                } else {
                    UnitChangeKind::Unchanged
                };
                units.push(UnitDiff {
                    policy_id: id,
                    name: n.name.clone(),
                    change,
                    old_version: Some(o.policy.version),
                    new_version: Some(n.policy.version),
                    file_rules_added: added_rules,
                    file_rules_removed: removed_rules,
                    signers_added: added_signers,
                    signers_removed: removed_signers,
                    requires_reboot: modified && n.requires_reboot,
                });
            }
            (None, None) => {}
        }
    }

    let requires_reboot = units.iter().any(|u| u.requires_reboot);
    PlanDiff {
        units,
        requires_reboot,
    }
}

/// Checks whether a [`FileRule`] is an allow-all (`FileName="*"`) rule used by
/// standalone deny/blocklist bases (#83, #87).
#[must_use]
pub fn is_allow_all_rule(rule: &FileRule) -> bool {
    rule.kind == FileRuleKind::Allow
        && rule.file_name.as_deref() == Some("*")
        && rule.hash.is_none()
        && rule.file_path.is_none()
        && rule.package_family_name.is_none()
        && rule.internal_name.is_none()
        && rule.file_description.is_none()
        && rule.product_name.is_none()
        && rule.app_ids.is_none()
        && rule.maximum_file_version.is_none()
        && rule
            .minimum_file_version
            .is_none_or(|v| v == VersionEx::ZERO)
}

/// Strips allow-all (`FileName="*"`) rules from `policy` and removes dangling
/// `FileRuleRef` entries referencing them (#83, #87).
pub fn strip_allow_all_rules(policy: &mut CiPolicy) -> usize {
    let removed_ids: BTreeSet<String> = policy
        .file_rules
        .iter()
        .filter(|r| is_allow_all_rule(r))
        .map(|r| r.id.clone())
        .collect();
    if removed_ids.is_empty() {
        return 0;
    }
    policy.file_rules.retain(|r| !removed_ids.contains(&r.id));
    for sc in &mut policy.scenarios {
        sc.product_signers
            .file_rules_ref
            .retain(|id| !removed_ids.contains(id));
        sc.test_signers
            .file_rules_ref
            .retain(|id| !removed_ids.contains(id));
        sc.test_signing_signers
            .file_rules_ref
            .retain(|id| !removed_ids.contains(id));
    }
    removed_ids.len()
}

/// Ensures a standalone deny/blocklist base carries `ID_ALLOW_A_1` (kernel) and
/// `ID_ALLOW_A_2` (user) `Allow FileName="*"` rules so non-blocked files pass (#83, #87).
pub fn ensure_allow_all_for_blocklist_base(policy: &mut CiPolicy) {
    let ensure_scenario = |pol: &mut CiPolicy, scenario_val: u32, rule_id: &str| {
        let already = pol.scenarios.iter().any(|sc| {
            sc.value == scenario_val
                && sc.product_signers.file_rules_ref.iter().any(|rid| {
                    pol.file_rules
                        .iter()
                        .any(|r| r.id == *rid && is_allow_all_rule(r))
                })
        });
        if already {
            return;
        }
        // An imported policy may already use the ID for another rule.
        let mut rule_id = rule_id.to_owned();
        while pol.file_rules.iter().any(|r| r.id == rule_id) {
            rule_id.push_str("_0");
        }
        let mut allow_all = FileRule::new(rule_id.clone(), FileRuleKind::Allow);
        allow_all.friendly_name = Some("Allow all (blocklist base)".to_owned());
        allow_all.file_name = Some("*".to_owned());
        allow_all.origin = Origin::ImportedBlocklist;
        pol.file_rules.push(allow_all);
        if let Some(sc) = pol.scenarios.iter_mut().find(|s| s.value == scenario_val) {
            sc.product_signers.file_rules_ref.push(rule_id);
        }
    };

    ensure_scenario(policy, SCENARIO_KERNEL, "ID_ALLOW_A_1");
    ensure_scenario(policy, SCENARIO_USER, "ID_ALLOW_A_2");
}

fn supplemental_bucket_tag(rule: &Rule) -> Option<String> {
    if matches!(rule.action, Action::Deny(_)) {
        for tag in &rule.metadata.tags {
            if let Some(rest) = tag.strip_prefix("supplemental:")
                && !rest.is_empty()
            {
                return Some(rest.to_owned());
            }
        }
        return None;
    }
    for tag in &rule.metadata.tags {
        if let Some(rest) = tag
            .strip_prefix("supplemental:")
            .or_else(|| tag.strip_prefix("group:"))
            && !rest.is_empty()
        {
            return Some(rest.to_owned());
        }
    }
    None
}

fn unit_requires_reboot(policy: &CiPolicy, signed: bool, target: &TargetProfile) -> bool {
    if policy.format == PolicyFormat::SingleLegacy {
        return true;
    }
    if !policy
        .options
        .contains(&RuleOption::EnabledUpdatePolicyNoReboot)
    {
        return true;
    }
    // Win11 < 24H2 (build 26100) with HVCI + signed base requires reboot (#85, #91)
    if signed
        && policy.policy_type == PolicyType::Base
        && !policy.hvci_options.is_empty()
        && target.os_build < 26100
    {
        return true;
    }
    false
}

fn apply_base_mode_options(policy: &mut CiPolicy, mode: Mode, signed: bool, no_reboot: bool) {
    policy.options.insert(RuleOption::EnabledUmci);
    match mode {
        Mode::Enforce => {
            policy.options.remove(&RuleOption::EnabledAuditMode);
        }
        _ => {
            policy.options.insert(RuleOption::EnabledAuditMode);
        }
    }
    if signed {
        policy.options.remove(&RuleOption::EnabledUnsignedPolicy);
    } else {
        policy.options.insert(RuleOption::EnabledUnsignedPolicy);
    }
    if no_reboot {
        policy
            .options
            .insert(RuleOption::EnabledUpdatePolicyNoReboot);
    }
}

fn filter_supplemental_options(policy: &mut CiPolicy) -> Vec<RuleOption> {
    let mut removed = Vec::new();
    policy.options.retain(|opt| {
        if opt.allowed_in_supplemental() {
            true
        } else {
            removed.push(*opt);
            false
        }
    });
    removed
}

/// Extracts all Deny file rules and denied signers out of a supplemental policy
/// into a standalone [`CiPolicy`] fragment suitable for merging into the base
/// policy or into a separate deny base.
fn extract_denies_from_supplemental(supp: &mut CiPolicy) -> (Option<CiPolicy>, usize) {
    let deny_rule_ids: BTreeSet<String> = supp
        .file_rules
        .iter()
        .filter(|r| r.kind == FileRuleKind::Deny)
        .map(|r| r.id.clone())
        .collect();

    let mut denied_signer_ids: BTreeSet<String> = BTreeSet::new();
    let mut deny_count = deny_rule_ids.len();
    for sc in &supp.scenarios {
        for ds in &sc.product_signers.denied_signers {
            denied_signer_ids.insert(ds.signer_id.clone());
            deny_count = deny_count.saturating_add(1);
        }
    }

    if deny_count == 0 {
        return (None, 0);
    }

    let mut deny_pol = CiPolicy::new_base(
        supp.policy_id,
        format!("{} (hoisted denies)", supp.friendly_name),
    );
    deny_pol.options.clear();

    // Collect FileAttribRefs, exceptions and EKUs referenced by denied signers
    let mut needed_attribs: BTreeSet<String> = supp
        .scenarios
        .iter()
        .flat_map(|sc| &sc.product_signers.denied_signers)
        .flat_map(|d| d.except_allow_rules.iter().cloned())
        .collect();
    let mut needed_ekus: BTreeSet<String> = BTreeSet::new();
    for signer in &supp.signers {
        if denied_signer_ids.contains(&signer.id) {
            deny_pol.signers.push(signer.clone());
            for fa in &signer.file_attrib_refs {
                needed_attribs.insert(fa.clone());
            }
            for eku in &signer.cert_ekus {
                needed_ekus.insert(eku.clone());
            }
        }
    }
    for eku in &supp.ekus {
        if needed_ekus.contains(&eku.id) {
            deny_pol.ekus.push(eku.clone());
        }
    }
    for rule in &supp.file_rules {
        if deny_rule_ids.contains(&rule.id) || needed_attribs.contains(&rule.id) {
            deny_pol.file_rules.push(rule.clone());
        }
    }
    // The base may define a macro of the same name otherwise.
    if deny_pol.file_rules.iter().any(|r| r.app_ids.is_some()) {
        deny_pol.macros.clone_from(&supp.macros);
    }

    // Move scenario references
    for sc in &mut supp.scenarios {
        let moved_refs: Vec<String> = sc
            .product_signers
            .file_rules_ref
            .iter()
            .filter(|id| deny_rule_ids.contains(*id))
            .cloned()
            .collect();
        let moved_denied_signers = std::mem::take(&mut sc.product_signers.denied_signers);
        sc.product_signers
            .file_rules_ref
            .retain(|id| !deny_rule_ids.contains(id));

        if let Some(dst) = deny_pol.scenarios.iter_mut().find(|d| d.value == sc.value) {
            dst.product_signers.file_rules_ref.extend(moved_refs);
            dst.product_signers
                .denied_signers
                .extend(moved_denied_signers);
        }
    }

    // Remove Deny rules from supplemental's FileRules
    supp.file_rules.retain(|r| !deny_rule_ids.contains(&r.id));

    (Some(deny_pol), deny_count)
}

fn check_pfn_exclusivity_across_family(
    base: &CiPolicy,
    supplementals: &[(String, CiPolicy)],
    diagnostics: &mut Vec<PlanDiagnostic>,
) {
    let has_pfn_rules = |p: &CiPolicy| p.file_rules.iter().any(|r| r.package_family_name.is_some());
    let has_store_app_option = |p: &CiPolicy| {
        p.options
            .contains(&RuleOption::RequiredEnforceStoreApplications)
    };
    let has_packaged_signer = |p: &CiPolicy| {
        p.signers.iter().any(|s| {
            s.cert_publisher
                .as_deref()
                .is_some_and(|pub_name| pub_name.contains("Store") || pub_name.contains("Appx"))
        })
    };

    let any_pfn = has_pfn_rules(base) || supplementals.iter().any(|(_, s)| has_pfn_rules(s));
    let any_packaged_signer = (has_store_app_option(base) && has_packaged_signer(base))
        || supplementals.iter().any(|(_, s)| has_packaged_signer(s));

    if any_pfn && any_packaged_signer {
        diagnostics.push(PlanDiagnostic::warning(
            "pfn_signer_exclusivity_conflict",
            Some(base.friendly_name.clone()),
            "base and supplemental family mixes PackageFamilyName rules with packaged-app signer rules; OS code integrity forbids mixing both under one base",
        ));
    }
}

fn check_layered_base_reachability(
    bases: &[(&str, &CiPolicy)],
    diagnostics: &mut Vec<PlanDiagnostic>,
) {
    // Extract allowed hashes per base; if a hash is allowed in one base without
    // allow-all in the others and absent in another base's allows, warn that it
    // may be unreachable under base intersection.
    let base_allow_hashes: Vec<(&str, bool, BTreeSet<String>)> = bases
        .iter()
        .map(|(name, pol)| {
            let has_allow_all = pol.file_rules.iter().any(is_allow_all_rule);
            let hashes: BTreeSet<String> = pol
                .file_rules
                .iter()
                .filter(|r| r.kind == FileRuleKind::Allow)
                .filter_map(|r| r.hash.as_ref().map(|h| h.to_ascii_uppercase()))
                .collect();
            (*name, has_allow_all, hashes)
        })
        .collect();

    for (idx, (name, _, hashes)) in base_allow_hashes.iter().enumerate() {
        for hash in hashes {
            let blocked_by_other = base_allow_hashes.iter().enumerate().any(
                |(other_idx, (_, other_all, other_hashes))| {
                    other_idx != idx && !*other_all && !other_hashes.contains(hash)
                },
            );
            if blocked_by_other {
                diagnostics.push(PlanDiagnostic::warning(
                    "layered_base_unreachable_allow",
                    Some((*name).to_owned()),
                    format!(
                        "allow hash `{hash}` in layered base `{name}` is absent from another intersecting allowlist base and will have no effect"
                    ),
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Action, Criterion, Field, Match, Operator, Policy, PolicyDocument, Rule, RuleSet,
        RuleSetKind,
    };
    use crate::native::ci::ir::Signer;
    use crate::native::ci::translate::EmptyFileIdentityStore;
    use palisade_core::{ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, Uuid7};

    fn test_uuid(n: u32) -> Uuid7 {
        let mut b = [0u8; 16];
        b[0..4].copy_from_slice(&n.to_be_bytes());
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn hash_rule(id: u32, is_deny: bool, hex: &str, tags: &[&str]) -> Rule {
        let mut metadata = crate::model::RuleMetadata::default();
        metadata.tags = tags.iter().map(|s| (*s).to_owned()).collect();
        Rule {
            id: RuleId(test_uuid(id)),
            display_id: None,
            name: format!("rule-{id}"),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: Default::default(),
            object_types: vec![ObjectType::Executable],
            match_: Match::Criterion(Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                vec![hex.to_owned()],
            )),
            catch_all: false,
            attribute: false,
            enforcement_override: Default::default(),
            action: if is_deny {
                Action::Deny(Default::default())
            } else {
                Action::Allow {}
            },
            order: None,
            priority: None,
            scope: None,
            effects: Default::default(),
            metadata,
        }
    }

    fn doc_with(seed: u32, name: &str, rules: Vec<Rule>) -> PolicyDocument {
        let rsid = RuleSetId(test_uuid(seed.wrapping_add(1000)));
        PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(test_uuid(seed)),
                name: name.to_owned(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Audit,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rsid],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rsid,
                name: name.to_owned(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Default::default(),
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules,
                metadata: Default::default(),
            }],
        }
    }

    #[test]
    fn a_bucketed_rule_keeps_its_own_rule_set() {
        let mut doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let mut unused = doc.rule_sets[0].clone();
        unused.id = RuleSetId(test_uuid(50));
        unused.rules = vec![hash_rule(2, false, &"BB".repeat(32), &["supplemental:lab"])];
        let mut scoped = unused.clone();
        scoped.id = RuleSetId(test_uuid(51));
        scoped.rules = vec![hash_rule(3, false, &"CC".repeat(32), &["supplemental:lab"])];
        doc.policy.rule_sets.push(scoped.id);
        doc.policy.rule_set_scopes = vec![crate::scope::RuleSetScope {
            rule_set: scoped.id,
            scopes: vec![Default::default()],
        }];
        doc.rule_sets.extend([unused, scoped]);
        let plan = MultiPolicyPlanner::new(PlannerConfig::default())
            .plan_document(&doc, &EmptyFileIdentityStore)
            .unwrap();
        let hashes: Vec<_> = plan
            .units
            .iter()
            .flat_map(|u| &u.policy.file_rules)
            .filter_map(|r| r.hash.clone())
            .collect();
        assert_eq!(hashes, ["AA".repeat(32)]);
        // The scoped rule is left out, and the plan says so.
        assert!(plan.diagnostics.iter().any(|d| {
            d.code == "rule_not_enforced_natively"
                && d.message.contains(&RuleId(test_uuid(3)).to_string())
        }));
    }

    #[test]
    fn hoisted_denies_keep_their_macros_and_exceptions() {
        let mut supp =
            CiPolicy::new_supplemental(deterministic_guid("s"), deterministic_guid("b"), "S");
        supp.macros.push(crate::native::ci::ir::Macro {
            id: "AppId1".into(),
            value: "host.exe".into(),
        });
        let mut deny = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
        deny.hash = Some("AA".repeat(32));
        deny.app_ids = Some("$(AppId1)".into());
        let mut except = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
        except.hash = Some("BB".repeat(32));
        supp.file_rules.extend([deny, except]);
        let user = supp
            .scenarios
            .iter_mut()
            .find(|s| s.value == SCENARIO_USER)
            .unwrap();
        user.product_signers
            .file_rules_ref
            .push("ID_DENY_D_1".into());
        user.product_signers
            .denied_signers
            .push(crate::native::ci::ir::DeniedSigner {
                signer_id: "ID_SIGNER_S_1".into(),
                except_allow_rules: vec!["ID_ALLOW_A_1".into()],
            });
        let (denies, _) = extract_denies_from_supplemental(&mut supp);
        let denies = denies.unwrap();
        assert_eq!(denies.macros, supp.macros);
        assert!(denies.file_rules.iter().any(|r| r.id == "ID_ALLOW_A_1"));
    }

    #[test]
    fn a_blocklist_base_allows_the_rest_whatever_its_rule_ids_are() {
        let mut p = CiPolicy::new_base(deterministic_guid("imported"), "Imported");
        let mut old = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
        old.hash = Some("AA".repeat(32));
        p.file_rules.push(old);
        for sc in &mut p.scenarios {
            sc.product_signers
                .file_rules_ref
                .push("ID_ALLOW_A_1".into());
        }
        let mut newer_only = FileRule::new("ID_ALLOW_A_9", FileRuleKind::Allow);
        newer_only.file_name = Some("*".into());
        newer_only.minimum_file_version = Some(VersionEx::new(2, 0, 0, 0));
        assert!(!is_allow_all_rule(&newer_only));
        ensure_allow_all_for_blocklist_base(&mut p);
        let ids: BTreeSet<&str> = p.file_rules.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), p.file_rules.len(), "{ids:?}");
        for sc in &p.scenarios {
            assert!(sc.product_signers.file_rules_ref.iter().any(|id| {
                p.file_rules
                    .iter()
                    .any(|r| r.id == *id && is_allow_all_rule(r))
            }));
        }
    }

    #[test]
    fn base_plus_supplementals_partitions_by_scope_tag_and_links_guids() {
        let doc = doc_with(
            1,
            "Org Policy",
            vec![
                hash_rule(1, false, &"AA".repeat(32), &[]),
                hash_rule(2, false, &"BB".repeat(32), &["supplemental:engineering"]),
                hash_rule(3, false, &"CC".repeat(32), &["group:finance"]),
            ],
        );
        let planner = MultiPolicyPlanner::new(PlannerConfig::default());
        let plan = planner
            .plan_document(&doc, &EmptyFileIdentityStore)
            .unwrap();

        assert_eq!(plan.base_units().count(), 1);
        assert_eq!(plan.supplemental_units().count(), 2);
        let base = plan.base_units().next().unwrap();
        assert!(
            base.policy
                .options
                .contains(&RuleOption::EnabledAllowSupplementalPolicies)
        );
        for supp in plan.supplemental_units() {
            assert_eq!(supp.policy.base_policy_id, base.policy.policy_id);
            assert_ne!(supp.policy.policy_id, base.policy.policy_id);
            assert_eq!(supp.policy.policy_type, PolicyType::Supplemental);
            assert!(supp.filename.ends_with(".cip"));
            assert!(!supp.policy.options.contains(&RuleOption::EnabledUmci));
        }
        assert_eq!(plan.slot_usage.palisade_units, 3);
        assert_eq!(plan.slot_usage.overflow, 0);
    }

    #[test]
    fn supplemental_deny_hoisted_routed_or_rejected() {
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let supp_doc = doc_with(
            2,
            "Engineering",
            vec![
                hash_rule(2, false, &"BB".repeat(32), &[]),
                hash_rule(3, true, &"DD".repeat(32), &[]),
            ],
        );
        let layers = vec![PolicyLayerInput::from_document(
            "eng",
            supp_doc,
            Mode::Enforce,
        )];

        // 1. HoistToBase (default)
        let cfg_hoist = PlannerConfig::default();
        let plan_hoist = MultiPolicyPlanner::new(cfg_hoist)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap();
        let base = plan_hoist.base_units().next().unwrap();
        assert!(
            base.policy
                .file_rules
                .iter()
                .any(|r| r.kind == FileRuleKind::Deny)
        );
        for s in plan_hoist.supplemental_units() {
            assert!(
                s.policy
                    .file_rules
                    .iter()
                    .all(|r| r.kind != FileRuleKind::Deny)
            );
        }
        assert!(
            plan_hoist
                .diagnostics
                .iter()
                .any(|d| d.code == "supplemental_deny_hoisted")
        );
        assert!(
            plan_hoist
                .diagnostics
                .iter()
                .any(|d| d.code == "supplemental_mode_inherited")
        );

        // 2. SeparateDenyBase
        let cfg_sep = PlannerConfig {
            on_supplemental_deny: OnSupplementalDeny::SeparateDenyBase,
            ..PlannerConfig::default()
        };
        let plan_sep = MultiPolicyPlanner::new(cfg_sep)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap();
        assert_eq!(plan_sep.base_units().count(), 2);
        let deny_base = plan_sep
            .base_units()
            .find(|u| u.role == PolicyUnitRole::BlocklistBase)
            .unwrap();
        assert!(deny_base.policy.file_rules.iter().any(is_allow_all_rule));
        assert!(
            deny_base
                .policy
                .file_rules
                .iter()
                .any(|r| r.kind == FileRuleKind::Deny)
        );

        // 3. Error
        let cfg_err = PlannerConfig {
            on_supplemental_deny: OnSupplementalDeny::Error,
            ..PlannerConfig::default()
        };
        let err = MultiPolicyPlanner::new(cfg_err)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap_err();
        assert!(matches!(err, PlanError::SupplementalContainsDeny { .. }));
        assert!(err.to_string().contains("deny"));
    }

    #[test]
    fn slot_budget_enforces_32_cap_on_win10_and_allows_unlimited_on_win11() {
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"11".repeat(32), &[])]);
        let mut layers = Vec::new();
        for i in 0..32_u32 {
            let hex = format!("{i:02X}").repeat(32);
            let d = doc_with(
                100 + i,
                &format!("Layer {i}"),
                vec![hash_rule(10 + i, false, &hex, &[])],
            );
            layers.push(PolicyLayerInput::from_document(
                format!("l{i}"),
                d,
                Mode::Audit,
            ));
        }

        // Capped (win10-22h2) with fail_on_slot_overflow = true -> Error
        let cfg_capped = PlannerConfig {
            target: TargetProfile::win10_22h2(),
            inbox_policy_count: 1,
            foreign_policy_count: 0,
            fail_on_slot_overflow: true,
            ..PlannerConfig::default()
        };
        let err = MultiPolicyPlanner::new(cfg_capped)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap_err();
        assert!(matches!(err, PlanError::ActivePolicyLimitExceeded { .. }));

        // Capped with fail_on_slot_overflow = false -> returns plan with overflow > 0
        let cfg_diag = PlannerConfig {
            target: TargetProfile::win10_22h2(),
            fail_on_slot_overflow: false,
            ..PlannerConfig::default()
        };
        let plan_diag = MultiPolicyPlanner::new(cfg_diag)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap();
        assert!(plan_diag.has_slot_overflow());
        assert!(
            plan_diag
                .diagnostics
                .iter()
                .any(|d| d.code == "active_policy_slot_overflow")
        );

        // Unlimited (win11-24h2) -> succeeds
        let cfg_unlim = PlannerConfig {
            target: TargetProfile::win11_24h2(),
            ..PlannerConfig::default()
        };
        let plan_unlim = MultiPolicyPlanner::new(cfg_unlim)
            .plan_hierarchy(&base_doc, &layers, &EmptyFileIdentityStore)
            .unwrap();
        assert!(!plan_unlim.has_slot_overflow());
        assert_eq!(plan_unlim.slot_usage.slot_limit, None);
    }

    #[test]
    fn signed_version_monotonicity_rejects_downgrade_or_equal() {
        let doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let mut cfg = PlannerConfig {
            signed: true,
            palisade_major: 1,
            build_counter: 5,
            ..PlannerConfig::default()
        };
        let first = MultiPolicyPlanner::new(cfg.clone())
            .plan_document(&doc, &EmptyFileIdentityStore)
            .unwrap();
        let base_id = first.units[0].policy.policy_id;
        assert!(
            !first.units[0]
                .policy
                .options
                .contains(&RuleOption::EnabledUnsignedPolicy)
        );

        cfg.version_floors
            .record_deployed(base_id, map_palisade_version(1, 5));
        let err = MultiPolicyPlanner::new(cfg.clone())
            .plan_document(&doc, &EmptyFileIdentityStore)
            .unwrap_err();
        assert!(matches!(
            err,
            PlanError::VersionRollback { signed: true, .. }
        ));
        assert!(err.to_string().contains("signed"));

        cfg.build_counter = 6;
        let next = MultiPolicyPlanner::new(cfg)
            .plan_document(&doc, &EmptyFileIdentityStore)
            .unwrap();
        assert_eq!(next.units[0].policy.version, map_palisade_version(1, 6));
    }

    #[test]
    fn single_legacy_folding_and_plan_diff_work() {
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let mut block_ci = CiPolicy::new_base(deterministic_guid("blk"), "Blocklist");
        ensure_allow_all_for_blocklist_base(&mut block_ci);
        let mut deny_rule = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
        deny_rule.hash = Some("FF".repeat(32));
        block_ci.file_rules.push(deny_rule);
        block_ci.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_DENY_D_1".to_owned());

        let layer = PolicyLayerInput::from_ci_policy("blk", block_ci, Mode::Enforce, true);
        let cfg = PlannerConfig {
            target: TargetProfile::server_2019_legacy(),
            ..PlannerConfig::default()
        };
        let plan = MultiPolicyPlanner::new(cfg)
            .plan_hierarchy(&base_doc, &[layer], &EmptyFileIdentityStore)
            .unwrap();
        assert_eq!(plan.units.len(), 1);
        assert_eq!(plan.units[0].filename, LEGACY_POLICY_FILENAME);
        assert!(plan.requires_reboot);
        assert!(
            !plan.units[0]
                .policy
                .file_rules
                .iter()
                .any(is_allow_all_rule)
        );

        let p1 = MultiPolicyPlanner::new(PlannerConfig::default())
            .plan_document(&base_doc, &EmptyFileIdentityStore)
            .unwrap();
        let doc2 = doc_with(
            1,
            "Org",
            vec![
                hash_rule(1, false, &"AA".repeat(32), &[]),
                hash_rule(2, false, &"EE".repeat(32), &["supplemental:extra"]),
            ],
        );
        let p2 = MultiPolicyPlanner::new(PlannerConfig {
            build_counter: 2,
            ..PlannerConfig::default()
        })
        .plan_document(&doc2, &EmptyFileIdentityStore)
        .unwrap();
        let diff = p1.diff(&p2);
        assert_eq!(diff.units.len(), 2);
        assert!(
            diff.units
                .iter()
                .any(|u| u.change == UnitChangeKind::Modified)
        );
        assert!(diff.units.iter().any(|u| u.change == UnitChangeKind::Added));
        assert!(p2.unit_by_id(p2.units[0].policy.policy_id).is_some());
    }

    #[test]
    fn layered_bases_reachability_and_pfn_exclusivity_diagnostics() {
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let layer_doc = doc_with(2, "Layer", vec![hash_rule(2, false, &"BB".repeat(32), &[])]);
        let plan = MultiPolicyPlanner::new(PlannerConfig {
            strategy: PlanStrategy::LayeredBases,
            ..PlannerConfig::default()
        })
        .plan_hierarchy(
            &base_doc,
            &[PolicyLayerInput::from_document(
                "layer",
                layer_doc,
                Mode::Audit,
            )],
            &EmptyFileIdentityStore,
        )
        .unwrap();
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.code == "layered_base_unreachable_allow")
        );

        let mut pfn_ci = CiPolicy::new_base(deterministic_guid("pfn"), "PFN Base");
        let mut pfn_rule = FileRule::new("ID_ALLOW_A_PFN", FileRuleKind::Allow);
        pfn_rule.package_family_name = Some("Contoso.App_1234".to_owned());
        pfn_ci.file_rules.push(pfn_rule);
        pfn_ci
            .options
            .insert(RuleOption::RequiredEnforceStoreApplications);
        pfn_ci.signers.push(Signer {
            id: "ID_SIGNER_S_1".to_owned(),
            name: "Store".to_owned(),
            sign_time_after: None,
            cert_root: crate::native::ci::ir::CertRoot::Wellknown(0x03),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Store Publisher".to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        let mut diags = Vec::new();
        check_pfn_exclusivity_across_family(&pfn_ci, &[], &mut diags);
        assert!(
            diags
                .iter()
                .any(|d| d.code == "pfn_signer_exclusivity_conflict")
        );
    }

    #[test]
    fn empty_layer_and_deny_only_supplemental_are_handled() {
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let empty = PolicyLayerInput {
            name: "broken".to_owned(),
            ci_policy: None,
            document: None,
            mode: Mode::Audit,
            is_blocklist_base: false,
        };
        let err = MultiPolicyPlanner::new(PlannerConfig::default())
            .plan_hierarchy(&base_doc, &[empty], &EmptyFileIdentityStore)
            .unwrap_err();
        assert!(matches!(err, PlanError::EmptyLayerInput(_)));

        let deny_only = doc_with(
            3,
            "Deny Only",
            vec![hash_rule(9, true, &"99".repeat(32), &[])],
        );
        let plan = MultiPolicyPlanner::new(PlannerConfig::default())
            .plan_hierarchy(
                &base_doc,
                &[PolicyLayerInput::from_document(
                    "deny-only",
                    deny_only,
                    Mode::Audit,
                )],
                &EmptyFileIdentityStore,
            )
            .unwrap();
        assert_eq!(plan.supplemental_units().count(), 0);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.code == "empty_supplemental_omitted")
        );
    }

    #[test]
    fn multi_covers_error_display_diff_removed_unchanged_and_signer_denies() {
        for err in [
            PlanError::ActivePolicyLimitExceeded {
                total_active: 33,
                cap: 32,
                palisade_units: 32,
            },
            PlanError::SupplementalContainsDeny {
                layer_name: "eng".into(),
                deny_count: 1,
            },
            PlanError::VersionRollback {
                policy_id: deterministic_guid("v"),
                candidate: VersionEx::new(10, 0, 0, 1),
                highest_deployed: VersionEx::new(10, 0, 0, 2),
                signed: false,
            },
            PlanError::CompileFailed("boom".into()),
            PlanError::EmptyLayerInput("empty".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }

        // Denied signer + FileAttribRef + EKU hoisted from supplemental CiPolicy
        let base_doc = doc_with(1, "Org", vec![hash_rule(1, false, &"AA".repeat(32), &[])]);
        let mut supp_ci = CiPolicy::new_supplemental(
            deterministic_guid("s-deny-signer"),
            deterministic_guid("base"),
            "Supp Signer Deny",
        );
        supp_ci.ekus.push(crate::native::ci::ir::Eku {
            id: "ID_EKU_1".into(),
            friendly_name: None,
            value_hex: "010A2B06".into(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        let mut fa = FileRule::new("ID_FA_1", FileRuleKind::FileAttrib);
        fa.file_name = Some("bad.exe".into());
        supp_ci.file_rules.push(fa);
        supp_ci.signers.push(Signer {
            id: "ID_SIGNER_BAD".into(),
            name: "Bad".into(),
            sign_time_after: None,
            cert_root: crate::native::ci::ir::CertRoot::Tbs("CC".repeat(32)),
            cert_ekus: vec!["ID_EKU_1".into()],
            cert_issuer: None,
            cert_publisher: Some("Bad Pub".into()),
            cert_oem_id: None,
            file_attrib_refs: vec!["ID_FA_1".into()],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        supp_ci.scenarios[1].product_signers.denied_signers.push(
            crate::native::ci::ir::DeniedSigner {
                signer_id: "ID_SIGNER_BAD".into(),
                except_allow_rules: vec![],
            },
        );
        let mut allow_r = FileRule::new("ID_ALLOW_OK", FileRuleKind::Allow);
        allow_r.hash = Some("BB".repeat(32));
        supp_ci.file_rules.push(allow_r);
        supp_ci.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_OK".into());

        let plan1 = MultiPolicyPlanner::new(PlannerConfig {
            mode: Mode::Enforce,
            update_no_reboot: false,
            ..PlannerConfig::default()
        })
        .plan_hierarchy(
            &base_doc,
            &[PolicyLayerInput::from_ci_policy(
                "s-deny",
                supp_ci,
                Mode::Enforce,
                false,
            )],
            &EmptyFileIdentityStore,
        )
        .unwrap();
        assert!(plan1.requires_reboot);
        assert!(
            !plan1.units[0].policy.scenarios[1]
                .product_signers
                .denied_signers
                .is_empty()
        );

        // Plan diff covering Unchanged and Removed
        let diff_same = plan1.diff(&plan1);
        assert!(
            diff_same
                .units
                .iter()
                .all(|u| u.change == UnitChangeKind::Unchanged)
        );

        let plan_fewer = MultiPolicyPlanner::new(PlannerConfig {
            mode: Mode::Enforce,
            update_no_reboot: false,
            ..PlannerConfig::default()
        })
        .plan_hierarchy(&base_doc, &[], &EmptyFileIdentityStore)
        .unwrap();
        let diff_rem = plan1.diff(&plan_fewer);
        assert!(
            diff_rem
                .units
                .iter()
                .any(|u| u.change == UnitChangeKind::Removed)
        );

        // Standalone blocklist base layer in BasePlusSupplementals
        let mut bl_ci = CiPolicy::new_base(deterministic_guid("bl-direct"), "BL");
        let mut d_rule = FileRule::new("ID_DENY_BL1", FileRuleKind::Deny);
        d_rule.hash = Some("EE".repeat(32));
        bl_ci.file_rules.push(d_rule);
        bl_ci.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_DENY_BL1".into());
        let plan_bl = MultiPolicyPlanner::new(PlannerConfig::default())
            .plan_hierarchy(
                &base_doc,
                &[PolicyLayerInput::from_ci_policy(
                    "bl-direct",
                    bl_ci,
                    Mode::Enforce,
                    true,
                )],
                &EmptyFileIdentityStore,
            )
            .unwrap();
        assert_eq!(plan_bl.base_units().count(), 2);

        // SingleBase strategy with non-legacy target
        let plan_single = MultiPolicyPlanner::new(PlannerConfig {
            strategy: PlanStrategy::SingleBase,
            ..PlannerConfig::default()
        })
        .plan_document(&base_doc, &EmptyFileIdentityStore)
        .unwrap();
        assert_eq!(plan_single.units.len(), 1);
    }
}
