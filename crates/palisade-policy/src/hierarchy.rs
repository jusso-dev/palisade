//! The group hierarchy, inheritance, and effective policy computation (#37).
//!
//! A [`HierarchyDocument`] snapshots nodes, assigned policies, reusable
//! [libraries](crate::library), and placement rules. [`HierarchyDocument::validate`]
//! yields a [`ValidatedHierarchy`] from which [`ValidatedHierarchy::effective_policy`]
//! deterministically computes a device's effective policy and provenance.

pub mod effective;
pub mod placement;
mod validate;

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::library::{Library, LibraryCode, LibraryRef, Realm};
use crate::model::{
    Mode, PolicyDocument, PrecedenceModel, PrecedenceOptions, RuleId, SchemaVersion,
};
use crate::validate::ErrorCode;
use palisade_core::Uuid7;

pub use effective::{
    Contribution, EffectivePolicy, Management, ModeAdjustment, ModeProvenance, PrecedenceSource,
    RuleProvenance, RuleStatus, SettingProvenance, SettingStep, StepOutcome, Via,
};
pub use placement::{
    PlacementConditions, PlacementFacts, PlacementOutcome, PlacementRule, PlacementTrigger,
};
pub use validate::ValidatedHierarchy;

/// Hard limits on a hierarchy snapshot.
pub mod limits {
    /// Most nodes in one snapshot.
    pub const MAX_NODES: usize = 200_000;
    /// Deepest nesting of groups below a tenant (a direct child has depth 1).
    pub const MAX_GROUP_DEPTH: usize = 8;
    /// Most policies in one snapshot.
    pub const MAX_POLICIES: usize = 10_000;
    /// Most policy assignments on one node.
    pub const MAX_ASSIGNMENTS_PER_NODE: usize = 64;
    /// Most rule set libraries and categories on one node, each.
    pub const MAX_REFS_PER_NODE: usize = 256;
    /// Most suppressed rules on one node.
    pub const MAX_SUPPRESSIONS_PER_NODE: usize = 1_000;
    /// Most dynamic groups one device may be in.
    pub const MAX_DYNAMIC_GROUPS: usize = 64;
    /// Most placement rules in one tenant.
    pub const MAX_PLACEMENT_RULES: usize = 1_000;
    /// Most layers of one device's effective policy (each possibly preceded by a template).
    pub const MAX_LAYERS: usize = 2 * (1 + 1 + MAX_GROUP_DEPTH + MAX_DYNAMIC_GROUPS + 1);
    /// Most policies that can contribute to one device's effective policy.
    pub const MAX_CONTRIBUTING_POLICIES: usize = MAX_LAYERS * MAX_ASSIGNMENTS_PER_NODE;
    /// Most scope values in one effective policy's unknown-application limits (#39).
    pub const MAX_UNKNOWN_SCOPE_VALUES: usize = 20_000;
}

/// The stable ID of a hierarchy node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NodeId(pub Uuid7);

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// One snapshot of the hierarchy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HierarchyDocument {
    /// The policy schema version the snapshot was written for.
    pub schema_version: SchemaVersion,
    /// Monotonic revision, raised by the server on every change. It is the
    /// effective policy's revision.
    pub revision: u64,
    /// The nodes, in any order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<Node>,
    /// The policies that nodes assign, in any order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyEntry>,
    /// Every library version, in any order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<Library>,
    /// Automatic placement rules, in any order; each tenant's are ranked
    /// by `order`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub placement: Vec<PlacementRule>,
}

impl HierarchyDocument {
    /// Reads a snapshot from JSON in strict mode, with the reader of
    /// [`crate::dsl`]: a key repeated at any depth (including inside a
    /// node's `settings` values) is an error, so JSON and YAML always read
    /// a snapshot the same way.
    ///
    /// # Errors
    ///
    /// The reader's error, or the model error, as text.
    pub fn from_json(input: &str) -> Result<Self, String> {
        Self::from_yaml(input)
    }

    /// Reads a snapshot from YAML, with the strict rules of
    /// [`crate::dsl`] (YAML 1.2, no anchors or tags, no duplicate keys at
    /// any depth). JSON is YAML here, read by the same strict reader.
    ///
    /// # Errors
    ///
    /// The reader's error, or the model error, as text.
    pub fn from_yaml(input: &str) -> Result<Self, String> {
        let value = crate::dsl::to_json_value(input, &crate::dsl::Limits::default())
            .map_err(|e| e.to_string())?;
        serde_json::from_value(value).map_err(|e| e.to_string())
    }
}

/// A policy and who it belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEntry {
    /// Global (usable anywhere) or one tenant's.
    pub realm: Realm,
    /// The policy and its rule sets. Its trees may hold `ref` nodes, which
    /// are resolved from its realm.
    pub document: PolicyDocument,
}

/// What a node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    /// The installation.
    Global,
    /// A tenant.
    Tenant,
    /// A group of devices, possibly nested.
    Group,
    /// One device.
    Device,
    /// A group for assignment only, by membership.
    DynamicGroup,
    /// A template that nodes may link to or be copied from.
    Template,
}

impl NodeKind {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Tenant => "tenant",
            Self::Group => "group",
            Self::Device => "device",
            Self::DynamicGroup => "dynamic_group",
            Self::Template => "template",
        }
    }
}

/// The built-in groups of a tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Builtin {
    /// New and unmapped devices. `audit` unless it sets a mode.
    Unassigned,
    /// Devices removed from management.
    Unmanaged,
    /// Hidden, for dry runs: no device can be in it.
    Staging,
}

impl Builtin {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unassigned => "unassigned",
            Self::Unmanaged => "unmanaged",
            Self::Staging => "staging",
        }
    }
}

/// One node of the hierarchy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// Stable ID.
    pub id: NodeId,
    /// Display name, with the same rules as a policy name.
    pub name: String,
    /// What the node is.
    pub kind: NodeKind,
    /// The parent. Only the global node has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<NodeId>,
    /// For a built-in group, which one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin: Option<Builtin>,
    /// A linked template, applied just before this node on every
    /// computation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<NodeId>,
    /// The policies assigned here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<Assignment>,
    /// Rule set libraries assigned here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sets: Vec<LibraryRef>,
    /// Categories (`Category` or `Category/Subcategory`): every rule set
    /// library in one is assigned here, at its latest version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Inherited rules disabled here and below.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppress_inherited: Vec<RuleId>,
    /// Settings set here: keys of the policy `settings`, with their values.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "crate::model::settings::unique_keys")]
    pub settings: BTreeMap<String, serde_json::Value>,
    /// Settings that layers below cannot change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locked_settings: Vec<String>,
    /// The mode set here, beating the policies assigned here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    /// Layers below cannot lower the mode in force here.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub lock_mode: bool,
    /// The precedence model, on the global node, a tenant, or a group whose
    /// tenant allows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precedence: Option<PrecedenceSetting>,
    /// Options of a tenant (or, as defaults, of the global node).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_options: Option<TenantOptions>,
    /// For a dynamic group: its rank among the tenant's dynamic groups. A
    /// lower rank is nearer the device, so it wins a conflict. Unset is 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank: Option<u32>,
    /// For a group: `false` opts it out of automatic placement, as a source
    /// (a device in it is never moved) and as a target. Unset is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_auto_assignment: Option<bool>,
}

/// A policy assigned to a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// The policy.
    pub policy: crate::model::PolicyId,
    /// The slot: unique on the node, and the lower slot wins a conflict.
    pub slot_order: u32,
}

/// A precedence model chosen by a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrecedenceSetting {
    /// The model.
    pub model: PrecedenceModel,
    /// Its options.
    #[serde(default, skip_serializing_if = "PrecedenceOptions::is_default")]
    pub options: PrecedenceOptions,
}

/// How `first_match` orders the levels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LevelOrder {
    /// Global first, the device last. The default.
    #[default]
    TopDown,
    /// The device first, global last.
    BottomUp,
    /// No bands: only `order` counts.
    Flat,
}

/// How the modes of several policies combine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeMerge {
    /// The nearest layer, and on one node the lowest slot. The default.
    #[default]
    Closest,
    /// The strictest of all.
    Strictest,
}

/// A tenant's options. Each unset option takes the global node's, then the
/// default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantOptions {
    /// `top_down` by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level_order: Option<LevelOrder>,
    /// `closest` by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_merge: Option<ModeMerge>,
    /// Whether groups may choose their own precedence model. `false` by
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_group_precedence: Option<bool>,
    /// Whether a change of signed-in user re-runs placement. `false` by
    /// default; first contact and reconnects always do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place_on_user_change: Option<bool>,
}

/// A device's membership of dynamic groups: an input, computed from tags
/// and other facts by #38 and #10.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Membership {
    /// The dynamic groups, in any order.
    pub dynamic_groups: Vec<NodeId>,
}

macro_rules! hierarchy_codes {
    ($( $(#[$meta:meta])* $var:ident => $name:literal ),+ $(,)?) => {
        /// The stable code of a hierarchy finding.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum HierarchyCode {
            /// A library finding.
            Library(LibraryCode),
            /// A finding of a policy, or of the effective policy, from [`PolicyDocument::validate`].
            Policy(ErrorCode),
            $( $(#[$meta])* $var ),+
        }
        impl HierarchyCode {
            /// The stable `snake_case` name.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    Self::Library(c) => c.as_str(),
                    Self::Policy(c) => c.as_str(),
                    $(Self::$var => $name),+
                }
            }
        }
    };
}

hierarchy_codes! {
    /// The schema version's major is not this reader's.
    UnsupportedSchemaVersion => "unsupported_schema_version",
    /// A name is not valid.
    InvalidName => "invalid_name",
    /// Two nodes, policies or placement rules share an ID.
    DuplicateId => "duplicate_id",
    /// A reference names a node that does not exist, or of the wrong kind.
    UnknownNode => "unknown_node",
    /// Parents, or template links, form a cycle.
    NodeCycle => "node_cycle",
    /// A node's parent is not allowed for its kind, or has no path to global.
    InvalidParent => "invalid_parent",
    /// Groups nest too deeply.
    GroupTooDeep => "group_too_deep",
    /// A built-in group is missing, repeated or misplaced.
    InvalidBuiltin => "invalid_builtin",
    /// An assignment names a policy that does not exist.
    UnknownPolicy => "unknown_policy",
    /// A policy or library is used where it is not visible.
    NotVisible => "not_visible",
    /// A policy is assigned twice to a node, or two assignments share a slot.
    DuplicateAssignment => "duplicate_assignment",
    /// A field is set on a kind of node that cannot have it.
    FieldNotAllowed => "field_not_allowed",
    /// A setting key is unknown, or its value is not valid.
    InvalidSetting => "invalid_setting",
    /// A suppressed rule is not inherited by the node.
    SuppressUnknownRule => "suppress_unknown_rule",
    /// A suppressed rule's rule set does not allow suppression.
    SuppressNotAllowed => "suppress_not_allowed",
    /// A group sets a precedence model its tenant does not allow.
    PrecedenceNotAllowed => "precedence_not_allowed",
    /// Policies in one effective policy use different precedence models.
    PrecedenceConflict => "precedence_conflict",
    /// Two different rule sets share an ID.
    RuleSetConflict => "rule_set_conflict",
    /// Two versions of one rule set library would apply to one device.
    LibraryVersionConflict => "library_version_conflict",
    /// A template link is not valid.
    InvalidTemplate => "invalid_template",
    /// A category is not valid.
    InvalidCategory => "invalid_category",
    /// A placement rule is not valid.
    InvalidPlacement => "invalid_placement",
    /// Too many of something.
    TooMany => "too_many",
    /// A device's membership names a node that is not one of its tenant's dynamic groups.
    InvalidMembership => "invalid_membership",
    /// The library is still referenced.
    InUse => "in_use",
    /// One rule set is contributed with different scopes.
    ConflictingScope => "conflicting_scope",
}

impl fmt::Display for HierarchyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One hierarchy finding: a code, the JSON Pointer of the offending value
/// in the snapshot (or, for the effective policy, under `/effective`), and a
/// message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HierarchyError {
    /// The stable code.
    pub code: HierarchyCode,
    /// Where.
    pub path: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for HierarchyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "error[{}] {}: {}", self.code, self.path, self.message)
    }
}

impl std::error::Error for HierarchyError {}

pub(crate) fn herr(
    code: HierarchyCode,
    path: impl Into<String>,
    message: impl Into<String>,
) -> HierarchyError {
    HierarchyError {
        code,
        path: path.into(),
        message: message.into(),
    }
}

#[cfg(test)]
pub(crate) mod tests;
