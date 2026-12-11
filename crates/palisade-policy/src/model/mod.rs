//! The canonical policy object model (#30), matching `schemas/policy/v1.json`.

pub mod action;
pub mod diagnostics;
pub mod effects;
pub mod file_signing;
pub mod learning;
pub mod lifecycle;
pub mod mode;
pub mod perf;
pub mod precedence;
pub mod preset;
pub mod privilege;
pub(crate) mod settings;
mod tree;
pub mod unknown;

#[cfg(test)]
pub(crate) mod arbitrary;

pub use action::{
    Action, ActionKind, ContainmentDirective, ContainmentProfileRef, DenyOptions, ElevationAuth,
    ElevationCondition, ElevationDirective, RequestTemplateRef, TokenProfileRef, TrustMode,
    TrustSourceDirective, UnknownAs,
};
pub use effects::{Effects, EventSeverity, LogLevel, Notify, ResolvedEffects, Upload};
pub use learning::{AutoPromote, GenerationStyle, LearningScope, LearningTrigger, ProcessScope};
pub use lifecycle::{
    Date, FindingSeverity, GovernanceSettings, OnExpire, RiskRating, RuleSource, Timestamp,
};
pub use mode::{ImplicitBaselineOnEnforce, ModeOptions, ModeTimeBox};
pub use palisade_core::driver_abi::SubsystemProcessMode;
pub use palisade_core::{Mode, ObjectType, PolicyId, RuleId, RuleSetId, SchemaVersion, ScriptKind};
pub use perf::{
    CpuPercent, OnBattery, PerfBudgets, PerfDeviceClass, PerfExclusion, PerfExclusions,
    PerfSettings,
};
pub use precedence::{AllowTiebreak, PrecedenceOptions, PriorityDirection, TierTiebreak};
pub use privilege::{
    AdminHygieneSettings, AdminRemovalMode, AdminRemovalSettings, BuiltinAdmin, MemberAction,
    PreservedPrincipal, PrivilegedGroup, PrivilegedGroupProtection, ProtectionMode,
};
pub use settings::{
    AdvancedValue, AllowedEventsMode, BreakGlassSettings, CaseSensitivityFamily, CommsEndpoint,
    CommsSettings, ControlLevel, EndpointMode, EventFieldPredicate, EventFilterExpr, EventFilterOp,
    EventSettings, FileUploadSettings, GroupResolutionOffline, InventorySettings,
    LogonGraceSettings, MeteredPolicy, PolicyApplyWindow, PolicySettings, ScanPriority,
    TamperLevel, TamperSettings, TimeZoneBasis, UiSettings, UninstallSettings, UpdateMode,
    UpdateRestartPolicy, UpdateSettings, UpdateTarget, UpdateWindow, VdiIdentityMode, VdiSettings,
    VolumeScope,
};
pub use tree::{
    Cadence, CostClass, Criterion, Field, FieldClass, MAX_KEY_BITS, MAX_SIGNATURE_INDEX, Match,
    Operator, SignerOptions, SignerSource, Strength, SubjectComponent, TbsPosition,
};
pub use unknown::{
    ApprovalScope, CompliancePreset, DriverBootPolicy, Level, LocationClass, OriginClass,
    PreexistingPolicy, PromptOption, PromptSettings, Reauth, ScopeLimit, UnknownPolicy,
};

use crate::scope::{LocationProfile, RuleSetScope, Scope};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Hard limits, enforced by [`PolicyDocument::validate`].
pub mod limits {
    /// Most rules in one document, over all rule sets.
    pub const MAX_RULES_PER_POLICY: usize = 100_000;
    /// Most rule sets in one document, and most references to them.
    pub const MAX_RULE_SETS_PER_POLICY: usize = 1_000;
    /// Most values in one criterion.
    pub const MAX_VALUES_PER_CRITERION: usize = 25;
    /// Longest criterion value, in UTF-8 bytes.
    pub const MAX_VALUE_BYTES: usize = 2048;
    /// Most criteria (leaves) in one rule's match tree.
    pub const MAX_CRITERIA_PER_RULE: usize = 32;
    /// Deepest match tree. A rule whose match is a single criterion has depth 1.
    pub const MAX_TREE_DEPTH: usize = 8;
    /// Longest name, in Unicode scalar values.
    pub const MAX_NAME_CHARS: usize = 128;
    /// Longest description or free-text field, in Unicode scalar values.
    pub const MAX_TEXT_CHARS: usize = 4096;
    /// Most tags on one object.
    pub const MAX_TAGS: usize = 64;
}

/// A versioned policy document: one policy and the rule sets it uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    #[doc = "The version of this schema the document was written for. A reader\naccepts the same major version and any minor version."]
    pub schema_version: SchemaVersion,
    /// The policy.
    pub policy: Policy,
    #[doc = "The rule sets the policy references, in any order. The policy's\n`rule_sets` list gives the order that applies."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 1000))]
    pub rule_sets: Vec<RuleSet>,
}

/// The decision part of a policy: which rule sets apply, and how.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Stable ID. Renaming the policy never changes it.
    pub id: PolicyId,
    #[doc = "Display name: 1 to 128 characters, trimmed, no control characters.\nUniqueness within a tenant is checked by the server (#10)."]
    #[schemars(length(min = 1, max = 128))]
    pub name: String,
    /// Free-text description, at most 4096 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 4096))]
    pub description: Option<String>,
    /// Monotonic revision, raised by the server on every change (#10).
    pub revision: u64,
    /// How matching rules are combined (#35, ADR 0004).
    #[serde(default)]
    pub precedence_model: PrecedenceModel,
    #[doc = "Settings of the precedence models (#35). An option the selected\nmodel does not use is ignored, with a warning."]
    #[serde(default, skip_serializing_if = "PrecedenceOptions::is_default")]
    pub precedence_options: PrecedenceOptions,
    #[doc = "The base enforcement mode (#36). `disabled` is not allowed: only a\ndevice can be disabled, with a reason and an expiry."]
    pub mode: Mode,
    /// The modes per object type and while disconnected (#36).
    #[serde(default, skip_serializing_if = "ModeOptions::is_default")]
    pub mode_options: ModeOptions,
    /// Typed settings. Every field has a documented default.
    #[serde(default)]
    pub settings: PolicySettings,
    #[doc = "What happens when no rule decides (#39). The default blocks every\nunknown object."]
    #[serde(default, skip_serializing_if = "UnknownPolicy::is_default")]
    pub unknown: UnknownPolicy,
    #[doc = "Governance settings: justification, review and expiry rules, the\npolicy assistant's severities and counter reporting (#40)."]
    #[serde(default, skip_serializing_if = "GovernanceSettings::is_default")]
    pub governance: GovernanceSettings,
    /// Resource and performance budget overrides (`perf.*`) (#65, #446).
    #[serde(default, skip_serializing_if = "PerfSettings::is_default")]
    pub perf: PerfSettings,
    #[doc = "Scoped background performance exclusions (`exclusions.*`) (#65, #446).\nNo performance exclusion bypasses an execution decision."]
    #[serde(default, skip_serializing_if = "PerfExclusions::is_default")]
    pub exclusions: PerfExclusions,
    /// The rule sets that apply, in order, by ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 1000))]
    pub rule_sets: Vec<RuleSetId>,
    #[doc = "Who, where and when the whole policy applies (#38). Every rule must\nalso be in this scope."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[doc = "The scopes of rule set assignments (#38): each rule of the set must\nalso be in every one of them. At most one entry per rule set."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 1000))]
    pub rule_set_scopes: Vec<RuleSetScope>,
    #[doc = "Named network locations that scopes test with `location_profile`\n(#38)."]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub location_profiles: Vec<LocationProfile>,
    #[doc = "The confirmation a catch-all rule that lets objects run needs\n(#35, #329): exactly [`CONFIRM_PERMIT_ALL`]. Without it, such a rule\nis rejected (`permit_all_unconfirmed`)."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub confirm_permit_all: Option<String>,
    /// Governance metadata (#40).
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

/// The text `confirm_permit_all` must hold for a catch-all permitting rule (#35).
pub const CONFIRM_PERMIT_ALL: &str = "I UNDERSTAND";

#[doc = "How the matching rules of the ordinary rule sets are combined (#35).\n\nThe mandatory-deny tier and the implicit deny for unmatched files apply\nunder every model (ADR 0004). The semantics of each model are in\n[`crate::precedence`]."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrecedenceModel {
    /// Any matching deny blocks; otherwise any matching allow allows. The default.
    #[default]
    DenyWins,
    /// Any matching allow allows. Not recommended for Essential Eight.
    AllowWins,
    /// The rule with the most specific identity wins.
    Specificity,
    /// Rules are ordered, and the first match decides.
    FirstMatch,
    /// The rule with the winning numeric priority decides.
    Priority,
}

/// A named, reusable, ordered collection of rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    /// Stable ID.
    pub id: RuleSetId,
    /// Display name, with the same rules as a policy name.
    #[schemars(length(min = 1, max = 128))]
    pub name: String,
    /// Free-text description, at most 4096 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 4096))]
    pub description: Option<String>,
    /// The content version of this rule set, for display (for example `3.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub version: Option<String>,
    /// What the rule set is for.
    pub kind: RuleSetKind,
    #[doc = "Only for `blocklist`: evaluated in the non-overridable mandatory-deny\ntier (#35, ADR 0004)."]
    #[serde(default)]
    pub mandatory: bool,
    /// The operating system the rules are written for.
    #[serde(default)]
    pub os: Os,
    /// Curated sets are read-only: edit a duplicate instead.
    #[serde(default)]
    pub read_only: bool,
    /// Hidden from default console views (staging).
    #[serde(default)]
    pub hidden: bool,
    #[doc = "Only for a blocklist that is not mandatory: the mode its rules\ndecide in, replacing the mode for the object's type, for example to\ntry a new blocklist in `audit` (#36). `disabled` is not allowed."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<Mode>,
    #[doc = "Whether a group below the one that assigns this rule set may disable\none of its rules with `suppress_inherited` (#37). Unset means `true`\nfor an allowlist or a baseline and `false` for every other kind. A\nmandatory rule set can never be suppressed (`suppress_not_allowed`)."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_child_suppress: Option<bool>,
    #[doc = "The category, as `Category` or `Category/Subcategory`: each part 1 to\n64 characters, trimmed, with no `/` or control characters. Assigning\na category assigns every rule set library in it (#37)."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^[^/]+(/[^/]+)?$"))]
    pub category_path: Option<String>,
    #[doc = "The `first_match` band of the hierarchy level that assigned this rule\nset (#37): rules of a lower band come first, whatever their `order`.\nThe hierarchy writes it into an effective policy and replaces any\nvalue an authored policy gives, so a local administrator cannot move\na rule set ahead of global policy. 0, the default, outside a\nhierarchy."]
    #[serde(default, skip_serializing_if = "is_zero")]
    pub band: u8,
    /// The rules, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    /// Governance metadata (#40).
    #[serde(default, skip_serializing_if = "Metadata::is_empty")]
    pub metadata: Metadata,
}

/// The purpose of a rule set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetKind {
    /// Rules that allow.
    Allowlist,
    /// Rules that deny.
    Blocklist,
    /// A baseline of what was present at a point in time.
    Baseline,
    /// Trusted sources (#9).
    Trust,
    /// Elevation rules (#12).
    Elevation,
    /// Containment rules (#14).
    Containment,
    /// Any mix of actions.
    Mixed,
}

#[doc = "The operating system a rule set targets. Other systems are reserved and\nwill be added in a minor version."]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// Windows.
    #[default]
    Windows,
}

/// One rule: a match tree and the action taken when it matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = empty_match_only_for_catch_all)]
pub struct Rule {
    /// Stable ID, never reused.
    pub id: RuleId,
    /// Human short ID from the tenant's sequence, `R-` and 6 to 12 digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = r"^R-[0-9]{6,12}$"))]
    pub display_id: Option<String>,
    /// Display name, with the same rules as a policy name.
    #[schemars(length(min = 1, max = 128))]
    pub name: String,
    /// Free-text description, at most 4096 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 4096))]
    pub description: Option<String>,
    /// Disabled rules are kept, but never decide.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The rule is absent before this instant (#40).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activates_at: Option<Timestamp>,
    #[doc = "The rule is absent from this instant on (#40). An expired allow\nnever revives, even if the clock is set back\n([`crate::lifecycle`])."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// What happens when the rule expires (#40).
    #[serde(default, skip_serializing_if = "OnExpire::is_default")]
    pub on_expire: OnExpire,
    /// The object classes the rule applies to. Empty means every class.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_types: Vec<ObjectType>,
    /// When the rule matches (#33).
    #[serde(rename = "match")]
    pub match_: Match,
    #[doc = "A catch-all rule (#33, #35, #329): the default of its rule set, which\ndecides only when no other rule of stage 4 matched, under every\nprecedence model. It is the only rule that may have no identity\nanchor, and the only one whose `match` may be an empty `all`, which\nmatches every object. At most one per rule set; its name starts\nwith `Default` or contains `Catch-all`; it allows, denies or audits;\nand it is never in a mandatory rule set. Unset means `false`."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub catch_all: bool,
    #[doc = "A post-allow attribute rule (#33, #35, #329): stage 5. It is\nevaluated only for an object stage 4 allowed, and only narrows that:\na `deny` blocks the object, and an `audit` annotates it. It needs no\nidentity anchor, because it can only take away an allow, such as\n\"PowerShell is allowed, but not with an encoded command\". Only\n`deny` and `audit`, never in a mandatory rule set, never a\ncatch-all. Unset means `false`."]
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub attribute: bool,
    /// What happens when it matches (#34).
    pub action: Action,
    #[doc = "Logging, upload, notification, severity and tags (#34). Unset\nfields take the action's defaults."]
    #[serde(default, skip_serializing_if = "Effects::is_empty")]
    pub effects: Effects,
    #[doc = "Position for the `first_match` model (#35): 0 to 1000000, lowest\nfirst. Rules of custom (not read-only) rule sets use 100001 to\n999989; the other ranges are reserved for system, curated and\ncatch-all rules."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 1_000_000))]
    pub order: Option<u32>,
    /// Priority for the `priority` model (#35).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    /// Per-rule enforcement override (#36). Only for `deny` rules.
    #[serde(default)]
    pub enforcement_override: EnforcementOverride,
    #[doc = "Who, where and when the rule applies (#38). Unset means everyone,\neverywhere, always, within the policy's and the rule set's scopes."]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Box<Scope>>,
    /// Governance metadata (#40).
    #[serde(default, skip_serializing_if = "RuleMetadata::is_empty")]
    pub metadata: RuleMetadata,
}

const fn default_true() -> bool {
    true
}
const fn is_zero(n: &u8) -> bool {
    *n == 0
}

fn empty_match_only_for_catch_all(schema: &mut schemars::Schema) {
    let empty_all = serde_json::json!({
        "type": "object", "properties": { "all": { "type": "array", "maxItems": 0 } },
        "required": ["all"], "additionalProperties": false
    });
    if let Some(serde_json::Value::Object(props)) = schema.get_mut("properties")
        && let Some(tree) = props.remove("match")
    {
        props.insert(
            "match".to_owned(),
            serde_json::json!({ "anyOf": [tree, empty_all.clone()] }),
        );
    }
    let rule = serde_json::json!({
        "if": { "properties": { "catch_all": { "const": true } }, "required": ["catch_all"] },
        "then": true,
        "else": { "properties": { "match": { "not": empty_all } } }
    });
    schema.insert("allOf".to_owned(), serde_json::Value::Array(vec![rule]));
}

impl Rule {
    /// Whether the rule's name marks it as a catch-all (`Default*` or `*Catch-all*`).
    #[must_use]
    pub fn has_catch_all_name(&self) -> bool {
        self.name.starts_with("Default") || self.name.contains("Catch-all")
    }
}

/// How one rule relates to the policy mode (#36).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementOverride {
    /// Follow the effective mode. The default.
    #[default]
    Inherit,
    /// Enforce this rule even in audit or learning mode.
    AlwaysEnforce,
    /// Never enforce this rule: it only reports what it would block.
    NeverEnforce,
}

macro_rules! metadata_struct {
    ($($(#[$meta:meta])* $field:ident : $ty:ty => $skip:literal),* $(,)?) => {
        #[doc = "Governance metadata (#40), on a policy, a rule set or a rule. Every\nfield is optional. Metadata is not decision-relevant: it never changes\nwhat a rule decides ([`PolicyDocument::decision_relevant`])."]
        #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Metadata {
            $($(#[$meta])* #[serde(default, skip_serializing_if = $skip)] pub $field: $ty,)*
        }
    };
}

metadata_struct!(
    #[doc = "The principal who owns the object, such as a user or group ID. The\nowner or a tenant administrator may edit it, and is notified before\nit expires (#16)."]
    #[schemars(length(min = 1, max = 128))] owner: Option<String> => "Option::is_none",
    #[doc = "Why the object exists. Required in governance mode for allow, trust,\nexclusion and exception rules."]
    #[schemars(length(max = 4096))] justification: Option<String> => "Option::is_none",
    /// A change or ticket reference.
    #[schemars(length(min = 1, max = 128))] ticket_ref: Option<String> => "Option::is_none",
    /// Who asked for it.
    #[schemars(length(min = 1, max = 128))] requested_by: Option<String> => "Option::is_none",
    /// Who approved it. Required for exception rules in governance mode.
    #[schemars(length(min = 1, max = 128))] approved_by: Option<String> => "Option::is_none",
    /// When it was approved.
    approved_at: Option<Timestamp> => "Option::is_none",
    /// Who created it.
    #[schemars(length(min = 1, max = 128))] created_by: Option<String> => "Option::is_none",
    /// When it was created.
    created_at: Option<Timestamp> => "Option::is_none",
    /// Who changed it last.
    #[schemars(length(min = 1, max = 128))] updated_by: Option<String> => "Option::is_none",
    /// When it was changed last.
    updated_at: Option<Timestamp> => "Option::is_none",
    /// Where it came from.
    source: Option<RuleSource> => "Option::is_none",
    #[doc = "When it is due for review. Unset on an allow or trust rule means a\nyear after `created_at` ([`crate::lifecycle::review_by`])."]
    review_by: Option<Date> => "Option::is_none",
    /// When it was last reviewed.
    last_reviewed_at: Option<Timestamp> => "Option::is_none",
    /// Who reviewed it last.
    #[schemars(length(min = 1, max = 128))] last_reviewed_by: Option<String> => "Option::is_none",
    /// The risk it carries. Required for exception rules in governance mode.
    risk_rating: Option<RiskRating> => "Option::is_none",
    /// The controls that make up for the risk.
    #[schemars(length(max = 4096))] compensating_controls: Option<String> => "Option::is_none",
    #[doc = "Mark the rule as an exception, in addition to the rules that are\nexceptions by their nature ([`crate::lifecycle::is_exception`])."]
    exception: bool => "core::ops::Not::not",
    /// Free-form labels, each 1 to 128 characters, at most 64.
    #[schemars(length(max = 64), inner(length(min = 1, max = 128)))] tags: Vec<String> => "Vec::is_empty",
    /// A free-text comment.
    #[schemars(length(max = 4096))] comment: Option<String> => "Option::is_none",
);

impl Metadata {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Out-of-line [`Metadata`] wrapper for [`Rule`]s, allocating only when non-empty (#42).
#[derive(Clone, Default)]
pub struct RuleMetadata(Option<Box<Metadata>>);

static EMPTY_METADATA: std::sync::LazyLock<Metadata> = std::sync::LazyLock::new(Metadata::default);

impl RuleMetadata {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.as_deref().is_none_or(Metadata::is_empty)
    }
}
impl From<Metadata> for RuleMetadata {
    fn from(m: Metadata) -> Self {
        Self((!m.is_empty()).then(|| Box::new(m)))
    }
}
impl core::ops::Deref for RuleMetadata {
    type Target = Metadata;
    fn deref(&self) -> &Metadata {
        self.0.as_deref().unwrap_or(&EMPTY_METADATA)
    }
}
impl core::ops::DerefMut for RuleMetadata {
    fn deref_mut(&mut self) -> &mut Metadata {
        self.0.get_or_insert_with(Box::default)
    }
}
impl PartialEq for RuleMetadata {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}
impl Eq for RuleMetadata {}
impl core::fmt::Debug for RuleMetadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        (**self).fmt(f)
    }
}
impl Serialize for RuleMetadata {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        (**self).serialize(s)
    }
}
impl<'de> Deserialize<'de> for RuleMetadata {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Metadata::deserialize(d).map(Self::from)
    }
}
impl JsonSchema for RuleMetadata {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        Metadata::schema_name()
    }
    fn schema_id() -> std::borrow::Cow<'static, str> {
        Metadata::schema_id()
    }
    fn inline_schema() -> bool {
        Metadata::inline_schema()
    }
    fn json_schema(g: &mut schemars::SchemaGenerator) -> schemars::Schema {
        Metadata::json_schema(g)
    }
}

/// A document could not be read.
#[derive(Debug)]
pub enum LoadError {
    /// The input is not JSON, or does not match the model.
    Json(serde_json::Error),
    /// `schema_version` is missing or not a version string.
    MissingSchemaVersion,
    /// The document's major version is not one this reader implements.
    UnsupportedSchemaVersion(SchemaVersion),
}

impl core::fmt::Display for LoadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Json(e) => write!(f, "invalid policy document: {e}"),
            Self::MissingSchemaVersion => {
                f.write_str("invalid policy document: missing or invalid `schema_version`")
            }
            Self::UnsupportedSchemaVersion(v) => write!(
                f,
                "unsupported schema version {v}: this reader implements {}",
                crate::schema::CURRENT
            ),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl PolicyDocument {
    /// Reads a document from JSON in strict mode, validating `schema_version` first.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError`] if parsing fails or the schema version is unsupported.
    pub fn from_json(input: &str) -> Result<Self, LoadError> {
        #[derive(Deserialize)]
        struct Header {
            schema_version: Option<serde_json::Value>,
        }
        let header: Header = serde_json::from_str(input).map_err(LoadError::Json)?;
        let version: SchemaVersion = header
            .schema_version
            .and_then(|v| v.as_str()?.parse().ok())
            .ok_or(LoadError::MissingSchemaVersion)?;
        if !version.is_readable_by(crate::schema::CURRENT) {
            return Err(LoadError::UnsupportedSchemaVersion(version));
        }
        serde_json::from_str(input).map_err(LoadError::Json)
    }

    /// Writes the document as pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns any underlying `serde_json` serialization error.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
