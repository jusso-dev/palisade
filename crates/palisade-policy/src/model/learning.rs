//! What a learning window learns from (#70).
//!
//! A policy in `learning` mode, or with a `learning` time box (#69), makes
//! every object that only the implicit deny would block a learning
//! candidate ([`Decision::learning_candidate`](crate::decision::Decision::learning_candidate)).
//! [`LearningScope`], in `mode_options.learning`, narrows that: which
//! paths, process trees, users and object types are learned from, and
//! whether learning waits for a trigger. How a candidate is then sorted
//! into learned and not learned is [`crate::learning`].

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::ObjectType;

/// Limits on a learning scope, used by the schema and validation.
pub mod limits {
    /// Most entries in each list of a scope.
    pub const MAX_ENTRIES: usize = 64;
    /// Shortest `post_trigger_secs`: 5 minutes.
    pub const POST_TRIGGER_MIN_SECS: u32 = 300;
    /// Longest `post_trigger_secs`: 7 days.
    pub const POST_TRIGGER_MAX_SECS: u32 = 7 * 86_400;
    /// The default `post_trigger_secs`: 1 hour.
    pub const POST_TRIGGER_DEFAULT_SECS: u32 = 3_600;
}

/// What a learning window learns from. Every filter is optional, and the
/// filters that are set must all hold. Any one trigger is enough: with any
/// trigger set, learning starts only once one fires, and lasts
/// `post_trigger_secs`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LearningScope {
    /// Only objects whose path matches one of these `path.full` wildcard
    /// patterns, with path variables (`%PROGRAMFILES%\Vendor\*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64), inner(length(min = 1, max = 2048)))]
    pub paths: Vec<String>,
    /// Only objects run or loaded by one of these processes, or, with
    /// `descendants`, by a process they started.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub processes: Vec<ProcessScope>,
    /// Only objects run by one of these users, as SIDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub users: Vec<String>,
    /// Only objects of these types.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 21))]
    pub object_types: Vec<ObjectType>,
    /// Only objects with a signature that verified.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub signed_only: bool,
    /// Learning waits until one of these happens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64))]
    pub triggers: Vec<LearningTrigger>,
    /// How long learning lasts after a trigger, in seconds: 300 to 604800.
    /// Unset means 3600. Only with `triggers`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 300, max = 604_800))]
    pub post_trigger_secs: Option<u32>,
    /// Also learn the libraries a learned process loads, so an allowed
    /// program does not have its own libraries blocked. Unset means `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub capture_modules: bool,
    /// What the recommendations made from the window look like (#74).
    #[serde(default)]
    pub generation_style: GenerationStyle,
    /// More locations that are never learned, as `path.full` wildcard
    /// patterns: an object there goes to the not-learned queue. They can
    /// only add to the built-in list of denied locations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(length(max = 64), inner(length(min = 1, max = 2048)))]
    pub extra_denied: Vec<String>,
    /// When learned items are automatically promoted to allow rules through
    /// the recommendation guardrails (#69, #75). Default `never`.
    #[serde(default, skip_serializing_if = "AutoPromote::is_default")]
    pub auto_promote: AutoPromote,
}

impl Default for LearningScope {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            processes: Vec::new(),
            users: Vec::new(),
            object_types: Vec::new(),
            signed_only: false,
            triggers: Vec::new(),
            post_trigger_secs: None,
            capture_modules: true,
            generation_style: GenerationStyle::default(),
            extra_denied: Vec::new(),
            auto_promote: AutoPromote::default(),
        }
    }
}

impl LearningScope {
    /// How long learning lasts after a trigger, with the default applied.
    #[must_use]
    pub fn post_trigger(&self) -> u32 {
        self.post_trigger_secs
            .unwrap_or(limits::POST_TRIGGER_DEFAULT_SECS)
    }
}

/// A process whose tree is learned from.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcessScope {
    /// The process's image, as a `path.full` wildcard pattern, such as
    /// `**\setup.exe` or `%PROGRAMFILES%\Vendor\updater.exe`.
    #[schemars(length(min = 1, max = 2048))]
    pub path: String,
    /// Also the processes it starts, and theirs. Unset means `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub descendants: bool,
}

/// What starts learning in a window that has triggers.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LearningTrigger {
    /// A process whose image matches this `path.full` wildcard pattern
    /// starts.
    ProcessStart(String),
    /// A file matching this `path.full` wildcard pattern is written.
    PathWrite(String),
    /// An installer starts: the Windows Installer, `msiexec.exe` in
    /// `%SYSTEM32%`.
    InstallDetected,
}

/// What the recommendations made from a window look like (#74).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GenerationStyle {
    /// Publisher and path rules where the location allows them, hashes
    /// otherwise. The default.
    #[default]
    RecommendedRules,
    /// Hash rules only.
    HashesOnly,
}

/// When learned items are automatically materialised into allow rules
/// through the recommendation guardrails (#69, #75).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AutoPromote {
    /// Learned items enter the review queue only; never auto-promoted (the
    /// default).
    #[default]
    Never,
    /// Eligible learned items that pass every `#75` guardrail are promoted
    /// once per day.
    Daily,
    /// Eligible learned items that pass every `#75` guardrail are promoted
    /// when the learning window ends.
    OnWindowEnd,
}

impl AutoPromote {
    /// serde's `skip_serializing_if` passes a reference.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_default(&self) -> bool {
        matches!(self, Self::Never)
    }
}

const fn default_true() -> bool {
    true
}

/// serde's `skip_serializing_if` passes a reference.
const fn is_true(b: &bool) -> bool {
    *b
}
