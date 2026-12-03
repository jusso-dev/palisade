//! Where a policy sets its enforcement modes (#36).
//!
//! The policy's `mode` is the base. [`ModeOptions`] adds the modes that
//! apply per object type and while the device is disconnected, and each
//! rule set may carry a `mode_override`. How these combine into the
//! effective mode of one decision is [`crate::mode`]. A
//! [`ModeTimeBox`] replaces the base mode for a limited time (#69).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::settings::unique_keys;
use super::{Mode, ObjectType};

/// Limits on the mode options, used by the schema and validation.
pub mod limits {
    /// Shortest `disconnected_after_secs`, in seconds.
    pub const DISCONNECTED_AFTER_MIN: u32 = 60;
    /// Longest `disconnected_after_secs`, in seconds (30 days).
    pub const DISCONNECTED_AFTER_MAX: u32 = 2_592_000;
    /// The default `disconnected_after_secs` is this many check-in
    /// intervals.
    pub const DISCONNECTED_AFTER_POLLS: u32 = 3;
    /// Shortest time box, in seconds (15 minutes, #69).
    pub const TIME_BOX_MIN_SECS: i64 = 15 * 60;
    /// Longest time box, in seconds (90 days, #69).
    pub const TIME_BOX_MAX_SECS: i64 = 90 * 86_400;
    /// Longest `initial_learning_hours` (90 days, #69).
    pub const INITIAL_LEARNING_HOURS_MAX: u32 = 2_160;
}

use limits::{
    DISCONNECTED_AFTER_MAX, DISCONNECTED_AFTER_MIN, DISCONNECTED_AFTER_POLLS,
    INITIAL_LEARNING_HOURS_MAX,
};

/// Whether files on a device become visible, time-bounded device-local allows
/// when the device transitions into `enforce` mode (#69).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ImplicitBaselineOnEnforce {
    /// No implicit device-local allows are created (the default).
    #[default]
    None,
    /// Files present at the initial inventory scan (#60) and unchanged since
    /// become visible, time-bounded device-local allows.
    ExistingAtInstall,
    /// Files observed and learned during the learning window become visible,
    /// time-bounded device-local allows.
    SeenDuringLearning,
}

impl ImplicitBaselineOnEnforce {
    /// serde's `skip_serializing_if` passes a reference.
    #[allow(clippy::trivially_copy_pass_by_ref)]
    const fn is_default(&self) -> bool {
        matches!(self, Self::None)
    }
}

/// Mode settings besides the base `mode`. Each is optional in a document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModeOptions {
    /// The mode per object type, replacing the base mode for that type:
    /// for example `script.powershell: audit` while everything else is
    /// enforced. `disabled` is not allowed here: only a whole device can
    /// be disabled.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(deserialize_with = "unique_keys")]
    #[schemars(transform = object_type_keys)]
    pub mode_by_type: BTreeMap<ObjectType, Mode>,
    /// The base mode while the device is disconnected: `mode` itself or a
    /// stricter mode, so losing the server never relaxes a device. It also
    /// raises a weaker `mode_by_type`. Unset means the same as `mode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_disconnected: Option<Mode>,
    /// How long after its last successful check-in a device counts as
    /// disconnected, in seconds: 60 to 2592000, and at least the check-in
    /// interval. Unset means three check-in intervals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = DISCONNECTED_AFTER_MIN, max = DISCONNECTED_AFTER_MAX))]
    pub disconnected_after_secs: Option<u32>,
    /// A weaker base mode for a limited time (#69): `learning` or `audit`
    /// from `from` until `until`, after which the device returns to `mode`
    /// by itself, offline too. Unset means none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_box: Option<ModeTimeBox>,
    /// What learning mode learns from (#70): paths, process trees, users,
    /// object types and triggers. Unset means every learning candidate,
    /// with the built-in location rules ([`crate::learning`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning: Option<super::LearningScope>,
    /// Hours a newly enrolled device stays in `learning` before entering
    /// the policy's base `mode` (#69): `0` (the default) disables initial
    /// learning; at most 2160 (90 days).
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    #[schemars(range(max = INITIAL_LEARNING_HOURS_MAX))]
    pub initial_learning_hours: u32,
    /// Whether leaving initial learning waits for the device's initial
    /// baseline inventory scan (#60) to finish. Default `true`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub wait_for_baseline: bool,
    /// Whether files present at install or seen during learning become
    /// visible, time-bounded device-local allows when transitioning to
    /// `enforce` (#69). Default `none`.
    #[serde(default, skip_serializing_if = "ImplicitBaselineOnEnforce::is_default")]
    pub implicit_baseline_on_enforce: ImplicitBaselineOnEnforce,
}

impl Default for ModeOptions {
    fn default() -> Self {
        Self {
            mode_by_type: BTreeMap::new(),
            mode_disconnected: None,
            disconnected_after_secs: None,
            time_box: None,
            learning: None,
            initial_learning_hours: 0,
            wait_for_baseline: true,
            implicit_baseline_on_enforce: ImplicitBaselineOnEnforce::None,
        }
    }
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

const fn default_true() -> bool {
    true
}

/// serde's `skip_serializing_if` passes a reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_true(b: &bool) -> bool {
    *b
}

/// A time-boxed base mode carried in the policy (#69, `mode_until`).
///
/// While the box is active the device's base mode is [`Self::mode`]
/// instead of the policy's `mode`; when it ends, the device returns to the
/// policy's `mode` with no server involved. Whether it is active is
/// [`crate::mode::time_box`]: only trusted time can start or continue a box,
/// so a clock that cannot be trusted keeps the device in the policy's
/// `mode`, which validation requires to be at least as strict.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModeTimeBox {
    /// The mode while the box is active: `learning` or `audit`, and no
    /// stricter than the policy's `mode`.
    pub mode: Mode,
    /// When the box starts.
    pub from: super::Timestamp,
    /// When it ends: 15 minutes to 90 days after `from`.
    pub until: super::Timestamp,
    /// Why, for the change history and the device's events. 1 to 1024
    /// characters.
    #[schemars(length(min = 1, max = 1024))]
    pub reason: String,
    /// A change or ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(min = 1, max = 128))]
    pub ticket: Option<String>,
}

impl ModeTimeBox {
    /// How long the box lasts, in seconds.
    #[must_use]
    pub const fn duration_secs(&self) -> i64 {
        self.until.0.saturating_sub(self.from.0)
    }
}

impl ModeOptions {
    /// Whether every option has its default.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    /// How long after its last check-in a device counts as disconnected,
    /// in seconds, with the default applied for a check-in interval of
    /// `poll_interval_secs`.
    #[must_use]
    pub fn disconnected_after(&self, poll_interval_secs: u32) -> u64 {
        self.disconnected_after_secs.map_or_else(
            || u64::from(poll_interval_secs) * u64::from(DISCONNECTED_AFTER_POLLS),
            u64::from,
        )
    }
}

/// The schema of `mode_by_type` keys: the object type names.
fn object_type_keys(schema: &mut schemars::Schema) {
    let names: Vec<String> = ObjectType::ALL.iter().map(ToString::to_string).collect();
    schema.insert(
        "propertyNames".to_owned(),
        serde_json::json!({ "enum": names }),
    );
}
