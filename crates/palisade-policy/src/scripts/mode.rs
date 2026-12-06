//! Master and per-script-type enforcement mode resolution (#92).
//!
//! Each script type has a per-type mode (`inherit | disabled | audit | enforce`)
//! combined with the policy's master script-control mode (`disabled | audit | enforce`).
//! The effective mode is `min(master, type)`, where `disabled < audit < enforce`,
//! and `master == disabled` always yields `disabled`.

#![forbid(unsafe_code)]

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Master script-control switch (`script_control.mode`, #92).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ScriptMasterMode {
    /// Script control is completely disabled for every type.
    Disabled,
    /// Evaluate script rules and log `would_block` without blocking (default for new policies).
    #[default]
    Audit,
    /// Enforce script rules according to each type's configured mode.
    Enforce,
}

impl ScriptMasterMode {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// Per-script-type mode override (`script_control.types[<id>].mode`, #92).
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ScriptTypeMode {
    /// Follow the master switch.
    #[default]
    Inherit,
    /// Disable control for this script type.
    Disabled,
    /// Audit this script type (never stricter than the master mode).
    Audit,
    /// Enforce this script type when the master switch is also `enforce`.
    Enforce,
}

impl ScriptTypeMode {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inherit => "inherit",
            Self::Disabled => "disabled",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// Effective mode applied to one script type after combining master and per-type settings.
///
/// Ordered from least strict to most strict: `Disabled < Audit < Enforce`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveScriptMode {
    /// Not controlled.
    Disabled,
    /// Evaluated; denies are logged as `would_block`.
    Audit,
    /// Evaluated and actively enforced.
    Enforce,
}

impl EffectiveScriptMode {
    /// Canonical `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }

    const fn from_master(master: ScriptMasterMode) -> Self {
        match master {
            ScriptMasterMode::Disabled => Self::Disabled,
            ScriptMasterMode::Audit => Self::Audit,
            ScriptMasterMode::Enforce => Self::Enforce,
        }
    }
}

/// Resolves the effective script-control mode as `min(master, per_type)` (#92).
///
/// - When `master` is [`ScriptMasterMode::Disabled`], the result is always
///   [`EffectiveScriptMode::Disabled`].
/// - When `per_type` is [`ScriptTypeMode::Inherit`], the result equals `master`.
/// - Otherwise the stricter mode is capped by the weaker of `master` and `per_type`.
#[must_use]
pub const fn resolve_effective_mode(
    master: ScriptMasterMode,
    per_type: ScriptTypeMode,
) -> EffectiveScriptMode {
    let m = EffectiveScriptMode::from_master(master);
    if matches!(m, EffectiveScriptMode::Disabled) {
        return EffectiveScriptMode::Disabled;
    }
    let t = match per_type {
        ScriptTypeMode::Inherit => return m,
        ScriptTypeMode::Disabled => EffectiveScriptMode::Disabled,
        ScriptTypeMode::Audit => EffectiveScriptMode::Audit,
        ScriptTypeMode::Enforce => EffectiveScriptMode::Enforce,
    };
    if (m as u8) < (t as u8) { m } else { t }
}

/// Decision-trace record of how a script type's effective mode was resolved (#92).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScriptModeResolution {
    /// Script type slug.
    pub script_type: String,
    /// Policy master mode.
    pub master: ScriptMasterMode,
    /// Per-type configured (or default) mode.
    pub per_type: ScriptTypeMode,
    /// Effective mode applied.
    pub effective: EffectiveScriptMode,
}

impl ScriptModeResolution {
    /// Computes the resolution record for `script_type`.
    #[must_use]
    pub fn resolve(
        script_type: impl Into<String>,
        master: ScriptMasterMode,
        per_type: ScriptTypeMode,
    ) -> Self {
        Self {
            script_type: script_type.into(),
            master,
            per_type,
            effective: resolve_effective_mode(master, per_type),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use EffectiveScriptMode as Eff;
    use ScriptMasterMode as M;
    use ScriptTypeMode as T;

    #[test]
    fn full_mode_resolution_matrix() {
        let matrix: &[(M, T, Eff)] = &[
            (M::Disabled, T::Inherit, Eff::Disabled),
            (M::Disabled, T::Disabled, Eff::Disabled),
            (M::Disabled, T::Audit, Eff::Disabled),
            (M::Disabled, T::Enforce, Eff::Disabled),
            (M::Audit, T::Inherit, Eff::Audit),
            (M::Audit, T::Disabled, Eff::Disabled),
            (M::Audit, T::Audit, Eff::Audit),
            (M::Audit, T::Enforce, Eff::Audit),
            (M::Enforce, T::Inherit, Eff::Enforce),
            (M::Enforce, T::Disabled, Eff::Disabled),
            (M::Enforce, T::Audit, Eff::Audit),
            (M::Enforce, T::Enforce, Eff::Enforce),
        ];
        for &(master, per_type, expected) in matrix {
            assert_eq!(
                resolve_effective_mode(master, per_type),
                expected,
                "master={master:?}, per_type={per_type:?}"
            );
            let res = ScriptModeResolution::resolve("vbscript", master, per_type);
            assert_eq!(res.effective, expected);
        }
    }
}
