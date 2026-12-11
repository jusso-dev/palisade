//! Warnings for `children` and `hardening` sections that compile but weaken
//! the elevated process (#154). None blocks publishing.

use super::ElevationAction;
use super::hardening::HardeningFlags;
use super::inheritance::{ChildInheritance, InheritanceMode};

/// What a warning is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LintCode {
    /// `inherit_all` on a rule that does not target an installer.
    InheritAllNotInstaller,
    /// `allow_shell_inheritance`: shells and LOLBins inherit the token.
    /// Every such inheritance is audited.
    ShellInheritanceAllowed,
    /// `allow_shell_inheritance` in a mode where nothing inherits.
    ShellInheritanceUnused,
    /// `inherit_matching` with `negate`: everything outside the group
    /// inherits.
    InheritExcept,
    /// A `max_depth` above 1 on a rule that does not target an installer.
    DeepInheritance,
    /// `secure_common_dialogs` is off.
    SecureDialogsOff,
    /// `dll_planting_protection` is off.
    DllPlantingProtectionOff,
    /// `block_persistence_creation: false` on a rule that does not target
    /// an installer.
    PersistenceAllowed,
    /// `kill_on_expiry` is off.
    KillOnExpiryOff,
    /// `block_debugger_attach` is off.
    DebuggerAttachAllowed,
    /// The OS-vendor-signed-only mitigation is on; most applications fail
    /// to load.
    OsVendorSignedOnly,
}

/// One warning.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LintWarning {
    /// What it is about.
    pub code: LintCode,
    /// The field, such as `children.mode`.
    pub at: &'static str,
}

/// Lints a rule's `children` and `hardening` sections.
#[must_use]
pub fn lint(
    action: ElevationAction,
    children: &ChildInheritance,
    hardening: &HardeningFlags,
) -> Vec<LintWarning> {
    let mut out = Vec::new();
    let mut warn = |code, at| out.push(LintWarning { code, at });
    let installer = action.is_installer();
    if children.mode == InheritanceMode::InheritAll && !installer {
        warn(LintCode::InheritAllNotInstaller, "children.mode");
    }
    if children.allow_shell_inheritance {
        if children.mode.inherits() {
            warn(
                LintCode::ShellInheritanceAllowed,
                "children.allow_shell_inheritance",
            );
        } else {
            warn(
                LintCode::ShellInheritanceUnused,
                "children.allow_shell_inheritance",
            );
        }
    }
    if children.mode == InheritanceMode::InheritMatching && children.negate {
        warn(LintCode::InheritExcept, "children.negate");
    }
    if !installer && children.mode.inherits() && children.max_depth.is_some_and(|d| d > 1) {
        warn(LintCode::DeepInheritance, "children.max_depth");
    }
    if !hardening.secure_common_dialogs {
        warn(
            LintCode::SecureDialogsOff,
            "hardening.secure_common_dialogs",
        );
    }
    if !hardening.dll_planting_protection {
        warn(
            LintCode::DllPlantingProtectionOff,
            "hardening.dll_planting_protection",
        );
    }
    if !installer && hardening.block_persistence_creation == Some(false) {
        warn(
            LintCode::PersistenceAllowed,
            "hardening.block_persistence_creation",
        );
    }
    if !hardening.kill_on_expiry {
        warn(LintCode::KillOnExpiryOff, "hardening.kill_on_expiry");
    }
    if !hardening.block_debugger_attach {
        warn(
            LintCode::DebuggerAttachAllowed,
            "hardening.block_debugger_attach",
        );
    }
    if hardening.mitigation_policies.os_vendor_signed_only {
        warn(
            LintCode::OsVendorSignedOnly,
            "hardening.mitigation_policies.os_vendor_signed_only",
        );
    }
    out
}
