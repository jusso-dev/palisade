//! Portable process-hardening policy model and debugger detection seam (#220).
//!
//! At service startup, `moderate` and `strong` tamper levels apply Windows
//! process mitigation policies (`SetProcessMitigationPolicy`) through the
//! allowlisted FFI module (`crate::ffi::security`), and the tamper subsystem
//! periodically checks `IsDebuggerPresent` / `CheckRemoteDebuggerPresent`.

#![forbid(unsafe_code)]

use palisade_policy::model::TamperLevel;

/// The process mitigation policies required for a given [`TamperLevel`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MitigationPolicySet {
    /// `ProcessDynamicCodePolicy` (`ProhibitDynamicCode`).
    pub dynamic_code: bool,
    /// `ProcessImageLoadPolicy` (`NoRemoteImages`, `NoLowMandatoryLabelImages`,
    /// `PreferSystem32Images`).
    pub image_load: bool,
    /// `ProcessExtensionPointDisablePolicy` (blocks AppInit DLLs / legacy hooks).
    pub extension_point_disable: bool,
    /// `ProcessStrictHandleCheckPolicy` (raises exception on invalid handles).
    pub strict_handle_check: bool,
    /// `strong` mode: refuse unsigned plug-ins / strict loader signature check.
    pub strict_module_signatures: bool,
    /// `strong` mode: treat any debugger attach as critical and deny via driver.
    pub deny_debugger_attach: bool,
}

impl MitigationPolicySet {
    /// Returns the mitigation set required for `level` (#220).
    #[must_use]
    pub const fn for_level(level: TamperLevel) -> Self {
        match level {
            TamperLevel::Off | TamperLevel::Minimal => Self {
                dynamic_code: false,
                image_load: false,
                extension_point_disable: false,
                strict_handle_check: false,
                strict_module_signatures: false,
                deny_debugger_attach: false,
            },
            TamperLevel::Moderate => Self {
                dynamic_code: true,
                image_load: true,
                extension_point_disable: true,
                strict_handle_check: true,
                strict_module_signatures: false,
                deny_debugger_attach: false,
            },
            TamperLevel::Strong => Self {
                dynamic_code: true,
                image_load: true,
                extension_point_disable: true,
                strict_handle_check: true,
                strict_module_signatures: true,
                deny_debugger_attach: true,
            },
        }
    }

    /// Whether any process mitigation policy is enabled.
    #[must_use]
    pub const fn any_os_mitigation(self) -> bool {
        self.dynamic_code
            || self.image_load
            || self.extension_point_disable
            || self.strict_handle_check
    }

    /// Whether transitioning between two tamper levels requires a process/service
    /// restart because OS process mitigations cannot be relaxed in-place.
    #[must_use]
    pub const fn requires_restart_on_transition(from: TamperLevel, to: TamperLevel) -> bool {
        let a = Self::for_level(from);
        let b = Self::for_level(to);
        // Once irreversible process mitigations are enabled, lowering below Moderate
        // requires restarting the service; enabling Strong loader policy also
        // benefits from a clean start.
        (a.any_os_mitigation() && !b.any_os_mitigation())
            || (!a.strict_module_signatures && b.strict_module_signatures)
    }
}

/// Result of applying Windows process mitigation policies at startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MitigationReport {
    /// Names of policies successfully applied.
    pub applied: Vec<&'static str>,
    /// Policies that could not be applied, with OS error descriptions.
    pub failed: Vec<(&'static str, String)>,
}

impl MitigationReport {
    /// Whether every attempted policy succeeded.
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Observed debugger attachment state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebuggerStatus {
    /// `IsDebuggerPresent()`.
    pub local: bool,
    /// `CheckRemoteDebuggerPresent()`.
    pub remote: bool,
}

impl DebuggerStatus {
    /// Whether either a local or remote debugger was detected.
    #[must_use]
    pub const fn attached(self) -> bool {
        self.local || self.remote
    }
}

/// Platform seam for applying process mitigations and checking debugger state.
pub trait ProcessHardening: Send + Sync + std::fmt::Debug {
    /// Applies the process mitigations for `level`.
    fn apply_mitigations(&self, level: TamperLevel) -> MitigationReport;
    /// Probes whether a local or remote debugger is attached to this process.
    fn check_debugger(&self) -> DebuggerStatus;
}

/// Portable no-op implementation used off Windows and in unit tests.
#[derive(Debug, Default)]
pub struct NoopProcessHardening;

impl ProcessHardening for NoopProcessHardening {
    fn apply_mitigations(&self, _level: TamperLevel) -> MitigationReport {
        MitigationReport::default()
    }

    fn check_debugger(&self) -> DebuggerStatus {
        DebuggerStatus::default()
    }
}

/// Windows process hardening backed by `crate::ffi::security`.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsProcessHardening;

#[cfg(windows)]
impl ProcessHardening for WindowsProcessHardening {
    fn apply_mitigations(&self, level: TamperLevel) -> MitigationReport {
        crate::ffi::security::apply_process_mitigations(MitigationPolicySet::for_level(level))
    }

    fn check_debugger(&self) -> DebuggerStatus {
        crate::ffi::security::check_debugger()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mitigation_matrix_matches_tamper_levels() {
        assert!(!MitigationPolicySet::for_level(TamperLevel::Off).any_os_mitigation());
        assert!(!MitigationPolicySet::for_level(TamperLevel::Minimal).any_os_mitigation());

        let moderate = MitigationPolicySet::for_level(TamperLevel::Moderate);
        assert!(moderate.dynamic_code);
        assert!(moderate.image_load);
        assert!(moderate.extension_point_disable);
        assert!(moderate.strict_handle_check);
        assert!(!moderate.strict_module_signatures);
        assert!(!moderate.deny_debugger_attach);

        let strong = MitigationPolicySet::for_level(TamperLevel::Strong);
        assert!(strong.any_os_mitigation());
        assert!(strong.strict_module_signatures);
        assert!(strong.deny_debugger_attach);
    }

    #[test]
    fn restart_requirement_flags_irreversible_transitions() {
        assert!(!MitigationPolicySet::requires_restart_on_transition(
            TamperLevel::Minimal,
            TamperLevel::Moderate
        ));
        assert!(MitigationPolicySet::requires_restart_on_transition(
            TamperLevel::Moderate,
            TamperLevel::Minimal
        ));
        assert!(MitigationPolicySet::requires_restart_on_transition(
            TamperLevel::Moderate,
            TamperLevel::Strong
        ));
        assert!(!MitigationPolicySet::requires_restart_on_transition(
            TamperLevel::Moderate,
            TamperLevel::Moderate
        ));
    }
}
