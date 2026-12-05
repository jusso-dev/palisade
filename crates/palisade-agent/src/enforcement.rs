//! Enforcement bridge seam for M2+ kernel/minifilter integration (#56).
//!
//! In M1 (Audit & Inventory), the agent operates in audit-only mode: execution
//! telemetry is evaluated against the cached policy for logging and learning
//! without blocking processes in kernel mode. [`EnforcementBridge`] defines the
//! stable trait boundary where M2's kernel driver / native enforcement backend
//! plugs in without changing the service host or subsystem supervision model.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use palisade_core::Mode;

/// One execution or image-load evaluation request presented to an
/// [`EnforcementBridge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionRequest {
    /// Canonical or device-resolved file path being executed or mapped.
    pub path: PathBuf,
    /// Process ID initiating or hosting the execution.
    pub pid: u32,
    /// Parent process ID, if known.
    pub parent_pid: Option<u32>,
    /// SHA-256 digest of the target image, if computed.
    pub sha256: Option<[u8; 32]>,
    /// Whether the target is a dynamic library (`true`) or primary image (`false`).
    pub is_dll: bool,
}

/// Decision returned by an [`EnforcementBridge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnforcementVerdict {
    /// Execution is explicitly allowed by policy.
    Allow,
    /// Execution is permitted because enforcement is running in audit-only mode.
    AuditAllow,
    /// Execution should be blocked by the enforcement backend.
    Deny {
        /// Identifier of the matching deny rule, if any.
        rule_id: Option<String>,
        /// Human-readable reason for logging and operator visibility.
        reason: String,
    },
}

/// Stable trait seam between the agent host / policy cache and an enforcement
/// backend (#56, ADR 0002).
pub trait EnforcementBridge: Send + Sync + std::fmt::Debug {
    /// Evaluates an execution or image-load request.
    fn evaluate(&self, request: &ExecutionRequest) -> EnforcementVerdict;

    /// Notifies the enforcement backend that policy `version` activated in `mode`.
    fn on_policy_activated(&self, version: u64, mode: Mode);
}

/// Default M1 audit-only [`EnforcementBridge`]: records policy activations and
/// never blocks execution.
#[derive(Debug, Default)]
pub struct AuditOnlyEnforcementBridge {
    last_version: AtomicU64,
}

impl AuditOnlyEnforcementBridge {
    /// Creates a new audit-only enforcement bridge.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_version: AtomicU64::new(0),
        }
    }

    /// Last policy version reported via [`EnforcementBridge::on_policy_activated`].
    #[must_use]
    pub fn last_policy_version(&self) -> u64 {
        self.last_version.load(Ordering::Relaxed)
    }
}

impl EnforcementBridge for AuditOnlyEnforcementBridge {
    fn evaluate(&self, _request: &ExecutionRequest) -> EnforcementVerdict {
        EnforcementVerdict::AuditAllow
    }

    fn on_policy_activated(&self, version: u64, mode: Mode) {
        self.last_version.store(version, Ordering::Relaxed);
        tracing::debug!(
            policy_version = version,
            ?mode,
            "audit-only enforcement bridge observed policy activation"
        );
    }
}

/// Deterministic fault-injection hooks for supervisor and crash-recovery
/// testing (compiled only with `--features fault-inject`, #56).
#[cfg(feature = "fault-inject")]
pub mod fault_inject {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, PoisonError};

    /// Fault mode that can be armed for a named subsystem or operation.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FaultMode {
        /// Trigger a controlled panic on the next check.
        Panic,
        /// Return an error string on the next check.
        FailOnce,
    }

    /// Registry of armed one-shot faults keyed by subsystem/hook name.
    #[derive(Debug, Default)]
    pub struct FaultInjector {
        armed: Mutex<BTreeMap<String, FaultMode>>,
    }

    impl FaultInjector {
        /// Creates an empty fault injector.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Arms a one-shot fault for `hook`.
        pub fn arm(&self, hook: impl Into<String>, mode: FaultMode) {
            self.armed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(hook.into(), mode);
        }

        /// Consumes and applies any armed fault for `hook`.
        ///
        /// # Errors
        ///
        /// Returns `Err` when [`FaultMode::FailOnce`] is armed for `hook`.
        ///
        /// # Panics
        ///
        /// Panics deliberately when [`FaultMode::Panic`] is armed for `hook`.
        pub fn check(&self, hook: &str) -> Result<(), String> {
            let mode = self
                .armed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(hook);
            match mode {
                None => Ok(()),
                Some(FaultMode::FailOnce) => Err(format!("injected fault on `{hook}`")),
                Some(FaultMode::Panic) => panic!("injected panic on `{hook}`"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_only_bridge_tracks_policy_version_and_allows() {
        let bridge = AuditOnlyEnforcementBridge::new();
        assert_eq!(bridge.last_policy_version(), 0);
        bridge.on_policy_activated(42, Mode::Audit);
        assert_eq!(bridge.last_policy_version(), 42);
        let req = ExecutionRequest {
            path: PathBuf::from(r"C:\Apps\tool.exe"),
            pid: 1234,
            parent_pid: Some(4),
            sha256: None,
            is_dll: false,
        };
        assert_eq!(bridge.evaluate(&req), EnforcementVerdict::AuditAllow);
    }

    #[cfg(feature = "fault-inject")]
    #[test]
    fn fault_injector_fires_once_and_clears() {
        let inj = fault_inject::FaultInjector::new();
        assert!(inj.check("inventory").is_ok());
        inj.arm("inventory", fault_inject::FaultMode::FailOnce);
        assert!(inj.check("inventory").is_err());
        assert!(inj.check("inventory").is_ok());
    }
}
