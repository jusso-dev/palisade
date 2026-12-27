//! Agent half of the kernel notification callbacks (#111).
//!
//! `palisade-driver` sends four kinds of record over `\PalisadePort`:
//!
//! - **`ProcessCreate`** (synchronous): [`ProcessCreateDecider`] evaluates
//!   the parent/child and command-line rules through the
//!   [`LolbinRuntimeGuard`] (spoof-aware: the creator, not the reported
//!   parent) and the `subsystem_processes` policy, and returns the
//!   [`VerdictReply`] the driver applies to `CreationStatus`.
//! - **`ImageLoad`, `ThreadCreate`, `HandleAccess`, `RegistryAccess`,
//!   `ProcessExit`** (asynchronous, lossy ring): [`CallbackMonitor`] turns
//!   them into [`CallbackFinding`]s: `image_loaded_without_verdict`,
//!   hollowing (main image mismatch), pending-reboot drivers, remote-thread
//!   injection origins, `handle_access_stripped` and registry tampering.
//! - **`RingStatus`**: [`RingAccounting`] reconciles the driver's
//!   dropped-events counter with the sequence gaps the agent saw.
//!
//! [`callback_config`] builds the `CallbackConfig` message the agent sends
//! after connecting, from the policy and the agent's own state.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};

use palisade_core::driver_abi::{
    CallbackConfigMsg, DriverFailureMode, HANDLE_FLAG_BREAK_GLASS, HANDLE_FLAG_REPORT_ONLY,
    HandleAccessMsg, ImageLoadMsg, MemoryAccessRule, ProcessCreateMsg, ProcessExitMsg,
    REGISTRY_FLAG_BLOCKED, REPLY_FLAG_FALLBACK, RegistryAccessMsg, RingStatusMsg,
    SubsystemProcessMode, ThreadCreateMsg, VerdictAction, VerdictReply,
};
use palisade_policy::decision::TraceId;
use serde::{Deserialize, Serialize};

use crate::scripts::{
    LineageTracker, LolbinGuardOutcome, LolbinGuardVerdict, LolbinRuntimeGuard,
    ProcessCreationEvent, ProcessLineageKey, TrackedProcess,
};

/// Reason code the agent puts in a [`VerdictReply`] for `subsystem_processes`.
pub const REASON_SUBSYSTEM_POLICY: u32 = 0x0111_0001;
/// Reason code for a child-process / LOLBin rule match.
pub const REASON_PROCESS_RULE: u32 = 0x0111_0002;

/// A process instance as the driver names it: PID plus start key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DriverProcessKey {
    /// Process ID.
    pub pid: u32,
    /// `PsGetProcessStartKey`.
    pub start_key: u64,
}

impl DriverProcessKey {
    fn lineage(self) -> ProcessLineageKey {
        // Start keys increase monotonically within a boot, so they order
        // instances of a PID the way the tracker's start times do.
        ProcessLineageKey {
            pid: self.pid,
            start_time_ms: i64::try_from(self.start_key).unwrap_or(i64::MAX),
        }
    }
}

/// Facts the agent resolved for a new process's image (hash, signer and so on).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageFacts {
    /// PE `OriginalFileName`.
    pub original_filename: Option<String>,
    /// Image SHA-256 hex digest.
    pub sha256: Option<String>,
    /// Verified signer publisher.
    pub publisher: Option<String>,
    /// Whether the image is trusted for protected-descendant checks.
    pub is_trusted: bool,
}

/// The decision for one `ProcessCreate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessCreateDecision {
    /// What to send back to the driver.
    pub reply: VerdictReply,
    /// The rule-engine verdict with the resolved lineage, for the event.
    pub verdict: LolbinGuardVerdict,
    /// Whether `subsystem_processes` decided.
    pub subsystem_policy: Option<SubsystemProcessMode>,
    /// The command line was truncated by the driver; the full PEB command
    /// line can be read from user mode if a rule needs it.
    pub command_line_truncated: bool,
}

/// Evaluates `ProcessCreate` requests and keeps the lineage they need.
#[derive(Debug)]
pub struct ProcessCreateDecider {
    guard: LolbinRuntimeGuard,
    tracker: LineageTracker,
    subsystem_processes: SubsystemProcessMode,
    policy_generation: u64,
}

impl ProcessCreateDecider {
    /// A decider using `guard`'s rules and the `subsystem_processes` mode.
    #[must_use]
    pub fn new(guard: LolbinRuntimeGuard, subsystem_processes: SubsystemProcessMode) -> Self {
        Self {
            guard,
            tracker: LineageTracker::default(),
            subsystem_processes,
            policy_generation: 0,
        }
    }

    /// Sets the policy generation echoed in replies.
    pub fn set_policy_generation(&mut self, generation: u64) {
        self.policy_generation = generation;
    }

    /// The lineage tracker.
    #[must_use]
    pub const fn tracker(&self) -> &LineageTracker {
        &self.tracker
    }

    /// Records a process the agent learned about from a snapshot or ETW,
    /// so later children resolve their lineage.
    pub fn record_existing(&mut self, key: DriverProcessKey, image_path: &str, facts: &ImageFacts) {
        self.tracker
            .record_start(tracked(key, image_path, None, None, facts));
    }

    /// Decides one `ProcessCreate`.
    pub fn decide(
        &mut self,
        msg: &ProcessCreateMsg,
        facts: &ImageFacts,
        now_ms: i64,
        trace_id: TraceId,
    ) -> ProcessCreateDecision {
        let key = DriverProcessKey {
            pid: msg.pid,
            start_key: msg.start_key,
        };
        let parent = self.resolve(msg.parent_pid, msg.parent_start_key);
        let creator = if msg.creator_pid != 0 {
            self.resolve(msg.creator_pid, msg.creator_start_key)
                .or_else(|| {
                    Some(
                        DriverProcessKey {
                            pid: msg.creator_pid,
                            start_key: msg.creator_start_key,
                        }
                        .lineage(),
                    )
                })
        } else {
            None
        };
        let image_path = msg.image_path_str().unwrap_or("");
        let node = tracked(key, image_path, parent, creator, facts);
        self.tracker.record_start(node.clone());

        let command_line = msg.cmdline_str().unwrap_or("").to_owned();
        let event = ProcessCreationEvent {
            process: node,
            command_line,
            user_sid: msg
                .user_sid_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            is_admin: msg.integrity_level >= 0x3000,
            device_hostname: None,
            device_groups: Vec::new(),
            now_ms,
            active_relaxations: Vec::new(),
        };
        let verdict = self.guard.evaluate(&self.tracker, &event, trace_id);

        let subsystem_policy = msg
            .is_subsystem_process()
            .then_some(self.subsystem_processes);
        let (action, reason) = match (subsystem_policy, verdict.outcome) {
            (Some(SubsystemProcessMode::Deny), _) => (VerdictAction::Deny, REASON_SUBSYSTEM_POLICY),
            (_, LolbinGuardOutcome::Block) => (VerdictAction::Deny, REASON_PROCESS_RULE),
            (Some(SubsystemProcessMode::Audit), _) => {
                (VerdictAction::AuditAllow, REASON_SUBSYSTEM_POLICY)
            }
            (_, LolbinGuardOutcome::AuditWouldBlock) => {
                (VerdictAction::AuditAllow, REASON_PROCESS_RULE)
            }
            _ => (VerdictAction::Allow, 0),
        };
        let mut reply = VerdictReply::new(msg.request_id, action, self.policy_generation, 0);
        reply.reason_code = reason;
        if action == VerdictAction::Deny {
            // A denied process never runs; drop it from the lineage.
            self.tracker.record_exit(key.lineage(), now_ms);
        }
        ProcessCreateDecision {
            reply,
            verdict,
            subsystem_policy,
            command_line_truncated: msg.cmdline_truncated(),
        }
    }

    /// Process exit: keeps the record for late correlation, then prunes.
    pub fn on_exit(&mut self, msg: &ProcessExitMsg, now_ms: i64) {
        self.tracker.record_exit(
            DriverProcessKey {
                pid: msg.pid,
                start_key: msg.start_key,
            }
            .lineage(),
            now_ms,
        );
        self.tracker.prune_exited(now_ms);
    }

    fn resolve(&self, pid: u32, start_key: u64) -> Option<ProcessLineageKey> {
        if start_key != 0 {
            let key = DriverProcessKey { pid, start_key }.lineage();
            return self.tracker.get(key).map(|_| key);
        }
        // The driver had no context for it (it started before the driver):
        // fall back to the live instance of the PID.
        self.tracker.live_key_for_pid(pid)
    }
}

/// A fallback reply for when evaluation could not run at all (the driver
/// applies its own failure mode to a missing reply; this is for an agent
/// that answers but has no policy yet).
#[must_use]
pub fn fallback_reply(request_id: u64, mode: DriverFailureMode) -> VerdictReply {
    let action = match mode {
        DriverFailureMode::FailSafe => VerdictAction::AuditAllow,
        DriverFailureMode::FailSecure => VerdictAction::Deny,
    };
    let mut reply = VerdictReply::new(request_id, action, 0, 0);
    reply.flags |= REPLY_FLAG_FALLBACK;
    reply
}

fn tracked(
    key: DriverProcessKey,
    image_path: &str,
    parent: Option<ProcessLineageKey>,
    creator: Option<ProcessLineageKey>,
    facts: &ImageFacts,
) -> TrackedProcess {
    TrackedProcess {
        key: key.lineage(),
        image_path: image_path.to_owned(),
        file_name: String::new(),
        original_filename: facts.original_filename.clone(),
        product_name: None,
        file_version: None,
        sha256: facts.sha256.clone(),
        publisher: facts.publisher.clone(),
        is_trusted: facts.is_trusted,
        declared_parent: parent,
        creator,
        logical_parent: None,
        exited_at_ms: None,
    }
}

/// What a callback record revealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CallbackFinding {
    /// An image loaded while section-sync enforcement was active but without
    /// a section verdict: a bypass or a cache gap.
    ImageLoadedWithoutVerdict {
        /// Process instance.
        process: DriverProcessKey,
        /// Image path.
        path: String,
        /// Volume serial.
        volume_serial: u64,
        /// File ID.
        file_id: [u8; 16],
    },
    /// The main image mapped is not the file the process was created from
    /// (hollowing or image hijack, #108).
    MainImageMismatch {
        /// Process instance.
        process: DriverProcessKey,
        /// The image actually mapped.
        path: String,
    },
    /// A driver loaded that a block rule now covers; it stays loaded until reboot (#105).
    PendingRebootDriver {
        /// Driver path.
        path: String,
        /// File ID.
        file_id: [u8; 16],
    },
    /// A remote thread started outside any image (#108 `shellcode_api_guard`).
    InjectionOrigin {
        /// Creating process.
        creator: DriverProcessKey,
        /// Target process.
        target: DriverProcessKey,
        /// Thread start address.
        start_address: u64,
    },
    /// Rights were removed from a handle to a protected process.
    HandleAccessStripped {
        /// Caller.
        caller: DriverProcessKey,
        /// Target.
        target: DriverProcessKey,
        /// Requested rights.
        desired_access: u32,
        /// Removed rights (or reported rights for report-only rules).
        stripped_access: u32,
        /// Whether no rights were removed (report rule or break-glass).
        report_only: bool,
        /// Whether a break-glass window was open.
        break_glass: bool,
        /// Earlier records the driver's rate limiter suppressed.
        suppressed: u32,
    },
    /// A protected registry key was written (or the write was denied).
    RegistryTamper {
        /// Caller.
        caller: DriverProcessKey,
        /// Key path.
        key_path: String,
        /// Value name.
        value_name: String,
        /// Whether the driver denied it.
        blocked: bool,
    },
}

impl CallbackFinding {
    /// The stable alert name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::ImageLoadedWithoutVerdict { .. } => "image_loaded_without_verdict",
            Self::MainImageMismatch { .. } => "main_image_mismatch",
            Self::PendingRebootDriver { .. } => "pending_reboot_driver",
            Self::InjectionOrigin { .. } => "injection_origin",
            Self::HandleAccessStripped { .. } => "handle_access_stripped",
            Self::RegistryTamper { .. } => "registry_tamper",
        }
    }

    /// The event type it is reported as (`events/registry.yaml`).
    #[must_use]
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::ImageLoadedWithoutVerdict { .. }
            | Self::HandleAccessStripped { .. }
            | Self::RegistryTamper { .. } => "agent.tamper",
            Self::MainImageMismatch { .. } | Self::InjectionOrigin { .. } => "exec.origin_check",
            Self::PendingRebootDriver { .. } => "driver.decision",
        }
    }
}

/// Reconciles the driver's dropped-events counter with the sequence numbers seen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RingAccounting {
    /// Highest sequence number received.
    pub last_sequence: u64,
    /// Records missing between received sequence numbers.
    pub gaps: u64,
    /// The driver's total dropped count at the last status record.
    pub driver_dropped: u64,
    /// Records received.
    pub received: u64,
}

impl RingAccounting {
    /// Notes a received record's sequence number.
    pub fn observe(&mut self, sequence: u64) {
        if self.last_sequence != 0 && sequence > self.last_sequence + 1 {
            self.gaps += sequence - self.last_sequence - 1;
        }
        self.last_sequence = self.last_sequence.max(sequence);
        self.received += 1;
    }

    /// Applies a status record. Returns how many newly dropped records it reports.
    pub fn status(&mut self, status: &RingStatusMsg) -> u64 {
        let new = status.dropped_total.saturating_sub(self.driver_dropped);
        self.driver_dropped = self.driver_dropped.max(status.dropped_total);
        new
    }
}

/// Turns asynchronous driver records into findings.
#[derive(Debug, Default)]
pub struct CallbackMonitor {
    /// Ring accounting.
    pub ring: RingAccounting,
    blocked_drivers: BTreeSet<[u8; 16]>,
    seen_handle_pairs: HashMap<(u32, u32), u64>,
}

impl CallbackMonitor {
    /// A monitor with no driver block list.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the file IDs of drivers a block rule covers (#105). A load
    /// of one of them was allowed before the rule arrived, so it stays
    /// loaded until reboot.
    pub fn set_blocked_drivers(&mut self, file_ids: impl IntoIterator<Item = [u8; 16]>) {
        self.blocked_drivers = file_ids.into_iter().collect();
    }

    /// An `ImageLoad` record.
    pub fn on_image_load(&mut self, msg: &ImageLoadMsg) -> Vec<CallbackFinding> {
        self.ring.observe(msg.sequence);
        let mut out = Vec::new();
        let process = DriverProcessKey {
            pid: msg.pid,
            start_key: msg.start_key,
        };
        let path = msg.path_str().unwrap_or("").to_owned();
        if msg.verdict_gap() {
            out.push(CallbackFinding::ImageLoadedWithoutVerdict {
                process,
                path: path.clone(),
                volume_serial: msg.volume_serial,
                file_id: msg.file_id,
            });
        }
        if msg.main_image_mismatch() {
            out.push(CallbackFinding::MainImageMismatch {
                process,
                path: path.clone(),
            });
        }
        if msg.is_system_mode_image() && self.blocked_drivers.contains(&msg.file_id) {
            out.push(CallbackFinding::PendingRebootDriver {
                path,
                file_id: msg.file_id,
            });
        }
        out
    }

    /// A `ThreadCreate` record (remote threads only).
    pub fn on_thread_create(&mut self, msg: &ThreadCreateMsg) -> Option<CallbackFinding> {
        self.ring.observe(msg.sequence);
        msg.is_injection_origin()
            .then_some(CallbackFinding::InjectionOrigin {
                creator: DriverProcessKey {
                    pid: msg.creator_pid,
                    start_key: msg.creator_start_key,
                },
                target: DriverProcessKey {
                    pid: msg.target_pid,
                    start_key: msg.target_start_key,
                },
                start_address: msg.start_address,
            })
    }

    /// A `HandleAccess` record.
    pub fn on_handle_access(&mut self, msg: &HandleAccessMsg) -> CallbackFinding {
        self.ring.observe(msg.sequence);
        *self
            .seen_handle_pairs
            .entry((msg.caller_pid, msg.target_pid))
            .or_default() += 1 + u64::from(msg.suppressed);
        CallbackFinding::HandleAccessStripped {
            caller: DriverProcessKey {
                pid: msg.caller_pid,
                start_key: msg.caller_start_key,
            },
            target: DriverProcessKey {
                pid: msg.target_pid,
                start_key: msg.target_start_key,
            },
            desired_access: msg.desired_access,
            stripped_access: msg.stripped_access,
            report_only: msg.flags & HANDLE_FLAG_REPORT_ONLY != 0,
            break_glass: msg.flags & HANDLE_FLAG_BREAK_GLASS != 0,
            suppressed: msg.suppressed,
        }
    }

    /// Handle attempts seen from `caller` against `target`, including suppressed ones.
    #[must_use]
    pub fn handle_attempts(&self, caller_pid: u32, target_pid: u32) -> u64 {
        self.seen_handle_pairs
            .get(&(caller_pid, target_pid))
            .copied()
            .unwrap_or(0)
    }

    /// A `RegistryAccess` record.
    pub fn on_registry(&mut self, msg: &RegistryAccessMsg) -> CallbackFinding {
        self.ring.observe(msg.sequence);
        CallbackFinding::RegistryTamper {
            caller: DriverProcessKey {
                pid: msg.caller_pid,
                start_key: msg.caller_start_key,
            },
            key_path: msg.key_path_str().unwrap_or("").to_owned(),
            value_name: msg.value_name_str().unwrap_or("").to_owned(),
            blocked: msg.flags & REGISTRY_FLAG_BLOCKED != 0,
        }
    }

    /// A `ProcessExit` record.
    pub fn on_process_exit(&mut self, msg: &ProcessExitMsg) {
        self.ring.observe(msg.sequence);
        self.seen_handle_pairs
            .retain(|(caller, target), _| *caller != msg.pid && *target != msg.pid);
    }
}

/// Inputs for the `CallbackConfig` message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallbackPolicy {
    /// `subsystem_processes`.
    pub subsystem_processes: SubsystemProcessMode,
    /// Driver failure mode.
    pub failure_mode: DriverFailureMode,
    /// Process-create verdict timeout, or the default.
    pub verdict_timeout_ms: Option<u32>,
    /// Generic memory access rules (E14), in order.
    pub memory_access_rules: Vec<MemoryAccessRule>,
    /// Protect the agent's registry keys.
    pub protect_agent_keys: bool,
}

/// Why [`callback_config`] failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallbackConfigError {
    /// More rules than one message carries.
    TooManyRules {
        /// Rules given.
        given: usize,
    },
}

/// Builds the `CallbackConfig` message. The built-in agent protection rule
/// lives in the driver and cannot be turned off from here.
///
/// # Errors
///
/// [`CallbackConfigError::TooManyRules`] when the rules do not fit.
pub fn callback_config(policy: &CallbackPolicy) -> Result<CallbackConfigMsg, CallbackConfigError> {
    let mut cfg = CallbackConfigMsg::new();
    cfg.subsystem_mode = policy.subsystem_processes as u32;
    cfg.failure_mode = policy.failure_mode as u32;
    if let Some(timeout) = policy.verdict_timeout_ms {
        cfg.verdict_timeout_ms = timeout;
    }
    if !policy.protect_agent_keys {
        cfg.flags &= !palisade_core::driver_abi::CONFIG_FLAG_REGISTRY_PROTECTION;
    }
    for rule in &policy.memory_access_rules {
        if !cfg.push_rule(*rule) {
            return Err(CallbackConfigError::TooManyRules {
                given: policy.memory_access_rules.len(),
            });
        }
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests;
