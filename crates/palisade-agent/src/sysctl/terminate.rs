//! Process-termination protection on the device (#179).
//!
//! The driver's object callbacks (`ObRegisterCallbacks`) strip rights from
//! handles to protected processes. It cannot evaluate policy, so the agent
//! gives it a [`ProtectionTable`]: the protected PIDs with the rights to
//! strip, and the exempt caller PIDs. The table is rebuilt when a process
//! starts or exits and when the policy changes. Each stripped handle is
//! reported back to [`TerminateGuard::on_handle_stripped`] for the event.
//!
//! The agent's own processes are always in the table, whatever the
//! policy: this is coordinated with tamper protection (E18). Graceful close
//! through `WM_CLOSE` needs none of the stripped rights, so it still works
//! unless a rule refuses it.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_policy::sysctl::evaluate::{
    DEFAULT_SYSTEM_ROOT, access, is_os_shutdown_caller, plan_handle_access_with_system_root,
};
use palisade_policy::sysctl::{
    ControlKind, HandleRequest, Override, ProcessInfo, TerminationControl, TerminationPlan,
};
use palisade_proto::events::Outcome;

use super::{SysctlEvent, SysctlSink};

/// One protected process, for the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectedEntry {
    /// The rights to strip from handles to it.
    pub strip_mask: u32,
    /// Whether graceful close is also refused.
    pub block_graceful: bool,
}

/// What the driver enforces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtectionTable {
    /// Protected processes, by PID.
    pub protected: BTreeMap<u32, ProtectedEntry>,
    /// Callers that keep every right, by PID.
    pub exempt_callers: Vec<u32>,
}

impl ProtectionTable {
    /// Builds the table from the running processes using the host's configured
    /// `%SystemRoot%`. A probe caller (one that is not exempt) is used to ask
    /// the policy whether each process is protected.
    #[must_use]
    pub fn build(
        control: &TerminationControl,
        processes: &[ProcessInfo],
        overrides: &[Override],
        now: i64,
    ) -> Self {
        Self::build_with_system_root(
            control,
            processes,
            overrides,
            now,
            &configured_system_root(),
        )
    }

    /// Builds the table from the running processes, anchoring OS shutdown
    /// caller exemptions strictly to `system_root`.
    #[must_use]
    pub fn build_with_system_root(
        control: &TerminationControl,
        processes: &[ProcessInfo],
        overrides: &[Override],
        now: i64,
        system_root: &str,
    ) -> Self {
        let probe = ProcessInfo {
            pid: u32::MAX,
            path: String::new(),
            publisher: None,
            palisade_component: false,
            os_signed: false,
            kernel_protected: false,
        };
        let mut table = Self::default();
        for p in processes {
            if p.palisade_component || is_os_shutdown_caller(p, system_root) {
                table.exempt_callers.push(p.pid);
            }
            let plan = plan_handle_access_with_system_root(
                control,
                &HandleRequest {
                    target: p,
                    caller: &probe,
                    desired_access: access::STRIP_MASK,
                },
                overrides,
                now,
                system_root,
            );
            if plan.strip != 0 {
                table.protected.insert(
                    p.pid,
                    ProtectedEntry {
                        strip_mask: plan.strip,
                        block_graceful: plan.block_graceful,
                    },
                );
            }
        }
        table
    }

    /// The rights a handle from `caller_pid` to `target_pid` keeps.
    #[must_use]
    pub fn filter(&self, caller_pid: u32, target_pid: u32, desired: u32) -> u32 {
        if caller_pid == target_pid || self.exempt_callers.contains(&caller_pid) {
            return desired;
        }
        self.protected
            .get(&target_pid)
            .map_or(desired, |e| desired & !e.strip_mask)
    }
}

fn configured_system_root() -> String {
    std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SYSTEM_ROOT.to_owned())
}

/// Raises the termination events.
pub struct TerminateGuard<'a> {
    /// The control's settings.
    pub control: &'a TerminationControl,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

impl TerminateGuard<'_> {
    /// Decides one handle open using the host's configured `%SystemRoot%`, and
    /// raises the event if rights were (or, in audit mode, would have been)
    /// stripped.
    #[must_use]
    pub fn on_handle_open(
        &self,
        req: &HandleRequest<'_>,
        overrides: &[Override],
        now: i64,
    ) -> TerminationPlan {
        self.on_handle_open_with_system_root(req, overrides, now, &configured_system_root())
    }

    /// Decides one handle open anchored to `system_root`, and raises the event
    /// if rights were (or, in audit mode, would have been) stripped.
    #[must_use]
    pub fn on_handle_open_with_system_root(
        &self,
        req: &HandleRequest<'_>,
        overrides: &[Override],
        now: i64,
        system_root: &str,
    ) -> TerminationPlan {
        let plan =
            plan_handle_access_with_system_root(self.control, req, overrides, now, system_root);
        if let Some(ty) = plan.event {
            let outcome = if plan.audited {
                Outcome::Audited
            } else {
                Outcome::Blocked
            };
            self.sink.emit(
                SysctlEvent::new(ty, ControlKind::Terminate, outcome, now)
                    .with("rule.id", plan.rule.as_deref())
                    .with("process.pid", Some(req.target.pid.to_string()))
                    .with("process.image", Some(req.target.path.as_str()))
                    .with("caller.pid", Some(req.caller.pid.to_string()))
                    .with("caller.image", Some(req.caller.path.as_str()))
                    .with("access.desired", Some(format!("{:#x}", req.desired_access)))
                    .with("access.stripped", Some(format!("{:#x}", plan.would_strip))),
            );
        }
        plan
    }

    /// Reports a handle the driver stripped using the table.
    pub fn on_handle_stripped(
        &self,
        target: &ProcessInfo,
        caller: &ProcessInfo,
        desired: u32,
        stripped: u32,
        now: i64,
    ) {
        self.sink.emit(
            SysctlEvent::new(
                palisade_policy::sysctl::events::TERMINATE_DENIED,
                ControlKind::Terminate,
                Outcome::Blocked,
                now,
            )
            .with("process.pid", Some(target.pid.to_string()))
            .with("process.image", Some(target.path.as_str()))
            .with("caller.pid", Some(caller.pid.to_string()))
            .with("caller.image", Some(caller.path.as_str()))
            .with("access.desired", Some(format!("{desired:#x}")))
            .with("access.stripped", Some(format!("{stripped:#x}"))),
        );
    }
}
