//! Application termination on policy change (#179).
//!
//! When a trigger fires (agent start, a new policy, an address or device
//! change, or a console request), [`AppKiller::run`] picks the running
//! processes the policy now denies and drives each through the warning,
//! `WM_CLOSE`, wait and terminate sequence of
//! `palisade_policy::sysctl::TerminationJob`. Off by default.

#![forbid(unsafe_code)]

use palisade_policy::sysctl::evaluate::plan_app_termination;
use palisade_policy::sysctl::{
    AppTerminationControl, ControlKind, JobOutcome, JobStep, RunningProcess, TerminationCause,
    TerminationTrigger, TerminationWarning,
};
use palisade_proto::events::Outcome;

use super::{SysctlEvent, SysctlSink};

/// The OS seam for ending processes.
pub trait ProcessControl: Send + Sync {
    /// Shows `warning` in the process's session.
    fn warn(&self, pid: u32, warning: &TerminationWarning);
    /// Posts `WM_CLOSE` to the process's top-level windows.
    fn close(&self, pid: u32);
    /// Ends the process.
    ///
    /// # Errors
    ///
    /// The OS failure.
    fn terminate(&self, pid: u32) -> Result<(), String>;
    /// Whether the process still runs.
    fn running(&self, pid: u32) -> bool;
}

/// The agent's monotonic clock and a way to wait on it.
pub trait Waiter {
    /// Milliseconds on the monotonic clock.
    fn now_ms(&self) -> u64;
    /// Waits until `deadline_ms`, or until the process exits.
    fn wait_until(&mut self, deadline_ms: u64);
}

/// One finished job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The process ID.
    pub pid: u32,
    /// How it ended.
    pub outcome: JobOutcome,
    /// Whether termination failed.
    pub failed: bool,
}

/// Runs application-termination passes.
pub struct AppKiller<'a> {
    /// The control's settings.
    pub control: &'a AppTerminationControl,
    /// The OS seam.
    pub processes: &'a dyn ProcessControl,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

/// The longest number of steps one job takes (warn, close, wait, kill,
/// report), with margin; bounds the loop.
const MAX_STEPS: usize = 16;

impl AppKiller<'_> {
    /// Runs one pass for `trigger`. Jobs run one after another; a pass with
    /// several processes waits for each.
    pub fn run(
        &self,
        trigger: TerminationTrigger,
        running: &[RunningProcess],
        waiter: &mut dyn Waiter,
        now_secs: i64,
    ) -> Vec<Ended> {
        let mut ended = Vec::new();
        for mut job in plan_app_termination(self.control, trigger, running) {
            let pid = job.process.pid;
            let mut failed = false;
            for _ in 0..MAX_STEPS {
                match job.step(waiter.now_ms(), self.processes.running(pid)) {
                    JobStep::ShowWarning(w) => self.processes.warn(pid, &w),
                    JobStep::SendClose => self.processes.close(pid),
                    JobStep::WaitUntil(t) => waiter.wait_until(t),
                    JobStep::Terminate => failed = self.processes.terminate(pid).is_err(),
                    JobStep::Report(outcome) => {
                        self.report(&job, outcome, failed, now_secs);
                        ended.push(Ended {
                            pid,
                            outcome,
                            failed,
                        });
                    }
                    JobStep::Finished => break,
                }
            }
        }
        ended
    }

    fn report(
        &self,
        job: &palisade_policy::sysctl::TerminationJob,
        outcome: JobOutcome,
        failed: bool,
        at: i64,
    ) {
        let out = match (outcome, failed) {
            (JobOutcome::Audited, _) => Outcome::Audited,
            (_, true) => Outcome::Failed,
            _ => Outcome::Blocked,
        };
        let (cause, module) = match &job.cause {
            TerminationCause::DeniedImage => ("denied_image", None),
            TerminationCause::DeniedModule(m) => ("denied_module", Some(m.as_str())),
        };
        self.sink.emit(
            SysctlEvent::new(outcome.event_type(), ControlKind::AppTermination, out, at)
                .with("process.pid", Some(job.process.pid.to_string()))
                .with("process.image", Some(job.process.path.as_str()))
                .with("termination.trigger", Some(trigger_name(job.trigger)))
                .with("termination.cause", Some(cause))
                .with("termination.module", module)
                .with(
                    "termination.result",
                    Some(format!("{outcome:?}").to_ascii_lowercase()),
                ),
        );
    }
}

/// The event name of a trigger.
#[must_use]
pub const fn trigger_name(t: TerminationTrigger) -> &'static str {
    match t {
        TerminationTrigger::AgentStart => "agent_start",
        TerminationTrigger::PolicyApplied => "policy_applied",
        TerminationTrigger::IpChange => "ip_change",
        TerminationTrigger::DeviceChange => "device_change",
        TerminationTrigger::Manual => "manual",
    }
}
