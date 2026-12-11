//! Event-log clear control on the device (#179).
//!
//! - `wevtutil cl`, `Clear-EventLog` and `Remove-EventLog`: the
//!   process-creation gate asks [`EventLogGuard::on_process_create`].
//! - The `ClearEventLog` / `EvtClearLog` API and Event Viewer: the RPC
//!   audit reports [`EventLogGuard::on_clear_request`].
//! - Writing, truncating or deleting a `.evtx` file under
//!   `%SystemRoot%\System32\winevt\Logs`: write protection (#183) asks
//!   [`EventLogGuard::on_evtx_write`].
//!
//! Channel disable (`wevtutil sl /e:false`), max-size reduction and audit
//! policy change are alerted, not blocked. The OS's own records (Security
//! 1102 and 4719, System 104) are the backstop: [`EventLogGuard::on_os_event`].

#![forbid(unsafe_code)]

use palisade_policy::sysctl::evaluate::{
    alert_for_activity, alert_for_os_event, decide_eventlog_clear, detect_eventlog_command,
    evtx_channel,
};
use palisade_policy::sysctl::{
    ControlDecision, ControlKind, EventLogActivity, EventLogAlert, EventLogControl, Override,
};
use palisade_proto::events::Outcome;

use super::{Attempt, SysctlEvent, SysctlSink, emit_decision, permits};

/// The OS seam for a channel's configured maximum size.
pub trait ChannelConfig: Send + Sync {
    /// The channel's maximum size, in bytes.
    fn max_size(&self, channel: &str) -> Option<u64>;
}

/// The result of one process-creation check.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventLogOutcome {
    /// One decision per channel the command clears.
    pub decisions: Vec<(String, ControlDecision)>,
    /// The alerts raised.
    pub alerts: Vec<EventLogAlert>,
    /// Whether the process may start.
    pub permitted: bool,
}

/// The event-log clear control.
pub struct EventLogGuard<'a> {
    /// The control's settings.
    pub control: &'a EventLogControl,
    /// The channel configuration.
    pub config: &'a dyn ChannelConfig,
    /// Where events go.
    pub sink: &'a dyn SysctlSink,
}

impl EventLogGuard<'_> {
    /// Decides a new process.
    #[must_use]
    pub fn on_process_create(
        &self,
        attempt: &Attempt,
        overrides: &[Override],
        now: i64,
    ) -> EventLogOutcome {
        let mut out = EventLogOutcome {
            permitted: true,
            ..EventLogOutcome::default()
        };
        for activity in detect_eventlog_command(&attempt.command_line) {
            if let EventLogActivity::Clear { channel } = &activity {
                let d = self.clear(channel, Some(attempt), "command", overrides, now);
                out.permitted &= permits(&d);
                out.decisions.push((channel.clone(), d));
                continue;
            }
            let current = match &activity {
                EventLogActivity::SetMaxSize { channel, .. } => self.config.max_size(channel),
                _ => None,
            };
            if let Some(alert) = alert_for_activity(&activity, current) {
                self.alert(alert, activity_channel(&activity), Some(attempt), now);
                out.alerts.push(alert);
            }
        }
        out
    }

    /// Decides one clear request the RPC audit observed.
    #[must_use]
    pub fn on_clear_request(
        &self,
        channel: &str,
        attempt: &Attempt,
        overrides: &[Override],
        now: i64,
    ) -> ControlDecision {
        self.clear(channel, Some(attempt), "api", overrides, now)
    }

    /// Decides a write, truncate or delete of a file. `None` when the file
    /// is not a channel's log.
    #[must_use]
    pub fn on_evtx_write(
        &self,
        path: &str,
        attempt: &Attempt,
        overrides: &[Override],
        now: i64,
    ) -> Option<ControlDecision> {
        let channel = evtx_channel(path)?;
        Some(self.clear(&channel, Some(attempt), "file", overrides, now))
    }

    /// Raises the backstop alert for an OS record, if it is one.
    pub fn on_os_event(&self, channel: &str, event_id: u32, now: i64) -> Option<EventLogAlert> {
        let alert = alert_for_os_event(channel, event_id)?;
        self.alert(alert, Some(channel), None, now);
        Some(alert)
    }

    fn clear(
        &self,
        channel: &str,
        attempt: Option<&Attempt>,
        via: &'static str,
        overrides: &[Override],
        now: i64,
    ) -> ControlDecision {
        let d = decide_eventlog_clear(self.control, channel, overrides, now);
        emit_decision(self.sink, ControlKind::EventLog, &d, now, |e| {
            let e = e
                .with("eventlog.channel", Some(channel))
                .with("eventlog.via", Some(via));
            match attempt {
                Some(a) => a.fields(e),
                None => e,
            }
        });
        d
    }

    fn alert(
        &self,
        alert: EventLogAlert,
        channel: Option<&str>,
        attempt: Option<&Attempt>,
        now: i64,
    ) {
        let e = SysctlEvent::new(
            alert.event_type(),
            ControlKind::EventLog,
            Outcome::Info,
            now,
        )
        .with("eventlog.channel", channel)
        .with("eventlog.alert", Some(format!("{alert:?}")));
        self.sink.emit(match attempt {
            Some(a) => a.fields(e),
            None => e,
        });
    }
}

fn activity_channel(a: &EventLogActivity) -> Option<&str> {
    match a {
        EventLogActivity::Clear { channel }
        | EventLogActivity::Disable { channel }
        | EventLogActivity::SetMaxSize { channel, .. } => Some(channel),
        EventLogActivity::AuditPolicyChange => None,
    }
}
