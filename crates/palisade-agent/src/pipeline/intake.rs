//! Where producers hand events to the pipeline (#63, #197).
//!
//! [`Intake`] is a cheap, cloneable handle with two bounded queues: one
//! for priority events (security, blocked, audited) and one for the rest,
//! so a flood of process or allowed events never fills the queue a tamper
//! or block event needs. Offering never blocks the producer. An event that
//! does not fit is counted per class and reported by the pipeline as a
//! `queue_full` loss: never silent.
//!
//! The producers' sink traits are implemented on [`Intake`]:
//!
//! - the process monitor (#59): [`TelemetrySink`]. A process start becomes
//!   a `process.created` event. An instance-keyed stop becomes `process.exited`.
//!   Unresolved stops, image loads and parent-spoof signals count as `unmapped`;
//! - event-log ingest (#58): [`EventSink`] and [`EnvelopeSource`];
//! - the policy cache (#61, #326): [`PolicyEventSink`].
//!
//! Inventory (#60) keeps its own store and is not an event stream here.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};

use palisade_proto::events::{
    Event, EventType, LabelKey, Labels, ModeChange, ModeChangeCause, Name, Outcome, PolicyRef,
    Text, Timestamp,
};
use palisade_proto::mapping::Envelope;
use palisade_proto::policy_bundle::select::{Finding, Load};

use super::aggregate::classify;
use super::core::{EventOwner, Identity, new_event};
use super::segment::Class;
use super::upload::Uploader;
use crate::eventlog::ingest::{EnvelopeSource, EventSink};
use crate::mode::{ModeCause, ModeEvent, ModeEventSink};
use crate::policy_cache::{Detail, PolicyEvent, PolicyEventSink, Tamper};
use crate::tamper::{TamperEvent, TamperEventKind, TamperSink};
use crate::telemetry::output::{TelemetryEvent, TelemetrySink, start_with_ancestry};
use crate::telemetry::tree::ProcInfo;
use palisade_core::platform::ProcessKey;

/// The default size of the priority queue.
pub const PRIORITY_CAPACITY: usize = 10_000;
/// The default size of the bulk queue: #59's identity queue size.
pub const BULK_CAPACITY: usize = 50_000;

#[derive(Debug)]
struct Shared {
    // Boxed: an event takes over 5 KB, and these queues reserve every slot.
    priority: SyncSender<Box<Event>>,
    bulk: SyncSender<Box<Event>>,
    accepting: tokio::sync::RwLock<bool>,
    refused: [AtomicU64; 7],
    unmapped: AtomicU64,
}

/// The producers' handle on the pipeline.
#[derive(Clone)]
pub struct Intake {
    shared: Arc<Shared>,
    uploader: Option<Arc<dyn Uploader>>,
}

impl std::fmt::Debug for Intake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Intake").finish_non_exhaustive()
    }
}

/// The pipeline's end of the queues.
#[derive(Debug)]
pub struct Outlet {
    priority: Receiver<Box<Event>>,
    bulk: Receiver<Box<Event>>,
    shared: Arc<Shared>,
}

/// A pair of queues holding at most `priority` and `bulk` events.
#[must_use]
pub fn channel(priority: usize, bulk: usize) -> (Intake, Outlet) {
    let (ptx, prx) = sync_channel(priority);
    let (btx, brx) = sync_channel(bulk);
    let shared = Arc::new(Shared {
        priority: ptx,
        bulk: btx,
        accepting: tokio::sync::RwLock::new(true),
        refused: Default::default(),
        unmapped: AtomicU64::new(0),
    });
    (
        Intake {
            shared: Arc::clone(&shared),
            uploader: None,
        },
        Outlet {
            priority: prx,
            bulk: brx,
            shared,
        },
    )
}

impl Intake {
    /// Seal both queues before the final drain. Offers already inside
    /// `try_send` finish first. Later offers return false without waiting.
    pub(super) async fn close(&self) {
        *self.shared.accepting.write().await = false;
    }

    pub(crate) fn with_uploader(mut self, uploader: Arc<dyn Uploader>) -> Self {
        self.uploader = Some(uploader);
        self
    }

    /// Offers a canonical event. Success transfers ownership to an in-memory
    /// queue. The worker applies policy and appends eligible events later.
    /// A full or disconnected queue counts the refusal and returns `false`.
    /// Offers after shutdown closes intake also return `false`.
    pub fn offer(&self, mut event: Event) -> bool {
        if EventOwner::of(&event) == EventOwner::UNENROLLED
            && let Some(owner) = self.uploader.as_ref().and_then(|u| u.event_owner())
        {
            event.tenant_id = owner.tenant;
            event.host.id = owner.device;
        }
        let class = classify(&event);
        let queue = if class.is_priority() {
            &self.shared.priority
        } else {
            &self.shared.bulk
        };
        let Ok(accepting) = self.shared.accepting.try_read() else {
            return false;
        };
        if !*accepting {
            return false;
        }
        match queue.try_send(Box::new(event)) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                if let Some(c) = self.shared.refused.get(usize::from(class.code())) {
                    c.fetch_add(1, Ordering::Relaxed);
                }
                false
            }
        }
    }

    /// Process-monitor events with no canonical type yet.
    #[must_use]
    pub fn unmapped(&self) -> u64 {
        self.shared.unmapped.load(Ordering::Relaxed)
    }

    /// Records a mutating local admin IPC command as a canonical
    /// `admin.action` event in the priority pipeline queue (#67).
    pub fn record_admin_action(
        &self,
        verb: &str,
        tier: palisade_proto::local::AccessTier,
        outcome: palisade_proto::local::Outcome,
        now: Timestamp,
    ) -> bool {
        let ev_outcome = if outcome == palisade_proto::local::Outcome::Ok {
            Outcome::Allowed
        } else {
            Outcome::Blocked
        };
        let summary = format!("Local admin IPC command `{verb}` ({outcome:?}).");
        let Some(mut event) = new_event(EventType::AdminAction, ev_outcome, verb, &summary, now)
        else {
            return false;
        };
        event.admin = Some(palisade_proto::events::Admin {
            channel: Some(palisade_proto::events::AdminChannel::Cli),
            object_type: "agent".parse::<palisade_proto::events::Token>().ok(),
            object_id: Name::new(verb).ok(),
            ..Default::default()
        });
        let tier_label = match tier {
            palisade_proto::local::AccessTier::Interactive => "interactive",
            palisade_proto::local::AccessTier::Admin => "admin",
            palisade_proto::local::AccessTier::System => "system",
        };
        let outcome_label = format!("{outcome:?}").to_ascii_lowercase();
        let mut labels = BTreeMap::new();
        if let (Ok(k), Ok(v)) = ("ipc_tier".parse::<LabelKey>(), Text::new(tier_label)) {
            labels.insert(k, v);
        }
        if let (Ok(k), Ok(v)) = ("ipc_outcome".parse::<LabelKey>(), Text::new(outcome_label)) {
            labels.insert(k, v);
        }
        if let Ok(bounded) = Labels::new(labels) {
            event.labels = bounded;
        }
        self.offer(event)
    }
}

impl Outlet {
    /// The next event, priority first, waiting at most `timeout` when both
    /// queues are empty. `None` on timeout, or when every producer is gone.
    pub fn recv(&self, timeout: std::time::Duration) -> Option<Event> {
        if let Ok(e) = self.priority.try_recv() {
            return Some(*e);
        }
        if let Ok(e) = self.bulk.try_recv() {
            return Some(*e);
        }
        // Wait on the bulk queue (the busy one), then look at priority
        // again; a priority event waits at most one timeout.
        match self.bulk.recv_timeout(timeout) {
            Ok(e) => Some(*e),
            Err(_) => self.priority.try_recv().ok().map(|e| *e),
        }
    }

    /// Events refused since the last call, per class.
    pub fn take_refused(&self) -> Vec<(Class, u64)> {
        Class::ALL
            .into_iter()
            .filter_map(|c| {
                let n = self
                    .shared
                    .refused
                    .get(usize::from(c.code()))?
                    .swap(0, Ordering::Relaxed);
                (n > 0).then_some((c, n))
            })
            .collect()
    }
}

fn timestamp(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap_or(Timestamp::MIN)
}

impl Intake {
    pub(crate) fn process_created(process: &ProcInfo, ancestry: &[ProcessKey]) -> Option<Event> {
        let mut e = new_event(
            EventType::ProcessCreated,
            Outcome::Info,
            "create",
            "A process was created.",
            timestamp(process.key.created.0),
        )?;
        e.process = Some(start_with_ancestry(process, ancestry));
        e.user = crate::telemetry::output::process_user(process, process.session.clone());
        Some(e)
    }
}

impl TelemetrySink for Intake {
    fn offer(&self, event: TelemetryEvent) -> bool {
        match event {
            TelemetryEvent::ProcessStart { process, ancestry } => {
                Self::process_created(&process, &ancestry).is_some_and(|e| Self::offer(self, e))
            }
            TelemetryEvent::ProcessStop {
                keyed: true,
                process,
            } => {
                let Some(at) = process
                    .end_time
                    .and_then(|t| Timestamp::from_unix_micros(t.0))
                else {
                    return false;
                };
                let Some(mut event) = new_event(
                    EventType::ProcessExited,
                    Outcome::Info,
                    "exit_process",
                    "A process exited.",
                    at,
                ) else {
                    return false;
                };
                event.process = Some(palisade_proto::events::Process {
                    pid: Some(process.key.pid),
                    process_key: palisade_proto::events::Name::new(process.process_key()).ok(),
                    ..Default::default()
                });
                Self::offer(self, event)
            }
            TelemetryEvent::ProcessStop { keyed: false, .. }
            | TelemetryEvent::ImageLoad(_)
            | TelemetryEvent::ParentSpoof { .. }
            | TelemetryEvent::FileActivity(_) => {
                self.shared.unmapped.fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }
}

impl EventSink for Intake {
    fn offer(&mut self, event: Event) -> bool {
        Self::offer(self, event)
    }
}

/// Envelopes for event-log ingest: placeholders the pipeline replaces.
/// Mapping needs an envelope to build a valid event; the pipeline owns the
/// real one (ID, sequence number, chain, tenant and host).
impl EnvelopeSource for Intake {
    fn next(&mut self) -> Envelope {
        let identity = Identity::unenrolled();
        Envelope {
            event_id: super::fixed_uuid(0),
            tenant_id: identity.tenant,
            host: identity.host,
            seq: 0,
            prev_hash: None,
            clock_synced: true,
            ts_agent_monotonic: None,
            clock_skew_ms: None,
            labels: Labels::default(),
        }
    }
}

/// A clock for policy events: they carry no time of their own.
pub trait WallClock: Send + Sync + std::fmt::Debug {
    /// Now, in microseconds since the epoch.
    fn now_micros(&self) -> i64;
}

/// The policy cache's sink: converts each [`PolicyEvent`] to a canonical
/// event and offers it.
#[derive(Debug)]
pub struct PolicySink {
    intake: Intake,
    clock: Box<dyn WallClock>,
}

impl PolicySink {
    /// A sink offering to `intake`, timed by `clock`.
    #[must_use]
    pub fn new(intake: Intake, clock: Box<dyn WallClock>) -> Self {
        Self { intake, clock }
    }
}

fn policy_ref(load: &Load) -> PolicyRef {
    match load {
        Load::Active { bundle, .. } | Load::Previous(bundle) => PolicyRef {
            version: Some(bundle.version),
            hash: Some(bundle.sha256),
            ..PolicyRef::default()
        },
        Load::Emergency | Load::FirstInstall => PolicyRef::default(),
    }
}

/// The canonical form of a policy event.
#[must_use]
pub fn policy_event(event: &PolicyEvent, ts: Timestamp) -> Option<Event> {
    let ty = event.event_type();
    let description = match &event.detail {
        Detail::Finding(Finding::Rejected { .. }) => "A cached policy bundle was not loaded.",
        Detail::Finding(Finding::LoadedUnsigned) => {
            "A policy bundle with an invalid signature was loaded, as the signature mode allows."
        }
        Detail::Finding(Finding::LkgLoaded) => {
            "The last known good policy was loaded because the current one failed."
        }
        Detail::Finding(Finding::EmergencyLoaded) | Detail::Emergency { enforced: true } => {
            "The built-in emergency policy was loaded and is enforced."
        }
        Detail::Emergency { enforced: false } => {
            "The built-in emergency policy was loaded but is not enforced (native only)."
        }
        Detail::Finding(Finding::RollbackSuspected(_)) => {
            "The policy anti-rollback record is missing, damaged or inconsistent."
        }
        Detail::Applied(_) => "A policy bundle was applied.",
        Detail::Rejected(_) => "A downloaded policy bundle was refused.",
        Detail::Stale(_) => "The running policy is stale; it is still enforced.",
        Detail::Tamper(Tamper::Memory) => {
            "The policy in memory changed or no longer verifies; it was reloaded."
        }
        Detail::Tamper(Tamper::File(_)) => {
            "A policy cache file changed or went missing; it was rewritten."
        }
    };
    let action = match &event.detail {
        Detail::Applied(_) => "apply",
        Detail::Rejected(_) | Detail::Finding(Finding::Rejected { .. }) => "reject",
        Detail::Tamper(_) => "verify",
        _ => "load",
    };
    let mut e = new_event(ty, Outcome::Info, action, description, ts)?;
    let mut policy = policy_ref(&event.load);
    if let Detail::Applied(meta) = &event.detail {
        policy.version = Some(meta.version);
        policy.hash = Some(meta.sha256);
    }
    e.policy = Some(policy);
    if e.event_type
        .required()
        .contains(&palisade_proto::events::FieldSet::Agent)
    {
        e.agent = Some(Default::default());
    }
    Some(e)
}

impl PolicyEventSink for PolicySink {
    fn emit(&self, event: PolicyEvent) -> bool {
        tracing::warn!(
            event = event.event_type().as_str(),
            critical = event.critical(),
            detail = ?event.detail,
            "policy event"
        );
        let Some(e) = policy_event(&event, timestamp(self.clock.now_micros())) else {
            return false;
        };
        self.intake.offer(e)
    }
}

/// The mode controller's sink (#447): converts each [`ModeEvent`] to a
/// canonical `policy.mode_changed` event and offers it to the pipeline.
#[derive(Debug)]
pub struct ModeSink {
    intake: Intake,
    clock: Box<dyn WallClock>,
}

impl ModeSink {
    /// A sink offering to `intake`, timed by `clock` when the mode event has
    /// no trusted timestamp.
    #[must_use]
    pub fn new(intake: Intake, clock: Box<dyn WallClock>) -> Self {
        Self { intake, clock }
    }
}

fn bounded_text<const MAX: usize>(raw: &str) -> Option<Text<MAX>> {
    if let Ok(t) = Text::new(raw) {
        return Some(t);
    }
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).take(MAX).collect();
    Text::new(cleaned).ok()
}

fn seconds_timestamp(secs: i64) -> Option<Timestamp> {
    secs.checked_mul(1_000_000)
        .and_then(Timestamp::from_unix_micros)
}

/// The canonical `policy.mode_changed` form of a [`ModeEvent`] (#447).
#[must_use]
pub fn mode_event(event: &ModeEvent, ts: Timestamp) -> Option<Event> {
    let (cause, description) = match event.cause {
        ModeCause::Started => (
            ModeChangeCause::Started,
            "The agent applied the policy's enforcement mode at start.",
        ),
        ModeCause::PolicyChanged => (
            ModeChangeCause::PolicyChanged,
            "The device's enforcement mode changed with the policy.",
        ),
        ModeCause::TimeBoxStarted => (
            ModeChangeCause::TimeBoxStarted,
            "A time-boxed enforcement mode started.",
        ),
        ModeCause::TimeBoxEnded => (
            ModeChangeCause::TimeBoxEnded,
            "A time-boxed enforcement mode ended.",
        ),
        ModeCause::TimeBoxHeld => (
            ModeChangeCause::TimeBoxHeld,
            "A time-boxed enforcement mode was held because trusted time was lost.",
        ),
        ModeCause::InitialLearningEnded => (
            ModeChangeCause::TimeBoxEnded,
            "Initial learning ended and the device transitioned to the policy's base mode.",
        ),
    };
    let mut e = new_event(
        EventType::PolicyModeChanged,
        Outcome::Info,
        "change_mode",
        description,
        ts,
    )?;
    e.policy = Some(PolicyRef {
        version: Some(event.policy_version),
        hash: event.policy_hash,
        ..PolicyRef::default()
    });
    e.mode_change = Some(ModeChange {
        old: event.old,
        new: event.new,
        cause,
        reason: event.reason.as_deref().and_then(bounded_text::<1024>),
        ticket: event.ticket.as_deref().and_then(bounded_text::<256>),
        until: event.until.and_then(seconds_timestamp),
        learning_ended: event.learning_ended,
    });
    Some(e)
}

impl ModeEventSink for ModeSink {
    fn emit(&self, event: ModeEvent) -> bool {
        tracing::warn!(
            event = "policy.mode_changed",
            old = ?event.old,
            new = ?event.new,
            cause = event.cause.as_str(),
            reason = event.reason.as_deref(),
            ticket = event.ticket.as_deref(),
            until = event.until,
            learning_ended = event.learning_ended,
            policy_version = event.policy_version,
            "the device's enforcement mode changed"
        );
        let ts = event
            .at
            .and_then(seconds_timestamp)
            .unwrap_or_else(|| timestamp(self.clock.now_micros()));
        let Some(e) = mode_event(&event, ts) else {
            return false;
        };
        self.intake.offer(e)
    }
}

/// The tamper guard's sink (#220): converts each [`TamperEvent`] into a
/// canonical `agent.tamper` priority event and offers it to the pipeline.
#[derive(Clone, Debug)]
pub struct TamperPipelineSink {
    intake: Intake,
}

impl TamperPipelineSink {
    /// A tamper sink offering `agent.tamper` events to `intake`.
    #[must_use]
    pub const fn new(intake: Intake) -> Self {
        Self { intake }
    }
}

/// The canonical `agent.tamper` form of a [`TamperEvent`] (#220, #222).
#[must_use]
pub fn tamper_event(event: &TamperEvent) -> Option<Event> {
    let (action, outcome, description) = match event.kind {
        TamperEventKind::MaintenanceStarted { .. } => (
            "maintenance_start",
            Outcome::Allowed,
            "An authorised break-glass maintenance session started.",
        ),
        TamperEventKind::MaintenanceEnded { .. } => (
            "maintenance_end",
            Outcome::Info,
            "A break-glass maintenance session ended.",
        ),
        TamperEventKind::UnlockRejected(_) => (
            "unlock_reject",
            Outcome::Blocked,
            "A break-glass unlock credential was rejected.",
        ),
        TamperEventKind::ReplayRejected => (
            "unlock_replay",
            Outcome::Blocked,
            "A previously redeemed break-glass unlock token was replayed and rejected.",
        ),
        TamperEventKind::UninstallBlocked => (
            "uninstall_block",
            Outcome::Blocked,
            "An unauthorised agent uninstall attempt was blocked.",
        ),
        TamperEventKind::Detected { repaired: true, .. } => (
            "tamper_repair",
            Outcome::Info,
            "A protected agent object was modified and automatically repaired.",
        ),
        TamperEventKind::Detected {
            repaired: false, ..
        } => (
            "tamper_detect",
            Outcome::Info,
            "A protected agent object was modified and could not be repaired.",
        ),
        TamperEventKind::CliLockedOut { .. } => (
            "cli_lockout",
            Outcome::Blocked,
            "Local break-glass CLI verification was locked out after repeated failures.",
        ),
        TamperEventKind::DailyCodeUsed { .. } => (
            "daily_code_unlock",
            Outcome::Allowed,
            "An offline daily break-glass code was redeemed.",
        ),
        TamperEventKind::GroupStopCodeUsed { .. } => (
            "stop_code_unlock",
            Outcome::Allowed,
            "A per-group stop or uninstall code was redeemed.",
        ),
        TamperEventKind::CliPasswordUsed { .. } => (
            "cli_password_unlock",
            Outcome::Allowed,
            "A local break-glass CLI password was redeemed.",
        ),
        TamperEventKind::RevokedTokenRejected => (
            "unlock_revoked",
            Outcome::Blocked,
            "A server-revoked break-glass unlock token was rejected.",
        ),
        TamperEventKind::OperationAuthorized { .. } => (
            "operation_allow",
            Outcome::Allowed,
            "A protected agent operation was authorised.",
        ),
        TamperEventKind::OperationDenied { .. } => (
            "operation_deny",
            Outcome::Blocked,
            "A protected agent operation was denied.",
        ),
        TamperEventKind::CliAuthFailed { .. } => (
            "cli_auth_fail",
            Outcome::Blocked,
            "A local break-glass CLI authentication attempt failed.",
        ),
        TamperEventKind::CliLockoutCleared => (
            "cli_lockout_clear",
            Outcome::Info,
            "Local break-glass CLI lockout was cleared remotely.",
        ),
        TamperEventKind::DeviceReleased => (
            "device_release",
            Outcome::Allowed,
            "A signed server device release command was verified and stored.",
        ),
        TamperEventKind::BinaryIntegrityFailed { .. } => (
            "binary_integrity",
            Outcome::Info,
            "Agent binary self-integrity verification failed.",
        ),
        TamperEventKind::FileRestored { .. } => (
            "file_restore",
            Outcome::Info,
            "A tampered agent file was restored from the protected backup.",
        ),
        TamperEventKind::ServiceRevived { .. } => (
            "service_revive",
            Outcome::Info,
            "A stopped or unresponsive agent service was revived by its peer.",
        ),
        TamperEventKind::BootSafeMode { .. } => (
            "boot_safe_mode",
            Outcome::Info,
            "Windows started in Safe Mode.",
        ),
        TamperEventKind::LevelChanged { .. } => (
            "level_change",
            Outcome::Info,
            "The active tamper protection level changed.",
        ),
        TamperEventKind::EventLogCleared { .. } => (
            "eventlog_clear",
            Outcome::Info,
            "A Windows security or agent event log channel was cleared.",
        ),
        TamperEventKind::DebuggerDetected { .. } => (
            "debugger_detect",
            Outcome::Info,
            "A debugger was detected attached to the agent process.",
        ),
        TamperEventKind::ClockSkew { .. } => (
            "clock_skew",
            Outcome::Info,
            "System wall clock diverged from trusted time beyond the tamper threshold.",
        ),
    };
    let mut e = new_event(
        event.event_type(),
        outcome,
        action,
        description,
        timestamp(event.at),
    )?;
    let mut map = BTreeMap::new();
    let mut insert_label = |key: &str, value: &str| {
        if let (Ok(k), Ok(v)) = (key.parse::<LabelKey>(), Name::new(value)) {
            map.insert(k, v);
        }
    };
    insert_label("tamper.subtype", event.kind.name());
    match event.kind {
        TamperEventKind::Detected { object, repaired } => {
            insert_label("tamper.object", &format!("{object:?}").to_ascii_lowercase());
            insert_label("tamper.repaired", if repaired { "true" } else { "false" });
        }
        TamperEventKind::EventLogCleared { event_id } => {
            insert_label("tamper.event_id", &event_id.to_string());
        }
        TamperEventKind::ClockSkew { skew_secs } => {
            insert_label("tamper.skew_secs", &skew_secs.to_string());
        }
        TamperEventKind::DebuggerDetected { remote } => {
            insert_label("tamper.remote", if remote { "true" } else { "false" });
        }
        TamperEventKind::LevelChanged {
            from,
            to,
            reboot_required,
        } => {
            insert_label("tamper.from", from.as_str());
            insert_label("tamper.to", to.as_str());
            insert_label(
                "tamper.reboot_required",
                if reboot_required { "true" } else { "false" },
            );
        }
        _ => {}
    }
    if let Ok(labels) = Labels::new(map) {
        e.labels = labels;
    }
    Some(e)
}

impl TamperSink for TamperPipelineSink {
    fn emit(&self, event: TamperEvent) -> bool {
        tracing::warn!(
            event = event.event_type().as_str(),
            subtype = event.kind.name(),
            detail = ?event.kind,
            "tamper event"
        );
        let Some(e) = tamper_event(&event) else {
            return false;
        };
        self.intake.offer(e)
    }
}

#[cfg(test)]
mod tests;
