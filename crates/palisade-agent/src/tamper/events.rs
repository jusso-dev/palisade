//! Tamper and break-glass events (#220, #222), and the sink they go to.
//!
//! The event registry (#303) has one tamper type so far, `agent.tamper`,
//! so every event here maps to it ([`TamperEvent::event_type`]) and carries
//! its #220/#222 name ([`TamperEventKind::name`]) as the subtype. Giving
//! each its own registered type is a schema change left to the event
//! pipeline work (#63).
//!
//! As with the policy events, a sink must never block. [`BoundedTamperSink`]
//! keeps them in memory, bounded, dropping and counting what overflows,
//! until the pipeline (#63) implements [`TamperSink`]. Tamper events are
//! all high priority and bypass de-duplication (#220), which the pipeline
//! applies from [`TamperEvent::critical`].

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use palisade_proto::{events::EventType, pki::unlock::Rejection};

use super::state::{Notice, NoticeKind};

/// Why an unlock session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// Its time was up.
    Expired,
    /// The agent stopped, or a previous run left it open.
    Restart,
    /// The machine resumed from sleep, which the monotonic clock may not
    /// have counted.
    Resume,
    /// A newer token opened another session.
    Replaced,
    /// The server revoked the unlock token that opened this session (#222).
    Revoked,
}

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TamperEventKind {
    /// An unlock session started (`tamper.maintenance.started`).
    MaintenanceStarted {
        /// The operations it allows.
        ops: u16,
    },
    /// An unlock session ended (`tamper.maintenance.ended`).
    MaintenanceEnded {
        /// The operations it allowed.
        ops: u16,
        /// Why.
        reason: EndReason,
    },
    /// A token was refused (`unlock.rejected`).
    UnlockRejected(Option<Rejection>),
    /// A redeemed token was presented again (`unlock.replay_rejected`).
    ReplayRejected,
    /// An uninstall was attempted without a valid token
    /// (`uninstall.blocked`).
    UninstallBlocked,
    /// A protected object's security was wrong, and repaired or not
    /// (`tamper.detected`, subtype file, registry or service).
    Detected {
        /// The kind of object.
        object: Object,
        /// Whether it was repaired.
        repaired: bool,
    },
    /// Local CLI break-glass verification was locked out after repeated
    /// failures (`unlock.cli_locked_out`, #222 mechanism D).
    CliLockedOut {
        /// Number of failures in the window that triggered lockout.
        failures: u32,
        /// Duration of the lockout in seconds.
        duration_secs: u64,
    },
    /// An offline daily code was redeemed (`unlock.daily_code_used`, #222 C).
    DailyCodeUsed {
        /// The operations it authorised.
        ops: u16,
    },
    /// A per-group stop/uninstall code was used (`unlock.group_stop_code_used`,
    /// #222 B).
    GroupStopCodeUsed {
        /// The operations it authorised.
        ops: u16,
    },
    /// A local CLI break-glass password was used (`unlock.cli_password_used`,
    /// #222 D).
    CliPasswordUsed {
        /// The operations it authorised.
        ops: u16,
    },
    /// A server-revoked unlock token was presented (`unlock.revoked_rejected`,
    /// #222 A).
    RevokedTokenRejected,
    /// A protected operation was authorised (`unlock.operation_authorized`,
    /// #222).
    OperationAuthorized {
        /// Operation bit from `palisade_proto::pki::unlock::Operation::bit`.
        op: u16,
    },
    /// A protected operation was denied (`unlock.operation_denied`, #222).
    OperationDenied {
        /// Operation bit from `palisade_proto::pki::unlock::Operation::bit`.
        op: u16,
    },
    /// A local CLI authentication attempt failed (`cli.auth.failed`, #222 D).
    CliAuthFailed {
        /// Operation bit that was attempted.
        op: u16,
    },
    /// Local CLI lockout was cleared remotely on check-in
    /// (`unlock.cli_lockout_cleared`, #222 D).
    CliLockoutCleared,
    /// A server-signed device release command was verified and stored
    /// (`uninstall.device_released`, #222).
    DeviceReleased,
    /// Binary SHA-256 or Authenticode self-integrity verification failed
    /// (`tamper.binary.integrity_failed`, #220).
    BinaryIntegrityFailed {
        /// Why the check failed.
        reason: IntegrityFailureReason,
    },
    /// A modified or deleted protected file was restored from the protected
    /// backup copy (`tamper.file.restored`, #220).
    FileRestored {
        /// What kind of protected file was restored.
        kind: RestoreKind,
    },
    /// A stopped or unresponsive Palisade service was revived by its peer
    /// (`tamper.service.revived`, #220).
    ServiceRevived {
        /// Which service was revived.
        service: RevivedService,
        /// Why it had to be revived.
        reason: RevivalReason,
    },
    /// The system booted in Windows Safe Mode (`tamper.boot.safe_mode`, #220).
    BootSafeMode {
        /// The observed safe-boot kind.
        mode: crate::boot::BootMode,
    },
    /// The active tamper protection level changed (`tamper.level.changed`, #220).
    LevelChanged {
        /// Previous tamper level.
        from: palisade_policy::model::TamperLevel,
        /// New tamper level.
        to: palisade_policy::model::TamperLevel,
        /// Whether a service/OS reboot is required for all protections to take effect.
        reboot_required: bool,
    },
    /// The Windows Security or Palisade event log was cleared (event 1102 or 104,
    /// #220).
    EventLogCleared {
        /// The Windows Event ID observed (`1102` or `104`).
        event_id: u32,
    },
    /// A local or remote debugger was detected attached to the agent process (#220).
    DebuggerDetected {
        /// `true` when `CheckRemoteDebuggerPresent` reported a remote debugger.
        remote: bool,
    },
    /// Wall clock diverged from trusted monotonic time beyond the configured
    /// threshold (`tamper.clock.skew`, #220).
    ClockSkew {
        /// Signed difference (system wall clock minus trusted time) in seconds.
        skew_secs: i64,
    },
}

/// Why binary self-integrity verification failed (#220).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityFailureReason {
    /// Expected binary is missing from the install directory.
    Missing,
    /// Computed SHA-256 does not match the pinned manifest digest.
    HashMismatch,
    /// Authenticode signature or pinned publisher verification failed.
    SignatureInvalid,
    /// Binary could not be opened or read.
    Unreadable,
}

/// Which class of protected file was restored from backup (#220).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreKind {
    /// An installed Palisade executable or DLL.
    Binary,
    /// The cached policy bundle or anti-rollback record.
    PolicyCache,
    /// An agent configuration file.
    Config,
}

/// Which service was revived by mutual monitoring (#56, #220).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevivedService {
    /// `PalisadeAgent`.
    Agent,
    /// `PalisadeWatchdog`.
    Watchdog,
}

/// Why a service had to be revived (#56, #220).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevivalReason {
    /// Stopped without an authorised break-glass session.
    StoppedUnauthorized,
    /// Running but unresponsive to health checks / IPC pings.
    Unresponsive,
}

/// The kind of protected object a [`TamperEventKind::Detected`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// A file or folder.
    File,
    /// A registry key (including IFEO / SilentProcessExit).
    Registry,
    /// A service's configuration or security.
    Service,
    /// Process hardening or anti-debug check.
    Process,
    /// Event log channel security or clearing.
    EventLog,
    /// Local IPC pipe security or caller verification.
    Ipc,
    /// Installed binary integrity.
    Binary,
    /// SafeBoot registration key.
    SafeMode,
}

impl TamperEventKind {
    /// The #220/#222 event name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::MaintenanceStarted { .. } => "tamper.maintenance.started",
            Self::MaintenanceEnded { .. } => "tamper.maintenance.ended",
            Self::UnlockRejected(_) => "unlock.rejected",
            Self::ReplayRejected => "unlock.replay_rejected",
            Self::UninstallBlocked => "uninstall.blocked",
            Self::Detected { .. } => "tamper.detected",
            Self::CliLockedOut { .. } => "unlock.cli_locked_out",
            Self::DailyCodeUsed { .. } => "unlock.daily_code_used",
            Self::GroupStopCodeUsed { .. } => "unlock.group_stop_code_used",
            Self::CliPasswordUsed { .. } => "unlock.cli_password_used",
            Self::RevokedTokenRejected => "unlock.revoked_rejected",
            Self::OperationAuthorized { .. } => "unlock.operation_authorized",
            Self::OperationDenied { .. } => "unlock.operation_denied",
            Self::CliAuthFailed { .. } => "cli.auth.failed",
            Self::CliLockoutCleared => "unlock.cli_lockout_cleared",
            Self::DeviceReleased => "uninstall.device_released",
            Self::BinaryIntegrityFailed { .. } => "tamper.binary.integrity_failed",
            Self::FileRestored { .. } => "tamper.file.restored",
            Self::ServiceRevived { .. } => "tamper.service.revived",
            Self::BootSafeMode { .. } => "tamper.boot.safe_mode",
            Self::LevelChanged { .. } => "tamper.level.changed",
            Self::EventLogCleared { .. } => "tamper.eventlog.cleared",
            Self::DebuggerDetected { .. } => "tamper.process.debugger_detected",
            Self::ClockSkew { .. } => "tamper.clock.skew",
        }
    }

    /// The event the service reports for a notice the command-line unlock
    /// left.
    pub(crate) fn from_notice(notice: Notice) -> Self {
        let op_bit = palisade_proto::pki::unlock::Operation::from_index(notice.detail)
            .map_or(0, palisade_proto::pki::unlock::Operation::bit);
        match notice.kind {
            NoticeKind::UninstallBlocked => Self::UninstallBlocked,
            NoticeKind::Replay => Self::ReplayRejected,
            NoticeKind::Rejected => Self::UnlockRejected(rejection_from_code(notice.detail)),
            NoticeKind::Revoked => Self::RevokedTokenRejected,
            NoticeKind::OperationDenied => Self::OperationDenied { op: op_bit },
            NoticeKind::CliLockedOut => Self::CliLockedOut {
                failures: u32::from(notice.detail),
                duration_secs: super::lockout::DEFAULT_LOCKOUT_DURATION.as_secs(),
            },
            NoticeKind::CliAuthFailed => Self::CliAuthFailed { op: op_bit },
            NoticeKind::GroupStopCodeUsed => Self::GroupStopCodeUsed { ops: op_bit },
            NoticeKind::DailyCodeUsed => Self::DailyCodeUsed { ops: op_bit },
            NoticeKind::CliPasswordUsed => Self::CliPasswordUsed { ops: op_bit },
            NoticeKind::DeviceReleased => Self::DeviceReleased,
            NoticeKind::OperationAuthorized => Self::OperationAuthorized { op: op_bit },
        }
    }
}

/// A stable one-byte code for a [`Rejection`], for [`Notice::detail`].
pub(crate) const fn rejection_code(r: Option<Rejection>) -> u8 {
    match r {
        None => 0,
        Some(Rejection::UnknownKey(_)) => 1,
        Some(Rejection::AlgorithmNotAccepted(_)) => 2,
        Some(Rejection::KeyNotValid(..)) => 3,
        Some(Rejection::BadSignature) => 4,
        Some(Rejection::OtherDevice) => 5,
        Some(Rejection::NotYetValid) => 6,
        Some(Rejection::Expired) => 7,
    }
}

/// The reverse of [`rejection_code`], for the variants without data; the
/// others read as `None` (the event still names the refusal).
const fn rejection_from_code(code: u8) -> Option<Rejection> {
    match code {
        4 => Some(Rejection::BadSignature),
        5 => Some(Rejection::OtherDevice),
        6 => Some(Rejection::NotYetValid),
        7 => Some(Rejection::Expired),
        _ => None,
    }
}

/// One tamper event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TamperEvent {
    /// What happened.
    pub kind: TamperEventKind,
    /// When, wall clock, microseconds since the epoch.
    pub at: i64,
}

impl TamperEvent {
    /// The registered event type.
    pub const fn event_type(&self) -> EventType {
        EventType::AgentTamper
    }

    /// Every tamper event is critical: uploaded with priority and never
    /// de-duplicated (#220).
    pub const fn critical(&self) -> bool {
        true
    }
}

/// Where tamper events go. Must not block.
pub trait TamperSink: Send + Sync + fmt::Debug {
    /// Takes one event. Returns `false` if it was dropped.
    fn emit(&self, event: TamperEvent) -> bool;
}

/// A bounded in-memory queue of tamper events, for until #63. When full it
/// drops the new event and counts it, keeping the first ones.
#[derive(Debug)]
pub struct BoundedTamperSink {
    queue: Mutex<VecDeque<TamperEvent>>,
    capacity: usize,
    dropped: AtomicU64,
}

impl BoundedTamperSink {
    /// The default capacity.
    pub const DEFAULT_CAPACITY: usize = 256;

    /// A queue of at most `capacity` events (at least 1).
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            queue: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            capacity,
            dropped: AtomicU64::new(0),
        }
    }

    /// Takes every queued event, oldest first.
    pub fn drain(&self) -> Vec<TamperEvent> {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect()
    }

    /// How many events were dropped because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Default for BoundedTamperSink {
    fn default() -> Self {
        Self::new(Self::DEFAULT_CAPACITY)
    }
}

impl TamperSink for BoundedTamperSink {
    fn emit(&self, event: TamperEvent) -> bool {
        tracing::warn!(
            event = event.event_type().as_str(),
            subtype = event.kind.name(),
            detail = ?event.kind,
            "tamper event"
        );
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        if queue.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        queue.push_back(event);
        true
    }
}

#[derive(Debug)]
struct SwappableState {
    buffer: VecDeque<TamperEvent>,
    downstream: Option<Arc<dyn TamperSink>>,
}

/// A [`TamperSink`] that buffers events in memory during early service startup
/// (before the [`crate::pipeline::subsystem::EventPipeline`] exists) and then
/// drains buffered events and forwards all subsequent events live once
/// [`Self::attach`] is called (#220).
#[derive(Debug)]
pub struct SwappableTamperSink {
    state: Mutex<SwappableState>,
    capacity: usize,
    dropped: AtomicU64,
}

impl SwappableTamperSink {
    /// A swappable sink buffering at most `capacity` startup events (at least 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            state: Mutex::new(SwappableState {
                buffer: VecDeque::with_capacity(capacity.min(1024)),
                downstream: None,
            }),
            capacity,
            dropped: AtomicU64::new(0),
        }
    }

    /// Attaches `sink`, immediately forwarding any buffered startup events in
    /// FIFO order and routing all future [`TamperSink::emit`] calls to `sink`.
    pub fn attach(&self, sink: Arc<dyn TamperSink>) {
        let pending: Vec<TamperEvent> = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.downstream = Some(Arc::clone(&sink));
            state.buffer.drain(..).collect()
        };
        for event in pending {
            let _ = sink.emit(event);
        }
    }

    /// How many startup events were dropped before a downstream sink was attached.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Default for SwappableTamperSink {
    fn default() -> Self {
        Self::new(BoundedTamperSink::DEFAULT_CAPACITY)
    }
}

impl TamperSink for SwappableTamperSink {
    fn emit(&self, event: TamperEvent) -> bool {
        let downstream = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(sink) = &state.downstream {
                Some(Arc::clone(sink))
            } else {
                tracing::warn!(
                    event = event.event_type().as_str(),
                    subtype = event.kind.name(),
                    detail = ?event.kind,
                    "tamper event (buffered)"
                );
                if state.buffer.len() >= self.capacity {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    return false;
                }
                state.buffer.push_back(event);
                return true;
            }
        };
        match downstream {
            Some(sink) => sink.emit(event),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swappable_sink_buffers_drains_and_forwards_live() {
        let swappable = SwappableTamperSink::new(2);
        let first = TamperEvent {
            kind: TamperEventKind::UninstallBlocked,
            at: 100,
        };
        let second = TamperEvent {
            kind: TamperEventKind::ReplayRejected,
            at: 200,
        };
        let overflow = TamperEvent {
            kind: TamperEventKind::ClockSkew { skew_secs: 900 },
            at: 300,
        };
        assert!(swappable.emit(first));
        assert!(swappable.emit(second));
        assert!(!swappable.emit(overflow));
        assert_eq!(swappable.dropped(), 1);

        let downstream = Arc::new(BoundedTamperSink::default());
        swappable.attach(Arc::clone(&downstream) as Arc<dyn TamperSink>);
        let live = TamperEvent {
            kind: TamperEventKind::DebuggerDetected { remote: true },
            at: 400,
        };
        assert!(swappable.emit(live));

        let seen = downstream.drain();
        assert_eq!(seen, vec![first, second, live]);
    }
}
