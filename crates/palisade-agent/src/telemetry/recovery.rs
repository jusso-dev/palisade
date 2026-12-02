//! ETW session liveness monitoring and automatic session recovery (#67).
//!
//! When the kernel ETW session is externally killed (for example via
//! `logman stop` or a reboot/resource pressure), this controller:
//!
//! 1. Detects the loss within [`POLL_INTERVAL`] (5 s, well inside the 60 s SLA);
//! 2. Immediately marks the telemetry subsystem health as
//!    `Health::Degraded("EtwSessionLost")` so [`crate::health::subsystem::HealthSubsystem`]
//!    reports `Degraded(EtwSessionLost)` and triggers a priority check-in;
//! 3. Automatically restarts the ETW session with bounded exponential backoff
//!    and transitions health back to `Health::Healthy` once recovered.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_proto::comms::health::ETW_SESSION_LOST;
use tokio::sync::Notify;

use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the ETW session is polled for liveness (5 s << 60 s SLA).
pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Initial delay before attempting automatic ETW session restart.
pub const INITIAL_RECOVERY_DELAY: Duration = Duration::from_secs(1);
/// Maximum delay between recovery retries.
pub const MAX_RECOVERY_DELAY: Duration = Duration::from_secs(30);

/// Counters reported by a live ETW session poll.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EtwSessionStats {
    /// Cumulative OS-reported lost events or buffers.
    pub events_lost: u64,
}

/// Error returned when polling an ETW session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtwSessionError {
    /// `true` when the session disappeared or its consumer terminated externally.
    pub session_lost: bool,
    /// Diagnostic detail.
    pub detail: String,
}

/// Platform-independent ETW session lifecycle backend for [`EtwRecoverySubsystem`].
pub trait EtwSessionBackend: Send + Sync + 'static {
    /// Handle representing a live ETW session and consumer.
    type Handle: Send;

    /// Starts the ETW session and consumer threads.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if the session could not be started.
    fn start(&self) -> Result<Self::Handle, String>;

    /// Polls session liveness and loss counters.
    ///
    /// # Errors
    ///
    /// Returns [`EtwSessionError`] when the session was killed or cannot be queried.
    fn poll(&self, handle: &mut Self::Handle) -> Result<EtwSessionStats, EtwSessionError>;

    /// Stops and cleans up `handle`.
    fn stop(&self, handle: Self::Handle);
}

/// Shared observable liveness and recovery state for ETW monitoring.
#[derive(Debug, Default)]
pub struct EtwRecoveryState {
    alive: AtomicBool,
    session_lost: AtomicBool,
    losses: AtomicU64,
    recoveries: AtomicU64,
    events_lost: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl EtwRecoveryState {
    /// Returns `true` when the ETW session is currently running and healthy.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Returns `true` while the ETW session is in the `EtwSessionLost` degraded state.
    #[must_use]
    pub fn is_session_lost(&self) -> bool {
        self.session_lost.load(Ordering::Acquire)
    }

    /// Total number of external ETW session losses detected.
    #[must_use]
    pub fn loss_count(&self) -> u64 {
        self.losses.load(Ordering::Relaxed)
    }

    /// Total number of successful automatic ETW session recoveries.
    #[must_use]
    pub fn recovery_count(&self) -> u64 {
        self.recoveries.load(Ordering::Relaxed)
    }

    /// Cumulative OS-reported lost ETW events.
    #[must_use]
    pub fn events_lost(&self) -> u64 {
        self.events_lost.load(Ordering::Relaxed)
    }

    /// Marks the session active on initial startup.
    pub fn mark_started(&self) {
        self.alive.store(true, Ordering::Release);
        self.session_lost.store(false, Ordering::Release);
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Marks the session lost and enters `Degraded(EtwSessionLost)`.
    pub fn mark_lost(&self, detail: Option<String>) {
        self.alive.store(false, Ordering::Release);
        self.session_lost.store(true, Ordering::Release);
        self.losses.fetch_add(1, Ordering::Relaxed);
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = detail;
    }

    /// Marks the session automatically recovered after a loss.
    pub fn mark_recovered(&self) {
        self.alive.store(true, Ordering::Release);
        self.session_lost.store(false, Ordering::Release);
        self.recoveries.fetch_add(1, Ordering::Relaxed);
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Updates OS-reported lost event counters.
    pub fn record_events_lost(&self, lost: u64) {
        self.events_lost.store(lost, Ordering::Relaxed);
    }

    /// Computes subsystem [`Health`] from current state.
    #[must_use]
    pub fn health(&self) -> Health {
        if self.session_lost.load(Ordering::Acquire) {
            return Health::Degraded(ETW_SESSION_LOST.to_owned());
        }
        if !self.alive.load(Ordering::Acquire) {
            let detail = self
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
                .unwrap_or_else(|| ETW_SESSION_LOST.to_owned());
            return Health::Degraded(detail);
        }
        let lost = self.events_lost.load(Ordering::Relaxed);
        if lost > 0 {
            Health::Degraded(format!("{lost} events lost by the OS"))
        } else {
            Health::Healthy
        }
    }
}

/// Supervised subsystem wrapping an [`EtwSessionBackend`] with automatic
/// `EtwSessionLost` detection and recovery (#67).
pub struct EtwRecoverySubsystem<B: EtwSessionBackend> {
    backend: Arc<B>,
    state: Arc<EtwRecoveryState>,
    poll_interval: Duration,
    initial_delay: Duration,
    max_delay: Duration,
    on_transition: Option<Arc<Notify>>,
}

impl<B: EtwSessionBackend> std::fmt::Debug for EtwRecoverySubsystem<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtwRecoverySubsystem")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl<B: EtwSessionBackend> EtwRecoverySubsystem<B> {
    /// Creates a new recovery subsystem around `backend`.
    #[must_use]
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            state: Arc::new(EtwRecoveryState::default()),
            poll_interval: POLL_INTERVAL,
            initial_delay: INITIAL_RECOVERY_DELAY,
            max_delay: MAX_RECOVERY_DELAY,
            on_transition: None,
        }
    }

    /// Attaches a [`Notify`] woken whenever the session transitions to lost or recovered.
    #[must_use]
    pub fn with_transition_notify(mut self, notify: Arc<Notify>) -> Self {
        self.on_transition = Some(notify);
        self
    }

    /// Shared observable state for health checks and `pal agent selftest`.
    #[must_use]
    pub fn state(&self) -> Arc<EtwRecoveryState> {
        Arc::clone(&self.state)
    }

    fn notify_transition(&self) {
        if let Some(n) = &self.on_transition {
            n.notify_one();
        }
    }
}

impl<B: EtwSessionBackend> Subsystem for EtwRecoverySubsystem<B> {
    fn name(&self) -> &'static str {
        super::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn health(&self) -> Health {
        self.state.health()
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let mut handle = self.backend.start().map_err(SubsystemError::new)?;
            self.state.mark_started();
            ctx.set_ready();

            let mut tick = tokio::time::interval(self.poll_interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick so we poll after `poll_interval`.
            tick.tick().await;

            loop {
                tokio::select! {
                    _ = ctx.stopped() => {
                        self.backend.stop(handle);
                        return Ok(());
                    }
                    _ = tick.tick() => {
                        match self.backend.poll(&mut handle) {
                            Ok(stats) => {
                                self.state.record_events_lost(stats.events_lost);
                            }
                            Err(err) if err.session_lost => {
                                tracing::warn!(
                                    event = "telemetry.etw_session_lost",
                                    detail = %err.detail,
                                    "ETW session lost; transitioning to Degraded(EtwSessionLost) and recovering"
                                );
                                self.state.mark_lost(Some(err.detail));
                                self.notify_transition();
                                self.backend.stop(handle);

                                let mut delay = self.initial_delay;
                                handle = loop {
                                    tokio::select! {
                                        _ = ctx.stopped() => return Ok(()),
                                        () = tokio::time::sleep(delay) => {
                                            match self.backend.start() {
                                                Ok(restarted) => {
                                                    self.state.mark_recovered();
                                                    self.notify_transition();
                                                    tracing::info!(
                                                        event = "telemetry.etw_session_recovered",
                                                        recoveries = self.state.recovery_count(),
                                                        "ETW session automatically recovered"
                                                    );
                                                    break restarted;
                                                }
                                                Err(reason) => {
                                                    tracing::warn!(
                                                        error = %reason,
                                                        retry_in_s = delay.as_secs(),
                                                        "ETW session recovery failed; retrying"
                                                    );
                                                    delay = delay.saturating_mul(2).min(self.max_delay);
                                                }
                                            }
                                        }
                                    }
                                };
                            }
                            Err(err) => {
                                tracing::warn!(
                                    error = %err.detail,
                                    "transient ETW session stats query failure"
                                );
                            }
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::sync::atomic::AtomicUsize;

    use palisade_proto::comms::HealthSummary;
    use palisade_proto::comms::health::{AgentStatus, CheckStatus, ETW_SESSION_LOST};

    use super::*;
    use crate::health::subsystem::HealthSubsystem;
    use crate::supervisor::{RestartPolicy, Supervisor};

    struct MockEtwBackend {
        externally_killed: AtomicBool,
        starts: AtomicUsize,
        fail_next_start: AtomicBool,
    }

    impl MockEtwBackend {
        fn new() -> Self {
            Self {
                externally_killed: AtomicBool::new(false),
                starts: AtomicUsize::new(0),
                fail_next_start: AtomicBool::new(false),
            }
        }
    }

    impl EtwSessionBackend for MockEtwBackend {
        type Handle = usize;

        fn start(&self) -> Result<Self::Handle, String> {
            if self.fail_next_start.swap(false, Ordering::AcqRel) {
                return Err("transient ETW start error".into());
            }
            self.externally_killed.store(false, Ordering::Release);
            Ok(self.starts.fetch_add(1, Ordering::AcqRel) + 1)
        }

        fn poll(&self, _handle: &mut Self::Handle) -> Result<EtwSessionStats, EtwSessionError> {
            if self.externally_killed.load(Ordering::Acquire) {
                return Err(EtwSessionError {
                    session_lost: true,
                    detail: "external stop killed Palisade-Agent-Trace".into(),
                });
            }
            Ok(EtwSessionStats { events_lost: 0 })
        }

        fn stop(&self, _handle: Self::Handle) {}
    }

    #[tokio::test(start_paused = true)]
    async fn external_etw_kill_degrades_within_60s_and_auto_recovers() {
        let backend = Arc::new(MockEtwBackend::new());
        let transition = Arc::new(Notify::new());
        let etw = Arc::new(
            EtwRecoverySubsystem::new(Arc::clone(&backend))
                .with_transition_notify(Arc::clone(&transition)),
        );
        let state = etw.state();
        let nudge = Arc::new(Notify::new());
        let health_sub = Arc::new(HealthSubsystem::new(
            None,
            Arc::new(crate::platform::SystemClock),
            None,
            Arc::clone(&nudge),
        ));

        let supervisor = Supervisor::new(vec![etw], RestartPolicy::default()).unwrap();
        let handle = supervisor.start();

        // Wait for initial start.
        tokio::task::yield_now().await;
        assert!(state.is_alive());
        let initial = health_sub.check(&handle.report());
        assert_eq!(initial.state, AgentStatus::Running);
        assert_eq!(initial.summary(), HealthSummary::Healthy);

        // Externally kill the ETW session (also test one transient restart failure).
        backend.fail_next_start.store(true, Ordering::Release);
        backend.externally_killed.store(true, Ordering::Release);

        // Advance 5 s (strictly < 60 s SLA): session loss must be detected and reported.
        tokio::time::advance(POLL_INTERVAL).await;
        transition.notified().await;

        assert!(!state.is_alive());
        assert!(state.is_session_lost());
        assert_eq!(state.loss_count(), 1);

        let degraded = health_sub.check(&handle.report());
        assert_eq!(degraded.state, AgentStatus::Degraded);
        assert_eq!(degraded.summary(), HealthSummary::Degraded);
        assert!(
            degraded
                .degraded_reasons
                .iter()
                .any(|r| r.as_str().contains(ETW_SESSION_LOST)),
            "expected EtwSessionLost in degraded_reasons: {:?}",
            degraded.degraded_reasons
        );
        let row = degraded
            .subsystems
            .iter()
            .find(|r| r.name.as_str() == crate::telemetry::NAME)
            .unwrap();
        assert_eq!(row.status, CheckStatus::Warn);
        assert_eq!(
            row.message.as_ref().map(|t| t.as_str()),
            Some(ETW_SESSION_LOST)
        );

        // Priority check-in nudge was fired on degradation.
        tokio::time::timeout(Duration::from_millis(10), nudge.notified())
            .await
            .expect("expected priority check-in nudge on EtwSessionLost");

        // Advance through initial retry (1 s, fails transiently) + backoff retry (2 s, succeeds).
        tokio::time::advance(Duration::from_secs(3)).await;
        transition.notified().await;

        assert!(state.is_alive());
        assert!(!state.is_session_lost());
        assert_eq!(state.recovery_count(), 1);

        let recovered = health_sub.check(&handle.report());
        assert_eq!(recovered.state, AgentStatus::Running);
        assert_eq!(recovered.summary(), HealthSummary::Healthy);
        assert!(recovered.degraded_reasons.is_empty());

        let shutdown = handle.shutdown(Duration::from_secs(5)).await;
        assert!(shutdown.is_clean());
    }
}
