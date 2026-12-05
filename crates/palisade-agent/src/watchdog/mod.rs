//! Mutual watchdog service (`PalisadeWatchdog`, #56, #220).
//!
//! `palisade-watchdog` runs as a separate `LocalSystem` Windows service
//! alongside `PalisadeAgent` with the same `1 / 5 / 30 s` SCM recovery
//! actions. It polls `PalisadeAgent`'s service state and health snapshot and
//! restarts the agent whenever it stops without authorisation (that is, while
//! the device is enrolled and no break-glass stop/uninstall session is open),
//! recording every revival in structured logs (`T-health-04`).
//!
//! The core state machine ([`WatchdogEngine`]) is platform-independent so all
//! revival, authorisation, backoff and stale-health rules are tested on every
//! OS. The Windows SCM host and `ServiceManager` controller live in the
//! Windows submodule.

#![forbid(unsafe_code)]

#[cfg(windows)]
pub mod windows;

use std::path::Path;
use std::time::Duration;

use palisade_proto::events::Timestamp;

use crate::health;

/// The watchdog service name registered with the Windows SCM (owner decision
/// on #56 and #220).
pub const WATCHDOG_SERVICE_NAME: &str = "PalisadeWatchdog";

/// The agent service name monitored by the watchdog.
pub const AGENT_SERVICE_NAME: &str = "PalisadeAgent";

/// How often the watchdog polls its peer service.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Age beyond which the agent's health snapshot counts as stale while the
/// service is still reported running (3× the 30 s snapshot interval).
pub const HEALTH_STALE_AFTER: Duration = Duration::from_secs(90);

/// Consecutive stale health ticks before the watchdog restarts an unresponsive
/// running peer service (#56).
pub const STALE_RESTART_THRESHOLD: u32 = 3;

/// Restart-failure backoff schedule matching the SCM recovery delays (#56).
pub const BACKOFF_DELAYS: &[Duration] = &[
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(30),
];

/// Observed state of the monitored Windows service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    /// Service is running normally.
    Running,
    /// Service is starting or continuing.
    Starting,
    /// Service is in the middle of stopping or pausing.
    Stopping,
    /// Service is stopped (or paused).
    Stopped,
    /// Service is not registered on this host (e.g. development run).
    NotInstalled,
}

/// Platform seam for querying and starting a peer service.
pub trait ServiceController: Send + Sync {
    /// Queries the current state of `service_name`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if the SCM query fails.
    fn query_state(&self, service_name: &str) -> Result<PeerState, String>;

    /// Requests the SCM to start `service_name`.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if the start call fails.
    fn start_service(&self, service_name: &str) -> Result<(), String>;

    /// Requests the SCM to restart an unresponsive running `service_name` (#56).
    ///
    /// # Errors
    ///
    /// Returns a human-readable error if stopping or restarting the service fails.
    fn restart_service(&self, service_name: &str) -> Result<(), String> {
        self.start_service(service_name)
    }
}

/// Outcome of one [`WatchdogEngine::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatchdogAction {
    /// Peer service is running and (when checked) its health snapshot is fresh.
    Healthy,
    /// Peer service is currently starting or stopping; wait for next tick.
    PeerTransitioning(PeerState),
    /// Peer service is stopped, and stopping is authorised (unenrolled or an
    /// active break-glass session). Do not restart.
    StoppedAuthorized,
    /// Peer service was stopped without authorisation and was restarted.
    Restarted {
        /// Consecutive attempt number (1-based) that succeeded.
        attempt: u32,
        /// Lifetime restart count for this watchdog process.
        total_restarts: u64,
    },
    /// Peer service was stopped without authorisation, and restarting it
    /// failed.
    RestartFailed {
        /// Consecutive failed attempt count.
        attempt: u32,
        /// Suggested backoff before the next retry.
        next_backoff: Duration,
        /// Underlying controller error.
        error: String,
    },
    /// Peer service is not installed on this machine.
    PeerNotInstalled,
    /// Querying the peer service failed.
    QueryFailed(String),
    /// Peer service is reported `Running`, but its health snapshot is older
    /// than [`HEALTH_STALE_AFTER`].
    HealthStale {
        /// Consecutive ticks with a stale health snapshot.
        consecutive_stale_ticks: u32,
    },
    /// Peer service was reported `Running` with stale health for
    /// [`STALE_RESTART_THRESHOLD`] consecutive ticks and was restarted (#56).
    RestartedUnresponsive {
        /// Consecutive stale ticks that triggered the restart.
        stale_ticks: u32,
        /// Lifetime restart count for this watchdog process.
        total_restarts: u64,
    },
}

/// Platform-independent watchdog state machine.
#[derive(Debug)]
pub struct WatchdogEngine {
    target_service: String,
    consecutive_failures: u32,
    total_restarts: u64,
    stale_ticks: u32,
}

impl WatchdogEngine {
    /// Creates an engine monitoring `target_service`.
    #[must_use]
    pub fn new(target_service: impl Into<String>) -> Self {
        Self {
            target_service: target_service.into(),
            consecutive_failures: 0,
            total_restarts: 0,
            stale_ticks: 0,
        }
    }

    /// The name of the service this engine monitors.
    #[must_use]
    pub fn target_service(&self) -> &str {
        &self.target_service
    }

    /// Total number of successful restarts performed by this engine.
    #[must_use]
    pub const fn total_restarts(&self) -> u64 {
        self.total_restarts
    }

    /// Runs one monitoring pass.
    ///
    /// - `stop_authorized`: `true` when the device is unenrolled or an active
    ///   break-glass stop/uninstall session is open. When `true`, a stopped
    ///   peer is never restarted.
    /// - `health_fresh`: optional health snapshot freshness for the peer
    ///   (`Some(true)` = fresh, `Some(false)` = stale, `None` = not checked or
    ///   no snapshot yet).
    pub fn tick(
        &mut self,
        controller: &dyn ServiceController,
        stop_authorized: bool,
        health_fresh: Option<bool>,
    ) -> WatchdogAction {
        let state = match controller.query_state(&self.target_service) {
            Ok(state) => state,
            Err(error) => {
                tracing::warn!(
                    event = "watchdog.query_failed",
                    service = %self.target_service,
                    error = %error,
                    "failed to query peer service state"
                );
                return WatchdogAction::QueryFailed(error);
            }
        };

        match state {
            PeerState::NotInstalled => {
                self.consecutive_failures = 0;
                self.stale_ticks = 0;
                WatchdogAction::PeerNotInstalled
            }
            PeerState::Starting | PeerState::Stopping => {
                self.stale_ticks = 0;
                WatchdogAction::PeerTransitioning(state)
            }
            PeerState::Running => {
                if health_fresh == Some(false) {
                    self.stale_ticks = self.stale_ticks.saturating_add(1);
                    if self.stale_ticks >= STALE_RESTART_THRESHOLD && !stop_authorized {
                        let attempt = self.consecutive_failures.saturating_add(1);
                        let stale_ticks = self.stale_ticks;
                        match controller.restart_service(&self.target_service) {
                            Ok(()) => {
                                self.stale_ticks = 0;
                                self.consecutive_failures = 0;
                                self.total_restarts = self.total_restarts.saturating_add(1);
                                tracing::error!(
                                    event = "watchdog.peer_restarted_unresponsive",
                                    service = %self.target_service,
                                    stale_ticks,
                                    total_restarts = self.total_restarts,
                                    "restarted unresponsive peer service after consecutive stale health ticks"
                                );
                                WatchdogAction::RestartedUnresponsive {
                                    stale_ticks,
                                    total_restarts: self.total_restarts,
                                }
                            }
                            Err(error) => {
                                self.consecutive_failures = attempt;
                                let idx = usize::try_from(attempt.saturating_sub(1))
                                    .unwrap_or(usize::MAX)
                                    .min(BACKOFF_DELAYS.len().saturating_sub(1));
                                let next_backoff = BACKOFF_DELAYS
                                    .get(idx)
                                    .copied()
                                    .unwrap_or(Duration::from_secs(30));
                                tracing::error!(
                                    event = "watchdog.restart_failed",
                                    service = %self.target_service,
                                    attempt,
                                    stale_ticks,
                                    backoff_secs = next_backoff.as_secs(),
                                    error = %error,
                                    "failed to restart unresponsive peer service"
                                );
                                WatchdogAction::RestartFailed {
                                    attempt,
                                    next_backoff,
                                    error,
                                }
                            }
                        }
                    } else {
                        self.consecutive_failures = 0;
                        tracing::warn!(
                            event = "watchdog.health_stale",
                            service = %self.target_service,
                            consecutive_stale_ticks = self.stale_ticks,
                            "peer service is running but its health snapshot is stale"
                        );
                        WatchdogAction::HealthStale {
                            consecutive_stale_ticks: self.stale_ticks,
                        }
                    }
                } else {
                    self.consecutive_failures = 0;
                    self.stale_ticks = 0;
                    WatchdogAction::Healthy
                }
            }
            PeerState::Stopped => {
                self.stale_ticks = 0;
                if stop_authorized {
                    self.consecutive_failures = 0;
                    tracing::debug!(
                        service = %self.target_service,
                        "peer service stopped while stop is authorised"
                    );
                    return WatchdogAction::StoppedAuthorized;
                }
                let attempt = self.consecutive_failures.saturating_add(1);
                match controller.start_service(&self.target_service) {
                    Ok(()) => {
                        self.consecutive_failures = 0;
                        self.total_restarts = self.total_restarts.saturating_add(1);
                        tracing::warn!(
                            event = "watchdog.peer_restarted",
                            service = %self.target_service,
                            attempt,
                            total_restarts = self.total_restarts,
                            "restarted peer service after unauthorised stop"
                        );
                        WatchdogAction::Restarted {
                            attempt,
                            total_restarts: self.total_restarts,
                        }
                    }
                    Err(error) => {
                        self.consecutive_failures = attempt;
                        let idx = usize::try_from(attempt.saturating_sub(1))
                            .unwrap_or(usize::MAX)
                            .min(BACKOFF_DELAYS.len().saturating_sub(1));
                        let next_backoff = BACKOFF_DELAYS
                            .get(idx)
                            .copied()
                            .unwrap_or(Duration::from_secs(30));
                        tracing::error!(
                            event = "watchdog.restart_failed",
                            service = %self.target_service,
                            attempt,
                            backoff_secs = next_backoff.as_secs(),
                            error = %error,
                            "failed to restart peer service"
                        );
                        WatchdogAction::RestartFailed {
                            attempt,
                            next_backoff,
                            error,
                        }
                    }
                }
            }
        }
    }
}

/// Checks whether the agent's persisted health snapshot in `data_dir` was
/// written within [`HEALTH_STALE_AFTER`] of `now`.
///
/// Returns `None` when no snapshot exists yet or cannot be read (so startup
/// does not false-alarm), `Some(true)` when fresh, and `Some(false)` when
/// stale.
#[must_use]
pub fn check_health_freshness(data_dir: &Path, now: Timestamp) -> Option<bool> {
    let snapshot = health::read_snapshot(data_dir).ok()??;
    let age_micros = now
        .unix_micros()
        .saturating_sub(snapshot.written_at.unix_micros());
    let limit_micros = i64::try_from(HEALTH_STALE_AFTER.as_micros()).unwrap_or(i64::MAX);
    Some(age_micros <= limit_micros)
}

/// Runs the watchdog under the Windows Service Control Manager.
#[cfg(windows)]
pub fn run_service() -> std::process::ExitCode {
    windows::run_service()
}

/// Runs the watchdog in the foreground (console mode) until Ctrl+C.
pub fn run_console() -> std::process::ExitCode {
    #[cfg(windows)]
    {
        windows::run_console()
    }
    #[cfg(not(windows))]
    {
        eprintln!(
            "palisade-watchdog: foreground console mode requires Windows service management; \
             nothing to monitor on this platform"
        );
        std::process::ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeController {
        state: Mutex<Result<PeerState, String>>,
        start_result: Mutex<Result<(), String>>,
        starts: Mutex<Vec<String>>,
    }

    impl FakeController {
        fn new(state: PeerState) -> Self {
            Self {
                state: Mutex::new(Ok(state)),
                start_result: Mutex::new(Ok(())),
                starts: Mutex::new(Vec::new()),
            }
        }
    }

    impl ServiceController for FakeController {
        fn query_state(&self, _service_name: &str) -> Result<PeerState, String> {
            self.state.lock().unwrap().clone()
        }

        fn start_service(&self, service_name: &str) -> Result<(), String> {
            self.starts.lock().unwrap().push(service_name.to_owned());
            self.start_result.lock().unwrap().clone()
        }
    }

    #[test]
    fn restarts_stopped_agent_only_when_stop_is_unauthorised() {
        let ctl = FakeController::new(PeerState::Stopped);
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);

        // Authorised stop (unenrolled or break-glass): never restart.
        assert_eq!(
            engine.tick(&ctl, true, None),
            WatchdogAction::StoppedAuthorized
        );
        assert!(ctl.starts.lock().unwrap().is_empty());
        assert_eq!(engine.total_restarts(), 0);

        // Unauthorised stop (enrolled, no break-glass): restart immediately.
        assert_eq!(
            engine.tick(&ctl, false, None),
            WatchdogAction::Restarted {
                attempt: 1,
                total_restarts: 1,
            }
        );
        assert_eq!(ctl.starts.lock().unwrap().as_slice(), [AGENT_SERVICE_NAME]);
        assert_eq!(engine.total_restarts(), 1);
    }

    #[test]
    fn restart_failures_follow_one_five_thirty_backoff_and_reset_on_recovery() {
        let ctl = FakeController::new(PeerState::Stopped);
        *ctl.start_result.lock().unwrap() = Err("access denied".to_owned());
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);

        for (attempt, want) in [
            (1, Duration::from_secs(1)),
            (2, Duration::from_secs(5)),
            (3, Duration::from_secs(30)),
            (4, Duration::from_secs(30)),
        ] {
            assert_eq!(
                engine.tick(&ctl, false, None),
                WatchdogAction::RestartFailed {
                    attempt,
                    next_backoff: want,
                    error: "access denied".to_owned(),
                }
            );
        }

        // Service returns to Running -> resets failure counter.
        *ctl.state.lock().unwrap() = Ok(PeerState::Running);
        assert_eq!(
            engine.tick(&ctl, false, Some(true)),
            WatchdogAction::Healthy
        );

        // Subsequent stop starts back at attempt 1 (1s backoff).
        *ctl.state.lock().unwrap() = Ok(PeerState::Stopped);
        assert_eq!(
            engine.tick(&ctl, false, None),
            WatchdogAction::RestartFailed {
                attempt: 1,
                next_backoff: Duration::from_secs(1),
                error: "access denied".to_owned(),
            }
        );
    }

    #[test]
    fn tracks_stale_health_and_handles_missing_or_transitioning_service() {
        let ctl = FakeController::new(PeerState::Running);
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);

        assert_eq!(
            engine.tick(&ctl, false, Some(false)),
            WatchdogAction::HealthStale {
                consecutive_stale_ticks: 1
            }
        );
        assert_eq!(
            engine.tick(&ctl, false, Some(false)),
            WatchdogAction::HealthStale {
                consecutive_stale_ticks: 2
            }
        );
        assert_eq!(
            engine.tick(&ctl, false, Some(true)),
            WatchdogAction::Healthy
        );

        *ctl.state.lock().unwrap() = Ok(PeerState::Starting);
        assert_eq!(
            engine.tick(&ctl, false, None),
            WatchdogAction::PeerTransitioning(PeerState::Starting)
        );

        *ctl.state.lock().unwrap() = Ok(PeerState::NotInstalled);
        assert_eq!(
            engine.tick(&ctl, false, None),
            WatchdogAction::PeerNotInstalled
        );
    }

    #[test]
    fn restarts_unresponsive_running_agent_after_three_stale_ticks() {
        let ctl = FakeController::new(PeerState::Running);
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);

        // Authorized stop/maintenance never restarts a stale running peer.
        for expected in 1..=4 {
            assert_eq!(
                engine.tick(&ctl, true, Some(false)),
                WatchdogAction::HealthStale {
                    consecutive_stale_ticks: expected,
                }
            );
        }
        assert!(ctl.starts.lock().unwrap().is_empty());

        // Reset via healthy tick, then trigger 3 consecutive stale ticks while protected.
        assert_eq!(
            engine.tick(&ctl, false, Some(true)),
            WatchdogAction::Healthy
        );
        assert_eq!(
            engine.tick(&ctl, false, Some(false)),
            WatchdogAction::HealthStale {
                consecutive_stale_ticks: 1
            }
        );
        assert_eq!(
            engine.tick(&ctl, false, Some(false)),
            WatchdogAction::HealthStale {
                consecutive_stale_ticks: 2
            }
        );
        assert_eq!(
            engine.tick(&ctl, false, Some(false)),
            WatchdogAction::RestartedUnresponsive {
                stale_ticks: 3,
                total_restarts: 1,
            }
        );
        assert_eq!(ctl.starts.lock().unwrap().as_slice(), [AGENT_SERVICE_NAME]);
        assert_eq!(engine.total_restarts(), 1);
    }
}
