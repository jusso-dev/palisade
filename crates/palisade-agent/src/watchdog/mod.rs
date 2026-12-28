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
use std::time::{Duration, Instant};

use palisade_proto::events::Timestamp;

use crate::health;
use crate::tamper::State;
use crate::tamper::state::{OpenSession, Redeemed};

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

/// A stop or uninstall session the watchdog has seen open.
///
/// The agent closes its session in `tamper.state` as it stops, so a closed
/// session alone does not mean that the stop was not allowed. This remembers
/// the session until it ends, so that the watchdog leaves the agent stopped.
#[derive(Clone, Copy, Debug)]
pub struct CachedUnlock {
    token: Redeemed,
    /// Whether the state listed the token as redeemed. Local codes and
    /// reusable tokens are not listed.
    listed: bool,
    /// The highest floor seen in the state. It never falls in one file.
    floor: i64,
    /// When the session ends on the watchdog's monotonic clock.
    deadline: Instant,
}

impl CachedUnlock {
    /// Remembers `open`, found in `state`, until `deadline`.
    #[must_use]
    pub fn new(open: &OpenSession, state: &State, deadline: Instant) -> Self {
        Self {
            token: open.token,
            listed: state.was_redeemed(&open.token.nonce),
            floor: state.floor,
            deadline,
        }
    }

    /// Whether the session still authorises a stop. Once it does not, drop it.
    ///
    /// - `state`: the state as it is now, or `None` if it cannot be read.
    /// - `agent`: the agent's service state, queried **after** `state` was
    ///   read, or `None` if the query failed. The agent reports itself
    ///   stopping before it closes the session, so in this order a session
    ///   closed by a stop is never seen with a running agent.
    /// - `now_micros`, `now`: the wall and monotonic clocks.
    #[must_use]
    pub fn still_authorises(
        &mut self,
        state: Option<&State>,
        agent: Option<PeerState>,
        now_micros: i64,
        now: Instant,
    ) -> bool {
        let Some(state) = state else {
            return false;
        };
        if now >= self.deadline
            || now_micros.max(state.floor) >= self.token.expires
            // A lower floor is an older or recreated file, which may have
            // lost a revocation.
            || state.floor < self.floor
            || state.was_revoked(&self.token.nonce)
        {
            return false;
        }
        self.floor = state.floor;
        if let Some(open) = state.session {
            return open.token == self.token;
        }
        // Under a running agent the session ended for another reason (it
        // expired, was revoked, or the machine resumed from sleep).
        let agent_down = matches!(
            agent,
            Some(PeerState::Stopping | PeerState::Stopped | PeerState::NotInstalled)
        );
        // A missing file reads as an empty state: no floor and no tokens.
        let same_file = state.floor > 0 && (!self.listed || state.was_redeemed(&self.token.nonce));
        agent_down && same_file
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

    const FLOOR: i64 = 1_000;
    const EXPIRES: i64 = 9_000;
    const WINDOW: Duration = Duration::from_secs(60);

    /// A state with an open session, and the watchdog's record of it.
    fn unlocked(now: Instant) -> (State, CachedUnlock) {
        let open = OpenSession {
            token: Redeemed {
                nonce: [7; 16],
                expires: EXPIRES,
            },
            ops: 1,
            max_micros: 8_000,
        };
        let mut state = State {
            floor: FLOOR,
            ..State::default()
        };
        state.redeem(open).unwrap();
        let cached = CachedUnlock::new(&open, &state, now + WINDOW);
        (state, cached)
    }

    #[test]
    fn an_authorised_stop_stays_authorised_after_the_agent_closes_its_session() {
        let now = Instant::now();
        let (mut state, mut cached) = unlocked(now);
        assert!(cached.still_authorises(Some(&state), Some(PeerState::Running), FLOOR, now));

        // The agent closes the session and raises the floor as it stops.
        state.session = None;
        state.floor += 500;
        for agent in [
            PeerState::Stopping,
            PeerState::Stopped,
            PeerState::NotInstalled,
        ] {
            assert!(
                cached.still_authorises(Some(&state), Some(agent), FLOOR, now),
                "{agent:?}"
            );
        }
        let ctl = FakeController::new(PeerState::Stopped);
        let mut engine = WatchdogEngine::new(AGENT_SERVICE_NAME);
        let mut poll = |state: &State, wall, mono| {
            let allowed =
                cached.still_authorises(Some(state), Some(PeerState::Stopped), wall, mono);
            engine.tick(&ctl, allowed, None)
        };
        assert_eq!(
            poll(&state, EXPIRES - 1, now + WINDOW - Duration::from_nanos(1)),
            WatchdogAction::StoppedAuthorized
        );

        // Only until it ends, by either clock or by the floor.
        let restarted = |total_restarts| WatchdogAction::Restarted {
            attempt: 1,
            total_restarts,
        };
        assert_eq!(poll(&state, FLOOR, now + WINDOW), restarted(1));
        assert_eq!(poll(&state, EXPIRES, now), restarted(2));
        state.floor = EXPIRES;
        assert_eq!(poll(&state, FLOOR, now), restarted(3));
    }

    #[test]
    fn a_closed_session_authorises_nothing_when_its_end_is_not_a_stop() {
        let now = Instant::now();
        let (open, cached) = unlocked(now);
        let holds = |state: Option<&State>, agent| {
            let mut cached = cached;
            cached.still_authorises(state, agent, FLOOR, now)
        };
        let stopped = Some(PeerState::Stopped);
        let mut closed = open.clone();
        closed.session = None;
        assert!(holds(Some(&closed), stopped));

        // The agent is up, or its state is unknown.
        for agent in [Some(PeerState::Running), Some(PeerState::Starting), None] {
            assert!(!holds(Some(&closed), agent), "{agent:?}");
        }

        // Revoked, whether or not the session is still there.
        for mut state in [open.clone(), closed.clone()] {
            state.revoke_nonce([7; 16], EXPIRES).unwrap();
            assert!(!holds(Some(&state), stopped));
        }

        // Replaced by another session.
        let mut replaced = open.clone();
        if let Some(session) = &mut replaced.session {
            session.token.nonce = [8; 16];
        }
        assert!(!holds(Some(&replaced), stopped));
    }

    #[test]
    fn a_lost_or_older_state_file_ends_the_authorisation() {
        let now = Instant::now();
        let (mut state, cached) = unlocked(now);
        state.session = None;
        let holds = |mut cached: CachedUnlock, state: Option<&State>| {
            cached.still_authorises(state, Some(PeerState::Stopped), FLOOR, now)
        };
        assert!(holds(cached, Some(&state)));

        // Truncated at any length: it does not decode, so it is not read.
        let bytes = state.encode();
        for len in 0..bytes.len() {
            let read = State::decode(&bytes[..len]).ok();
            assert!(!holds(cached, read.as_ref()), "{len} bytes");
        }

        // Deleted: reads as the default, even if no floor was ever seen.
        let no_floor = CachedUnlock { floor: 0, ..cached };
        assert!(!holds(cached, Some(&State::default())));
        let unlisted = CachedUnlock {
            listed: false,
            ..no_floor
        };
        assert!(!holds(unlisted, Some(&State::default())));

        // Deleted, then written again by an agent that has counted the time.
        let recreated = State {
            floor: FLOOR + 1,
            ..State::default()
        };
        assert!(!holds(cached, Some(&recreated)));

        // Put back from a copy older than the last one read.
        let mut later = state.clone();
        later.floor += 1;
        let mut seen = cached;
        assert!(seen.still_authorises(Some(&later), Some(PeerState::Stopped), FLOOR, now));
        assert!(!holds(seen, Some(&state)));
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
