//! Tamper protection (#220) and break-glass unlock (#222).
//!
//! This module has the platform-independent half, so the rules are tested
//! on every OS:
//!
//! - [`state`]: the protected break-glass state: the trusted-time floor,
//!   the redeemed token nonces, and the open unlock session.
//! - [`redeem`]: verifying an unlock token (#222 mechanism A) against the
//!   device's trust set, and redeeming it once.
//! - [`Guard`]: the [`TamperGuard`] the service asks whether `STOP` is
//!   allowed. Tamper protection is **on by default**: `STOP` is offered
//!   only while a session opened with a `stop` token is running, and
//!   never again after it ends.
//! - [`events`]: the tamper and unlock events, through a bounded sink that
//!   never blocks.
//!
//! # Sessions (ADR 0018 rule 3)
//!
//! A token is redeemed **before** it takes effect: its nonce and an
//! open-session marker are written durably to the protected state, then
//! the service takes the session up. The session is timed on the monotonic
//! clock, lasts at most the token's duration (and what was left of it when
//! it was redeemed), and ends at the first event after which the agent
//! cannot count time itself: the service stopping, a crash, a reboot, or a
//! resume from sleep. A session found open at start-up is recorded as
//! ended and reported (`tamper.maintenance.ended`), never resumed.
//!
//! Tokens reach the running service through the command line:
//! `palisade-agent --unlock <token>` (as an administrator) verifies and
//! redeems the token, then signals the service (user control code
//! [`UNLOCK_CONTROL`]), which reads the session from the protected state.
//! The signal carries nothing: a forged signal finds no open session. The
//! IPC pipe of #220 replaces this signal later.
//!
//! # What is not here
//!
//! The kernel-driver parts (handle stripping, the minifilter and registry
//! callbacks) are #8. Mechanisms B to D of #222 (group stop code, daily
//! codes, CLI password) and the server's token issuance are later work.

#![forbid(unsafe_code)]

pub mod arp;
pub mod checks;
pub mod events;
pub mod harden;
pub mod integrity;
pub mod keys;
pub mod lockout;
pub mod memory;
pub mod process;
pub mod redeem;
pub mod state;
mod subsystem;
pub mod unlock_cli;
#[cfg(windows)]
pub mod windows;

#[cfg(test)]
mod tests;

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use palisade_core::platform::{Clock, MonotonicTime};
use palisade_proto::{
    events::{Timestamp, Uuid7},
    pki::{
        daily_code::DeviceSecret,
        unlock::{Operation, Operations, ReleaseCommand},
    },
};
use tokio::sync::watch;

use crate::control::TamperGuard;
pub use events::{SwappableTamperSink, TamperEvent, TamperEventKind, TamperSink};
pub use state::{State, StateStore};
pub use subsystem::{GuardSubsystem, HARDEN_INTERVAL, Hardener, SESSION_CHECK_INTERVAL};

/// The user-defined service control code that tells the agent an unlock
/// session was opened: 200 (user codes are 128 to 255).
pub const UNLOCK_CONTROL: u32 = 200;

/// How often the floor is written while the agent runs (ADR 0018).
pub const FLOOR_INTERVAL: Duration = Duration::from_secs(60);

/// The session the running service took up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    token: state::Redeemed,
    ops: Operations,
    /// Monotonic time at which it ends.
    ends: MonotonicTime,
}

/// The break-glass guard (#220, #222): decides whether `STOP` is offered.
///
/// It starts locked. [`Guard::start`] records any session a previous run
/// left open as ended. [`Guard::claim`] takes up the session the
/// command-line unlock opened; [`Guard::expire`] ends it when its time is up
/// or on [`Guard::interrupt`] (resume from sleep).
pub struct Guard {
    store: StateStore,
    clock: Arc<dyn Clock + Send + Sync>,
    events: Arc<dyn TamperSink>,
    swappable_sink: Option<Arc<SwappableTamperSink>>,
    running: Mutex<Option<Running>>,
    /// Nonces already claimed by this run. Replaying a service signal cannot
    /// reopen one, even if its end could not be written.
    taken: Mutex<Vec<[u8; 16]>>,
    /// Monotonic time and floor at load, for advancing the floor by elapsed
    /// time only (never by boot uptime).
    base: Mutex<Option<(MonotonicTime, i64)>>,
    /// Whether [`Guard::start`] has run: until it has, a session in the
    /// state may be one a previous run left open, which is never taken up.
    started: AtomicBool,
    stop: watch::Sender<bool>,
    /// Active tamper protection level (default `Moderate`, updated by policy or
    /// SYSTEM IPC).
    level: Mutex<palisade_policy::model::TamperLevel>,
    /// Active `tamper.config_read_level` (`0 | 1 | 2`, default `1`).
    config_read_level: std::sync::atomic::AtomicU8,
    /// A server-signed lower bound on real time known at construction (the
    /// trust set's issue time), which the stored floor is raised to.
    initial_floor: i64,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("running", &self.running)
            .field("stop", &*self.stop.borrow())
            .finish_non_exhaustive()
    }
}

impl Guard {
    /// A locked guard over `store`. `initial_floor` is a server-signed
    /// lower bound on real time, in microseconds since the epoch (the
    /// device's trust set's issue time), or 0 if none is known.
    pub fn new(
        store: StateStore,
        clock: Arc<dyn Clock + Send + Sync>,
        events: Arc<dyn TamperSink>,
        initial_floor: i64,
    ) -> Self {
        Self {
            store,
            clock,
            events,
            swappable_sink: None,
            running: Mutex::new(None),
            taken: Mutex::new(Vec::new()),
            base: Mutex::new(None),
            started: AtomicBool::new(false),
            stop: watch::channel(false).0,
            level: Mutex::new(palisade_policy::model::TamperLevel::Moderate),
            config_read_level: std::sync::atomic::AtomicU8::new(1),
            initial_floor,
        }
    }

    /// A locked guard over `store` backed by a [`SwappableTamperSink`] so early
    /// startup tamper events are buffered and drained into the live
    /// [`crate::pipeline::subsystem::EventPipeline`] once [`Self::attach_sink`]
    /// is called (#220).
    pub fn buffered(
        store: StateStore,
        clock: Arc<dyn Clock + Send + Sync>,
        initial_floor: i64,
    ) -> Self {
        let swappable = Arc::new(SwappableTamperSink::default());
        Self {
            store,
            clock,
            events: Arc::clone(&swappable) as Arc<dyn TamperSink>,
            swappable_sink: Some(swappable),
            running: Mutex::new(None),
            taken: Mutex::new(Vec::new()),
            base: Mutex::new(None),
            started: AtomicBool::new(false),
            stop: watch::channel(false).0,
            level: Mutex::new(palisade_policy::model::TamperLevel::Moderate),
            config_read_level: std::sync::atomic::AtomicU8::new(1),
            initial_floor,
        }
    }

    /// Attaches a live [`TamperSink`] (such as `EventPipeline::tamper_sink()`)
    /// if this guard was constructed with [`Self::buffered`], draining any
    /// startup tamper events already queued (#220).
    pub fn attach_sink(&self, sink: Arc<dyn TamperSink>) -> bool {
        let Some(swappable) = &self.swappable_sink else {
            return false;
        };
        swappable.attach(sink);
        true
    }

    /// The currently active tamper protection level.
    #[must_use]
    pub fn level(&self) -> palisade_policy::model::TamperLevel {
        *self.level.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The currently active `tamper.config_read_level` (`0 | 1 | 2`).
    #[must_use]
    pub fn config_read_level(&self) -> u8 {
        self.config_read_level.load(Ordering::Acquire)
    }

    /// Updates `tamper.config_read_level` (clamped to `0..=2`).
    pub fn set_config_read_level(&self, level: u8) {
        self.config_read_level
            .store(level.min(2), Ordering::Release);
    }

    /// Updates the active tamper protection level (from policy or authorised
    /// SYSTEM IPC), emitting `tamper.level.changed` when it changes (#220).
    ///
    /// Returns `(changed, reboot_required)`.
    pub fn set_level(&self, next: palisade_policy::model::TamperLevel) -> (bool, bool) {
        let mut guard = self.level.lock().unwrap_or_else(PoisonError::into_inner);
        let from = *guard;
        if from == next {
            return (false, false);
        }
        *guard = next;
        drop(guard);
        let reboot_required =
            process::MitigationPolicySet::requires_restart_on_transition(from, next);
        tracing::warn!(
            from = from.as_str(),
            to = next.as_str(),
            reboot_required,
            "tamper protection level changed"
        );
        self.emit(TamperEventKind::LevelChanged {
            from,
            to: next,
            reboot_required,
        });
        // Moving to `Off` allows stopping; moving back to any active level
        // re-closes the stop gate unless a maintenance session is running.
        if next == palisade_policy::model::TamperLevel::Off {
            self.publish(true);
        } else {
            let unlocked = self.allows(Operation::Stop) || self.allows(Operation::Uninstall);
            self.publish(unlocked);
        }
        (true, reboot_required)
    }

    /// Checks wall clock against the counted trusted-time floor and emits
    /// `tamper.clock.skew` if `|wall - trusted|` exceeds `threshold_secs` (#220).
    /// Returns `Some(skew_secs)` when skew exceeded the threshold.
    pub fn check_clock_skew(&self, threshold_secs: u32) -> Option<i64> {
        let trusted = self.counted_floor()?;
        let wall = self.clock.now_utc().0;
        let skew_secs = (wall.saturating_sub(trusted)) / 1_000_000;
        if skew_secs.unsigned_abs() > u64::from(threshold_secs) {
            tracing::warn!(
                skew_secs,
                threshold_secs,
                "clock skew exceeded tamper threshold"
            );
            self.emit(TamperEventKind::ClockSkew { skew_secs });
            Some(skew_secs)
        } else {
            None
        }
    }

    fn running(&self) -> std::sync::MutexGuard<'_, Option<Running>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reports a tamper event, stamped with the wall clock.
    pub fn emit(&self, kind: TamperEventKind) {
        let _ = self.events.emit(TamperEvent {
            kind,
            at: self.clock.now_utc().0,
        });
    }

    /// The floor as the agent has counted it: the stored floor at load (or
    /// at the last anchor), advanced by the monotonic time since. The wall
    /// clock never raises it (ADR 0018).
    fn counted_floor(&self) -> Option<i64> {
        let base = *self.base.lock().unwrap_or_else(PoisonError::into_inner);
        base.map(|(mono, floor)| {
            let elapsed = self.clock.monotonic().0.saturating_sub(mono.0);
            floor.saturating_add(i64::try_from(elapsed).unwrap_or(i64::MAX))
        })
    }

    /// Current credential verification time, bounded by this service's trusted floor.
    pub(crate) fn credential_time_micros(&self) -> i64 {
        self.clock
            .now_utc()
            .0
            .max(self.counted_floor().unwrap_or(i64::MIN))
    }

    /// At service start: loads the state, records a session a previous run
    /// left open as ended, and reports the command-line notices.
    ///
    /// Call it before the service reports itself running: the command-line
    /// unlock signals only a running service, so every session opened after
    /// this is this run's to take up. Only the first successful call does
    /// anything; later ones (a restarted subsystem) return `Ok` and leave a
    /// session this run took up alone.
    ///
    /// # Errors
    ///
    /// The I/O error if the state cannot be read or written. The guard
    /// stays locked (fail closed), and [`Guard::claim`] takes nothing up
    /// until a call succeeds.
    pub fn start(&self) -> std::io::Result<()> {
        if self.started() {
            return Ok(());
        }
        let mono = self.clock.monotonic();
        let initial = self.initial_floor;
        let (ended, notices, floor, released) = self.store.update(|s| {
            s.raise_floor(initial);
            let ended = s.session.take();
            let notices = std::mem::take(&mut s.notices);
            let now = self.clock.now_utc().0.max(s.floor);
            let released = s.has_valid_unmanaged_release(now, false);
            Ok::<_, std::io::Error>((ended, notices, s.floor, released))
        })?;
        *self.base.lock().unwrap_or_else(PoisonError::into_inner) = Some((mono, floor));
        if let Some(session) = ended {
            tracing::warn!("an unlock session was open when the agent last stopped; it has ended");
            self.emit(TamperEventKind::MaintenanceEnded {
                ops: session.ops,
                reason: events::EndReason::Restart,
            });
        }
        for notice in notices {
            self.emit(TamperEventKind::from_notice(notice));
        }
        self.publish(released);
        self.started.store(true, Ordering::Release);
        Ok(())
    }

    /// Whether [`Guard::start`] has succeeded.
    pub fn started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    /// Takes up the session the command-line unlock opened, if there is
    /// one this run has not taken up. Returns whether one was taken up.
    ///
    /// # Errors
    ///
    /// The I/O error if the state cannot be read or written, or if
    /// [`Guard::start`] has not succeeded: a session found then may be one
    /// a previous run left open, which is never taken up (fail closed).
    pub fn claim(&self) -> std::io::Result<bool> {
        self.claim_session(None)
    }

    fn claim_session(&self, fresh: Option<state::OpenSession>) -> std::io::Result<bool> {
        if !self.started() {
            return Err(std::io::Error::other(
                "the break-glass state was not loaded at start; no session is taken up",
            ));
        }
        // Serialize reading and publishing the session with revocation and interrupt.
        // A revocation that clears durable state must also see any claim of that state.
        let mut running = self.running();
        let now = self.clock.monotonic();
        let floor = self.counted_floor().unwrap_or(i64::MIN);
        let (open, notices, released, effective_now) = self.store.update(|s| {
            let effective_now = self.clock.now_utc().0.max(floor).max(s.floor);
            let released = s.has_valid_unmanaged_release(effective_now, false);
            Ok::<_, std::io::Error>((
                s.session,
                std::mem::take(&mut s.notices),
                released,
                effective_now,
            ))
        })?;
        for notice in notices {
            self.emit(TamperEventKind::from_notice(notice));
        }
        let Some(session) = open else {
            if released {
                self.publish(true);
                return Ok(true);
            }
            return Ok(false);
        };
        {
            let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
            if taken.contains(&session.token.nonce) {
                // A service signal alone cannot reopen a claimed nonce. A freshly
                // reverified reusable diagnostics token may open it again.
                if fresh != Some(session) {
                    return Ok(false);
                }
            } else {
                taken.push(session.token.nonce);
            }
        }
        let ops = match Operations::from_bits(session.ops) {
            Some(ops) if session.token.expires > effective_now => ops,
            _ => return Ok(false),
        };
        let remaining = session.token.expires.saturating_sub(effective_now);
        let micros = u64::try_from(session.max_micros.min(remaining)).unwrap_or(0);
        let previous = running.replace(Running {
            token: session.token,
            ops,
            ends: MonotonicTime(now.0.saturating_add(micros)),
        });
        if let Some(previous) = previous {
            self.emit(TamperEventKind::MaintenanceEnded {
                ops: previous.ops.bits(),
                reason: events::EndReason::Replaced,
            });
        }
        tracing::warn!(ops = ?ops.iter().collect::<Vec<_>>(), "unlock session started");
        self.emit(TamperEventKind::MaintenanceStarted { ops: session.ops });
        self.publish(ops.contains(Operation::Stop) || ops.contains(Operation::Uninstall));
        Ok(true)
    }

    /// Ends the running session if its time is up. No I/O unless it ends.
    ///
    /// # Errors
    ///
    /// The I/O error writing the state. A session whose time is up has
    /// ended in memory either way.
    pub fn expire(&self) -> std::io::Result<()> {
        let expired = {
            let mut running = self.running();
            match *running {
                Some(r) if self.clock.monotonic() >= r.ends => running.take(),
                _ => None,
            }
        };
        match expired {
            Some(r) => self.end(r, events::EndReason::Expired),
            None => Ok(()),
        }
    }

    /// Ends the running session now: the machine resumed from a sleep the
    /// monotonic clock may not have counted, or the agent is stopping.
    ///
    /// # Errors
    ///
    /// The I/O error writing the state.
    pub fn interrupt(&self, reason: events::EndReason) -> std::io::Result<()> {
        let taken = self.running().take();
        match taken {
            Some(r) => self.end(r, reason),
            None => Ok(()),
        }
    }

    fn end(&self, r: Running, reason: events::EndReason) -> std::io::Result<()> {
        self.publish(false);
        tracing::warn!(?reason, "unlock session ended");
        self.emit(TamperEventKind::MaintenanceEnded {
            ops: r.ops.bits(),
            reason,
        });
        self.store.update(|s| {
            if s.session.is_some_and(|open| open.token == r.token) {
                s.session = None;
            }
            Ok::<_, std::io::Error>(())
        })
    }

    /// Raises the stored floor to the time the agent has counted since it
    /// loaded the state. A write never lowers it.
    ///
    /// # Errors
    ///
    /// The I/O error.
    pub fn write_floor(&self) -> std::io::Result<()> {
        let Some(floor) = self.counted_floor() else {
            return Ok(());
        };
        self.store.update(|s| {
            s.raise_floor(floor);
            Ok::<_, std::io::Error>(())
        })
    }

    /// Raises the floor to anchored time: server time from an
    /// authenticated check-in (ADR 0018), and re-bases the counted floor
    /// on it.
    ///
    /// # Errors
    ///
    /// The I/O error.
    pub fn anchor(&self, server_micros: i64) -> std::io::Result<()> {
        let mono = self.clock.monotonic();
        let floor = self.store.update(|s| {
            s.raise_floor(server_micros);
            Ok::<_, std::io::Error>(s.floor)
        })?;
        *self.base.lock().unwrap_or_else(PoisonError::into_inner) = Some((mono, floor));
        Ok(())
    }

    /// Persists server-revoked unlock token nonces into protected tamper state
    /// so they can never be redeemed offline, and immediately terminates any
    /// running unlock session opened by one of them (#222). Returns the nonces
    /// that were persisted or already recorded (so the caller can confirm them
    /// back to the server).
    ///
    /// # Errors
    ///
    /// The I/O error writing the protected tamper state.
    pub fn revoke_nonces(
        &self,
        nonces: &[[u8; 16]],
        retain_until: i64,
    ) -> std::io::Result<Vec<[u8; 16]>> {
        if nonces.is_empty() {
            return Ok(Vec::new());
        }
        let applied = self.store.update(|s| {
            let stored_floor = s.floor;
            s.prune(stored_floor);
            let mut applied = Vec::with_capacity(nonces.len());
            for &nonce in nonces {
                match s.revoke_nonce(nonce, retain_until) {
                    Ok(_) => applied.push(nonce),
                    Err(state::StateError::Full) => break,
                    Err(_) => break,
                }
            }
            if let Some(open) = s.session
                && applied.contains(&open.token.nonce)
            {
                s.session = None;
            }
            Ok::<_, std::io::Error>(applied)
        })?;
        let active_revoked = {
            let mut running = self.running();
            match *running {
                Some(r) if applied.contains(&r.token.nonce) => running.take(),
                _ => None,
            }
        };
        if let Some(r) = active_revoked {
            self.end(r, events::EndReason::Revoked)?;
        }
        Ok(applied)
    }

    /// Returns server-revoked nonces persisted locally awaiting confirmation
    /// back to the server on check-in (#222).
    ///
    /// # Errors
    ///
    /// The I/O error reading the protected state.
    pub fn pending_revocation_acks(&self) -> std::io::Result<Vec<[u8; 16]>> {
        Ok(self.store.load()?.pending_revocation_acks)
    }

    /// Removes confirmed revocation nonces from durable pending-ack storage
    /// after a check-in succeeds (#222).
    ///
    /// # Errors
    ///
    /// The I/O error updating the protected state.
    pub fn ack_revocations(&self, nonces: &[[u8; 16]]) -> std::io::Result<()> {
        if nonces.is_empty() {
            return Ok(());
        }
        self.store.update(|s| {
            s.ack_revocations(nonces);
            Ok::<_, std::io::Error>(())
        })
    }

    /// Clears persisted CLI lockout in response to an authenticated remote
    /// administrator reset on check-in (#222 mechanism D). Idempotent for
    /// repeated `reset_id` values.
    ///
    /// # Errors
    ///
    /// The I/O error updating the protected state.
    pub fn clear_cli_lockout(&self, reset_id: Uuid7) -> std::io::Result<bool> {
        let applied = self
            .store
            .update(|s| Ok::<_, std::io::Error>(s.lockout.apply_remote_reset(reset_id)))?;
        if applied {
            self.emit(TamperEventKind::CliLockoutCleared);
        }
        Ok(applied)
    }

    /// Verifies and persists a server-signed device release command (#222
    /// `uninstall.allow_without_token_when_unmanaged`). Returns the verified
    /// release nonce on success so check-in can confirm it back to the server.
    ///
    /// # Errors
    ///
    /// [`redeem::RedeemError`] if signature, device/tenant, or time checks fail.
    pub fn apply_release_command(
        &self,
        cmd: &ReleaseCommand,
        device: &redeem::Device,
        allow_without_token_when_unmanaged: bool,
        now: Timestamp,
    ) -> Result<[u8; 16], redeem::RedeemError> {
        let result = self.store.update(|s| {
            let outcome =
                redeem::apply_release(s, cmd, device, allow_without_token_when_unmanaged, now);
            let notices = std::mem::take(&mut s.notices);
            Ok::<_, std::io::Error>((outcome, notices))
        });
        let (outcome, notices) = match result {
            Ok(pair) => pair,
            Err(_) => return Err(redeem::RedeemError::State(state::StateError::Malformed)),
        };
        for notice in notices {
            self.emit(TamperEventKind::from_notice(notice));
        }
        if outcome.is_ok() && allow_without_token_when_unmanaged {
            self.publish(true);
        }
        outcome.map(|c| c.nonce)
    }

    /// Verifies and redeems a break-glass credential (Mechanism A, B, C, or D)
    /// for `op`, persists the updated state, activates the resulting session on
    /// this guard, and emits audited tamper events for both grants and denials
    /// (#222).
    ///
    /// # Errors
    ///
    /// [`redeem::RedeemError`] when the credential is refused, locked out,
    /// disabled by policy, replayed, revoked, or does not cover `op`.
    pub fn redeem_credential(
        &self,
        credential: redeem::BreakGlassCredential<'_>,
        device: &redeem::Device,
        daily_secret: Option<&DeviceSecret>,
        policy: &redeem::BreakGlassPolicy,
        op: Operation,
    ) -> Result<state::OpenSession, redeem::RedeemError> {
        let now_micros = self.credential_time_micros();
        let update_res = self.store.update(|s| {
            let now = Timestamp::from_unix_micros(now_micros.max(s.floor))
                .ok_or_else(|| std::io::Error::other("invalid credential verification time"))?
                .max(device.trust.issued_at());
            let outcome =
                redeem::redeem_with_mechanism(s, credential, device, daily_secret, policy, now, op);
            let notices = std::mem::take(&mut s.notices);
            Ok::<_, std::io::Error>((outcome, notices))
        });
        let (outcome, notices) = match update_res {
            Ok(pair) => pair,
            Err(_) => return Err(redeem::RedeemError::State(state::StateError::Malformed)),
        };
        for notice in notices {
            self.emit(TamperEventKind::from_notice(notice));
        }
        match outcome {
            Ok(session) => {
                if self.started() {
                    let _ = self.claim_session(Some(session));
                }
                self.emit(TamperEventKind::OperationAuthorized { op: op.bit() });
                Ok(session)
            }
            Err(err) => {
                match err {
                    redeem::RedeemError::Revoked => {
                        self.emit(TamperEventKind::RevokedTokenRejected);
                    }
                    redeem::RedeemError::Replay => {
                        self.emit(TamperEventKind::ReplayRejected);
                    }
                    redeem::RedeemError::Rejected(r) => {
                        self.emit(TamperEventKind::UnlockRejected(Some(r)));
                    }
                    redeem::RedeemError::NotAllowed(denied_op) => {
                        self.emit(TamperEventKind::OperationDenied {
                            op: denied_op.bit(),
                        });
                    }
                    redeem::RedeemError::Malformed(_) => {
                        self.emit(TamperEventKind::UnlockRejected(None));
                    }
                    redeem::RedeemError::LockedOut { remaining_secs } => {
                        self.emit(TamperEventKind::CliLockedOut {
                            failures: policy.lockout.max_failures,
                            duration_secs: remaining_secs,
                        });
                    }
                    redeem::RedeemError::MechanismDisabled => {
                        self.emit(TamperEventKind::OperationDenied { op: op.bit() });
                    }
                    redeem::RedeemError::InvalidCredential
                    | redeem::RedeemError::State(_)
                    | redeem::RedeemError::RandomFailed => {}
                }
                if op == Operation::Uninstall {
                    self.emit(TamperEventKind::UninstallBlocked);
                }
                Err(err)
            }
        }
    }

    /// Audited break-glass authorisation check covering all 8 protected
    /// operations (#222): `stop`, `uninstall`, `disable_enforcement`,
    /// `downgrade`, `change_tamper_level`, `maintenance`, `export_policy`, and
    /// `diagnostics`.
    ///
    /// Emits [`TamperEventKind::OperationAuthorized`] on grant or
    /// [`TamperEventKind::OperationDenied`] (and [`TamperEventKind::UninstallBlocked`]
    /// for `Uninstall`) on denial.
    ///
    /// # Errors
    ///
    /// [`OperationDeniedError`] when no unexpired session (or valid unmanaged
    /// release for `Uninstall`) authorises `op`.
    pub fn authorize(&self, op: Operation) -> Result<(), OperationDeniedError> {
        let _ = self.expire();
        if self.allows(op) {
            self.emit(TamperEventKind::OperationAuthorized { op: op.bit() });
            return Ok(());
        }
        if op == Operation::Uninstall {
            let now = self.clock.now_utc().0;
            let floor = self.counted_floor().unwrap_or(i64::MIN);
            let effective_now = now.max(floor);
            if let Ok(state) = self.store.load()
                && state.has_valid_unmanaged_release(effective_now, false)
            {
                self.emit(TamperEventKind::OperationAuthorized { op: op.bit() });
                return Ok(());
            }
            self.emit(TamperEventKind::UninstallBlocked);
        }
        self.emit(TamperEventKind::OperationDenied { op: op.bit() });
        Err(OperationDeniedError { op })
    }

    /// Whether the running session allows `op`.
    pub fn allows(&self, op: Operation) -> bool {
        self.running()
            .is_some_and(|r| r.ops.contains(op) && self.clock.monotonic() < r.ends)
    }

    fn publish(&self, allowed: bool) {
        self.stop.send_replace(allowed);
    }
}

/// Returned by [`Guard::authorize`] when a protected operation lacks an active
/// break-glass authorisation (#222).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationDeniedError {
    /// The protected operation that was denied.
    pub op: Operation,
}

impl std::fmt::Display for OperationDeniedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "protected operation `{}` requires break-glass authorisation",
            self.op
        )
    }
}

impl std::error::Error for OperationDeniedError {}

/// A guard that never allows `STOP`: used when the break-glass state
/// cannot be opened (fail closed).
#[derive(Debug)]
pub struct Locked(watch::Sender<bool>);

impl Default for Locked {
    fn default() -> Self {
        Self(watch::channel(false).0)
    }
}

impl TamperGuard for Locked {
    fn stop_permission(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
}

impl TamperGuard for Guard {
    fn stop_permission(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
    }
}
