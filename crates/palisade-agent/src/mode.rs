//! The device's enforcement mode over time (#69): which base mode the
//! agent applies from the policy cache, when a time box starts and ends,
//! and what it reports.
//!
//! The policy model and its pure rules are in `palisade_policy::mode`.
//! This module keeps the agent's side:
//!
//! - **Trusted time** ([`TrustedTime`]). A time box in the policy bundle is
//!   a scheduled grant, so ADR 0018 rule 1 applies: it is in force only
//!   while the agent is *anchored*, on the server time of its last
//!   authenticated check-in advanced by the monotonic clock. The wall
//!   clock plays no part. After a restart, or a resume from a sleep the
//!   monotonic clock did not count, the agent is offline-started until its
//!   next check-in, and the box is not in force (rule 2).
//! - **The controller** ([`ModeController`]). Each [`tick`](ModeController::tick)
//!   reads the running policy from the cache, works out the base mode with
//!   `palisade_policy::mode::time_box`, and when it changes emits a
//!   [`ModeEvent`] through the [`ModeEventSink`], with the time box's
//!   reason and ticket and whether a learning window ended. It keeps the
//!   [`DeviceState`] that evaluation reads, and the [`ModeReport`] that
//!   check-in sends.
//! - **The subsystem** ([`ModeSubsystem`]) ticks every
//!   [`TICK_INTERVAL`], and at once on a time change or a resume, so a
//!   box ends on time while the device is offline.
//!
//! **Fail closed (ADR 0018).** Without trusted time a time box never
//! starts or continues, so the device stays in the policy's own mode, which
//! validation requires to be stricter than the box's. A box that cannot be
//! evaluated therefore never relaxes a device. Health says
//! `ModeTimeBoxHeld` while that is the case.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_core::ObjectType;
use palisade_core::platform::{Clock, MonotonicTime};
use palisade_policy::mode::implicit_baseline::{
    BaselineCandidate, DeviceLocalAllow, DeviceLocalAllowStore, ExceptionRegisterEntry,
};
use palisade_policy::mode::initial_learning::{self, InitialLearningState};
use palisade_policy::mode::time_box::BoxState;
use palisade_policy::mode::{Connectivity, DeviceState, ProtectionStatus};
use palisade_policy::model::{ImplicitBaselineOnEnforce, Mode, Policy};
use palisade_proto::comms::{ClassDefaults, ClassMode, ModeReport};
use palisade_proto::events::{Sha256Hex, Timestamp};
use tokio::sync::broadcast;

use crate::control::{HostEvent, PowerChange};
use crate::policy_cache::{Active, PolicyCache};
use crate::subsystem::{
    BoxFuture, Criticality, Health, Subsystem, SubsystemContext, SubsystemError,
};

/// How often the subsystem re-reads the mode when nothing else wakes it.
pub const TICK_INTERVAL: Duration = Duration::from_secs(30);

/// The agent's trusted time (ADR 0018): server time from an authenticated
/// check-in, advanced by the monotonic clock. Shared between the check-in
/// loop, which anchors it, and the mode controller, which reads it.
#[derive(Debug, Default)]
pub struct TrustedTime {
    anchor: Mutex<Option<Anchor>>,
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    server_micros: i64,
    monotonic: MonotonicTime,
}

impl TrustedTime {
    /// No trusted time yet: offline-started.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Anchor>> {
        self.anchor.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Anchors to `server_time`, read from an authenticated check-in reply
    /// received at monotonic time `at`.
    pub fn anchor(&self, server_time: Timestamp, at: MonotonicTime) {
        *self.slot() = Some(Anchor {
            server_micros: server_time.unix_micros(),
            monotonic: at,
        });
    }

    /// Forgets the anchor: the monotonic clock may not have counted a
    /// sleep, so elapsed time can no longer be measured.
    pub fn invalidate(&self) {
        *self.slot() = None;
    }

    /// Trusted time at monotonic time `now`, in seconds since the epoch.
    /// `None` when the agent is not anchored, or the monotonic clock went
    /// backwards since the anchor.
    #[must_use]
    pub fn now_secs(&self, now: MonotonicTime) -> Option<i64> {
        self.now_micros(now).map(|us| us.div_euclid(1_000_000))
    }

    /// Trusted UTC timestamp at the supplied monotonic reading.
    pub(crate) fn timestamp(&self, now: MonotonicTime) -> Option<Timestamp> {
        self.now_micros(now).and_then(Timestamp::from_unix_micros)
    }

    fn now_micros(&self, now: MonotonicTime) -> Option<i64> {
        let mut slot = self.slot();
        let a = (*slot)?;
        let Some(elapsed) = now.0.checked_sub(a.monotonic.0) else {
            // The monotonic clock went backwards: the anchor no longer
            // measures elapsed time, so it is forgotten until the next
            // authenticated check-in.
            *slot = None;
            return None;
        };
        let micros = a
            .server_micros
            .saturating_add(i64::try_from(elapsed).unwrap_or(i64::MAX));
        Some(micros)
    }
}

/// One change of the device's base mode, for the `mode_changed` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeEvent {
    /// The mode before.
    pub old: Mode,
    /// The mode after.
    pub new: Mode,
    /// Why it changed.
    pub cause: ModeCause,
    /// The time box's reason, when a box started or ended.
    pub reason: Option<String>,
    /// The time box's ticket reference.
    pub ticket: Option<String>,
    /// When the new mode ends, if it is time-boxed.
    pub until: Option<i64>,
    /// The device left `learning`, so the learning-ended summary is due.
    pub learning_ended: bool,
    /// The policy version in force.
    pub policy_version: u64,
    /// Digest of the active signed bundle, when present.
    pub policy_hash: Option<Sha256Hex>,
    /// Trusted time when it changed, if the agent had it.
    pub at: Option<i64>,
}

/// Why the base mode changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeCause {
    /// The agent started and applied the policy's mode.
    Started,
    /// A new policy was activated with another mode.
    PolicyChanged,
    /// A time box started.
    TimeBoxStarted,
    /// A time box ended on schedule.
    TimeBoxEnded,
    /// Trusted time was lost, so a running time box no longer applies.
    TimeBoxHeld,
    /// Group-level initial learning finished (and baseline scan completed when
    /// required), transitioning the device to the group's base mode (#69).
    InitialLearningEnded,
}

impl ModeCause {
    /// The name used in logs and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::PolicyChanged => "policy_changed",
            Self::TimeBoxStarted => "time_box_started",
            Self::TimeBoxEnded => "time_box_ended",
            Self::TimeBoxHeld => "time_box_held",
            Self::InitialLearningEnded => "initial_learning_ended",
        }
    }
}

/// Where mode events go. Must not block. The event pipeline (#63)
/// implements it; [`LogModeSink`] logs them until then.
pub trait ModeEventSink: Send + Sync + fmt::Debug {
    /// Takes one event. Returns `false` if it was dropped.
    fn emit(&self, event: ModeEvent) -> bool;
}

/// Logs each mode event.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogModeSink;

impl ModeEventSink for LogModeSink {
    fn emit(&self, e: ModeEvent) -> bool {
        tracing::warn!(
            event = "policy.mode_changed",
            old = ?e.old,
            new = ?e.new,
            cause = e.cause.as_str(),
            reason = e.reason.as_deref(),
            ticket = e.ticket.as_deref(),
            until = e.until,
            learning_ended = e.learning_ended,
            policy_version = e.policy_version,
            "the device's enforcement mode changed"
        );
        true
    }
}

/// Supplier of candidate files for `implicit_baseline_on_enforce` (#69).
pub type BaselineCandidateSource = Arc<dyn Fn() -> Vec<BaselineCandidate> + Send + Sync>;

/// What the controller last applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Applied {
    mode: Mode,
    initial: InitialLearningState,
    boxed: BoxState,
    version: u64,
    hash: Option<Sha256Hex>,
}

impl Applied {
    fn until(self, policy: &Policy) -> Option<i64> {
        match self.initial {
            InitialLearningState::Active { until } => Some(until),
            _ if self.boxed == BoxState::Active => {
                policy.mode_options.time_box.as_ref().map(|b| b.until.0)
            }
            _ => None,
        }
    }

    fn report(self, policy: &Policy, state: &DeviceState) -> ModeReport {
        ModeReport {
            mode: self.mode,
            status: ProtectionStatus::of(policy, state),
            until: self
                .until(policy)
                .and_then(|s| Timestamp::from_unix_micros(s.saturating_mul(1_000_000))),
            time_box_held: self.boxed == BoxState::Untrusted
                || (self.initial == InitialLearningState::Untrusted
                    && policy.mode != Mode::Learning),
            class_defaults: None,
        }
    }
}

/// Reads the base mode from the policy cache and reports its changes.
pub struct ModeController {
    trusted: TrustedTime,
    clock: Arc<dyn Clock + Send + Sync>,
    events: Arc<dyn ModeEventSink>,
    enrolled_at: Mutex<Option<i64>>,
    baseline_complete: Arc<AtomicBool>,
    local_allows: Mutex<DeviceLocalAllowStore>,
    existing_source: Mutex<Option<BaselineCandidateSource>>,
    learned_source: Mutex<Option<BaselineCandidateSource>>,
    local_allow_ttl_secs: Mutex<Option<i64>>,
    state: Mutex<ControllerState>,
}

impl fmt::Debug for ModeController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModeController")
            .field("trusted", &self.trusted)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct ControllerState {
    applied: Option<Applied>,
    device: DeviceState,
    report: Option<ModeReport>,
}

impl ModeController {
    /// A controller timed by `clock`, reporting to `events`. It starts
    /// with no trusted time.
    pub fn new(clock: Arc<dyn Clock + Send + Sync>, events: Arc<dyn ModeEventSink>) -> Self {
        Self {
            trusted: TrustedTime::new(),
            clock,
            events,
            enrolled_at: Mutex::new(None),
            baseline_complete: Arc::new(AtomicBool::new(false)),
            local_allows: Mutex::new(DeviceLocalAllowStore::new()),
            existing_source: Mutex::new(None),
            learned_source: Mutex::new(None),
            local_allow_ttl_secs: Mutex::new(None),
            state: Mutex::new(ControllerState {
                applied: None,
                // Until the first tick, the strictest mode.
                device: DeviceState {
                    mode: Mode::Enforce,
                    connectivity: Connectivity::Connected,
                    session: None,
                    lockdown: false,
                },
                report: None,
            }),
        }
    }

    /// Attaches the shared baseline-scan completion flag from
    /// [`crate::inventory::subsystem::InventorySubsystem::baseline_complete`]
    /// for `wait_for_baseline` (#60, #69).
    #[must_use]
    pub fn with_baseline_flag(mut self, baseline_complete: Arc<AtomicBool>) -> Self {
        self.baseline_complete = baseline_complete;
        self
    }

    /// Bind initial learning to the authenticated enrolment or its sealed copy.
    pub(crate) fn set_enrolled_identity(&self, identity: &crate::comms::identity::Identity) {
        *self
            .enrolled_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = identity.enrolled_at_secs();
    }

    /// Updates the initial baseline scan completion state (#60, #69).
    pub fn set_baseline_complete(&self, complete: bool) {
        self.baseline_complete.store(complete, Ordering::Release);
    }

    /// Attaches a source of unchanged initial-scan files for
    /// `implicit_baseline_on_enforce: existing_at_install` (#69).
    pub fn set_existing_at_install_source(&self, source: BaselineCandidateSource) {
        *self
            .existing_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// Attaches a source of learned files for
    /// `implicit_baseline_on_enforce: seen_during_learning` (#69).
    pub fn set_learned_source(&self, source: BaselineCandidateSource) {
        *self
            .learned_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// Overrides the lifetime (seconds) of device-local allows created on
    /// transition to `enforce`. Unset defaults to
    /// [`palisade_policy::mode::implicit_baseline::DEFAULT_LOCAL_ALLOW_REVIEW_DAYS`].
    pub fn set_local_allow_ttl_secs(&self, ttl_secs: Option<i64>) {
        *self
            .local_allow_ttl_secs
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = ttl_secs;
    }

    fn enrolled_at_secs(&self) -> Option<i64> {
        *self
            .enrolled_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn is_baseline_complete(&self) -> bool {
        self.baseline_complete.load(Ordering::Acquire)
    }

    /// Whether transition out of initial learning is currently waiting on the
    /// initial baseline inventory scan (#60, #69).
    #[must_use]
    pub fn waiting_for_baseline(&self) -> bool {
        self.lock()
            .applied
            .is_some_and(|a| a.initial == InitialLearningState::WaitingForBaseline)
    }

    /// All visible device-local allows created by `implicit_baseline_on_enforce`
    /// (#69).
    #[must_use]
    pub fn local_allows(&self) -> Vec<DeviceLocalAllow> {
        self.local_allows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .all()
            .to_vec()
    }

    /// Enumerates all device-local allows for the exception register with
    /// explicit expiry, review date and visibility status (#69).
    #[must_use]
    pub fn exception_register(&self) -> Vec<ExceptionRegisterEntry> {
        let now = self.trusted_now();
        self.local_allows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .exception_register(now)
    }

    /// Returns the active device-local allow for `sha256` at current trusted
    /// time, or `None` if absent, expired, or trusted time is unavailable.
    #[must_use]
    pub fn is_locally_allowed(&self, sha256: &str) -> Option<DeviceLocalAllow> {
        let now = self.trusted_now();
        self.local_allows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_allow(sha256, now)
            .cloned()
    }

    /// Materialises device-local allows for `policy` from explicit candidate
    /// lists at current trusted time. Returns `0` when trusted time is
    /// unavailable or `implicit_baseline_on_enforce` is `none`.
    pub fn materialize_implicit_baseline(
        &self,
        policy: &Policy,
        version: u64,
        existing: &[BaselineCandidate],
        learned: &[BaselineCandidate],
    ) -> usize {
        let Some(now) = self.trusted_now() else {
            return 0;
        };
        let ttl = *self
            .local_allow_ttl_secs
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.local_allows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .materialize_on_enforce(
                policy.mode_options.implicit_baseline_on_enforce,
                existing,
                learned,
                now,
                version,
                ttl,
            )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ControllerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Anchors trusted time to `server_time`, from an authenticated
    /// check-in reply just received (ADR 0018).
    pub fn anchor(&self, server_time: Timestamp) {
        self.trusted.anchor(server_time, self.clock.monotonic());
    }

    /// Forgets trusted time, after a resume from a sleep the monotonic
    /// clock may not have counted.
    pub fn invalidate(&self) {
        self.trusted.invalidate();
    }

    /// Trusted time now, in seconds since the epoch, or `None` while the
    /// agent is offline-started.
    #[must_use]
    pub fn trusted_now(&self) -> Option<i64> {
        self.trusted.now_secs(self.clock.monotonic())
    }

    /// The device state evaluation reads: the current base mode.
    #[must_use]
    pub fn device_state(&self) -> DeviceState {
        self.lock().device
    }

    /// The state for an observation of the active policy. Keep startup
    /// enforcement until the first tick, then sample initial learning and the
    /// signed time box directly so an observation need not wait for the
    /// reporting timer.
    pub(crate) fn observation_state(&self, policy: &Policy, trusted: Option<i64>) -> DeviceState {
        self.observe(policy, trusted).0
    }

    fn observe(
        &self,
        policy: &Policy,
        trusted: Option<i64>,
    ) -> (DeviceState, Option<(InitialLearningState, BoxState)>) {
        let controller = self.lock();
        let mut state = controller.device;
        let window = controller.applied.map(|_| {
            let (mode, initial, boxed) = self.base_mode(policy, trusted);
            state.mode = mode;
            (initial, boxed)
        });
        (state, window)
    }

    fn base_mode(
        &self,
        policy: &Policy,
        trusted: Option<i64>,
    ) -> (Mode, InitialLearningState, BoxState) {
        initial_learning::effective_base_mode(
            policy,
            self.enrolled_at_secs(),
            trusted,
            self.is_baseline_complete(),
        )
    }

    /// Sample the same device context as an ordinary evaluation. Expiry and policy changes
    /// between mode ticks must be reflected in the report accompanying this bundle.
    pub(crate) fn checkin_report(&self, active: &Active, class_modes: bool) -> Option<ModeReport> {
        let snapshot = active.policy();
        let policy = snapshot.evaluator().policy();
        let (state, window) = self.observe(policy, self.trusted_now());
        let (initial, boxed) = window?;
        let sample = Applied {
            mode: state.mode,
            initial,
            boxed,
            version: active.policy_version(),
            hash: active.bundle_sha256(),
        };
        let mut report = sample.report(policy, &state);
        if class_modes && let Some(bundle_hash) = active.bundle_sha256() {
            let entries = ObjectType::ALL
                .into_iter()
                .map(|object_type| ClassMode {
                    object_type,
                    mode: palisade_policy::mode::resolve(policy, object_type, None, &state).mode,
                })
                .collect();
            report.class_defaults = Some(ClassDefaults {
                policy_version: sample.version,
                bundle_hash,
                next_change_at: match (initial, boxed, &policy.mode_options.time_box) {
                    (
                        InitialLearningState::Disabled | InitialLearningState::Complete,
                        BoxState::Pending,
                        Some(tb),
                    ) => Timestamp::from_unix_micros(tb.from.0.saturating_mul(1_000_000)),
                    _ => report.until,
                },
                modes: palisade_proto::events::BoundedVec::new(entries).ok()?,
            });
        }
        Some(report)
    }

    /// Aggregate mode at the last tick. `None` before the first tick.
    #[must_use]
    pub fn report(&self) -> Option<ModeReport> {
        self.lock().report.clone()
    }

    /// Re-reads the mode for `policy` (version `version`) at monotonic
    /// time `now`, and emits an event if the base mode changed. Returns
    /// the health to report.
    pub fn apply(&self, policy: &Policy, version: u64, now: MonotonicTime) -> Health {
        self.apply_at(policy, version, None, self.trusted.now_secs(now))
    }

    fn apply_at(
        &self,
        policy: &Policy,
        version: u64,
        hash: Option<Sha256Hex>,
        trusted: Option<i64>,
    ) -> Health {
        let (mode, initial, boxed) = self.base_mode(policy, trusted);
        let next = Applied {
            mode,
            initial,
            boxed,
            version,
            hash,
        };
        let mut st = self.lock();
        let previous = st.applied.replace(next);
        st.device.mode = mode;
        let tb = policy.mode_options.time_box.as_ref();
        let until = next.until(policy);
        st.report = Some(next.report(policy, &st.device));
        drop(st);

        // On transition into `enforce`, materialise visible, time-bounded
        // device-local allows when `implicit_baseline_on_enforce` is enabled.
        let entered_enforce =
            previous.is_some_and(|p| p.mode != Mode::Enforce) && mode == Mode::Enforce;
        if entered_enforce
            && policy.mode_options.implicit_baseline_on_enforce != ImplicitBaselineOnEnforce::None
            && let Some(now) = trusted
        {
            let existing = if policy.mode_options.implicit_baseline_on_enforce
                == ImplicitBaselineOnEnforce::ExistingAtInstall
            {
                self.existing_source
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map_or_else(Vec::new, |src| src())
            } else {
                Vec::new()
            };
            let learned = if policy.mode_options.implicit_baseline_on_enforce
                == ImplicitBaselineOnEnforce::SeenDuringLearning
            {
                self.learned_source
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map_or_else(Vec::new, |src| src())
            } else {
                Vec::new()
            };
            let ttl = *self
                .local_allow_ttl_secs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = self
                .local_allows
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .materialize_on_enforce(
                    policy.mode_options.implicit_baseline_on_enforce,
                    &existing,
                    &learned,
                    now,
                    version,
                    ttl,
                );
        }

        let cause = match previous {
            None => Some(ModeCause::Started),
            Some(p) if p.mode == mode => None,
            Some(p) if p.version != version || p.hash != hash => Some(ModeCause::PolicyChanged),
            Some(p)
                if matches!(
                    p.initial,
                    InitialLearningState::Active { .. } | InitialLearningState::WaitingForBaseline
                ) && initial == InitialLearningState::Complete =>
            {
                Some(ModeCause::InitialLearningEnded)
            }
            Some(_) => Some(match boxed {
                BoxState::Active => ModeCause::TimeBoxStarted,
                BoxState::Untrusted => ModeCause::TimeBoxHeld,
                _ => ModeCause::TimeBoxEnded,
            }),
        };
        if let Some(cause) = cause {
            let box_detail = matches!(
                cause,
                ModeCause::TimeBoxStarted | ModeCause::TimeBoxEnded | ModeCause::TimeBoxHeld
            ) || boxed == BoxState::Active;
            let old = previous.map_or(mode, |p| p.mode);
            let _ = self.events.emit(ModeEvent {
                old,
                new: mode,
                cause,
                reason: tb.filter(|_| box_detail).map(|b| b.reason.clone()),
                ticket: tb.filter(|_| box_detail).and_then(|b| b.ticket.clone()),
                until,
                learning_ended: old == Mode::Learning && mode != Mode::Learning,
                policy_version: version,
                policy_hash: hash,
                at: trusted,
            });
        }
        if initial == InitialLearningState::WaitingForBaseline {
            Health::Degraded(
                "WaitingForBaseline: initial learning ended; waiting for the initial baseline inventory scan to complete".into(),
            )
        } else if (boxed == BoxState::Untrusted && strictness_gap(policy))
            || (initial == InitialLearningState::Untrusted && policy.mode != Mode::Learning)
        {
            Health::Degraded(
                "ModeTimeBoxHeld: the policy's time box waits for trusted time from a check-in; the stricter policy mode applies".into(),
            )
        } else {
            Health::Healthy
        }
    }

    /// [`apply`](Self::apply) with the policy running in `cache`, now.
    /// Returns the health, and how long until the time box or initial learning
    /// window next starts or ends, if it will.
    pub fn tick(&self, cache: &PolicyCache) -> (Health, Option<u64>) {
        let (health, next) = self.tick_with_deadline(cache);
        (
            health,
            next.map(|wait| wait.as_secs() + u64::from(wait.subsec_nanos() != 0)),
        )
    }

    fn tick_with_deadline(&self, cache: &PolicyCache) -> (Health, Option<Duration>) {
        let active = cache.current();
        let snapshot = active.policy();
        let policy = &snapshot.policy().document().policy;
        let micros = self.trusted.now_micros(self.clock.monotonic());
        let secs = micros.map(|us| us.div_euclid(1_000_000));
        let health = self.apply_at(
            policy,
            active.policy_version(),
            active.bundle_sha256(),
            secs,
        );
        let enrolled_at = self.enrolled_at_secs();
        let baseline_done = self.is_baseline_complete();
        let next = micros.and_then(|us| {
            let seconds = initial_learning::next_change(policy, enrolled_at, secs, baseline_done)?;
            Some(
                Duration::from_secs(seconds)
                    - Duration::from_micros(us.rem_euclid(1_000_000).unsigned_abs()),
            )
        });
        (health, next)
    }
}

/// Whether the policy has a time box that would change the mode if it
/// were in force: only then is holding it worth reporting.
fn strictness_gap(policy: &Policy) -> bool {
    policy
        .mode_options
        .time_box
        .as_ref()
        .is_some_and(|b| b.mode != policy.mode)
}

/// The `mode` subsystem.
pub struct ModeSubsystem {
    controller: Arc<ModeController>,
    cache: Arc<PolicyCache>,
    health: Mutex<Health>,
}

impl fmt::Debug for ModeSubsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModeSubsystem")
            .field("controller", &self.controller)
            .finish_non_exhaustive()
    }
}

impl ModeSubsystem {
    /// The subsystem's name.
    pub const NAME: &'static str = "mode";

    /// The subsystem around `controller`, reading the policy from `cache`.
    pub fn new(controller: Arc<ModeController>, cache: Arc<PolicyCache>) -> Self {
        Self {
            controller,
            cache,
            health: Mutex::new(Health::Degraded("mode not applied yet".into())),
        }
    }

    /// The controller, for evaluation and check-in.
    pub fn controller(&self) -> &Arc<ModeController> {
        &self.controller
    }

    fn tick(&self) -> Duration {
        let (h, next) = self.controller.tick_with_deadline(&self.cache);
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = h;
        next.unwrap_or(TICK_INTERVAL).min(TICK_INTERVAL)
    }
}

impl Subsystem for ModeSubsystem {
    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn criticality(&self) -> Criticality {
        Criticality::NonCritical
    }

    fn dependencies(&self) -> &[&'static str] {
        &[crate::policy_cache::PolicyCacheSubsystem::NAME]
    }

    fn run(self: Arc<Self>, ctx: SubsystemContext) -> BoxFuture<Result<(), SubsystemError>> {
        Box::pin(async move {
            let mut events = ctx.host_events();
            // One timer, reset only after a tick, so a stream of unrelated
            // host events cannot postpone a time box's end.
            let timer = tokio::time::sleep(self.tick());
            tokio::pin!(timer);
            ctx.set_ready();
            loop {
                let next = tokio::select! {
                    _ = ctx.stopped() => return Ok(()),
                    () = &mut timer => Some(self.tick()),
                    event = events.recv() => match event {
                        // The monotonic clock may not have counted the
                        // sleep, and lost events may have held a resume:
                        // trusted time is gone until the next check-in
                        // (ADR 0018).
                        Ok(HostEvent::Power(PowerChange::Resume))
                        | Err(broadcast::error::RecvError::Lagged(_)) => {
                            self.controller.invalidate();
                            Some(self.tick())
                        }
                        Ok(HostEvent::TimeChange) => Some(self.tick()),
                        Ok(_) => None,
                        Err(broadcast::error::RecvError::Closed) => {
                            ctx.stopped().await;
                            return Ok(());
                        }
                    },
                };
                if let Some(wait) = next {
                    timer.as_mut().reset(tokio::time::Instant::now() + wait);
                }
            }
        })
    }

    fn health(&self) -> Health {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[cfg(test)]
mod tests;
