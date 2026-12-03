//! Agent decision engine (#42): atomically swapped policy [`Snapshot`], sharded
//! [`DecisionCache`], lazy fact protocol, and per-decision watchdog.

pub mod cache;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;

use crate::bundle::LoadedPolicy;
use crate::decision::{Decision, RuleRef, TraceId};
use crate::demand::FactSet;
use crate::evaluate::index::Stop;
use crate::evaluate::{BuildError, Evaluator, NeedFacts, RequiredFacts, Subject};
use crate::mode::{Connectivity, DeviceState, SessionKind};
use crate::model::Mode;
use crate::scope::{NoLibrary, ScopeLibrary};
use crate::validate::ValidatedPolicy;

pub use cache::{
    CacheConfig, CacheKey, CacheStats, DecisionCache, FileIdentity, KeyPlan, KeySeed, object_key,
};

self_cell::self_cell!(
    struct Compiled {
        owner: ValidatedPolicy,
        #[covariant]
        dependent: Evaluator,
    }
    impl {Debug}
);

/// One loaded policy snapshot, ready to decide.
#[derive(Debug)]
pub struct Snapshot {
    compiled: Compiled,
    generation: u64,
    plan: KeyPlan,
}

impl Snapshot {
    /// Compiles `policy` with no scope library.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile.
    pub fn new(policy: ValidatedPolicy, generation: u64) -> Result<Self, BuildError> {
        Self::with_library(policy, &NoLibrary, generation)
    }

    /// Compiles `policy`, resolving scope library references through `library` (#37).
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile.
    pub fn with_library(
        policy: ValidatedPolicy,
        library: &dyn ScopeLibrary,
        generation: u64,
    ) -> Result<Self, BuildError> {
        let compiled = Compiled::try_new(policy, |p| Evaluator::with_library(p, library))?;
        let doc = compiled.borrow_owner().document();
        let plan = KeyPlan::of(
            doc.rule_sets
                .iter()
                .filter(|s| doc.policy.rule_sets.contains(&s.id))
                .flat_map(|s| &s.rules)
                .filter(|r| r.enabled),
        );
        Ok(Self {
            compiled,
            generation,
            plan,
        })
    }

    /// Returns the compiled evaluator.
    #[must_use]
    pub fn evaluator(&self) -> &Evaluator<'_> {
        self.compiled.borrow_dependent()
    }

    /// Returns the validated policy.
    #[must_use]
    pub fn policy(&self) -> &ValidatedPolicy {
        self.compiled.borrow_owner()
    }

    /// Returns the unique generation number assigned to this snapshot.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

/// Fallback action when a decision exhausts its watchdog budget (#42).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TimeoutAction {
    /// Block with reason `eval_timeout`.
    Block,
    /// Allow as `allowed_audit` with `would_have_been: blocked` and reason `eval_timeout`.
    AllowAudit,
}

impl TimeoutAction {
    /// Default timeout action for `mode`: `Block` when enforcing, `AllowAudit` otherwise.
    #[must_use]
    pub const fn default_for(mode: Mode) -> Self {
        match mode {
            Mode::Enforce => Self::Block,
            Mode::Disabled | Mode::Monitor | Mode::Audit | Mode::Learning => Self::AllowAudit,
        }
    }
}

/// Machine tuning profile for the engine (#42); only sizes and heuristics vary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PerfProfile {
    /// Single-user workstation (default).
    #[default]
    Workstation,
    /// Server: smaller cache, no eager hashing.
    Server,
    /// Multi-session host: larger, more heavily sharded cache.
    MultiSession,
}

impl PerfProfile {
    /// Returns the default cache configuration for this profile.
    #[must_use]
    pub const fn cache(self) -> CacheConfig {
        match self {
            Self::Workstation => CacheConfig {
                max_bytes: 32 << 20,
                shards: 16,
            },
            Self::Server => CacheConfig {
                max_bytes: 8 << 20,
                shards: 8,
            },
            Self::MultiSession => CacheConfig {
                max_bytes: 64 << 20,
                shards: 64,
            },
        }
    }

    /// Returns whether the agent should eagerly hash newly created executables.
    #[must_use]
    pub const fn hash_eagerly(self, required: RequiredFacts) -> bool {
        match self {
            Self::Server => false,
            Self::Workstation | Self::MultiSession => required.hash_eagerly(),
        }
    }
}

/// Configuration for an [`Engine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineConfig {
    /// Tuning profile.
    pub profile: PerfProfile,
    /// Decision cache configuration.
    pub cache: CacheConfig,
    /// Maximum time per decision in microseconds (default 50,000).
    pub budget_micros: u64,
    /// Override timeout action, or `None` for [`TimeoutAction::default_for`].
    pub on_timeout: Option<TimeoutAction>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self::for_profile(PerfProfile::Workstation)
    }
}

impl EngineConfig {
    /// Returns the default configuration for `profile`.
    #[must_use]
    pub const fn for_profile(profile: PerfProfile) -> Self {
        Self {
            profile,
            cache: profile.cache(),
            budget_micros: 50_000,
            on_timeout: None,
        }
    }
}

/// Monotonic and wall-clock trust source read by [`Engine`].
pub trait Clock {
    /// Monotonic microseconds since an arbitrary origin.
    fn monotonic_micros(&self) -> u64;
    /// Whether wall-clock time is trusted (#220); untrusted clocks disable caching.
    fn trusted(&self) -> bool {
        true
    }
}

/// Process monotonic clock backed by `std::time::Instant`.
#[derive(Clone, Copy, Debug)]
pub struct SystemClock {
    origin: std::time::Instant,
}

impl SystemClock {
    /// Creates a clock anchored at the current instant.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "the engine's Clock implementation is the one place that reads the monotonic clock"
    )]
    pub fn new() -> Self {
        Self {
            origin: std::time::Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn monotonic_micros(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_micros()).unwrap_or(u64::MAX)
    }
}

/// Inputs and caching hints for one [`Engine::evaluate`] call.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Object and evaluation context.
    pub subject: Subject<'a>,
    /// Expensive fact classes already computed by the caller.
    pub computed: FactSet,
    /// Current device state.
    pub state: &'a DeviceState,
    /// Trace identifier for a fresh decision.
    pub trace_id: TraceId,
    /// File identity for cache lookup/storage, or `None` to bypass the cache.
    pub file: Option<FileIdentity>,
    /// Logon session ID for logoff invalidation.
    pub session: Option<u32>,
    /// Optional monotonic microsecond deadline after which a cached entry expires.
    pub expires_before: Option<u64>,
}

/// Health event name emitted on evaluation timeout.
pub const EVAL_TIMEOUT_EVENT: &str = "policy.eval_timeout";

/// Payload of an [`EVAL_TIMEOUT_EVENT`] health event (#42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvalTimeout {
    /// Last rule evaluated when the watchdog budget expired.
    pub slow_rule: RuleRef,
    /// Elapsed evaluation time in microseconds.
    pub elapsed_micros: u64,
}

/// A decision produced now or served from the cache.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Decided {
    /// Freshly evaluated decision (returned by value to avoid boxing on the hot path).
    Fresh(Decision),
    /// Shared decision retrieved from the cache.
    Cached(Arc<Decision>),
}

impl core::ops::Deref for Decided {
    type Target = Decision;
    fn deref(&self) -> &Decision {
        match self {
            Self::Fresh(d) => d,
            Self::Cached(d) => d,
        }
    }
}

/// Result of one [`Engine::evaluate`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Decision produced, or `None` when the device is disabled.
    Decided(Option<Decided>),
    /// Additional fact classes must be computed before deciding.
    NeedFacts(NeedFacts),
    /// Watchdog budget expired; carries the fallback decision and health event.
    TimedOut {
        /// Fallback decision.
        decision: Decision,
        /// Health event payload.
        event: EvalTimeout,
    },
}

/// Thread-safe decision engine holding the active policy snapshot and decision cache.
#[derive(Debug)]
pub struct Engine {
    current: ArcSwap<Snapshot>,
    cache: DecisionCache,
    config: EngineConfig,
    next_generation: AtomicU64,
    seed: KeySeed,
}

impl Engine {
    fn from_snapshot(snapshot: Snapshot, config: EngineConfig) -> Self {
        Self {
            current: ArcSwap::from_pointee(snapshot),
            cache: DecisionCache::new(config.cache),
            config,
            next_generation: AtomicU64::new(2),
            seed: KeySeed::new(),
        }
    }

    fn swap(&self, snapshot: Snapshot) {
        let generation = snapshot.generation;
        self.current.store(Arc::new(snapshot));
        self.cache.retain_generation(generation);
    }

    /// Creates an engine evaluating `policy` with `config`.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile.
    pub fn new(policy: ValidatedPolicy, config: EngineConfig) -> Result<Self, BuildError> {
        Ok(Self::from_snapshot(Snapshot::new(policy, 1)?, config))
    }

    /// Compiles `policy`, swaps it in atomically, and purges stale cache entries.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError`] if a match tree fails to compile, leaving the current policy active.
    pub fn load(&self, policy: ValidatedPolicy) -> Result<(), BuildError> {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        self.swap(Snapshot::new(policy, generation)?);
        Ok(())
    }

    /// Swaps in a precompiled bundle policy and purges stale cache entries.
    pub fn install(&self, loaded: LoadedPolicy) {
        let mut snapshot = loaded.into_snapshot();
        snapshot.generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        self.swap(snapshot);
    }

    /// Creates an engine from a precompiled bundle policy.
    #[must_use]
    pub fn from_loaded(loaded: LoadedPolicy, config: EngineConfig) -> Self {
        let mut snapshot = loaded.into_snapshot();
        snapshot.generation = 1;
        Self::from_snapshot(snapshot, config)
    }

    /// Returns a strong handle to the active policy snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current.load_full()
    }

    /// Returns current cache statistics.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Returns the engine configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Invalidates all cached decisions for `(volume_serial, file_id)`.
    pub fn invalidate_file(&self, volume_serial: u64, file_id: u128) {
        self.cache.invalidate_file(volume_serial, file_id);
    }

    /// Invalidates all cached decisions made in logon `session`.
    pub fn invalidate_session(&self, session: u32) {
        self.cache.invalidate_session(session);
    }

    /// Removes all entries from the decision cache.
    pub fn purge_cache(&self) {
        self.cache.purge();
    }

    /// Evaluates `request` using the active snapshot, decision cache, and watchdog.
    pub fn evaluate(&self, request: &Request<'_>, clock: &dyn Clock) -> Outcome {
        let start = clock.monotonic_micros();
        let guard = self.current.load();
        let snapshot: &Snapshot = &guard;
        let evaluator = snapshot.evaluator();
        let policy = evaluator.policy();

        let key = request.file.map(|file| CacheKey {
            file,
            object_type: request.subject.object_type,
            subject: snapshot
                .plan
                .subject_key(request.subject.context, &self.seed),
            context: snapshot
                .plan
                .context_key(request.subject.context, &self.seed)
                ^ state_key(request.state),
            object: object_key(request.subject.facts, request.subject.variables, &self.seed),
            policy: snapshot.generation,
        });
        let ttl = u64::from(policy.settings.decision_cache_ttl_secs);
        let use_cache = ttl > 0 && clock.trusted();
        if let (Some(key), true) = (key.as_ref(), use_cache)
            && let Some(d) = self.cache.get(key, start)
        {
            return Outcome::Decided(Some(Decided::Cached(d)));
        }

        let budget = self.config.budget_micros;
        let mut expired = |_: &RuleRef| clock.monotonic_micros().saturating_sub(start) > budget;
        match evaluator.evaluate_watched(
            &request.subject,
            request.computed,
            request.state,
            request.trace_id,
            &mut expired,
        ) {
            Ok(None) => Outcome::Decided(None),
            Ok(Some((decision, unknown))) => {
                if let (Some(key), true) = (key, use_cache)
                    && cache::cacheable(&decision, unknown, request.state.session.is_some())
                {
                    let mut expires = start.saturating_add(ttl.min(86_400) * 1_000_000);
                    if let Some(deadline) = request.expires_before {
                        expires = expires.min(deadline);
                    }
                    if expires > clock.monotonic_micros() {
                        self.cache.insert(
                            key,
                            Arc::new(decision.clone()),
                            request.session,
                            expires,
                        );
                    }
                }
                Outcome::Decided(Some(Decided::Fresh(decision)))
            }
            Err(Stop::Need(need)) => Outcome::NeedFacts(need),
            Err(Stop::Timeout(timeout)) => {
                let elapsed_micros = clock.monotonic_micros().saturating_sub(start);
                let mode = crate::mode::object_mode(
                    policy,
                    &DeviceState {
                        session: None,
                        ..*request.state
                    },
                    request.subject.object_type,
                );
                let action = self
                    .config
                    .on_timeout
                    .unwrap_or(TimeoutAction::default_for(mode));
                let decision = evaluator.timed_out(
                    &request.subject,
                    &timeout,
                    action == TimeoutAction::Block,
                    request.trace_id,
                );
                Outcome::TimedOut {
                    decision,
                    event: EvalTimeout {
                        slow_rule: timeout.slow_rule,
                        elapsed_micros,
                    },
                }
            }
        }
    }
}

fn state_key(state: &DeviceState) -> u64 {
    let mode = match state.mode {
        Mode::Disabled => 0u64,
        Mode::Monitor => 1,
        Mode::Audit => 2,
        Mode::Learning => 3,
        Mode::Enforce => 4,
    };
    let connected = match state.connectivity {
        Connectivity::Connected => 0u64,
        Connectivity::Disconnected => 1,
    };
    let session = match state.session {
        None => 0u64,
        Some(SessionKind::Audit) => 1,
        Some(SessionKind::FullBypass) => 2,
    };
    (mode | connected << 3 | session << 4 | u64::from(state.lockdown) << 6)
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

#[cfg(test)]
mod tests;
