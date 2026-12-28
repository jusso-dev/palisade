//! The local policy cache (#61): which policy the agent enforces, how a new
//! bundle is activated, and how the agent behaves offline.
//!
//! The decisions are made by [`palisade_proto::policy_bundle`] (#304): what
//! loads at startup ([`select::startup`]), whether a downloaded bundle is
//! accepted ([`select::pending`]), the anti-rollback record and staleness.
//! This module reads and writes the files in the order ADR 0007 requires,
//! and swaps the evaluator.
//!
//! - **Startup** ([`PolicyCache::load_startup`]): delete any leftover
//!   `pending`, read `active`, `previous` and the record copies, let
//!   [`select::startup`] choose, and decode only the bundle it chose. A
//!   bundle that then fails to decode, validate or compile counts as an
//!   unsupported schema, and the choice is made again. If nothing loads,
//!   the built-in emergency policy runs (enforce mode), or the first-install
//!   policy (audit mode) if no policy was ever accepted ([`builtin`]).
//! - **Activation** ([`PolicyCache::activate`]): verify and compile the new
//!   bundle in memory, write `pending` and read it back, copy the verified
//!   `active` bytes to `previous`, clear the record's fallback, rename
//!   `pending` over `active` with write-through, raise the floor, then swap
//!   the evaluator. Any failure before the rename leaves the current policy
//!   in force, in memory and on disk.
//! - **Evaluation** ([`PolicyCache::current`]): the running policy is one
//!   [`Active`] behind an `ArcSwap`. A decision holds the `Arc` it started
//!   with, so it finishes on that policy, and its [`Verdict`] names the
//!   version and bundle hash that decided it.
//! - **Offline** ([`PolicyCache::status`]): staleness is only reported.
//!   Nothing relaxes enforcement automatically (ADR 0018): there is no
//!   `on_expiry = audit_only`, and the stricter `mode_disconnected` of the
//!   policy model (#36) applies through the device state the caller passes.
//!
//! A cache file holds one signed bundle envelope (#325). The
//! [`EnvelopeVerifier`] checks it before anything past the bundle header is
//! decoded; the agent's is [`SignedEnvelopes`], which verifies against the
//! device's trust set. A bundle the checks accept is then decoded,
//! validated and compiled in one step ([`palisade_policy::bundle::load()`]),
//! with the bundle's inlined library sets and the agent's system baseline.

#![forbid(unsafe_code)]

pub mod builtin;
pub mod events;
pub mod group_cache;
pub mod protect;
pub mod store;
mod subsystem;
pub mod trace_store;
pub mod verify;

#[cfg(test)]
pub(crate) mod tests;

use std::{
    collections::VecDeque,
    fmt, io,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use arc_swap::ArcSwap;
use palisade_policy::{
    bundle::{self, BundleLimits, Header},
    engine::{self, Engine, EngineConfig, Outcome, Request},
    lifecycle::counters::{Counters, HitReport},
    scope::CompiledProfiles,
};
use palisade_proto::{
    events::{Sha256Hex, Timestamp},
    policy_bundle::{
        BundleMeta, EffectiveMode, Examined, Rejection, Target, content_hash,
        envelope::{self, RebuildError},
        record::{Record, RecordCopies, RecordKey},
        select::{self, CacheFile, Finding, Load, PendingOutcome, Startup},
        stale::{self, StaleAfter, Staleness},
    },
};

use crate::platform::SignatureSettings;

pub use builtin::{AgentFacts, Builtin, Enforcement, SelfPin};
pub use events::{BoundedSink, Detail, PolicyEvent, PolicyEventSink, Tamper};
pub use protect::{MemoryProtector, Protector};
pub use store::{
    FileRecordStore, FileSlot, PolicyStore, ProtectedRecordStore, RecordSlot, RecordStore, Sealer,
};
pub use subsystem::{PolicyCacheSubsystem, REVERIFY_INTERVAL, STATUS_INTERVAL, health_of};
pub use verify::{EnvelopeVerifier, Examination, SharedTrust, SignedEnvelopes};

/// What an enrolled device's cache needs.
#[derive(Debug)]
pub struct CacheSetup {
    /// This device's tenant and target, from enrolment.
    pub target: Target,
    /// The cache files.
    pub store: PolicyStore,
    /// The anti-rollback record copies.
    pub records: Box<dyn RecordStore>,
    /// The device's record key (#220).
    pub key: RecordKey,
    /// Reads the envelope of a cache file (#325): [`SignedEnvelopes`].
    pub verifier: Box<dyn EnvelopeVerifier>,
    /// What the agent measured about itself and the device: the
    /// `system_baseline` facts (#39) added to every bundle it loads, and
    /// what the emergency policy is built from.
    pub facts: AgentFacts,
    /// Where policy-integrity events go (#63 later).
    pub events: Arc<dyn PolicyEventSink>,
    /// The signature mode in force, after its gate.
    pub mode: EffectiveMode,
    /// `policy.stale_after`.
    pub stale_after: StaleAfter,
    /// The engine's settings.
    pub engine: EngineConfig,
}

/// Storage ownership and signed bundle scope from an enrolled identity or offline anchor.
#[derive(Clone, Copy)]
pub(crate) struct PolicyOwner {
    pub(crate) target: Target,
    pub(crate) clone: Option<(
        palisade_proto::events::HostId,
        crate::comms::identity::ClonePolicy,
    )>,
}

impl From<&crate::comms::identity::Identity> for PolicyOwner {
    fn from(id: &crate::comms::identity::Identity) -> Self {
        Self {
            target: Target {
                tenant: id.tenant,
                scope: palisade_proto::policy_bundle::Scope::Group(id.group),
            },
            clone: id.clone_policy.map(|policy| (id.device, policy)),
        }
    }
}

impl CacheSetup {
    pub(crate) fn installed(
        data: &std::path::Path,
        owner: PolicyOwner,
        trust: SharedTrust,
        config: crate::config::PolicyConfig,
        encrypt: bool,
        events: Arc<dyn PolicyEventSink>,
        protector: &dyn Fn() -> std::io::Result<Box<dyn Protector>>,
    ) -> std::io::Result<Self> {
        let dir = owner.clone.map_or_else(
            || data.to_owned(),
            |(id, _)| crate::comms::identity::clone_cache_dir(data, id),
        );
        let record_protector = protector()?;
        let key = if owner.clone.is_some() {
            crate::tamper::keys::existing_record_key(&dir, record_protector.as_ref())?
        } else {
            crate::tamper::keys::record_key(&dir, record_protector.as_ref())?
        };
        let store = PolicyStore::for_enrolment(
            &dir.join("policy"),
            encrypt || owner.clone.is_some(),
            protector()?,
        )?
        .with_clone_policy(owner.clone.map(|(_, policy)| policy));
        let records = ProtectedRecordStore::for_device(
            &dir.join("record"),
            record_protector,
            owner.clone.map(|(id, _)| id),
        )?;
        Ok(Self {
            target: owner.target,
            store,
            records: Box::new(records),
            key,
            verifier: Box::new(SignedEnvelopes::new(trust)),
            facts: AgentFacts::installed(config.enforcement_strategy),
            mode: config.effective_mode(),
            stale_after: config.stale_after(),
            events,
            engine: EngineConfig::default(),
        })
    }
}

/// The policy that decides, with what is known about it.
#[derive(Debug)]
pub struct Active {
    pub(crate) learning_activation: Option<crate::learning::LearningActivation>,
    pub(crate) file_signing: Option<Box<SignatureSettings>>,
    diagnostic_window: Option<palisade_policy::model::diagnostics::DiagnosticWindow>,
    engine: Engine,
    counters: Counters,
    load: Load,
    header: Option<Header>,
    sections: Option<bundle::SectionHashes>,
    /// The bundle's location profiles, compiled with its sets. `None` for
    /// a built-in policy.
    profiles: Option<CompiledProfiles>,
    /// The whole cache file it was read from, exactly as verified, and
    /// where the bundle is in it. `None` for a built-in policy.
    file: Option<(Arc<[u8]>, std::ops::Range<usize>)>,
}

impl Active {
    fn builtin(which: Builtin, facts: &AgentFacts, config: EngineConfig) -> Self {
        let engine = Engine::new(which.policy(facts), config).unwrap_or_else(|e| {
            // Validation rules this out; if it happened, the policy with
            // no rules (block everything) runs instead.
            tracing::error!(error = %e, "the built-in policy does not compile; it runs with no rules");
            #[expect(
                clippy::expect_used,
                reason = "a fixed policy with no rules; `builtins_validate_and_build` tests it"
            )]
            Engine::new(which.policy(&AgentFacts {
                enforcement: facts.enforcement,
                ..AgentFacts::default()
            }), config)
            .expect("the built-in policies build")
        });
        let counters = engine.snapshot().evaluator().counters();
        Self {
            learning_activation: None,
            engine,
            counters,
            load: match which {
                Builtin::FirstInstall => Load::FirstInstall,
                Builtin::Emergency => Load::Emergency,
            },
            header: None,
            diagnostic_window: None,
            file_signing: None,
            sections: None,
            profiles: None,
            file: None,
        }
    }

    pub(crate) const fn diagnostic_window(
        &self,
    ) -> Option<palisade_policy::model::diagnostics::DiagnosticWindow> {
        self.diagnostic_window
    }

    fn hit_report(&self, now: Timestamp) -> Option<HitReport> {
        let hash = self.bundle_sha256()?;
        let mut report = self.counters.report(policy_timestamp(now));
        report.bundle_hash = Some(hash.to_string());
        Some(report)
    }

    /// The engine.
    pub const fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Lock-free per-rule hit counters for this active policy revision (#40, #63).
    pub const fn counters(&self) -> &Counters {
        &self.counters
    }

    /// What is running: which file, or which built-in policy.
    pub const fn load(&self) -> Load {
        self.load
    }

    /// The bundle's `policy_version`, or 0 for a built-in policy.
    pub const fn policy_version(&self) -> u64 {
        match self.bundle() {
            Some(meta) => meta.version,
            None => 0,
        }
    }

    /// SHA-256 of the canonical bundle bytes, for events. `None` for a
    /// built-in policy.
    pub const fn bundle_sha256(&self) -> Option<Sha256Hex> {
        match self.bundle() {
            Some(meta) => Some(meta.sha256),
            None => None,
        }
    }

    const fn bundle(&self) -> Option<BundleMeta> {
        match self.load {
            Load::Active { bundle, .. } | Load::Previous(bundle) => Some(bundle),
            Load::Emergency | Load::FirstInstall => None,
        }
    }

    /// The bundle header. `None` for a built-in policy.
    pub const fn header(&self) -> Option<&Header> {
        self.header.as_ref()
    }

    /// The bundle's location profiles, compiled with its sets, for the
    /// location tracker (#38). `None` for a built-in policy.
    pub const fn profiles(&self) -> Option<&CompiledProfiles> {
        self.profiles.as_ref()
    }

    /// The exact library versions shipped in this active policy. Diagnostics
    /// rebuild them on demand from the same immutable bytes the engine loaded.
    pub(crate) fn inlined_sets(&self) -> Result<bundle::BundleSets, String> {
        if self.bundle().is_none() {
            return Ok(bundle::BundleSets::default());
        }
        let bytes = self
            .bundle_bytes()
            .ok_or("active policy bundle bytes are unavailable")?;
        let bundle = bundle::PolicyBundle::decode(bytes, &BundleLimits::DEFAULT)
            .map_err(|e| format!("cannot read active policy library sets: {e}"))?;
        Ok(bundle::BundleSets::new(&bundle))
    }

    /// The validated policy.
    pub fn policy(&self) -> Arc<engine::Snapshot> {
        self.engine.snapshot()
    }

    /// Decides one object with this policy, and stamps the result.
    pub fn evaluate(&self, request: &Request<'_>, clock: &dyn engine::Clock) -> Verdict {
        Verdict {
            outcome: self.engine.evaluate(request, clock),
            load: self.load,
        }
    }

    fn bundle_bytes(&self) -> Option<&[u8]> {
        self.file
            .as_ref()
            .and_then(|(file, range)| file.get(range.clone()))
    }
}

/// A decision and the policy that made it. Every event about the decision
/// carries [`Verdict::policy_version`] and [`Verdict::bundle_sha256`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The engine's result.
    pub outcome: Outcome,
    /// The policy that decided.
    pub load: Load,
}

impl Verdict {
    /// The bundle's `policy_version`, or 0 for a built-in policy.
    pub const fn policy_version(&self) -> u64 {
        match self.load {
            Load::Active { bundle, .. } | Load::Previous(bundle) => bundle.version,
            Load::Emergency | Load::FirstInstall => 0,
        }
    }

    /// The bundle's SHA-256, or `None` for a built-in policy.
    pub const fn bundle_sha256(&self) -> Option<Sha256Hex> {
        match self.load {
            Load::Active { bundle, .. } | Load::Previous(bundle) => Some(bundle.sha256),
            Load::Emergency | Load::FirstInstall => None,
        }
    }
}

/// What startup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupReport {
    /// What runs.
    pub load: Load,
    /// What to report, in order (#303 event types through
    /// [`Finding::event_type`]).
    pub findings: Vec<Finding>,
    /// Whether to check in at once for a fresh bundle.
    pub rapid_check_in: bool,
    /// I/O errors met on the way. Each is also reflected in `load`: a file
    /// that could not be read counts as unreadable.
    pub io_errors: Vec<String>,
}

/// What [`PolicyCache::activate`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activated {
    /// The bundle is now `active` and decides.
    Activated(BundleMeta),
    /// It is the bundle already running: nothing changed (`policy.applied`).
    AlreadyCurrent,
}

/// Why [`PolicyCache::activate`] did not activate a bundle. The current
/// policy stays in force in every case.
#[derive(Debug)]
pub enum ActivateError {
    /// The device is not enrolled, so no bundle can be for it.
    NotEnrolled,
    /// The bundle was refused (`PolicyRejected`).
    Rejected(Rejection),
    /// The cache could not be written.
    Io(io::Error),
}

impl fmt::Display for ActivateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotEnrolled => f.write_str("the device is not enrolled"),
            Self::Rejected(r) => write!(f, "the bundle was rejected: {r}"),
            Self::Io(e) => write!(f, "the policy cache could not be written: {e}"),
        }
    }
}

impl std::error::Error for ActivateError {}

/// The policy status for health and check-in (#62).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStatus {
    /// What runs.
    pub load: Load,
    /// The base mode of the policy that runs, from the same snapshot as
    /// `load`.
    pub mode: palisade_core::Mode,
    /// Staleness, for a bundle. `None` for a built-in policy.
    pub staleness: Option<Staleness>,
    /// The last bundle refused since startup, if any.
    pub last_rejection: Option<Rejection>,
    /// The latest advertised server version still awaiting activation.
    pub pending_version: Option<u64>,
    /// Digests of the active signed bundle sections as loaded.
    pub sections: Option<bundle::SectionHashes>,
    /// Who enforces; with [`Load::Emergency`] under
    /// [`Enforcement::NativeOnly`], the health is
    /// `PolicyEmergencyUnenforced`.
    pub enforcement: Enforcement,
}

/// What [`PolicyCache::reverify`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reverified {
    /// Another process committed or promoted a valid generation. Normal
    /// startup recovery loaded it and completed the persisted rollback floor.
    ExternalUpdate(StartupReport),
    /// Storage could not be locked. Keep the running policy and retry.
    StorageUnavailable,
    /// A built-in policy runs, or the device is not enrolled: nothing to
    /// check.
    Builtin,
    /// The running bundle and its cache file are as verified.
    Intact,
    /// The cache file changed, went missing or cannot be read; it was
    /// rewritten from the verified bytes in memory, which keep running.
    FileRestored(CacheFile),
    /// The cache file changed and could not be rewritten. The verified
    /// policy keeps running; the next check tries again.
    FileNotRestored(CacheFile),
    /// The running bundle no longer matches its hash, or no longer passes
    /// the checks (for example its signing key left the trust set). The
    /// cache was loaded again as at startup.
    Reloaded(StartupReport),
}

/// Maximum policy-change hit reports queued while offline.
const MAX_PENDING_HIT_REPORTS: usize = 16;

/// State changed only under the activation lock.
#[derive(Debug)]
struct Locked {
    /// A protected store or identity failed before the cache could attach.
    storage_failure: Option<Enforcement>,
    /// The record in force. `None` until startup ran.
    record: Option<Record>,
    /// [`select::Selection::loadable_active`], kept up to date.
    loadable_active: Option<BundleMeta>,
    /// Verified bytes of the on-disk `Active` bundle corresponding to
    /// `loadable_active` (stays pinned to `Active` even during an in-memory
    /// rollback to `Previous`, so `copy_active_to_previous` always matches the
    /// anti-rollback record).
    active_file: Option<Arc<[u8]>>,
    /// When a bundle was last received or confirmed current. Startup uses
    /// the running bundle's `generated_at`, which is no later than when it
    /// was received, so staleness is never reported late.
    last_received: Option<Timestamp>,
    last_rejection: Option<Rejection>,
    advertised: Option<u64>,
    /// Final per-rule hit reports captured when a previous policy revision was
    /// swapped out and awaiting server upload (#40, #63).
    pending_hits: VecDeque<HitReport>,
}

/// The policy cache. `Send + Sync`; share it in an `Arc`.
#[derive(Debug)]
pub struct PolicyCache {
    active: ArcSwap<Active>,
    locked: Mutex<Locked>,
    setup: std::sync::OnceLock<CacheSetup>,
    engine: EngineConfig,
    stale_after: StaleAfter,
    facts: AgentFacts,
    events: Arc<dyn PolicyEventSink>,
    signature_notice: Option<fn(Option<u64>)>,
}

impl PolicyCache {
    /// A cache for an enrolled device. Until [`Self::load_startup`] runs,
    /// the emergency policy decides, so nothing is decided more loosely
    /// than the cache allows.
    pub fn new(setup: CacheSetup) -> Self {
        let engine = setup.engine;
        let stale_after = setup.stale_after;
        let facts = setup.facts.clone();
        let events = Arc::clone(&setup.events);
        Self::with(Some(setup), engine, stale_after, facts, events)
    }

    /// A cache for a device that is not enrolled: it runs the first-install
    /// policy and refuses every bundle until [`Self::attach`] supplies the
    /// enrolled device's [`CacheSetup`].
    pub fn unenrolled(engine: EngineConfig, events: Arc<dyn PolicyEventSink>) -> Self {
        Self::with(
            None,
            engine,
            StaleAfter::DEFAULT,
            AgentFacts::default(),
            events,
        )
    }

    fn with(
        setup: Option<CacheSetup>,
        engine: EngineConfig,
        stale_after: StaleAfter,
        facts: AgentFacts,
        events: Arc<dyn PolicyEventSink>,
    ) -> Self {
        let cell = std::sync::OnceLock::new();
        if let Some(s) = setup {
            let _ = cell.set(s);
        }
        Self {
            active: ArcSwap::from_pointee(Active::builtin(Builtin::Emergency, &facts, engine)),
            locked: Mutex::new(Locked {
                storage_failure: None,
                record: None,
                loadable_active: None,
                active_file: None,
                last_received: None,
                last_rejection: None,
                advertised: None,
                pending_hits: VecDeque::new(),
            }),
            setup: cell,
            signature_notice: None,
            engine,
            stale_after,
            facts,
            events,
        }
    }

    /// A protected identity or policy store could not open. An already
    /// loaded cache keeps enforcing. Otherwise use emergency until the
    /// storage retry succeeds, including if subsystem startup races the error.
    pub fn storage_failed(&self, enforcement: Enforcement) {
        let mut state = self.lock();
        if self.setup.get().is_some() || state.storage_failure.is_some() {
            return;
        }
        state.storage_failure = Some(enforcement);
        let facts = AgentFacts {
            enforcement,
            ..self.facts.clone()
        };
        self.active.store(Arc::new(Active::builtin(
            Builtin::Emergency,
            &facts,
            self.engine,
        )));
        drop(state);
        self.emit(Detail::Emergency {
            enforced: enforcement == Enforcement::Palisade,
        });
    }

    /// Attaches an enrolled device's [`CacheSetup`] to an unenrolled cache
    /// and runs startup loading under the activation lock. If the cache is
    /// already attached, keeps the existing setup and returns its current
    /// load without replacing it. Blocking I/O: call from a blocking thread.
    pub fn attach(&self, setup: CacheSetup, now: Timestamp) -> StartupReport {
        let mut locked = self.lock();
        if self.setup.set(setup).is_err() {
            return StartupReport {
                load: self.current().load,
                findings: Vec::new(),
                rapid_check_in: false,
                io_errors: Vec::new(),
            };
        }
        let Some(setup) = self.setup.get() else {
            return StartupReport {
                load: self.current().load,
                findings: Vec::new(),
                rapid_check_in: false,
                io_errors: Vec::new(),
            };
        };
        let report = self.startup_transaction(setup, &mut locked, now);
        drop(locked);
        self.emit_findings(&report);
        report
    }

    /// Publishes the unsigned policy version for the session notifier. A
    /// verified policy, a built-in policy or a mode other than warn clears it.
    #[must_use]
    pub fn with_signature_notice(mut self, publish: fn(Option<u64>)) -> Self {
        self.signature_notice = Some(publish);
        self
    }

    fn notify_signature(&self, setup: &CacheSetup, load: Load) {
        if let Some(publish) = self.signature_notice {
            let version = match load {
                Load::Active {
                    bundle,
                    signed: false,
                } if setup.mode.tray_notification() => Some(bundle.version),
                _ => None,
            };
            publish(version);
        }
    }

    fn agent_facts(&self) -> &AgentFacts {
        self.setup.get().map_or(&self.facts, |s| &s.facts)
    }

    /// Signature mode applied by the enrolled cache.
    pub fn signature_mode(&self) -> Option<palisade_proto::policy_bundle::SignatureMode> {
        self.setup.get().map(|s| s.mode.mode())
    }

    /// Where the cache's events go.
    pub fn events(&self) -> &Arc<dyn PolicyEventSink> {
        &self.events
    }

    fn emit(&self, detail: Detail) {
        let _ = self.events.emit(PolicyEvent {
            detail,
            load: self.current().load,
        });
    }

    /// The policy deciding now. Hold the returned `Arc` for the whole of one
    /// decision, so the decision and its stamp come from the same policy.
    pub fn current(&self) -> Arc<Active> {
        self.active.load_full()
    }

    /// Evicts cached evaluation decisions from the active policy engine (#65).
    pub fn shrink_caches(&self) {
        self.current().engine().purge_cache();
    }

    /// Drains any pending rule-hit reports captured on policy changes (#40, #63).
    pub fn take_pending_hit_reports(&self) -> Vec<HitReport> {
        self.lock().pending_hits.drain(..).collect()
    }

    /// Re-queues rule-hit reports that could not yet be delivered to the
    /// server, preserving order within `MAX_PENDING_HIT_REPORTS`.
    pub fn requeue_hit_reports(&self, reports: Vec<HitReport>) {
        let mut locked = self.lock();
        for report in reports.into_iter().rev() {
            if locked.pending_hits.len() >= MAX_PENDING_HIT_REPORTS {
                locked.pending_hits.pop_back();
            }
            locked.pending_hits.push_front(report);
        }
    }

    /// Takes a periodic [`HitReport`] from the currently active policy bundle
    /// at `now`, advancing its `hits_since_report` watermark. Returns `None`
    /// while running a built-in policy. Empty reports establish observation coverage.
    pub fn report_current_hits(&self, now: Timestamp) -> Option<HitReport> {
        self.current().hit_report(now)
    }

    /// Non-destructive snapshot of the active policy's per-rule hit counters
    /// (for local diagnostics `palctl rules counters`, #67).
    #[must_use]
    pub fn snapshot_current_hits(&self, now: Timestamp) -> HitReport {
        let active = self.current();
        let mut report = active.counters.snapshot(policy_timestamp(now));
        if let Some(hash) = active.bundle_sha256() {
            report.bundle_hash = Some(hash.to_string());
        }
        report
    }

    /// Rolls the running policy engine back to the verified `previous` (LKG)
    /// bundle on disk after operator break-glass authorisation (#67).
    ///
    /// Keeps the persisted anti-rollback floor intact so rollback cannot be
    /// abused to downgrade the trust floor; marks the running load as
    /// [`Load::Previous`].
    ///
    /// # Errors
    ///
    /// Returns an error string when the cache is unenrolled, no verified
    /// `previous` bundle exists, or compilation fails.
    pub fn rollback_to_previous(&self, now: Timestamp) -> Result<u64, String> {
        let setup = self
            .setup
            .get()
            .ok_or_else(|| "policy cache is not enrolled".to_owned())?;
        let mut locked = self.lock();
        let _transaction = setup
            .store
            .transaction()
            .map_err(|e| format!("policy store lock failed: {e}"))?;
        let copies = Self::records(setup);
        if copies.any_corrupt() || copies.disagree() {
            return Err("anti-rollback record is corrupt or inconsistent".to_owned());
        }
        let Some(known_record) = locked.record else {
            return Err("policy cache has not completed startup".to_owned());
        };
        if known_record.floor() > 0 && copies.floor() == 0 {
            return Err("anti-rollback record is missing".to_owned());
        }
        let (floor, fallback) = if copies.floor() >= known_record.floor() {
            (copies.floor(), copies.fallback())
        } else {
            (known_record.floor(), known_record.fallback())
        };
        let bytes = setup
            .store
            .read(CacheFile::Previous)
            .map_err(|e| format!("could not read previous policy bundle: {e}"))?
            .ok_or_else(|| "no previous policy bundle is cached".to_owned())?;
        let mut candidate = Candidate::from_bytes(Arc::from(bytes), setup, now, setup.mode);
        let palisade_proto::policy_bundle::Examined::Parsed {
            meta,
            signature_valid,
            agent_supported,
            schema_supported,
        } = candidate.examination.examined
        else {
            return Err("previous policy bundle is unreadable".to_owned());
        };
        if !signature_valid || !agent_supported || !schema_supported || meta.target != setup.target
        {
            return Err("previous policy bundle failed verification".to_owned());
        }
        if !(meta.version >= floor || Some(meta.version) == fallback) {
            return Err(format!(
                "previous policy bundle version {} violates anti-rollback floor {floor}",
                meta.version
            ));
        }
        let compiled = candidate
            .compile(self.engine, setup.facts.baseline.as_ref())
            .map_err(|()| "previous policy bundle failed to compile".to_owned())?;
        let next = compiled.into_active(Load::Previous(meta), candidate.clone_file());
        let prev = self.active.swap(Arc::new(next));
        self.notify_signature(setup, Load::Previous(meta));
        if let Some(final_report) = prev.hit_report(now) {
            if locked.pending_hits.len() >= MAX_PENDING_HIT_REPORTS {
                locked.pending_hits.pop_front();
            }
            locked.pending_hits.push_back(final_report);
        }
        drop(locked);
        self.emit(Detail::Finding(Finding::LkgLoaded));
        Ok(meta.version)
    }

    /// Periodic rule-hit upload interval from active policy governance
    /// (`counter_report_hours`, default 24 hours; #40, #63).
    #[must_use]
    pub fn counter_report_interval(&self) -> Duration {
        let hours = self
            .current()
            .policy()
            .policy()
            .document()
            .policy
            .governance
            .counter_report_hours
            .max(1);
        Duration::from_secs(u64::from(hours).saturating_mul(3600))
    }

    fn lock(&self) -> MutexGuard<'_, Locked> {
        // A panic while the lock was held left nothing half-written in
        // memory: every field is replaced whole, after the disk work.
        self.locked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Chooses and loads the policy to run (see the module docs). `now` is
    /// trusted time (#220), for the signing keys' validity windows.
    /// Blocking I/O: call it from a blocking thread.
    pub fn load_startup(&self, now: Timestamp) -> StartupReport {
        let mut locked = self.lock();
        let Some(setup) = self.setup.get() else {
            if locked.storage_failure.is_some() {
                return StartupReport {
                    load: Load::Emergency,
                    findings: Vec::new(),
                    rapid_check_in: true,
                    io_errors: vec!["protected store unavailable".into()],
                };
            }

            self.active.store(Arc::new(Active::builtin(
                Builtin::FirstInstall,
                &self.facts,
                self.engine,
            )));
            return StartupReport {
                load: Load::FirstInstall,
                findings: Vec::new(),
                rapid_check_in: false,
                io_errors: Vec::new(),
            };
        };
        let report = self.startup_transaction(setup, &mut locked, now);
        drop(locked);
        self.emit_findings(&report);
        report
    }

    fn emit_findings(&self, report: &StartupReport) {
        for finding in &report.findings {
            self.emit(match finding {
                Finding::EmergencyLoaded => Detail::Emergency {
                    enforced: self.agent_facts().enforcement == Enforcement::Palisade,
                },
                other => Detail::Finding(*other),
            });
        }
    }

    fn startup_transaction(
        &self,
        setup: &CacheSetup,
        state: &mut Locked,
        now: Timestamp,
    ) -> StartupReport {
        match setup.store.transaction() {
            Ok(_transaction) => self.startup_locked(setup, state, now),
            Err(error) => {
                let mut findings = Vec::new();
                if self.current().bundle().is_none() {
                    self.active.store(Arc::new(Active::builtin(
                        Builtin::Emergency,
                        &setup.facts,
                        self.engine,
                    )));
                    findings.push(Finding::EmergencyLoaded);
                }
                StartupReport {
                    load: self.current().load,
                    findings,
                    rapid_check_in: true,
                    io_errors: vec![format!("locking the policy store: {error}")],
                }
            }
        }
    }

    fn records(setup: &CacheSetup) -> RecordCopies {
        let copies = setup.records.read();
        let refs: Vec<_> = copies.iter().map(Option::as_deref).collect();
        RecordCopies::read(&refs, &setup.key, setup.target)
    }

    /// Check both durable commit points under the transaction lock. An
    /// importer can stop after promoting active but before raising any record.
    fn needs_recovery(
        &self,
        setup: &CacheSetup,
        state: &Locked,
        disk: Option<&[u8]>,
        now: Timestamp,
    ) -> bool {
        let Some(known) = state.record else {
            return false;
        };
        let copies = Self::records(setup);
        if copies.floor() > known.floor() {
            return true;
        }
        let Some(active) = disk else {
            return false;
        };
        let current = self.current();
        if current
            .file
            .as_ref()
            .is_some_and(|(file, _)| file.as_ref() == active)
        {
            return false;
        }
        // Step 3 clears the fallback in all authenticated copies *before*
        // the rename. For a running signed policy step 2 also leaves the
        // exact verified image in previous. An isolated replacement of
        // active (even with another signed file) satisfies neither sequence.
        if copies.any_missing()
            || copies.any_corrupt()
            || copies.disagree()
            || copies.floor() != known.floor()
            || copies.fallback().is_some()
        {
            return false;
        }
        if let Some((running, _)) = current.file.as_ref()
            && matches!(
                current.load,
                Load::Active { signed: true, .. } | Load::Previous(_)
            )
            && !matches!(setup.store.read(CacheFile::Previous), Ok(Some(previous)) if previous.as_slice() == running.as_ref())
        {
            return false;
        }
        let mut candidate =
            Candidate::from_bytes(Arc::from(active), setup, now, EffectiveMode::ENFORCE);
        matches!(select::pending(candidate.examination.examined, setup.target, known,
            state.loadable_active, EffectiveMode::ENFORCE),
            Ok(PendingOutcome::Activate(plan)) if plan.bundle.version > known.floor())
            && candidate
                .compile(self.engine, setup.facts.baseline.as_ref())
                .is_ok()
    }

    fn startup_locked(
        &self,
        setup: &CacheSetup,
        locked: &mut Locked,
        now: Timestamp,
    ) -> StartupReport {
        let mut io_errors = Vec::new();
        if let Err(e) = setup.store.remove(CacheFile::Pending) {
            io_errors.push(format!("deleting pending: {e}"));
        }

        let record = Self::records(setup);

        let mut read = |file| match setup.store.read(file) {
            Ok(bytes) => bytes.map(Arc::<[u8]>::from).map(Ok),
            Err(e) => {
                io_errors.push(format!("reading {file:?}: {e}"));
                // It exists but cannot be read: unreadable, not missing.
                Some(Err(()))
            }
        };
        let examine = |read| Candidate::examine(read, setup, now, setup.mode);
        let mut active = examine(read(CacheFile::Active));
        let mut previous = examine(read(CacheFile::Previous));

        // Decode only what `select` chose. A bundle that does not decode,
        // validate or compile is refused as unsupported, and the choice is
        // made again; each round refuses one more file, so this ends.
        let (mut selection, chosen) = loop {
            let selection = select::startup(&Startup {
                target: setup.target,
                record: &record,
                active: active.as_ref().map(|c| c.examination.examined),
                previous: previous.as_ref().map(|c| c.examination.examined),
                mode: setup.mode,
            });
            let candidate = match selection.load {
                Load::Active { .. } => &mut active,
                Load::Previous(_) => &mut previous,
                Load::Emergency | Load::FirstInstall => break (selection, None),
            };
            let Some(c) = candidate.as_mut() else {
                break (selection, None);
            };
            match c.compile(self.engine, setup.facts.baseline.as_ref()) {
                Ok(compiled) => break (selection, Some((compiled, c.clone_file()))),
                Err(()) => c.refuse_schema(),
            }
        };

        if selection.load == Load::FirstInstall && setup.store.clone_policy.is_some() {
            selection.load = Load::Emergency;
            selection.findings.push(Finding::EmergencyLoaded);
            selection.rapid_check_in = true;
        }
        if selection.rewrite_record
            && let Err(e) = setup.records.write(&selection.record.seal(&setup.key))
        {
            io_errors.push(format!("rewriting the anti-rollback record: {e}"));
        }

        let next = match chosen {
            Some((compiled, file)) => compiled.into_active(selection.load, file),
            None => Active::builtin(
                if selection.load == Load::FirstInstall {
                    Builtin::FirstInstall
                } else {
                    Builtin::Emergency
                },
                &setup.facts,
                self.engine,
            ),
        };
        let active_file = matches!(selection.load, Load::Active { .. })
            .then(|| next.file.as_ref().map(|(bytes, _)| Arc::clone(bytes)))
            .flatten();
        *locked = Locked {
            storage_failure: None,
            record: Some(selection.record),
            loadable_active: selection.loadable_active(),
            active_file,
            last_received: next.header.map(|h| clamp_timestamp(h.generated_at)),
            last_rejection: None,
            advertised: locked.advertised,
            pending_hits: std::mem::take(&mut locked.pending_hits),
        };
        self.active.store(Arc::new(next));
        self.notify_signature(setup, selection.load);
        StartupReport {
            load: selection.load,
            findings: selection.findings,
            rapid_check_in: selection.rapid_check_in,
            io_errors,
        }
    }

    /// Activates a downloaded bundle envelope (ADR 0007 steps 1 to 5). `now`
    /// is trusted time (#220): the signing keys' validity windows are
    /// checked at it, and it is recorded as when a bundle was last
    /// received.
    /// Blocking I/O: call it from a blocking thread.
    ///
    /// # Errors
    ///
    /// [`ActivateError`]; the current policy then stays in force.
    pub fn activate(&self, file: &[u8], now: Timestamp) -> Result<Activated, ActivateError> {
        let Some(setup) = self.setup.get() else {
            return Err(ActivateError::NotEnrolled);
        };
        let mut locked = self.lock();
        let _transaction = setup.store.transaction().map_err(ActivateError::Io)?;
        // An administrative import can commit a newer floor between service
        // check-ins. Use that verified generation as this activation's base.
        let active = setup.store.read(CacheFile::Active);
        if self.needs_recovery(
            setup,
            &locked,
            active.as_ref().ok().and_then(Option::as_deref),
            now,
        ) {
            let report = self.startup_locked(setup, &mut locked, now);
            self.emit_findings(&report);
        }
        let Some(record) = locked.record else {
            // Startup has not run, so the record is unknown: refuse rather
            // than activate against a floor of 0.
            return Err(ActivateError::Io(io::Error::other(
                "the policy cache has not started",
            )));
        };
        let result = self.activate_locked(setup, record, &mut locked, file, now);
        if let Err(ActivateError::Rejected(r)) = &result {
            locked.last_rejection = Some(*r);
        }
        drop(locked);
        match &result {
            Ok(Activated::Activated(meta)) => self.emit(Detail::Applied(*meta)),
            Err(ActivateError::Rejected(r)) => self.emit(Detail::Rejected(*r)),
            Ok(Activated::AlreadyCurrent) | Err(_) => {}
        }
        result
    }

    fn activate_locked(
        &self,
        setup: &CacheSetup,
        record: Record,
        locked: &mut Locked,
        file: &[u8],
        now: Timestamp,
    ) -> Result<Activated, ActivateError> {
        let mut candidate = Candidate::from_bytes(Arc::from(file), setup, now, setup.mode);
        // Step 1: every check, then the version against the floor and the
        // running `active`.
        let plan = match select::pending(
            candidate.examination.examined,
            setup.target,
            record,
            locked.loadable_active,
            setup.mode,
        )
        .map_err(ActivateError::Rejected)?
        {
            PendingOutcome::AlreadyCurrent => {
                // If an operator temporarily rolled back in-memory to `Previous`,
                // redelivering the on-disk `Active` bundle ends the rollback and
                // reinstates `Active` instead of falsely reporting it as running.
                let running_matches_active = matches!(
                    self.current().load(),
                    Load::Active { bundle, .. } if Some(bundle) == locked.loadable_active
                );
                if running_matches_active {
                    locked.last_received = Some(now);
                    return Ok(Activated::AlreadyCurrent);
                }
                let Some(bundle) = locked.loadable_active else {
                    locked.last_received = Some(now);
                    return Ok(Activated::AlreadyCurrent);
                };
                let compiled = candidate
                    .compile(self.engine, setup.facts.baseline.as_ref())
                    .map_err(|()| ActivateError::Rejected(Rejection::SchemaUnsupported))?;
                let signed = matches!(
                    candidate.examination.examined,
                    Examined::Parsed {
                        signature_valid: true,
                        ..
                    }
                );
                let load = Load::Active { bundle, signed };
                let active = compiled.into_active(load, candidate.clone_file());
                let prev = self.active.swap(Arc::new(active));
                if let Some(final_report) = prev.hit_report(now) {
                    if locked.pending_hits.len() >= MAX_PENDING_HIT_REPORTS {
                        locked.pending_hits.pop_front();
                    }
                    locked.pending_hits.push_back(final_report);
                }
                self.notify_signature(setup, load);
                locked.active_file = candidate.clone_file().map(|(bytes, _)| bytes);
                locked.last_received = Some(now);
                return Ok(Activated::Activated(bundle));
            }
            PendingOutcome::Activate(plan) => plan,
        };
        // Compiled before anything is written, so a bundle that does not
        // build never reaches the disk.
        let compiled = candidate
            .compile(self.engine, setup.facts.baseline.as_ref())
            .map_err(|()| ActivateError::Rejected(Rejection::SchemaUnsupported))?;

        let io = ActivateError::Io;
        // Step 1: write `pending`, and check that what is on disk is what
        // was verified.
        setup.store.write(CacheFile::Pending, file).map_err(io)?;
        let written = setup.store.read(CacheFile::Pending);
        if !matches!(&written, Ok(Some(w)) if w.as_slice() == file) {
            let _ = setup.store.remove(CacheFile::Pending);
            return Err(io(io::Error::other(
                "pending does not read back as written",
            )));
        }
        let undo = |e| {
            let _ = setup.store.remove(CacheFile::Pending);
            io(e)
        };
        // Step 2: the verified bytes of the on-disk `active` bundle named by
        // `plan.record_after_rename` (even if an in-memory rollback is active).
        if plan.copy_active_to_previous {
            let current = self.current();
            let bytes = locked
                .active_file
                .as_deref()
                .or_else(|| current.file.as_ref().map(|(b, _)| b.as_ref()))
                .ok_or_else(|| undo(io::Error::other("the active bundle is not in memory")))?;
            setup
                .store
                .write(CacheFile::Previous, bytes)
                .map_err(undo)?;
        }
        // Step 3.
        setup
            .records
            .write(&plan.record_before_rename.seal(&setup.key))
            .map_err(undo)?;
        // Step 4.
        setup.store.promote_pending().map_err(undo)?;
        // Step 5. The new bundle is `active` now whatever happens here; a
        // record left behind is completed at the next startup.
        if let Err(e) = setup
            .records
            .write(&plan.record_after_rename.seal(&setup.key))
        {
            tracing::warn!(error = %e, "the anti-rollback record was not raised; the next start completes it");
        }

        let load = Load::Active {
            bundle: plan.bundle,
            signed: plan.signed,
        };
        let mut active = compiled.into_active(load, candidate.clone_file());
        // A restart, fallback or same-version repair cannot attest that an
        // earlier trigger never fired. Only a signed advance starts a witness.
        if plan.signed && plan.bundle.version > record.floor() {
            active.learning_activation = Some(crate::learning::LearningActivation::new(now));
        }
        let prev = self.active.swap(Arc::new(active));
        if let Some(final_report) = prev.hit_report(now) {
            if locked.pending_hits.len() >= MAX_PENDING_HIT_REPORTS {
                locked.pending_hits.pop_front();
            }
            locked.pending_hits.push_back(final_report);
        }
        self.notify_signature(setup, load);
        if !plan.signed {
            self.emit(Detail::Finding(Finding::LoadedUnsigned));
        }
        if plan.signed
            && let Err(error) = setup.store.archive(plan.bundle.version, file)
        {
            tracing::warn!(%error, "cannot retain diagnostic policy history");
        }
        locked.record = Some(plan.record_after_rename);
        locked.loadable_active = plan.signed.then_some(plan.bundle);
        locked.active_file = plan
            .signed
            .then(|| candidate.clone_file().map(|(bytes, _)| bytes))
            .flatten();
        locked.last_received = Some(now);
        Ok(Activated::Activated(plan.bundle))
    }

    pub(crate) fn audit_import(&self, now: Timestamp, outcome: &str) -> io::Result<()> {
        let Some(setup) = self.setup.get() else {
            return Ok(());
        };
        let active = self.current();
        let hash = active
            .bundle_sha256()
            .map_or_else(|| "-".into(), |h| h.to_string());
        setup.store.audit_import(&format!(
            "{now} policy.import {outcome} version={} sha256={hash}",
            active.policy_version()
        ))
    }

    /// Records the version requested by the latest authenticated check-in.
    pub fn mark_advertised(&self, version: Option<u64>) {
        self.lock().advertised = version;
    }

    /// Records that the server confirmed the running bundle is current
    /// (a check-in with nothing new), which restarts the staleness window.
    pub fn mark_current(&self, now: Timestamp) {
        self.lock().last_received = Some(now);
    }

    /// Rebuilds the full bundle envelope a delta envelope describes, from
    /// the running bundle ([`envelope::rebuild`]). Nothing in the result is
    /// trusted yet: pass it to [`Self::activate`], which verifies the
    /// delta's signatures over the rebuilt bundle as a whole, so an
    /// unsigned or forged delta never changes the policy (#325). The
    /// rebuilt envelope is what the cache stores.
    ///
    /// # Errors
    ///
    /// [`RebuildError`] if the envelope is not a delta, the running policy
    /// is not the delta's base (or is a built-in policy), or the result does
    /// not hash to the delta's target. Ask for a full bundle.
    pub fn rebuild_from_delta(&self, delta_envelope: &[u8]) -> Result<Vec<u8>, RebuildError> {
        let current = self.current();
        let base = current
            .bundle_bytes()
            .ok_or(RebuildError::Delta(bundle::DeltaError::WrongBase))?;
        envelope::rebuild(delta_envelope, base, &BundleLimits::DEFAULT).map(|e| e.encode())
    }

    /// The policy status at `now` (trusted time, #220).
    pub fn status(&self, now: Timestamp) -> PolicyStatus {
        self.status_and_active(now).0
    }

    /// Diagnostics and evaluating engine for the same installed generation.
    pub(crate) fn status_and_active(&self, now: Timestamp) -> (PolicyStatus, Arc<Active>) {
        let locked = self.lock();
        let current = self.current();
        let staleness = match (current.header, locked.last_received) {
            (Some(header), Some(received)) => Some(stale::check(
                now,
                received,
                self.setup.get().map_or(self.stale_after, |s| s.stale_after),
                header.expires_at.map(clamp_timestamp),
            )),
            _ => None,
        };
        let status = PolicyStatus {
            load: current.load,
            mode: current.policy().policy().document().policy.mode,
            staleness,
            last_rejection: locked.last_rejection,
            pending_version: locked.advertised.filter(|v| current.policy_version() < *v),
            sections: current.sections,
            enforcement: locked
                .storage_failure
                .unwrap_or(self.agent_facts().enforcement),
        };
        (status, current)
    }

    /// Re-verifies the running bundle (#326): its bytes in memory against
    /// the hash it was loaded with, its envelope against the trust set at
    /// `now`, and its cache file on disk against the bytes in memory. Run it
    /// periodically, and whenever a cache file may have changed.
    ///
    /// It fails closed. If the bundle in memory no longer matches or no
    /// longer passes the checks, the cache is loaded again as at startup,
    /// which may fall back to `previous` or the emergency policy. If only
    /// the file changed, the verified bytes keep running and are written
    /// back. Each finding raises an event. Blocking I/O: call it from a
    /// blocking thread.
    pub fn reverify(&self, now: Timestamp) -> Reverified {
        let Some(setup) = self.setup.get() else {
            return Reverified::Builtin;
        };
        let mut locked = self.lock();
        let _transaction = match setup.store.transaction() {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, "cannot lock the policy store for re-verification");
                return Reverified::StorageUnavailable;
            }
        };
        let active = setup.store.read(CacheFile::Active);
        if self.needs_recovery(
            setup,
            &locked,
            active.as_ref().ok().and_then(Option::as_deref),
            now,
        ) {
            let report = self.startup_locked(setup, &mut locked, now);
            drop(locked);
            self.emit_findings(&report);
            if let Load::Active { bundle, .. } = report.load {
                self.emit(Detail::Applied(bundle));
            }
            return Reverified::ExternalUpdate(report);
        }
        let current = self.current();
        let (Some(meta), Some((bytes, range))) = (current.bundle(), current.file.as_ref()) else {
            return Reverified::Builtin;
        };
        let signed = matches!(
            current.load,
            Load::Active { signed: true, .. } | Load::Previous(_)
        );
        let examination = setup.verifier.examine(bytes, now, setup.mode);
        let memory_intact = bytes
            .get(range.clone())
            .is_some_and(|b| content_hash(b) == meta.sha256)
            && examination.bundle == *range;
        let still_passes = match examination.examined {
            Examined::Parsed {
                meta: m,
                signature_valid,
                agent_supported,
                schema_supported,
            } => {
                m == meta
                    && agent_supported
                    && schema_supported
                    && (signature_valid || !signed)
                    && (signature_valid || setup.mode.tolerates_invalid_signature())
            }
            Examined::Unreadable => false,
        };
        if !memory_intact || !still_passes {
            let report = self.startup_locked(setup, &mut locked, now);
            drop(locked);
            if !memory_intact {
                self.emit(Detail::Tamper(Tamper::Memory));
            }
            self.emit_findings(&report);
            return Reverified::Reloaded(report);
        }
        let file = match current.load {
            Load::Previous(_) => CacheFile::Previous,
            _ => CacheFile::Active,
        };
        let on_disk = if file == CacheFile::Active {
            active
        } else {
            setup.store.read(file)
        };
        if matches!(&on_disk, Ok(Some(d)) if d.as_slice() == &bytes[..]) {
            return Reverified::Intact;
        }
        let restored = setup.store.write(file, bytes);
        drop(locked);
        self.emit(Detail::Tamper(Tamper::File(file)));
        match restored {
            Ok(()) => Reverified::FileRestored(file),
            Err(e) => {
                tracing::error!(error = %e, ?file, "the policy cache file could not be restored");
                Reverified::FileNotRestored(file)
            }
        }
    }
}

/// One cache file, examined.
struct Candidate {
    file: Option<Arc<[u8]>>,
    examination: Examination,
}

impl Candidate {
    fn examine(
        read: Option<Result<Arc<[u8]>, ()>>,
        setup: &CacheSetup,
        now: Timestamp,
        mode: EffectiveMode,
    ) -> Option<Self> {
        Some(match read? {
            Ok(file) => Self::from_bytes(file, setup, now, mode),
            Err(()) => Self {
                file: None,
                examination: Examination::UNREADABLE,
            },
        })
    }

    fn from_bytes(
        file: Arc<[u8]>,
        setup: &CacheSetup,
        now: Timestamp,
        mode: EffectiveMode,
    ) -> Self {
        let mut examination = setup.verifier.examine(&file, now, mode);
        if let Some(head) = setup.store.clone_policy.and_then(|policy| policy.head)
            && let Examined::Parsed {
                meta,
                signature_valid,
                ..
            } = examination.examined
            && (meta.version < head.version
                || (meta.version == head.version
                    && (meta.sha256 != head.bundle_hash || !signature_valid)))
        {
            examination = Examination::UNREADABLE;
        }
        Self {
            file: Some(file),
            examination,
        }
    }

    fn clone_file(&self) -> Option<(Arc<[u8]>, std::ops::Range<usize>)> {
        self.file
            .clone()
            .map(|f| (f, self.examination.bundle.clone()))
    }

    /// Decodes, validates and compiles the bundle in one step, with its
    /// inlined library sets and the agent's system baseline. `select` has
    /// already accepted the envelope, so the signature verified or the
    /// mode tolerates that it did not.
    fn compile(
        &mut self,
        config: EngineConfig,
        baseline: Option<&palisade_policy::unknown::SystemBaseline>,
    ) -> Result<Compiled, ()> {
        let bytes = self
            .file
            .as_deref()
            .and_then(|f| f.get(self.examination.bundle.clone()))
            .ok_or(())?;
        let hash = bundle::bundle_hash(bytes);
        if !matches!(self.examination.examined, Examined::Parsed { meta, .. } if meta.sha256.as_bytes() == &hash)
        {
            return Err(());
        }
        let loaded = match self.examination.decoded.take() {
            Some(body) => bundle::load_decoded(*body, hash, baseline),
            None => bundle::load(bytes, &BundleLimits::DEFAULT, baseline),
        }
        .map_err(|e| {
            tracing::warn!(error = %e, "a verified policy bundle does not load");
        })?;
        let file_signing = loaded
            .policy()
            .document()
            .policy
            .settings
            .file_signing
            .as_ref()
            .map(SignatureSettings::from_file_signing)
            .transpose()
            .map_err(|error| {
                tracing::warn!(%error, "invalid file-signing material");
            })?;
        Ok(Compiled {
            file_signing: file_signing.map(Box::new),
            header: *loaded.header(),
            sections: loaded.sections(),
            profiles: loaded.profiles().clone(),
            engine: Engine::from_loaded(loaded, config),
        })
    }

    fn refuse_schema(&mut self) {
        if let Examined::Parsed {
            schema_supported, ..
        } = &mut self.examination.examined
        {
            *schema_supported = false;
        } else {
            self.examination = Examination::UNREADABLE;
        }
    }
}

/// A bundle loaded and compiled, not yet running.
struct Compiled {
    file_signing: Option<Box<SignatureSettings>>,
    engine: Engine,
    header: Header,
    profiles: CompiledProfiles,
    sections: bundle::SectionHashes,
}

impl Compiled {
    fn into_active(self, load: Load, file: Option<(Arc<[u8]>, std::ops::Range<usize>)>) -> Active {
        // Tolerated unsigned and previous bundles can still enforce policy.
        // Only the current verified bundle supplies file trust or raises diagnostic verbosity.
        let mut file_signing = None;
        let mut diagnostic_window = None;
        if matches!(load, Load::Active { signed: true, .. }) {
            file_signing = self.file_signing;
            let snapshot = self.engine.snapshot();
            let settings = &snapshot.policy().document().policy.settings;
            diagnostic_window =
                palisade_policy::model::diagnostics::DiagnosticWindow::from_settings(settings)
                    .ok()
                    .flatten();
            if let (Some(window), Some(expiry)) = (&mut diagnostic_window, self.header.expires_at) {
                window.ends_at = window.ends_at.min(expiry);
            }
        }
        let counters = self.engine.snapshot().evaluator().counters();
        Active {
            learning_activation: None,
            file_signing,
            diagnostic_window,
            engine: self.engine,
            counters,
            load,
            header: Some(self.header),
            sections: Some(self.sections),
            profiles: Some(self.profiles),
            file,
        }
    }
}

fn policy_timestamp(ts: Timestamp) -> palisade_policy::model::Timestamp {
    palisade_policy::model::Timestamp(ts.unix_micros().div_euclid(1_000_000))
}

/// `clock`'s UTC time as a [`Timestamp`], clamped to the representable
/// years.
pub fn clamp_now(clock: &dyn palisade_core::platform::Clock) -> Timestamp {
    clamp_timestamp(clock.now_utc().0)
}

/// `micros` as a [`Timestamp`], clamped to the representable years. Only
/// moves a staleness report, never what runs.
fn clamp_timestamp(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap_or(if micros < 0 {
        Timestamp::MIN
    } else {
        Timestamp::MAX
    })
}

#[cfg(test)]
mod rollback_floor_tests {
    use super::*;
    use palisade_core::Uuid7;
    use palisade_policy::{
        bundle::{Body, Header, PolicyBundle, SourceRevisions, TargetScope},
        engine::EngineConfig,
        test_util::{PolicyBuilder, RuleBuilder, RuleSetBuilder, hash},
    };
    use palisade_proto::{
        events::{HostId, TenantId, Timestamp},
        pki::{
            KeyPurpose, KeyStatus, SignatureAlgorithm, Signer as _, SoftwareSigner, TrustSet,
            TrustedKey, Validity,
        },
        policy_bundle::{
            EffectiveMode, Scope, Target,
            envelope::Envelope,
            record::{Record, RecordKey},
            select::CacheFile,
            stale::StaleAfter,
        },
    };
    use std::sync::{Arc, Mutex};

    #[derive(Debug)]
    struct TwoCopyRecords(Arc<Mutex<[Option<Vec<u8>>; 2]>>);

    impl RecordStore for TwoCopyRecords {
        fn read(&self) -> Vec<Option<Vec<u8>>> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .to_vec()
        }

        fn write(&self, sealed: &[u8]) -> io::Result<()> {
            let mut guard = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard[0] = Some(sealed.to_vec());
            guard[1] = Some(sealed.to_vec());
            Ok(())
        }
    }

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [n; 16];
        b[6] = 0x70 | (n & 0x0f);
        b[8] = 0x80 | (n & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    #[test]
    fn rollback_to_previous_enforces_anti_rollback_floor_and_record_integrity() {
        let t0 = Timestamp::from_unix_micros(1_764_201_600_000_000).unwrap();
        let day = 86_400 * 1_000_000;
        let validity = Validity::new(
            Timestamp::from_unix_micros(t0.unix_micros() - day).unwrap(),
            Timestamp::from_unix_micros(t0.unix_micros() + 30 * day).unwrap(),
        )
        .unwrap();
        let mut signer = SoftwareSigner::new();
        let policy_kid = signer
            .generate(KeyPurpose::PolicySigning, SignatureAlgorithm::Ed25519)
            .unwrap();
        let mut trust_set = TrustSet::new(1, t0, &[SignatureAlgorithm::Ed25519]).unwrap();
        trust_set
            .add_policy_key(
                TrustedKey::new(
                    signer.public_key(&policy_kid).unwrap(),
                    KeyPurpose::PolicySigning,
                    SignatureAlgorithm::Ed25519,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();

        let target = Target {
            tenant: TenantId(uuid(1)),
            scope: Scope::Device(HostId(uuid(2))),
        };
        let make_signed = |version: u64| -> Vec<u8> {
            let doc = PolicyBuilder::new()
                .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
                .build();
            let header = Header::new(
                palisade_policy::bundle::Target {
                    tenant: target.tenant.0,
                    scope: TargetScope::Device(uuid(2)),
                },
                version,
                t0.unix_micros(),
            );
            let bundle = PolicyBundle::new(
                header,
                Body::new(doc, Vec::new(), SourceRevisions::default()).unwrap(),
            );
            Envelope::sign_bundle(&bundle.to_bytes().unwrap(), &signer, &[policy_kid])
                .unwrap()
                .encode()
        };

        let dir = std::env::temp_dir().join(format!(
            "palisade-rollback-floor-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let policy_dir = dir.join("policy");
        let key_bytes = [0x5a; 32];
        let copies = Arc::new(Mutex::new([None, None]));
        let cache = PolicyCache::new(CacheSetup {
            target,
            store: PolicyStore::open(&policy_dir).unwrap(),
            records: Box::new(TwoCopyRecords(Arc::clone(&copies))),
            key: RecordKey::from_bytes(&key_bytes),
            verifier: Box::new(SignedEnvelopes::new(Arc::new(
                arc_swap::ArcSwap::from_pointee(trust_set),
            ))),
            facts: AgentFacts::default(),
            events: Arc::new(BoundedSink::default()),
            mode: EffectiveMode::ENFORCE,
            stale_after: StaleAfter::DEFAULT,
            engine: EngineConfig::default(),
        });
        cache.load_startup(t0);

        let b1 = make_signed(1);
        let b2 = make_signed(2);
        let b3 = make_signed(3);
        cache.activate(&b1, t0).unwrap();
        cache.activate(&b2, t0).unwrap();
        cache.activate(&b3, t0).unwrap();
        assert_eq!(cache.current().policy_version(), 3);

        // 1. Replacing `previous` with historical signed v1 (below floor=3 and != fallback=Some(2)) MUST fail closed.
        let bundle_store = PolicyStore::open(&policy_dir).unwrap();
        bundle_store.write(CacheFile::Previous, &b1).unwrap();
        assert!(cache.rollback_to_previous(t0).is_err());
        assert_eq!(cache.current().policy_version(), 3);

        // 2. Restore legitimate `previous` (v2), then corrupt one anti-rollback record copy -> MUST fail closed.
        bundle_store.write(CacheFile::Previous, &b2).unwrap();
        let saved = copies.lock().unwrap().clone();
        copies.lock().unwrap()[1] = Some(b"corrupt-record".to_vec());
        assert!(cache.rollback_to_previous(t0).is_err());
        assert_eq!(cache.current().policy_version(), 3);

        // 3. Make record copies disagree (copy 0 has floor 3, copy 1 has older sealed floor 2) -> MUST fail closed.
        let older_sealed = Record::new(target, 2, Some(1))
            .unwrap()
            .seal(&RecordKey::from_bytes(&key_bytes));
        copies.lock().unwrap()[1] = Some(older_sealed);
        assert!(cache.rollback_to_previous(t0).is_err());
        assert_eq!(cache.current().policy_version(), 3);

        // 4. Delete both record copies -> MUST fail closed.
        *copies.lock().unwrap() = [None, None];
        assert!(cache.rollback_to_previous(t0).is_err());

        // 5. Restore intact agreeing record copies -> rollback to authorized fallback v2 succeeds.
        *copies.lock().unwrap() = saved;
        assert_eq!(cache.rollback_to_previous(t0).unwrap(), 2);
        assert_eq!(cache.current().policy_version(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
