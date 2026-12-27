//! Live execution-path identity resolution, policy evaluation, masquerade
//! checks, and scoped learning bridge (#59, #70, #318, #328).
//!
//! Connects the process monitor's [`TelemetryEvent`] stream to:
//!
//! 1. **Bounded identity cache ([`IdentityCache`])** backed by a
//!    [`FileIdentifier`] (`palisade-fileid`, T0–T5 on demand).
//! 2. **The facts bridge ([`crate::facts::from_identity`])** populating
//!    hashes, full certificate chains including `signer.spki_sha256` (#318),
//!    path ACLs with additive `settings.admin_sids` (#328), per-directory
//!    case sensitivity, metadata, and MSI fields.
//! 3. **Demand-driven policy evaluation ([`PolicyCache::current`])** following
//!    the lazy fact-demand protocol ([`FactSet::ROUNDS`]): only missing tiers
//!    are computed and merged into the cached [`FileIdentity`].
//! 4. **Scoped learning ([`LearningRecorder`])** (#70), tracking learned
//!    processes so subsequently loaded libraries (`ImageKind::Library`)
//!    automatically inherit `loaded_by_learned = true` for `capture_modules`.
//! 5. **Canonical event emission** (`exec.decision`, `library.decision`,
//!    `driver.decision`, `agent.tamper` for `ImageMismatch` / `ParentSpoof` /
//!    masquerade signals) into the event pipeline [`Intake`].

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use palisade_core::path::{NormalizedPath, PathKind, VolumeMap, normalize as normalize_path};
use palisade_core::platform::{
    Clock, IntegrityLevel as CoreIntegrityLevel, ProcessKey, UserFolderResolver, UtcTime,
};
use palisade_fileid::authenticode::{RevocationSet, TrustConfig, ValidityPolicy};
use palisade_fileid::fsctx::AdminSids;
use palisade_fileid::hash::{AlgorithmSet, FileKey, HashOptions};
use palisade_fileid::identity::{
    FileIdentity, IdentityContext, MASQUERADE_THRESHOLD, MAX_IN_MEMORY, ProtectedList, Tier, Tiers,
    identify,
};
use palisade_policy::context::{
    EvaluationContext, IntegrityLevel as PolicyIntegrityLevel, ProcessContext, SessionContext,
    SessionType, UserContext,
};
use palisade_policy::decision::{Decision, Outcome as PolicyOutcome, TraceId};
use palisade_policy::demand::FactSet;
use palisade_policy::engine::{self, Outcome as EngineOutcome};
use palisade_policy::facts::{PathVariable, PathVariables};
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{Field as PolicyField, ObjectType};
use palisade_proto::events::{
    BoundedVec, Event, EventMode, EventType, File, Hashes, LongText, MAX_SIGNERS, Name,
    Outcome as EventOutcome, PolicyRef, Sha256Hex, Signer, TerminalSessionKind, Timestamp, User,
};

use super::monitor::{DllEvents, MonitorSettings};
use super::output::{
    FileActivity, FileOperation, ImageKind, ImageLoad, TelemetryEvent, TelemetrySink,
    start_with_ancestry,
};
use crate::facts::{admin_sids_from_policy, from_identity};
use crate::inventory::entry::{PolicyEvalSummary, WriterProcess};
use crate::inventory::subsystem::InventorySubsystem;
use crate::learning::{LearningRecorder, Observation, Observed, PolicyView};
use crate::mode::{ModeController, TrustedTime};
use crate::pipeline::core::new_event;
use crate::pipeline::intake::Intake;
use crate::platform::apply_user_folders;
use crate::policy_cache::{Active, PolicyCache};

/// Default capacity of [`IdentityCache`].
pub const DEFAULT_IDENTITY_CACHE_CAPACITY: usize = 16_384;

/// Maximum active processes tracked for `ImageMismatch` and `capture_modules`.
pub const MAX_TRACKED_PROCESSES: usize = 65_536;

/// Maximum recent file-writer provenance entries retained for `#60` and `#70`.
pub const MAX_TRACKED_FILE_WRITERS: usize = 65_536;
/// Maximum concurrent sessions tracked for optional `logon_grace` (#68).
pub const MAX_LOGON_GRACE_SESSIONS: usize = 4_096;

/// Maximum lazy fact-demand escalation rounds per evaluation (matches
/// `FactSet::ROUNDS.len() + 1`).
const MAX_EVAL_ROUNDS: usize = 4;

/// Computes [`FileIdentity`] for a path at the requested `tiers` (#59).
///
/// The production implementation is [`FsFileIdentifier`]; tests inject fakes
/// so every tier-escalation, caching, SPKI-hash, and learning path is verified
/// deterministically on every OS.
pub trait FileIdentifier: Send + Sync + fmt::Debug {
    /// Computes `tiers` for `path`, passing `admin_sids` into path-ACL checks.
    /// Returns `None` if the file cannot be opened or identified (fail closed).
    fn identify(&self, path: &str, tiers: Tiers, admin_sids: &AdminSids) -> Option<FileIdentity>;

    /// A strong file version for caching, when this provider can identify that
    /// exact version. Providers without change detection always re-read the file.
    fn file_version(&self, _path: &str) -> Option<FileKey> {
        None
    }

    /// Reads this version of the file. A provider that supplies file versions
    /// must verify the expected version on the same object it reads.
    fn identify_version(
        &self,
        path: &str,
        tiers: Tiers,
        admin_sids: &AdminSids,
        version: Option<&FileKey>,
    ) -> Option<FileIdentity> {
        if version.is_some() {
            return None;
        }
        self.identify(path, tiers, admin_sids)
    }
}

/// Production [`FileIdentifier`] calling [`palisade_fileid::identity::identify`].
pub struct FsFileIdentifier {
    clock: Arc<dyn Clock + Send + Sync>,
    policy_cache: Option<Arc<PolicyCache>>,
    code_trust: TrustConfig,
    tsa_trust: TrustConfig,
    revocation: RevocationSet,
    validity: ValidityPolicy,
    protected: ProtectedList,
}

impl fmt::Debug for FsFileIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsFileIdentifier").finish_non_exhaustive()
    }
}

impl FsFileIdentifier {
    /// Creates an identifier backed by `clock` and default trust/protected
    /// lists.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self {
            clock,
            policy_cache: None,
            code_trust: TrustConfig::default(),
            tsa_trust: TrustConfig::default(),
            revocation: RevocationSet::default(),
            validity: ValidityPolicy::default(),
            protected: ProtectedList::default(),
        }
    }

    /// Reads offline `file_signing` trust anchors and CRLs from `cache` on
    /// every identification (#55, #61).
    #[must_use]
    pub fn with_policy_cache(mut self, cache: Arc<PolicyCache>) -> Self {
        self.policy_cache = Some(cache);
        self
    }

    fn resolve_with<T>(
        &self,
        now_secs: i64,
        admin_sids: &AdminSids,
        f: impl FnOnce(&IdentityContext<'_>) -> T,
    ) -> T {
        if let Some(cache) = &self.policy_cache {
            let active = cache.current();
            if let Some(sig) = active.file_signing.as_deref() {
                let ctx = IdentityContext {
                    code_trust: &sig.trust,
                    tsa_trust: &sig.tsa_trust,
                    catalogs: None,
                    revocation: &sig.revocation,
                    validity: &sig.policy,
                    now: now_secs,
                    clock_floor: None,
                    protected: &self.protected,
                    known_folders: None,
                    flat_algorithms: AlgorithmSet::default(),
                    hash_options: HashOptions::default(),
                    max_in_memory: MAX_IN_MEMORY,
                    content_rules: None,
                    admin_sids: Some(admin_sids),
                };
                return f(&ctx);
            }
        }
        let ctx = IdentityContext {
            code_trust: &self.code_trust,
            tsa_trust: &self.tsa_trust,
            catalogs: None,
            revocation: &self.revocation,
            validity: &self.validity,
            now: now_secs,
            clock_floor: None,
            protected: &self.protected,
            known_folders: None,
            flat_algorithms: AlgorithmSet::default(),
            hash_options: HashOptions::default(),
            max_in_memory: MAX_IN_MEMORY,
            content_rules: None,
            admin_sids: Some(admin_sids),
        };
        f(&ctx)
    }
}

impl FileIdentifier for FsFileIdentifier {
    fn identify(&self, path: &str, tiers: Tiers, admin_sids: &AdminSids) -> Option<FileIdentity> {
        let now_secs = self.clock.now_utc().0.div_euclid(1_000_000);
        self.resolve_with(now_secs, admin_sids, |ctx| {
            identify(Path::new(path), tiers, ctx).ok()
        })
    }

    #[cfg(windows)]
    fn file_version(&self, path: &str) -> Option<FileKey> {
        use palisade_fileid::{hash::FileStamp, win::file::WinStamps};
        let file = WinStamps.open(path).ok()?;
        WinStamps.stamp(&file).ok().filter(|stamp| !stamp.is_weak())
    }

    #[cfg(windows)]
    fn identify_version(
        &self,
        path: &str,
        tiers: Tiers,
        admin_sids: &AdminSids,
        version: Option<&FileKey>,
    ) -> Option<FileIdentity> {
        use palisade_fileid::{hash::FileStamp, identity::identify_open, win::file::WinStamps};
        let Some(expected) = version else {
            return self.identify(path, tiers, admin_sids);
        };
        let mut file = WinStamps.open(path).ok()?;
        if &WinStamps.stamp(&file).ok()? != expected {
            return None;
        }
        let now_secs = self.clock.now_utc().0.div_euclid(1_000_000);
        let id = self.resolve_with(now_secs, admin_sids, |ctx| {
            identify_open(Path::new(path), &mut file, tiers, ctx).ok()
        })?;
        (&WinStamps.stamp(&file).ok()? == expected).then_some(id)
    }
}

/// Identifies the observed path and optional PE header hint. The live evaluator
/// also binds entries to a strong file stamp, policy revision and verification time.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IdentityCacheKey {
    path: String,
    pe_hint: Option<(u32, u32)>,
    /// Active policy revision and verification second guard policy-dependent facts and expiry.
    version: Option<(FileKey, u64, i64)>,
}

impl IdentityCacheKey {
    /// Builds a cache key for `path` and an optional PE `(checksum,
    /// time_date_stamp)` hint.
    #[must_use]
    pub fn new(path: &str, pe_hint: Option<(u32, u32)>) -> Self {
        Self {
            path: path.to_owned(),
            pe_hint,
            version: None,
        }
    }
}

#[derive(Clone, Debug)]
struct CachedIdentity {
    tiers: Tiers,
    identity: FileIdentity,
}

/// Bounded in-memory cache of [`FileIdentity`] records keyed by
/// [`IdentityCacheKey`], avoiding repeated hashing and Authenticode checks
/// across executions of the same image.
#[derive(Debug)]
pub struct IdentityCache {
    capacity: usize,
    entries: BTreeMap<IdentityCacheKey, CachedIdentity>,
    order: VecDeque<IdentityCacheKey>,
    hits: u64,
    misses: u64,
}

impl IdentityCache {
    /// Creates a cache holding at most `capacity` entries (at least 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        }
    }

    /// Returns the cached `(tiers, identity)` for `key`, if present.
    pub fn get(&mut self, key: &IdentityCacheKey) -> Option<(Tiers, FileIdentity)> {
        if let Some(entry) = self.entries.get(key) {
            self.hits = self.hits.saturating_add(1);
            Some((entry.tiers, entry.identity.clone()))
        } else {
            self.misses = self.misses.saturating_add(1);
            None
        }
    }

    /// Inserts or updates `key` with `(tiers, identity)`, evicting the oldest
    /// key when full.
    pub fn insert(&mut self, key: IdentityCacheKey, tiers: Tiers, identity: FileIdentity) {
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.tiers = existing.tiers.union(tiers);
            existing.identity = identity;
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, CachedIdentity { tiers, identity });
    }

    /// Number of cache hits.
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Number of cache misses.
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Current entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Evicts all cached entries (for example when catalog files change or
    /// under memory pressure).
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }

    /// Evicts the oldest half of cached entries (at least one when non-empty)
    /// to relieve memory pressure (#65).
    pub fn shrink(&mut self) -> usize {
        let to_drop = self.entries.len().div_ceil(2);
        let mut dropped = 0;
        while dropped < to_drop {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if self.entries.remove(&oldest).is_some() {
                dropped += 1;
            }
        }
        dropped
    }
}

/// Maps the policy engine's demanded [`FactSet`] classes to the corresponding
/// `palisade-fileid` [`Tiers`].
#[must_use]
pub fn tiers_for_fact_set(needed: FactSet) -> Tiers {
    let mut tiers = Tiers::EMPTY;
    if needed.intersects(FactSet::HASHES) {
        tiers.insert(Tier::Hash);
    }
    if needed.intersects(FactSet::SIGNERS) {
        tiers.insert(Tier::Classify);
        tiers.insert(Tier::Hash);
        tiers.insert(Tier::Trust);
    }
    if needed.intersects(FactSet::METADATA) {
        tiers.insert(Tier::Classify);
        tiers.insert(Tier::Deep);
    }
    if needed.intersects(FactSet::PATH_ACL | FactSet::VOLUME) {
        tiers.insert(Tier::Context);
    }
    tiers
}

fn missing_tiers(have: Tiers, want: Tiers) -> Tiers {
    let mut out = Tiers::EMPTY;
    for t in Tier::ALL {
        if want.contains(t) && !have.contains(t) {
            out.insert(t);
        }
    }
    out
}

fn policy_integrity(level: CoreIntegrityLevel) -> PolicyIntegrityLevel {
    match level {
        CoreIntegrityLevel::Untrusted => PolicyIntegrityLevel::Untrusted,
        CoreIntegrityLevel::Low => PolicyIntegrityLevel::Low,
        CoreIntegrityLevel::Medium => PolicyIntegrityLevel::Medium,
        CoreIntegrityLevel::MediumPlus => PolicyIntegrityLevel::MediumPlus,
        CoreIntegrityLevel::High => PolicyIntegrityLevel::High,
        CoreIntegrityLevel::System => PolicyIntegrityLevel::System,
        CoreIntegrityLevel::Protected => PolicyIntegrityLevel::Protected,
    }
}

fn is_builtin_service_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case("S-1-5-18")
        || sid.eq_ignore_ascii_case("S-1-5-19")
        || sid.eq_ignore_ascii_case("S-1-5-20")
        || sid
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("S-1-5-80-"))
}

/// Preserve the OS token's deny-only flags for scope checks. Cloud facts
/// retain the directory sync timestamp and are never refreshed by a logon.
pub(crate) fn user_context(
    facts: &super::tree::TokenFacts,
    active: &Active,
    state: DeviceState,
    now: Option<i64>,
) -> EvaluationContext {
    use palisade_policy::{
        mode::Connectivity,
        model::GroupResolutionOffline,
        scope::{ScopeFacts, Token, TrustedTime},
    };
    let snapshot = active.policy();
    let settings = &snapshot.policy().document().policy.settings;
    let absent = state.connectivity == Connectivity::Disconnected
        && settings.group_resolution_offline == GroupResolutionOffline::TreatAsNotMember;
    let mut token = Token::new().with_user(facts.user_sid.as_deref(), None);
    if let Some(groups) = &facts.groups {
        token = token.with_groups(groups.iter().map(|g| (g.sid.as_str(), g.deny_only)));
    }
    let mut groups = facts
        .groups
        .as_ref()
        .map(|v| v.iter().map(|g| g.sid.clone()).collect::<Vec<_>>());
    if !absent && facts.directory.is_none() {
        groups = None;
    }
    if !absent && let Some(directory) = &facts.directory {
        let at = directory.fetched_at.unix_secs();
        token = token.with_directory_groups(at, &directory.groups);
        // Stale or partial directory facts cannot establish that a user is
        // outside a group in an arbitrary positive or negative criterion.
        if now
            .and_then(|t| t.checked_sub(at))
            .is_some_and(|age| (0..=i64::from(settings.group_cache_max_age_secs)).contains(&age))
        {
            if let Some(groups) = &mut groups {
                groups.extend(directory.groups.iter().map(|g| {
                    g.split_once('/')
                        .map_or(g.as_str(), |(_, object)| object)
                        .to_owned()
                }));
            }
        } else {
            groups = None;
        }
    }
    EvaluationContext {
        user: UserContext {
            sid: facts.user_sid.clone(),
            groups,
            is_admin: facts.is_admin(),
            is_elevated: facts.elevated,
            is_service_account: facts.user_sid.as_deref().map(is_builtin_service_sid),
            is_system: facts.is_system(),
            integrity_level: facts.integrity.map(policy_integrity),
            ..UserContext::default()
        },
        scope: ScopeFacts {
            process_token: Some(token),
            offline_user_groups_absent: absent,
            time: now.map(|unix_secs| TrustedTime {
                unix_secs,
                trusted: true,
            }),
            ..ScopeFacts::default()
        },
        ..EvaluationContext::default()
    }
}

fn session_context(user: Option<&User>) -> SessionContext {
    let session = user.and_then(|u| u.session.as_ref());
    let remote = session.filter(|s| s.kind == TerminalSessionKind::RemoteDesktop);
    SessionContext {
        id: user.and_then(|u| u.session_id),
        session_type: session.map(|s| match s.kind {
            TerminalSessionKind::Console => SessionType::Console,
            TerminalSessionKind::RemoteDesktop => SessionType::Rdp,
            TerminalSessionKind::Services => SessionType::Service,
        }),
        is_remote: session.map(|s| s.kind == TerminalSessionKind::RemoteDesktop),
        client_hostname: remote
            .and_then(|s| s.client_hostname.as_ref())
            .map(ToString::to_string),
        client_ip: remote.and_then(|s| s.client_ip).map(|ip| ip.0),
    }
}

#[derive(Clone, Debug)]
struct TrackedProcess {
    image_path: Arc<str>,
    /// Opened image's final path for scoped process-tree matching.
    learning_path: Option<Arc<str>>,
    /// Whole-file SHA-256 observed at process start, for host-scoped DLL rules (#104).
    sha256: Option<[u8; 32]>,
    /// Verified leaf publisher observed at process start, for DLL inheritance (#104).
    publisher: Option<String>,
    /// Whether the host image was allowed with strong identity (hash or trusted signer).
    approved_by_strong_identity: bool,
    /// PE header checksum observed at process start, for `ImageMismatch` (#59).
    image_checksum: Option<u32>,
    /// PE header timestamp observed at process start, for `ImageMismatch` (#59).
    time_date_stamp: Option<u32>,
    process_context: ProcessContext,
    is_service_account: Option<bool>,
    ancestors: Vec<Arc<str>>,
    ancestor_keys: Vec<ProcessKey>,
    token: Arc<super::tree::TokenFacts>,
    user: Option<User>,
    learned_revision: Option<u64>,
    /// True when this process or a tracked ancestor had a masquerade score at
    /// or above [`MASQUERADE_THRESHOLD`] (#55, #69).
    masquerading: bool,
}

/// Probes a running process's current working directory at image-load time (#104).
///
/// Windows ETW `Kernel-Process` `ImageLoad` records do not carry the process working
/// directory, and a process's start-time CWD can become stale after `SetCurrentDirectory`.
/// When no live probe (or kernel driver `ImageLoadMsg`) supplies a load-time CWD,
/// [`ExecutionEvaluator`] leaves the load-time CWD unknown rather than reusing the
/// start-time directory while preserving application-directory shadow detection.
pub trait ProcessCwdProbe: Send + Sync + fmt::Debug {
    /// Returns the process's current working directory observed at image-load time,
    /// or `None` when unavailable.
    fn current_dir(&self, process: ProcessKey) -> Option<String>;
}

/// Receives live execution, file-writer, and policy-evaluation updates from
/// [`ExecutionEvaluator`] so the file inventory (#60) stays joined with ETW
/// telemetry (#59).
pub trait InventoryObserver: Send + Sync {
    /// Records an observed execution of `path` at `at`.
    fn on_execution(&self, path: &str, at: UtcTime);

    /// Records the process that wrote or created `path`.
    fn on_writer(&self, path: &str, writer: &WriterProcess);

    /// Records the latest policy evaluation outcome for `path`.
    fn on_policy_eval(&self, path: &str, eval: &PolicyEvalSummary);
}

impl InventoryObserver for InventorySubsystem {
    fn on_execution(&self, path: &str, at: UtcTime) {
        let _ = self.record_execution(path, at);
    }

    fn on_writer(&self, path: &str, writer: &WriterProcess) {
        let _ = self.record_writer(path, writer);
    }

    fn on_policy_eval(&self, path: &str, eval: &PolicyEvalSummary) {
        let _ = self.record_policy_eval(path, eval);
    }
}

impl crate::inventory::engine::CatalogChangeSink for ExecutionEvaluator {
    fn on_catalog_change(&self, change: crate::inventory::engine::CatalogChange) {
        tracing::info!(
            path = %change.path,
            kind = ?change.kind,
            "catalog change observed; invalidating execution identity cache"
        );
        self.invalidate_identity_cache();
    }
}

/// Result of evaluating one [`TelemetryEvent`].
#[derive(Clone, Debug, Default)]
pub struct EvalOutput {
    /// Canonical decision / tamper events produced for the event pipeline.
    pub events: Vec<Event>,
    /// Policy decision made, if any.
    pub decision: Option<Decision>,
    /// User-mode host-scoped DLL / hijack evaluation outcome for library loads (#104).
    pub dll_decision: Option<crate::enforce::dll::DllDecision>,
    /// Learning outcome, if a [`LearningRecorder`] was attached and invoked.
    pub learning: Option<Observed>,
}

/// Writing-process provenance recorded from `Kernel-File` events (#59, #60
/// `writer`, #70 `written_by_window_process`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileWriter {
    /// Writing process identity (`pid` + `created` timestamp).
    pub writer: ProcessKey,
    /// Normalised image path of the writing process, when known.
    pub writer_image: Option<String>,
    /// When the file was created, written, or renamed.
    pub written_at: UtcTime,
    /// Whether the writing process was observed/learned in the active
    /// learning window (#70 `written_by_window_process`).
    pub written_by_window_process: bool,
}

#[derive(Debug, Default)]
struct WriterTracker {
    entries: BTreeMap<String, (UtcTime, Option<FileWriter>)>,
    order: VecDeque<String>,
}

impl WriterTracker {
    fn record(&mut self, path: &str, time: UtcTime, writer: Option<FileWriter>) -> bool {
        let key = path.to_ascii_lowercase();
        if let Some(existing) = self.entries.get_mut(&key) {
            if time < existing.0 {
                return false;
            }
            if time == existing.0
                && existing.1.as_ref().map(|w| w.writer) != writer.as_ref().map(|w| w.writer)
            {
                existing.1 = None;
                return false;
            }
            *existing = (time, writer);
            return true;
        }
        while self.entries.len() >= MAX_TRACKED_FILE_WRITERS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (time, writer));
        true
    }

    fn get(&self, path: &str) -> Option<FileWriter> {
        self.entries.get(&path.to_ascii_lowercase())?.1.clone()
    }
}

#[derive(Clone, Copy, Debug)]
struct LogonGraceSession {
    started_at_micros: i64,
    shell_started: bool,
}

/// Counters maintained by [`ExecutionEvaluator`].
#[derive(Debug, Default)]
pub struct EvalCounters {
    /// Total execution / image-load evaluations performed.
    pub evaluated: AtomicU64,
    /// Decision events emitted to the sink.
    pub emitted: AtomicU64,
    /// Events refused by the sink.
    pub dropped: AtomicU64,
    /// `ImageMismatch` / masquerade tamper signals detected.
    pub image_mismatches: AtomicU64,
    /// `ParentSpoof` signals forwarded.
    pub parent_spoofs: AtomicU64,
    /// `Kernel-File` file activity events processed for writer provenance.
    pub file_events: AtomicU64,
    /// Process starts evaluated under an active `logon_grace` window (#68).
    pub logon_grace_applied: AtomicU64,
}

struct EngineClockAdapter<'a> {
    clock: &'a dyn Clock,
    trusted: bool,
}

impl engine::Clock for EngineClockAdapter<'_> {
    fn monotonic_micros(&self) -> u64 {
        self.clock.monotonic().0
    }

    fn trusted(&self) -> bool {
        self.trusted
    }
}

/// Evaluates live process starts and image loads against [`PolicyCache`] via
/// [`FileIdentifier`] + [`from_identity`], feeding [`LearningRecorder`] (#70)
/// and producing canonical decision/tamper events (#59, #318, #328).
pub struct ExecutionEvaluator {
    policy_cache: Arc<PolicyCache>,
    mode: Option<Arc<ModeController>>,
    trusted_time: Option<Arc<TrustedTime>>,
    learning: Option<Arc<LearningRecorder>>,
    inventory: Option<Arc<dyn InventoryObserver>>,
    dll_events: Option<DllEvents>,
    identifier: Arc<dyn FileIdentifier>,
    clock: Arc<dyn Clock + Send + Sync>,
    volumes: VolumeMap,
    variables: PathVariables,
    user_folders: Option<Arc<dyn UserFolderResolver>>,
    decision_feed: Option<Arc<crate::eventlog::ingest::EngineDecisionFeed>>,
    native_rules: Option<Arc<crate::native::events::NativeRules>>,
    dll_evaluator: Arc<crate::enforce::dll::DllEvaluator>,
    com_audit: Option<(
        Arc<crate::enforce::com::ComIndex>,
        Arc<Vec<crate::enforce::com::ComRule>>,
    )>,
    cwd_probe: Option<Arc<dyn ProcessCwdProbe>>,
    cache: Mutex<IdentityCache>,
    processes: Mutex<BTreeMap<ProcessKey, TrackedProcess>>,
    file_writers: Mutex<WriterTracker>,
    logon_grace: Mutex<BTreeMap<u32, LogonGraceSession>>,
    trace_seq: AtomicU64,
    counters: EvalCounters,
}

impl fmt::Debug for ExecutionEvaluator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionEvaluator")
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl ExecutionEvaluator {
    /// Creates a new [`ExecutionEvaluator`].
    #[must_use]
    pub fn new(
        policy_cache: Arc<PolicyCache>,
        identifier: Arc<dyn FileIdentifier>,
        clock: Arc<dyn Clock + Send + Sync>,
        volumes: VolumeMap,
        variables: PathVariables,
    ) -> Self {
        Self {
            policy_cache,
            mode: None,
            trusted_time: None,
            learning: None,
            inventory: None,
            dll_events: None,
            identifier,
            clock,
            volumes,
            variables,
            user_folders: None,
            decision_feed: None,
            native_rules: None,
            dll_evaluator: Arc::new(crate::enforce::dll::DllEvaluator::default()),
            com_audit: None,
            cwd_probe: None,
            cache: Mutex::new(IdentityCache::new(DEFAULT_IDENTITY_CACHE_CAPACITY)),
            processes: Mutex::new(BTreeMap::new()),
            file_writers: Mutex::new(WriterTracker::default()),
            logon_grace: Mutex::new(BTreeMap::new()),
            trace_seq: AtomicU64::new(1),
            counters: EvalCounters::default(),
        }
    }

    /// Attaches an [`InventoryObserver`] so executions, file writers, and
    /// policy verdicts join onto inventory records (#59, #60).
    #[must_use]
    pub fn with_inventory_observer(mut self, observer: Arc<dyn InventoryObserver>) -> Self {
        self.inventory = Some(observer);
        self
    }

    /// Overrides the library event emission filter (`DllEvents::None`,
    /// `DllEvents::UntrustedOnly`, or `DllEvents::All`) (#59). When omitted,
    /// the filter follows active policy `settings.dll_control`.
    #[must_use]
    pub const fn with_dll_events(mut self, dll_events: DllEvents) -> Self {
        self.dll_events = Some(dll_events);
        self
    }

    /// Clears the in-memory identity cache (for example when catalog files
    /// change in `CatRoot`/`CatRoot2`, #51, #60).
    pub fn invalidate_identity_cache(&self) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Attaches a [`ModeController`] so evaluation uses its live [`DeviceState`].
    #[must_use]
    pub fn with_mode(mut self, mode: Arc<ModeController>) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Attaches [`TrustedTime`] (ADR 0018) for trusted-time caching and
    /// learning triggers.
    #[must_use]
    pub fn with_trusted_time(mut self, trusted: Arc<TrustedTime>) -> Self {
        self.trusted_time = Some(trusted);
        self
    }

    /// Attaches a [`LearningRecorder`] (#70) so executions and loaded modules
    /// in learning mode produce `learning.item` events.
    #[must_use]
    pub fn with_learning(mut self, learning: Arc<LearningRecorder>) -> Self {
        self.learning = Some(learning);
        self
    }

    /// Attaches a per-user [`UserFolderResolver`] (#70) so live evaluation and
    /// scoped learning expand `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`
    /// and `%TEMP%` for the acting user SID rather than the service account.
    #[must_use]
    pub fn with_user_folders(mut self, resolver: Arc<dyn UserFolderResolver>) -> Self {
        self.user_folders = Some(resolver);
        self
    }

    /// Attaches a live [`ProcessCwdProbe`] so DLL search-order hijack checks (#104)
    /// compare against the working directory observed at image-load time rather than
    /// a potentially stale process start-time directory.
    #[must_use]
    pub fn with_cwd_probe(mut self, probe: Arc<dyn ProcessCwdProbe>) -> Self {
        self.cwd_probe = Some(probe);
        self
    }

    /// Leaves out decisions the deployed OS-native policy makes: the OS log
    /// has them, with whether the file ran.
    #[must_use]
    pub fn with_native_rules(mut self, rules: Arc<crate::native::events::NativeRules>) -> Self {
        self.native_rules = Some(rules);
        self
    }

    /// Whether `decision`, made under the policy `active`, would stop a file
    /// of this kind and the OS says so itself.
    fn os_reports(&self, active: &Active, kind: ObjectType, decision: &Decision) -> bool {
        let stops = matches!(
            decision.outcome(),
            PolicyOutcome::Blocked | PolicyOutcome::AllowedAudit
        ) && decision.would_have_been() != PolicyOutcome::PendingUser;
        let rule = decision.matched_rule().map(|r| r.rule_id);
        stops
            && self.native_rules.as_ref().is_some_and(|n| {
                n.os_decides(active.policy_version(), active.bundle_sha256(), kind, rule)
            })
    }

    /// Forwards Palisade execution/library/driver decisions `(pid, sha256, ts)`
    /// into the OS event-log ingestor's duplicate-suppression window (#207).
    #[must_use]
    pub fn with_decision_feed(
        mut self,
        feed: Arc<crate::eventlog::ingest::EngineDecisionFeed>,
    ) -> Self {
        self.decision_feed = Some(feed);
        self
    }

    /// Configures host-scoped DLL and hijack audit evaluation for the driver-absent
    /// user-mode image-load path (#104).
    #[must_use]
    pub fn with_dll_policy(mut self, config: crate::enforce::dll::DllPolicyConfig) -> Self {
        self.dll_evaluator = Arc::new(crate::enforce::dll::DllEvaluator::new(config));
        self
    }

    /// Configures user-mode COM `InprocServer32` audit attribution using `index` and `rules` (#107).
    #[must_use]
    pub fn with_com_audit(
        mut self,
        index: Arc<crate::enforce::com::ComIndex>,
        rules: Arc<Vec<crate::enforce::com::ComRule>>,
    ) -> Self {
        self.com_audit = Some((index, rules));
        self
    }

    /// Evicts entries from the in-memory file-identity cache under memory
    /// pressure (#65).
    pub fn shrink_caches(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .shrink()
    }

    /// Current UTC timestamp in whole seconds from the evaluator's clock.
    pub(crate) fn now_unix_secs(&self) -> i64 {
        self.clock.now_utc().0.div_euclid(1_000_000)
    }

    /// Resolves the lowercase SHA-256 hex digest for `path`, reusing and
    /// updating the version-validated identity cache whenever a strong file
    /// version is available (preserving cumulative tiers), and falling back to
    /// fresh Tier-1 hashing when no file version is available (#65).
    pub(crate) fn file_sha256(&self, path: &str) -> Option<String> {
        let admin_sids = AdminSids::default();
        let version = self.identifier.file_version(path);
        let active = self.policy_cache.current();
        let now_secs = self.now_unix_secs();
        let cache_key = version.as_ref().map(|stamp| IdentityCacheKey {
            path: path.to_owned(),
            pe_hint: None,
            version: Some((stamp.clone(), active.policy_version(), now_secs)),
        });
        let cached = cache_key.as_ref().and_then(|key| {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
        });
        let id = match cached {
            Some((tiers, id)) if tiers.contains(Tier::Hash) => id,
            Some((tiers, _)) => {
                let next_tiers = tiers.union(Tiers::only(Tier::Hash));
                let id = self.identifier.identify_version(
                    path,
                    next_tiers,
                    &admin_sids,
                    version.as_ref(),
                )?;
                if let Some(key) = cache_key {
                    self.cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, next_tiers, id.clone());
                }
                id
            }
            None => {
                let want = Tiers::only(Tier::Stat).union(Tiers::only(Tier::Hash));
                let id =
                    self.identifier
                        .identify_version(path, want, &admin_sids, version.as_ref())?;
                if let Some(key) = cache_key {
                    self.cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(key, want, id.clone());
                }
                id
            }
        };
        from_identity(&id, &self.volumes)
            .facts
            .get(PolicyField::HashSha256)
            .map(ToOwned::to_owned)
    }

    fn variables_for_user(&self, user_sid: Option<&str>) -> PathVariables {
        let Some(resolver) = &self.user_folders else {
            return self.variables.clone();
        };
        let folders = user_sid.and_then(|sid| resolver.resolve(sid).ok().flatten());
        apply_user_folders(&self.variables, folders.as_ref())
    }

    /// Evaluation counters.
    #[must_use]
    pub const fn counters(&self) -> &EvalCounters {
        &self.counters
    }

    /// Cache statistics `(hits, misses, entries)`.
    #[must_use]
    pub fn cache_stats(&self) -> (u64, u64, usize) {
        let g = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        (g.hits(), g.misses(), g.len())
    }

    /// The most recently observed writer process for `path` from `Kernel-File`,
    /// for `#60` inventory provenance and `#70` learning attribution.
    #[must_use]
    pub fn last_writer(&self, path: &str) -> Option<FileWriter> {
        self.file_writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
    }

    /// Records the logon timestamp for `session_id` (UTC microseconds) so
    /// optional `settings.logon_grace` can apply a bounded audit-only window
    /// for that session (#68).
    pub fn on_session_logon(&self, session_id: u32, at_micros: i64) {
        let mut sessions = self
            .logon_grace
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if sessions.len() >= MAX_LOGON_GRACE_SESSIONS
            && !sessions.contains_key(&session_id)
            && let Some(oldest) = sessions.keys().next().copied()
        {
            sessions.remove(&oldest);
        }
        sessions.insert(
            session_id,
            LogonGraceSession {
                started_at_micros: at_micros,
                shell_started: false,
            },
        );
    }

    /// Clears any tracked `logon_grace` state when `session_id` logs off or
    /// terminates (#68).
    pub fn on_session_logoff(&self, session_id: u32) {
        self.logon_grace
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&session_id);
    }

    /// Evaluates one [`TelemetryEvent`] end-to-end and returns the resulting
    /// canonical events, policy decision, and learning status.
    pub fn evaluate_event(&self, event: &TelemetryEvent) -> EvalOutput {
        match event {
            TelemetryEvent::ProcessStart { process, ancestry } => {
                self.handle_process_start(process, ancestry)
            }
            TelemetryEvent::ImageLoad(load) => self.handle_image_load(load),
            TelemetryEvent::FileActivity(activity) => self.handle_file_activity(activity),
            TelemetryEvent::ProcessStop { process, .. } => {
                if let Some(learning) = &self.learning {
                    learning.forget_process(process.key);
                }
                self.processes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&process.key);
                EvalOutput::default()
            }
            TelemetryEvent::ParentSpoof {
                child,
                parent_pid,
                creator,
            } => {
                self.counters.parent_spoofs.fetch_add(1, Ordering::Relaxed);
                let mut out = EvalOutput::default();
                let at =
                    Timestamp::from_unix_micros(self.clock.now_utc().0).unwrap_or(Timestamp::MIN);
                let msg = format!(
                    "Process pid={} was created by pid={} instead of recorded parent pid={}.",
                    child.pid, creator.pid, parent_pid
                );
                if let Some(mut e) = new_event(
                    EventType::AgentTamper,
                    EventOutcome::Info,
                    "parent_spoof",
                    &msg,
                    at,
                ) {
                    e.user = self
                        .processes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .get(child)
                        .and_then(|p| p.user.clone());
                    out.events.push(e);
                }
                out
            }
        }
    }

    fn handle_process_start(
        &self,
        process: &super::tree::ProcInfo,
        ancestry: &[ProcessKey],
    ) -> EvalOutput {
        let path = process
            .image_path_normalised
            .as_deref()
            .unwrap_or(&process.image_path);
        let at = Timestamp::from_unix_micros(process.key.created.0).unwrap_or(Timestamp::MIN);
        let active = self.policy_cache.current();
        let trusted_secs = self.trusted_now_secs();
        let mut state = self.device_state(&active, trusted_secs);
        let snap = active.policy();
        self.apply_logon_grace(
            &snap.policy().document().policy.settings,
            process.session_id,
            path,
            process.key.created.0,
            &mut state,
        );
        let view = PolicyView {
            snapshot: &snap,
            state: &state,
            revision: active.policy_version(),
            bundle_hash: active.bundle_sha256(),
            activation: active
                .learning_activation
                .as_ref()
                .filter(|_| process.observed_start),
            trusted_now: trusted_secs,
        };

        let user_vars = self.variables_for_user(process.token.user_sid.as_deref());

        let mut ancestors = Vec::new();
        let mut ancestor_keys = Vec::new();
        let mut parent_masquerading = false;
        // Follow the observed creator when it differs from the recorded
        // parent. Each process retains this chain after its ancestors exit.
        if !process.unresolved_creator
            && let Some(key) = process.creator.as_ref().or_else(|| ancestry.first())
            && let Some(parent) = self
                .processes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
        {
            parent_masquerading = parent.masquerading;
            if let Some(parent_path) = &parent.learning_path {
                ancestors = std::iter::once(parent_path)
                    .chain(&parent.ancestors)
                    .take(palisade_core::platform::MAX_ANCESTRY)
                    .cloned()
                    .collect();
            }
            ancestor_keys = std::iter::once(*key)
                .chain(parent.ancestor_keys.iter().copied())
                .take(palisade_core::platform::MAX_ANCESTRY)
                .collect();
        }
        let ancestor_strings: Vec<String> = ancestors.iter().map(ToString::to_string).collect();

        let user = super::output::process_user(process, process.session.clone());
        let mut context = user_context(&process.token, &active, state, trusted_secs);
        if process.is_service == Some(true) {
            context.user.is_service_account = Some(true);
        }
        if let Some(cmd) = process.command_line.text() {
            context.process = ProcessContext::with_command_line(cmd);
        }
        context.session = session_context(user.as_ref());

        let (identity, bridged, decision) = self.resolve_and_evaluate(
            &active,
            path,
            None,
            Some(ObjectType::Executable),
            &user_vars,
            &context,
            &view,
            Tiers::EMPTY,
        );

        let mut out = EvalOutput {
            events: Vec::new(),
            decision: decision.clone(),
            dll_decision: None,
            learning: None,
        };

        // Feed learning recorder with full bridged facts (#70) and masquerade
        // gating (#55, #69).
        let mut learned_revision = None;
        // Process filters consume plain strings, so only pass final paths
        // whose folding semantics those filters can represent.
        let learning_path = bridged
            .facts
            .path
            .as_ref()
            .filter(|p| {
                p.path.is_resolved()
                    && !p.case_sensitive_dir
                    && !p.fold_unknown
                    && !p.short_name_unresolved
            })
            .map(|p| Arc::<str>::from(p.path.as_str()));
        let self_masquerade = identity.as_ref().map(|id| id.masquerade.score);
        let masquerading =
            parent_masquerading || self_masquerade.is_some_and(|s| s >= MASQUERADE_THRESHOLD);
        let effective_masquerade_score = if masquerading {
            Some(self_masquerade.unwrap_or(0).max(MASQUERADE_THRESHOLD))
        } else {
            self_masquerade
        };
        if let Some(learning) = &self.learning {
            let started_in_learning = self
                .device_state(&active, Some(process.key.created.0.div_euclid(1_000_000)))
                .mode
                == palisade_policy::model::Mode::Learning;
            if started_in_learning {
                let registered = learning_path.as_deref().is_some_and(|final_path| {
                    learning.register_window_process(
                        &view,
                        process.key,
                        final_path,
                        Some(&ancestor_strings),
                        &ancestor_keys,
                        &user_vars,
                    )
                });
                tracing::debug!(
                    revision = view.revision,
                    pid = process.key.pid,
                    created_us = process.key.created.0,
                    verified_path = learning_path.is_some(),
                    registered,
                    "learning process registration"
                );
            }
            let obs = Observation {
                object_type: ObjectType::Executable,
                facts: bridged.facts.clone(),
                variables: user_vars,
                user_sid: process.token.user_sid.clone(),
                ancestors: Some(ancestor_strings),
                loaded_by_learned: false,
                written_by_window_process: false,
                catalogue_match: false,
                masquerade_score: effective_masquerade_score,
                at,
            };
            let (status, learned) = learning.record(&view, &obs, || {
                decision.as_ref().is_some_and(Decision::learning_candidate)
            });
            if learned && started_in_learning && learning_path.is_some() {
                learning.learned_process(view.revision, process.key);
            }
            learned_revision = learned.then_some(view.revision);
            out.learning = Some(status);
        }

        let host_sha256 = bridged
            .facts
            .get(PolicyField::HashSha256)
            .and_then(parse_sha256_hex);
        let host_publisher = identity.as_ref().and_then(|id| {
            id.trusted_signer()
                .and_then(|s| s.publisher_dn.clone().or_else(|| s.publisher_name.clone()))
        });
        let approved_by_strong_identity = decision
            .as_ref()
            .is_some_and(|d| rule_authorizes_by_strong_identity(snap.policy().document(), d));

        self.track_process(
            process.key,
            TrackedProcess {
                image_path: Arc::from(path),
                learning_path,
                sha256: host_sha256,
                publisher: host_publisher,
                approved_by_strong_identity,
                image_checksum: process.image_checksum,
                time_date_stamp: process.time_date_stamp,
                process_context: context.process,
                is_service_account: context.user.is_service_account,
                ancestors,
                ancestor_keys,
                token: Arc::new(process.token.clone()),
                user: user.clone(),
                learned_revision,
                masquerading,
            },
        );

        if let Some(observer) = &self.inventory {
            observer.on_execution(path, process.key.created);
            if let Some(dec) = &decision {
                let eval = PolicyEvalSummary {
                    policy_version: active.policy_version(),
                    outcome: format!("{:?}", dec.outcome()).to_ascii_lowercase(),
                    rule_id: dec.matched_rule().map(|r| r.rule_id.to_string()),
                    evaluated_at_micros: process.key.created.0,
                };
                observer.on_policy_eval(path, &eval);
            }
        }

        if let Some(dec) = decision.filter(|d| !self.os_reports(&active, ObjectType::Executable, d))
            && let Some(mut ev) = build_decision_event(
                EventType::ExecDecision,
                ObjectType::Executable,
                &active,
                &dec,
                &bridged.facts,
                Some(path),
                at,
            )
        {
            if let Some(ref mut file) = ev.file
                && file.package_name.is_none()
                && let Some(ref pfn) = process.package_full_name
            {
                file.package_name = Name::new(pfn.clone()).ok();
            }
            ev.process = Some(start_with_ancestry(process, ancestry));
            ev.user = user.clone();
            out.events.push(ev);
        }

        if let Some(id) = identity
            .as_ref()
            .filter(|id| id.masquerade.score >= MASQUERADE_THRESHOLD)
        {
            let kinds: BTreeSet<_> = id.masquerade.reasons.iter().map(|r| r.kind()).collect();
            let reasons = kinds.into_iter().collect::<Vec<_>>().join(", ");
            let message = format!(
                "Image identity score {}/100. Findings: {reasons}.",
                id.masquerade.score
            );
            if let Some(mut ev) = new_event(
                EventType::AgentTamper,
                EventOutcome::Info,
                "masquerade",
                &message,
                at,
            ) {
                ev.process = Some(start_with_ancestry(process, ancestry));
                ev.file = Some(File {
                    path_normalised: LongText::new(path).ok(),
                    object_type: Some(ObjectType::Executable),
                    ..File::default()
                });
                self.counters
                    .image_mismatches
                    .fetch_add(1, Ordering::Relaxed);
                ev.user = user;
                out.events.push(ev);
            }
        }

        out
    }

    fn handle_file_activity(&self, activity: &FileActivity) -> EvalOutput {
        self.counters.file_events.fetch_add(1, Ordering::Relaxed);
        let path = activity
            .path_normalised
            .as_deref()
            .unwrap_or(&activity.path);
        // Identity reads by this agent also produce Kernel-File open records.
        if activity.writer_pid == std::process::id() && activity.operation == FileOperation::Create
        {
            return EvalOutput::default();
        }
        let writer = activity
            .writer
            .filter(|key| key.pid == activity.writer_pid && key.created <= activity.time);
        let mut writers = self
            .file_writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if activity.operation == FileOperation::Delete {
            writers.record(path, activity.time, None);
            return EvalOutput::default();
        }
        if activity.operation == FileOperation::Rename
            && let Some(previous) = activity
                .previous_path_normalised
                .as_deref()
                .or(activity.previous_path.as_deref())
        {
            writers.record(previous, activity.time, None);
        }
        let provenance = writer.map(|key| FileWriter {
            writer: key,
            writer_image: activity.writer_image.clone(),
            written_at: activity.time,
            written_by_window_process: false,
        });
        if !writers.record(path, activity.time, provenance) {
            return EvalOutput::default();
        }
        drop(writers);
        if let Some(observer) = &self.inventory
            && matches!(
                activity.operation,
                FileOperation::Create | FileOperation::Write
            )
            && let Some(key) = writer
            && let Some(writer_image) = activity.writer_image.as_ref()
        {
            let user_sid = self
                .processes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key)
                .and_then(|p| p.token.user_sid.clone());
            observer.on_writer(
                path,
                &WriterProcess {
                    pid: key.pid,
                    created_micros: key.created.0,
                    image_path: writer_image.clone(),
                    user_sid,
                },
            );
        }
        // Kernel-File Create includes ordinary read opens. Rename identifies
        // the mover, which need not be the process that wrote the bytes.
        if activity.operation != FileOperation::Write
            || !activity.io_size.is_some_and(|size| size > 0)
        {
            return EvalOutput::default();
        }
        let (Some(key), Some(at)) = (writer, Timestamp::from_unix_micros(activity.time.0)) else {
            return EvalOutput::default();
        };
        self.evaluate_file_write(key, path, None, false, at)
    }

    fn handle_image_load(&self, load: &ImageLoad) -> EvalOutput {
        let path = load
            .image_path_normalised
            .as_deref()
            .unwrap_or(&load.image_path);
        let at = Timestamp::from_unix_micros(load.time.0).unwrap_or(Timestamp::MIN);
        let mut out = EvalOutput::default();

        let tracked = load.process.and_then(|key| {
            self.processes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&key)
                .cloned()
        });

        // #59 image-hijack detection: an Executable image load whose path or
        // PE header checksum/timestamp disagrees with the process's start record.
        // The loader also maps the OS's own hotpatch for the main image, which
        // is a second file by design.
        if load.kind == ImageKind::Executable
            && let Some(ref proc_rec) = tracked
            && !is_os_hotpatch_in(
                &proc_rec.image_path,
                path,
                self.variables.get(PathVariable::Windir),
            )
        {
            let path_mismatch = !proc_rec.image_path.eq_ignore_ascii_case(path);
            let checksum_mismatch = proc_rec
                .image_checksum
                .is_some_and(|c| c != 0 && load.checksum != 0 && c != load.checksum);
            let timestamp_mismatch = proc_rec
                .time_date_stamp
                .is_some_and(|t| t != 0 && load.time_date_stamp != 0 && t != load.time_date_stamp);
            if path_mismatch || checksum_mismatch || timestamp_mismatch {
                self.counters
                    .image_mismatches
                    .fetch_add(1, Ordering::Relaxed);
                let msg = if path_mismatch {
                    format!(
                        "Loaded executable image `{path}` disagrees with process start image `{}`.",
                        proc_rec.image_path
                    )
                } else {
                    format!(
                        "Loaded executable image `{path}` PE header (checksum={:#x}, timestamp={:#x}) disagrees with process start record.",
                        load.checksum, load.time_date_stamp
                    )
                };
                if let Some(mut ev) = new_event(
                    EventType::AgentTamper,
                    EventOutcome::Info,
                    "image_mismatch",
                    &msg,
                    at,
                ) {
                    ev.user = load.user.as_deref().cloned();
                    out.events.push(ev);
                }
            }
        }

        let (object_type, event_type) = match load.kind {
            ImageKind::Driver => (ObjectType::Driver, EventType::DriverDecision),
            ImageKind::Library => (ObjectType::Library, EventType::LibraryDecision),
            ImageKind::Executable => (ObjectType::Executable, EventType::ExecDecision),
        };

        let active = self.policy_cache.current();
        let trusted_secs = self.trusted_now_secs();
        let state = self.device_state(&active, trusted_secs);
        let snap = active.policy();
        let view = PolicyView {
            snapshot: &snap,
            state: &state,
            revision: active.policy_version(),
            bundle_hash: active.bundle_sha256(),
            activation: active.learning_activation.as_ref(),
            trusted_now: trusted_secs,
        };
        let reported_sid = load
            .user
            .as_deref()
            .and_then(|u| u.sid.as_ref())
            .map(ToString::to_string);
        let mut context = tracked
            .as_ref()
            .filter(|p| {
                reported_sid
                    .as_ref()
                    .is_none_or(|sid| p.token.user_sid.as_ref() == Some(sid))
            })
            .map_or_else(EvaluationContext::default, |p| {
                user_context(&p.token, &active, state, trusted_secs)
            });
        if let Some(sid) = reported_sid {
            context.user.sid = Some(sid);
        }
        context.session = session_context(load.user.as_deref());
        let user_sid = context.user.sid.clone();
        let pe_hint = if load.checksum != 0 || load.time_date_stamp != 0 {
            Some((load.checksum, load.time_date_stamp))
        } else {
            None
        };

        let user_vars = self.variables_for_user(user_sid.as_deref());
        let extra_tiers = if load.kind == ImageKind::Library {
            let host_is_elevated_or_system = tracked.as_ref().is_some_and(|p| {
                p.token.elevated == Some(true) || p.token.is_system() == Some(true)
            });
            let host_approved_by_strong_identity = tracked
                .as_ref()
                .is_some_and(|p| p.approved_by_strong_identity);
            self.dll_evaluator
                .required_library_tiers(
                    host_is_elevated_or_system,
                    host_approved_by_strong_identity,
                )
                .union(com_audit_required_tiers(self.com_audit.as_ref(), path))
        } else {
            Tiers::EMPTY
        };
        let (identity, bridged, decision) = self.resolve_and_evaluate(
            &active,
            path,
            pe_hint,
            Some(object_type),
            &user_vars,
            &context,
            &view,
            extra_tiers,
        );

        if let Some(learning) = &self.learning {
            let self_masquerade = identity.as_ref().map(|id| id.masquerade.score);
            let proc_masquerading = tracked.as_ref().is_some_and(|p| p.masquerading);
            let effective_masquerade_score = if proc_masquerading {
                Some(self_masquerade.unwrap_or(0).max(MASQUERADE_THRESHOLD))
            } else {
                self_masquerade
            };
            let obs = Observation {
                object_type,
                facts: bridged.facts.clone(),
                variables: user_vars,
                loaded_by_learned: tracked.as_ref().is_some_and(|p| {
                    p.learned_revision == Some(view.revision) && user_sid == p.token.user_sid
                }),
                written_by_window_process: false,
                catalogue_match: false,
                masquerade_score: effective_masquerade_score,
                user_sid,
                ancestors: tracked.as_ref().map(|p| {
                    std::iter::once(&p.image_path)
                        .chain(&p.ancestors)
                        .map(ToString::to_string)
                        .collect()
                }),
                at,
            };
            out.learning = Some(
                learning
                    .record(&view, &obs, || {
                        decision.as_ref().is_some_and(Decision::learning_candidate)
                    })
                    .0,
            );
        }

        let emit_decision = if load.kind == ImageKind::Library {
            let mode = self.dll_events.unwrap_or_else(|| {
                MonitorSettings::from_policy(&snap.policy().document().policy.settings).dll_events
            });
            match mode {
                DllEvents::None => false,
                DllEvents::All => true,
                DllEvents::UntrustedOnly => {
                    // Fail closed (ADR 0018): suppress a library decision ONLY
                    // when policy explicitly allowed it AND the file carries a
                    // verified trusted signature without masquerade signals.
                    let allowed = decision
                        .as_ref()
                        .is_some_and(|d| d.outcome() == PolicyOutcome::Allowed);
                    let trusted_sig = identity
                        .as_ref()
                        .is_some_and(|id| id.trusted_signer().is_some());
                    let clean_masquerade = identity
                        .as_ref()
                        .is_none_or(|id| id.masquerade.score < MASQUERADE_THRESHOLD);
                    !(allowed && trusted_sig && clean_masquerade)
                }
            }
        } else {
            true
        };

        if emit_decision
            && let Some(ref dec) = decision
            && !self.os_reports(&active, object_type, dec)
            && let Some(mut ev) = build_decision_event(
                event_type,
                object_type,
                &active,
                dec,
                &bridged.facts,
                Some(path),
                at,
            )
        {
            ev.process = load.process.map(|key| palisade_proto::events::Process {
                pid: Some(key.pid),
                process_key: Name::new(super::tree::key_text(key)).ok(),
                ..Default::default()
            });
            ev.user = load.user.as_deref().cloned();
            out.events.push(ev);
        }

        // Driver-absent user-mode DLL audit path (#104): evaluate host-scoped DLL
        // rules, elevated-process writable-library hijacks, and search-order hijacks
        // directly in user mode without deferring to the kernel driver. Always emits
        // audit-only findings (`EventOutcome::Audited`, `EventMode::Audit`).
        if load.kind == ImageKind::Library {
            let host_info = build_dll_host_info(load.process, tracked.as_ref());
            // Use the working directory observed at image-load time (when a live
            // `ProcessCwdProbe` is attached), never the start-time `ProcInfo::cwd`
            // which may be stale after `SetCurrentDirectory`.
            let load_time_cwd = load
                .process
                .and_then(|key| self.cwd_probe.as_ref()?.current_dir(key));
            let lib_req = build_dll_load_request(
                path,
                &host_info.image_path,
                load_time_cwd.as_deref(),
                identity.as_ref(),
                &bridged.facts,
            );
            let dll_dec = self.dll_evaluator.evaluate(&host_info, &lib_req);
            let has_actionable_audit = !dll_dec.audit_findings.is_empty()
                || matches!(
                    dll_dec.reason,
                    crate::enforce::dll::DllDecisionReason::BlocklistDeny
                        | crate::enforce::dll::DllDecisionReason::ExplicitDeny
                        | crate::enforce::dll::DllDecisionReason::ElevatedHijackBlocked
                        | crate::enforce::dll::DllDecisionReason::SearchOrderHijackBlocked
                );
            if has_actionable_audit {
                let msg = format_dll_audit_message(path, &host_info.image_path, &dll_dec);
                if let Some(mut ev) = new_event(
                    EventType::LibraryDecision,
                    EventOutcome::Audited,
                    "dll_audit_finding",
                    &msg,
                    at,
                ) {
                    ev.mode = Some(EventMode::Audit);
                    ev.file = Some(File {
                        path_normalised: LongText::new(path).ok(),
                        object_type: Some(ObjectType::Library),
                        ..File::default()
                    });
                    ev.process = load.process.map(|key| palisade_proto::events::Process {
                        pid: Some(key.pid),
                        process_key: Name::new(super::tree::key_text(key)).ok(),
                        image_path_normalised: LongText::new(host_info.image_path.as_str()).ok(),
                        ..Default::default()
                    });
                    ev.user = load
                        .user
                        .as_deref()
                        .cloned()
                        .or_else(|| tracked.as_ref().and_then(|p| p.user.clone()));
                    out.events.push(ev);
                }
            }

            // Optional COM InprocServer32 candidate-registration audit attribution (#107).
            // Because an ETW `ImageLoad` cannot identify which COM registration triggered
            // the DLL load, emit candidate-registration audits tagged with hive and AppID
            // rather than asserting a specific activation denial.
            if let Some((ref com_index, ref com_rules)) = self.com_audit {
                let provider = crate::enforce::com::infer_com_provider(&host_info.image_path);
                for reg in com_index.registrations_for_server_path(path) {
                    let com_req = crate::enforce::com::ComActivationRequest {
                        clsid: reg.clsid.clone(),
                        appid: reg.appid.clone(),
                        display_name: reg.display_name.clone(),
                        server_binary_path: Some(path.to_owned()),
                        server_binary_sha256: lib_req.sha256,
                        server_binary_publisher: lib_req.publisher.clone(),
                        host_process: host_info.image_path.clone(),
                        provider,
                    };
                    let (verdict, rule_id) =
                        crate::enforce::com::evaluate_com_activation(com_rules, &com_req);
                    if verdict == palisade_core::driver_abi::VerdictAction::Deny {
                        let hive_label = match reg.hive {
                            crate::enforce::com::RegistryHive::Hklm => "HKLM",
                            crate::enforce::com::RegistryHive::Hkcu => "HKCU",
                        };
                        let appid_label = reg.appid.as_deref().unwrap_or("none");
                        let msg = format!(
                            "COM InprocServer32 candidate registration audit: CLSID {} (hive={hive_label}, appid={appid_label}, server={path}) loaded by `{}` matches denying COM policy (rule={:?}); image load cannot prove the governing registration.",
                            reg.clsid, host_info.image_path, rule_id
                        );
                        if let Some(mut ev) = new_event(
                            EventType::ComDecision,
                            EventOutcome::Audited,
                            "com_candidate_audit",
                            &msg,
                            at,
                        ) {
                            ev.mode = Some(EventMode::Audit);
                            ev.file = Some(File {
                                path_normalised: LongText::new(path).ok(),
                                object_type: Some(ObjectType::Library),
                                ..File::default()
                            });
                            ev.process = load.process.map(|key| palisade_proto::events::Process {
                                pid: Some(key.pid),
                                process_key: Name::new(super::tree::key_text(key)).ok(),
                                ..Default::default()
                            });
                            ev.user = load
                                .user
                                .as_deref()
                                .cloned()
                                .or_else(|| tracked.as_ref().and_then(|p| p.user.clone()));
                            out.events.push(ev);
                        }
                    }
                }
            }

            out.dll_decision = Some(dll_dec);
        }

        out.decision = decision;
        out
    }

    /// Evaluates a file write reported by Kernel-File / USN tracking during
    /// an active learning window (#70).
    ///
    /// Files written by a scoped installer process or its verified descendants
    /// are identified, evaluated against policy and scope/location rules, and
    /// recorded with `written_by_window_process = true`. Unrelated concurrent
    /// writers are excluded with [`Observed::OutOfScope`]. Pass `None` when
    /// the source has no object type so the opened file supplies it.
    pub fn evaluate_file_write(
        &self,
        writer: ProcessKey,
        path: &str,
        object_type: impl Into<Option<ObjectType>>,
        catalogue_match: bool,
        at: Timestamp,
    ) -> EvalOutput {
        let known_type = object_type.into();
        let Some(learning) = &self.learning else {
            return EvalOutput::default();
        };
        let skipped = |status| EvalOutput {
            learning: Some(status),
            ..EvalOutput::default()
        };
        if writer.pid == std::process::id() || writer.created.0 > at.unix_micros() {
            return skipped(Observed::OutOfScope);
        }
        let active = self.policy_cache.current();
        let trusted_secs = self.trusted_now_secs();
        let state = self.device_state(&active, trusted_secs);
        let snap = active.policy();
        let view = PolicyView {
            snapshot: &snap,
            state: &state,
            revision: active.policy_version(),
            bundle_hash: active.bundle_sha256(),
            activation: active.learning_activation.as_ref(),
            trusted_now: trusted_secs,
        };
        if state.mode != palisade_policy::model::Mode::Learning
            || self
                .device_state(&active, Some(at.unix_micros().div_euclid(1_000_000)))
                .mode
                != palisade_policy::model::Mode::Learning
        {
            return skipped(Observed::Skipped);
        }
        if learning.open(&view) && !learning.is_window_process(writer) {
            return skipped(Observed::OutOfScope);
        }
        let Some(proc_rec) = self
            .processes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&writer)
            .cloned()
        else {
            return skipped(Observed::OutOfScope);
        };
        let user_vars = self.variables_for_user(proc_rec.token.user_sid.as_deref());
        learning.witnessed_write(&view, path, &user_vars, at);
        if !learning.open_at(&view, at) {
            return skipped(Observed::Skipped);
        }
        if !learning.is_window_process(writer) {
            return skipped(Observed::OutOfScope);
        }
        let Some(writer_path) = proc_rec.learning_path.as_ref() else {
            return skipped(Observed::OutOfScope);
        };
        if let Some((_, Some(current))) = self
            .file_writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .get_mut(&path.to_ascii_lowercase())
            && current.writer == writer
            && current.written_at.0 == at.unix_micros()
        {
            current.written_by_window_process = true;
        }
        let mut context = user_context(&proc_rec.token, &active, state, trusted_secs);
        context.process = proc_rec.process_context.clone();
        context.user.is_service_account = proc_rec.is_service_account;
        context.session = session_context(proc_rec.user.as_ref());
        let (identity, bridged, decision) = self.resolve_and_evaluate(
            &active,
            path,
            None,
            known_type,
            &user_vars,
            &context,
            &view,
            Tiers::EMPTY,
        );
        let object_type = known_type.or_else(|| written_object_type(identity.as_ref()?));
        tracing::trace!(
            pid = writer.pid, at_us = at.unix_micros(), identified = identity.is_some(),
            typed = object_type.is_some(), sha256 = bridged.facts.get(PolicyField::HashSha256),
            path_id = %super::diagnostic_path_id(path), "learning write identity"
        );
        let Some(object_type) = object_type else {
            return EvalOutput::default();
        };
        if bridged.facts.get(PolicyField::HashSha256).is_none() {
            return EvalOutput::default();
        }
        let writer_ancestry: Vec<String> = std::iter::once(writer_path)
            .chain(&proc_rec.ancestors)
            .map(ToString::to_string)
            .collect();
        let obs = Observation {
            object_type,
            facts: bridged.facts,
            variables: user_vars,
            user_sid: proc_rec.token.user_sid.clone(),
            ancestors: Some(writer_ancestry),
            loaded_by_learned: false,
            written_by_window_process: true,
            catalogue_match,
            masquerade_score: if proc_rec.masquerading {
                Some(MASQUERADE_THRESHOLD)
            } else {
                identity.as_ref().map(|id| id.masquerade.score)
            },
            at,
        };
        // Identification may span the deadline or an active policy swap.
        let trusted_secs = self.trusted_now_secs();
        let state = self.device_state(&active, trusted_secs);
        let view = PolicyView {
            state: &state,
            trusted_now: trusted_secs,
            ..view
        };
        let current = self.policy_cache.current();
        if current.policy_version() != view.revision
            || current.bundle_sha256() != view.bundle_hash
            || !learning.open_at(&view, at)
        {
            return skipped(Observed::Skipped);
        }
        let (status, _) = learning.record_file_write(&view, Some(writer), &obs, || {
            decision.as_ref().is_some_and(Decision::learning_candidate)
        });
        tracing::debug!(
            revision = view.revision,
            writer_pid = writer.pid,
            sha256 = obs.facts.get(PolicyField::HashSha256),
            ?status,
            "learning write assessment"
        );
        EvalOutput {
            events: Vec::new(),
            decision,
            dll_decision: None,
            learning: Some(status),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "internal evaluation helper")]
    fn resolve_and_evaluate(
        &self,
        active: &Active,
        path: &str,
        pe_hint: Option<(u32, u32)>,
        known_type: Option<ObjectType>,
        variables: &PathVariables,
        context: &EvaluationContext,
        view: &PolicyView<'_>,
        extra_tiers: Tiers,
    ) -> (
        Option<FileIdentity>,
        crate::facts::Bridged,
        Option<Decision>,
    ) {
        self.counters.evaluated.fetch_add(1, Ordering::Relaxed);
        let state = view.state;
        let trusted = view.trusted_now.is_some();
        let snap = view.snapshot;
        let settings = &snap.policy().document().policy.settings;
        let Ok(admin_sids) = admin_sids_from_policy(settings) else {
            // Fail closed if policy has a malformed admin SID.
            tracing::error!("malformed admin_sids in active policy; failing closed");
            let empty = crate::facts::Bridged::default();
            let Some(object_type) = known_type else {
                return (None, empty, None);
            };
            let req = empty.request(object_type, variables, context, state, self.next_trace_id());
            let adapter = EngineClockAdapter {
                clock: self.clock.as_ref(),
                trusted,
            };
            let decision = extract_decision(active.evaluate(&req, &adapter).outcome);
            return (None, empty, decision);
        };

        let version = self
            .identifier
            .file_version(path)
            .filter(|key| !key.is_weak());
        // Mounts can change while the file's strong version stays the same.
        // Keep checking that version on every open, but sample volume facts anew.
        let collecting = self.learning.as_ref().is_some_and(|r| {
            r.open(view)
                || (known_type == Some(ObjectType::Executable)
                    && r.may_trigger_start(view, path, variables))
        });
        let refresh_volume = collecting
            || snap
                .evaluator()
                .required_facts()
                .reads
                .intersects(FactSet::VOLUME);
        let cache_key =
            version
                .as_ref()
                .filter(|_| !refresh_volume)
                .map(|stamp| IdentityCacheKey {
                    path: path.to_owned(),
                    pe_hint,
                    version: Some((
                        stamp.clone(),
                        active.policy_version(),
                        self.clock.now_utc().0.div_euclid(1_000_000),
                    )),
                });
        let cached = cache_key.as_ref().and_then(|key| {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
        });
        let mut dirty = cached.is_none();
        // A policy without hash rules may decide at Stat. Learning still
        // needs a content identity for upload and fresh location evidence.
        let mut initial = Tiers::only(Tier::Stat);
        if collecting {
            initial.insert(Tier::Classify);
            initial.insert(Tier::Hash);
            initial.insert(Tier::Context);
            if snap
                .policy()
                .document()
                .policy
                .mode_options
                .learning
                .as_ref()
                .is_some_and(|scope| scope.signed_only)
            {
                initial.insert(Tier::Trust);
            }
        }
        let (mut have_tiers, mut identity) = match cached {
            Some((tiers, id)) => (tiers, Some(id)),
            None => (
                initial,
                self.identifier
                    .identify_version(path, initial, &admin_sids, version.as_ref()),
            ),
        };
        let adapter = EngineClockAdapter {
            clock: self.clock.as_ref(),
            trusted,
        };
        let trace_id = self.next_trace_id();
        let mut bridged = identity
            .as_ref()
            .map(|id| from_identity(id, &self.volumes))
            .unwrap_or_default();

        let decision = 'evaluate: {
            for _ in 0..MAX_EVAL_ROUNDS {
                let Some(object_type) =
                    known_type.or_else(|| written_object_type(identity.as_ref()?))
                else {
                    break 'evaluate None;
                };
                let req = bridged.request(object_type, variables, context, state, trace_id);
                let verdict = active.evaluate(&req, &adapter);
                match verdict.outcome {
                    EngineOutcome::Decided(decided) => {
                        break 'evaluate decided.map(|d| (*d).clone());
                    }
                    EngineOutcome::TimedOut { decision, .. } => {
                        break 'evaluate Some(decision);
                    }
                    EngineOutcome::NeedFacts(need) => {
                        let want = tiers_for_fact_set(need.0);
                        let to_fetch = missing_tiers(have_tiers, want);
                        if to_fetch == Tiers::EMPTY {
                            // Already computed those tiers; mark them computed so
                            // absent fields read as unknown (fail closed).
                            bridged.computed |= need.0;
                            continue;
                        }
                        let next_tiers = have_tiers.union(to_fetch);
                        // Every escalation requests the cumulative set of tiers from the
                        // same file version. Drop prior facts if that object disappears.
                        identity = self.identifier.identify_version(
                            path,
                            next_tiers,
                            &admin_sids,
                            version.as_ref(),
                        );
                        have_tiers = next_tiers;
                        bridged = identity
                            .as_ref()
                            .map(|id| from_identity(id, &self.volumes))
                            .unwrap_or_default();
                        bridged.computed |= need.0;
                        dirty = true;
                    }
                }
            }

            // Bounded-loop fallback: mark all remaining facts computed and decide
            // once so we never spin and always fail closed.
            let Some(object_type) = known_type.or_else(|| written_object_type(identity.as_ref()?))
            else {
                break 'evaluate None;
            };
            bridged.computed = FactSet::ALL;
            let req = bridged.request(object_type, variables, context, state, trace_id);
            extract_decision(active.evaluate(&req, &adapter).outcome)
        };
        // Acquire any additional identity tiers required by host-scoped DLL
        // rules or COM audit rules independently of the main policy's lazy
        // tier decision (#104, #107).
        let mut post_tiers = extra_tiers;
        if known_type == Some(ObjectType::Executable) {
            let host_strong = decision
                .as_ref()
                .is_some_and(|d| rule_authorizes_by_strong_identity(snap.policy().document(), d));
            post_tiers = post_tiers.union(self.dll_evaluator.required_host_tiers(host_strong));
        }
        let missing_extra = missing_tiers(have_tiers, post_tiers);
        let mut decision = decision;
        if identity.is_some() && missing_extra != Tiers::EMPTY {
            let next_tiers = have_tiers.union(missing_extra);
            if let Some(sup_id) =
                self.identifier
                    .identify_version(path, next_tiers, &admin_sids, version.as_ref())
            {
                let mut sup_bridged = from_identity(&sup_id, &self.volumes);
                sup_bridged.computed |= bridged.computed;
                // Re-evaluate against the final identity snapshot so `decision`,
                // `build_decision_event`, and process tracking always reflect the
                // same file facts (preserving Allow when the file is unchanged).
                if let Some(object_type) = known_type.or_else(|| written_object_type(&sup_id)) {
                    let req = sup_bridged.request(object_type, variables, context, state, trace_id);
                    if let Some(updated_dec) =
                        extract_decision(active.evaluate(&req, &adapter).outcome)
                    {
                        decision = Some(updated_dec);
                    }
                }
                identity = Some(sup_id);
                have_tiers = next_tiers;
                bridged = sup_bridged;
                dirty = true;
            }
            // If the supplemental read returns `None` (e.g. file vanished or version
            // changed after policy evaluation), preserve the policy-established
            // `identity`, `bridged` (including its authorization hash), and `decision`,
            // leaving unavailable supplemental facts absent/unknown rather than clearing
            // established policy identity.
        }
        if dirty && let (Some(key), Some(id)) = (cache_key, &identity) {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, have_tiers, id.clone());
        }
        if let Some(dec) = decision.as_ref() {
            let object_bytes = bridged
                .facts
                .get(PolicyField::HashSha256)
                .unwrap_or(path)
                .as_bytes();
            let at_secs = self.clock.now_utc().0.div_euclid(1_000_000);
            active.counters().record(
                dec,
                object_bytes,
                palisade_policy::model::Timestamp(at_secs),
            );
        }
        (identity, bridged, decision)
    }

    fn device_state(&self, active: &Active, trusted: Option<i64>) -> DeviceState {
        let snapshot = active.policy();
        let policy = &snapshot.policy().document().policy;
        if let Some(controller) = &self.mode {
            return controller.observation_state(policy, trusted);
        }
        let mut state = DeviceState::of(policy);
        state.mode = palisade_policy::mode::time_box::base_mode(policy, trusted).0;
        state
    }

    fn trusted_now_secs(&self) -> Option<i64> {
        match &self.mode {
            Some(mode) => mode.trusted_now(),
            None => self
                .trusted_time
                .as_ref()
                .and_then(|t| t.now_secs(self.clock.monotonic())),
        }
    }

    fn next_trace_id(&self) -> TraceId {
        let seq = self.trace_seq.fetch_add(1, Ordering::Relaxed);
        let mut bytes = [0u8; 16];
        bytes[8..16].copy_from_slice(&seq.to_be_bytes());
        TraceId(bytes)
    }

    fn track_process(&self, key: ProcessKey, info: TrackedProcess) {
        let mut procs = self
            .processes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if procs.len() >= MAX_TRACKED_PROCESSES
            && let Some(oldest) = procs.keys().next().copied()
        {
            procs.remove(&oldest);
            if let Some(learning) = &self.learning {
                learning.forget_process(oldest);
            }
        }
        procs.insert(key, info);
    }

    /// Applies optional `settings.logon_grace` for `session_id`: caps the
    /// effective mode to [`Mode::Audit`] for the bounded grace window while
    /// leaving lockdown, mandatory rule sets, and `AlwaysEnforce` denies
    /// enforced (#68).
    fn apply_logon_grace(
        &self,
        settings: &palisade_policy::model::PolicySettings,
        session_id: Option<u32>,
        path: &str,
        at_micros: i64,
        state: &mut DeviceState,
    ) -> bool {
        let Some(grace) = settings.logon_grace.as_ref().filter(|g| g.enabled) else {
            return false;
        };
        let Some(session_id) = session_id else {
            return false;
        };
        let max_micros = i64::from(grace.max_duration_secs.clamp(1, 300)).saturating_mul(1_000_000);
        let mut sessions = self
            .logon_grace
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = sessions.get_mut(&session_id) else {
            return false;
        };
        let elapsed = at_micros.checked_sub(entry.started_at_micros);
        if entry.shell_started {
            return false;
        }
        if !elapsed.is_some_and(|e| (0..=max_micros).contains(&e)) {
            if elapsed.is_some_and(|e| e > max_micros) {
                sessions.remove(&session_id);
            }
            return false;
        }
        if grace.end_on_shell_start && is_shell_image(path) {
            entry.shell_started = true;
        }
        drop(sessions);
        // Cap only the device mode to Audit: lockdown, mandatory rule sets, and
        // AlwaysEnforce denies still enforce inside `palisade_policy::mode::resolve`.
        state.mode = palisade_policy::mode::capped(state.mode, palisade_policy::model::Mode::Audit);
        self.counters
            .logon_grace_applied
            .fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Kernel-File supplies no policy object type. Use the same file identity
/// used for the decision, including after a lazy tier read.
fn written_object_type(identity: &FileIdentity) -> Option<ObjectType> {
    use palisade_core::ScriptKind;
    let kind = identity.kind.computed()?;
    if !kind.executable_content || kind.parse_error.is_some() {
        return None;
    }
    Some(match kind.content_kind.as_str() {
        "pe" => match kind.pe_sub_kind.as_deref()? {
            "exe" | "efi" | "scr" => ObjectType::Executable,
            "dll" | "ocx" | "resource_only" => ObjectType::Library,
            "driver" => ObjectType::Driver,
            "cpl" => ObjectType::ControlPanelApplet,
            _ => return None,
        },
        "ne16" | "le" | "lx" | "mz16" | "com" => ObjectType::Executable,
        "msi" | "msp" | "mst" | "msm" | "msix" | "appx" | "msix_bundle" | "appx_bundle" => {
            ObjectType::Installer
        }
        "hta" => ObjectType::HtmlApplication,
        "chm" => ObjectType::CompiledHtml,
        "jar" => ObjectType::Script(ScriptKind::Java),
        "reg" => ObjectType::Script(ScriptKind::Reg),
        "script" => ObjectType::Script(match kind.script_kind.as_deref()? {
            "power_shell" => ScriptKind::Powershell,
            "batch" if identity.name.extension.as_deref() == Some("cmd") => ScriptKind::Cmd,
            "batch" => ScriptKind::Batch,
            "vb_script" => ScriptKind::Vbscript,
            "j_script" => ScriptKind::Jscript,
            "wsf" => ScriptKind::Wsf,
            "wsc" => ScriptKind::Wsc,
            "python" => ScriptKind::Python,
            _ => ScriptKind::Other,
        }),
        _ => return None,
    })
}

fn is_shell_image(path: &str) -> bool {
    path.rsplit(['\\', '/'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("explorer.exe"))
}

fn has_parent_traversal(path: &str) -> bool {
    path.split(['\\', '/']).any(|seg| seg == "..")
}

/// Whether `loaded` is the operating system's hotpatch for the executable
/// `main`: `<name>_hotpatch.exe` in the component store's own hotpatch
/// component under the real OS `%SystemRoot%` volume root. Only the OS
/// servicing account can write there.
#[cfg(test)]
fn is_os_hotpatch(main: &str, loaded: &str) -> bool {
    is_os_hotpatch_in(main, loaded, &[])
}

fn is_os_hotpatch_in(main: &str, loaded: &str, configured_windirs: &[NormalizedPath]) -> bool {
    if has_parent_traversal(main) || has_parent_traversal(loaded) {
        return false;
    }
    let main_norm = normalize_path(main);
    let loaded_norm = normalize_path(loaded);
    if main_norm.kind() != PathKind::Drive
        || loaded_norm.kind() != PathKind::Drive
        || main_norm.stream().is_some()
        || loaded_norm.stream().is_some()
    {
        return false;
    }
    let root = main_norm.root();
    // `PathKind::Drive` guarantees `root` is strictly `X:\` (a real volume
    // root, never a user-controlled subdirectory such as `C:\Users\eve`).
    if !loaded_norm.root().eq_ignore_ascii_case(root) {
        return false;
    }
    let main_lower = main_norm.as_str().to_ascii_lowercase();
    let loaded_lower = loaded_norm.as_str().to_ascii_lowercase();
    let windir_lower = if configured_windirs.is_empty() {
        format!("{}windows", root.to_ascii_lowercase())
    } else {
        let Some(matched) = configured_windirs.iter().find(|w| {
            w.kind() == PathKind::Drive
                && w.stream().is_none()
                && w.root().eq_ignore_ascii_case(root)
                && w.directory().is_some_and(|d| d.eq_ignore_ascii_case(root))
        }) else {
            return false;
        };
        matched.as_str().to_ascii_lowercase()
    };

    let win_prefix = format!(r"{windir_lower}\");
    let winsxs_prefix = format!(r"{windir_lower}\winsxs\");
    let Some(main_under_win) = main_lower.strip_prefix(&win_prefix) else {
        return false;
    };
    if main_under_win.is_empty() {
        return false;
    }
    let Some(main_stem) = main_norm
        .file_name()
        .map(str::to_ascii_lowercase)
        .and_then(|name| name.strip_suffix(".exe").map(str::to_owned))
        .filter(|stem| !stem.is_empty())
    else {
        return false;
    };
    let Some(store) = loaded_lower.strip_prefix(&winsxs_prefix) else {
        return false;
    };
    let mut parts = store.split('\\');
    let component = parts.next().unwrap_or_default();
    let inside: Vec<_> = parts.collect();
    if inside.len() != 2 {
        return false;
    }
    let slot = inside[0];
    let file = inside[1];
    let slot_valid = !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_digit());
    let Some(patched) = file.strip_suffix("_hotpatch.exe") else {
        return false;
    };
    component.contains(crate::profile::os_ids::HOTPATCH_COMPONENT)
        && slot_valid
        && patched == main_stem
}

fn extract_decision(outcome: EngineOutcome) -> Option<Decision> {
    match outcome {
        EngineOutcome::Decided(d) => d.map(|dec| (*dec).clone()),
        EngineOutcome::TimedOut { decision, .. } => Some(decision),
        EngineOutcome::NeedFacts(_) => None,
    }
}

fn build_decision_event(
    event_type: EventType,
    object_type: ObjectType,
    active: &Active,
    decision: &Decision,
    facts: &palisade_policy::facts::ObjectFacts,
    fallback_path: Option<&str>,
    at: Timestamp,
) -> Option<Event> {
    // A process-start or image-load record is observed after it occurred.
    // Keep the engine's decision for its callers, and describe only the
    // effect this observation actually established in the event stream.
    let (outcome, action, summary) = match (decision.outcome(), decision.would_have_been()) {
        (PolicyOutcome::Allowed | PolicyOutcome::AllowedOverride, _) => (
            EventOutcome::Allowed,
            "allow",
            "Observed image permitted by policy.",
        ),
        (PolicyOutcome::PendingUser, _)
        | (PolicyOutcome::AllowedAudit, PolicyOutcome::PendingUser) => (
            EventOutcome::Audited,
            "would_prompt",
            "Image observed. Policy would require user approval.",
        ),
        (PolicyOutcome::Blocked | PolicyOutcome::AllowedAudit, _) => (
            EventOutcome::Audited,
            "would_block",
            // Someone who allowed this folder by path needs to know why the
            // rule has no effect.
            if decision.matched_rule().is_none()
                && facts.path.as_ref().and_then(|p| p.user_writable) == Some(true)
            {
                "Image observed. Policy would block it. Users can change this location, so rules that allow it by path do not apply."
            } else {
                "Image observed. Policy would block it."
            },
        ),
        (PolicyOutcome::Ignored, _) => return None,
    };
    let mut ev = new_event(event_type, outcome, action, summary, at)?;
    ev.mode = match EventMode::from_policy_mode(decision.mode()) {
        Some(EventMode::Enforce) => Some(EventMode::Audit),
        mode => mode,
    };

    let mut policy_ref = PolicyRef {
        version: (active.policy_version() > 0).then_some(active.policy_version()),
        hash: active.bundle_sha256(),
        ..PolicyRef::default()
    };
    if let Some(matched) = decision.matched_rule() {
        policy_ref.rule_id = Some(matched.rule_id);
        policy_ref.rule_name = matched
            .display_id
            .as_ref()
            .and_then(|d| Name::new(d.to_string()).ok());
    }
    ev.policy = Some(policy_ref);

    let path_str = facts
        .path
        .as_ref()
        .map(|p| p.path.as_str())
        .or(fallback_path);
    ev.file = Some(File {
        path_normalised: path_str.and_then(|p| LongText::new(p).ok()),
        object_type: Some(object_type),
        hashes: Hashes {
            sha256: facts
                .get(PolicyField::HashSha256)
                .and_then(|h| h.parse::<Sha256Hex>().ok()),
            authenticode_sha256: facts
                .get(PolicyField::HashAuthenticodeSha256)
                .and_then(|h| h.parse::<Sha256Hex>().ok()),
            ..Hashes::default()
        },
        signers: BoundedVec::new(
            facts
                .signers
                .iter()
                .flatten()
                .take(MAX_SIGNERS)
                .map(event_signer)
                .collect(),
        )
        .unwrap_or_default(),
        user_writable_location: facts.path.as_ref().and_then(|p| p.user_writable),
        ..File::default()
    });
    Some(ev)
}

fn event_signer(fact: &palisade_policy::facts::SignerFact) -> Signer {
    use palisade_policy::facts::SignerStatus;
    let name = |n: &Option<String>| n.as_deref().and_then(|n| Name::new(n).ok());
    Signer {
        publisher: name(&fact.publisher),
        issuer: name(&fact.issuer),
        leaf_thumbprint: fact
            .leaf_thumbprint_sha256
            .as_deref()
            .and_then(|h| h.parse().ok()),
        chain_valid: Some(matches!(
            fact.status,
            SignerStatus::Valid
                | SignerStatus::ValidExpiredTimestamped
                | SignerStatus::CatalogSigned
        )),
        ..Signer::default()
    }
}

/// A [`TelemetrySink`] that evaluates process starts and image loads through
/// [`ExecutionEvaluator`] and forwards both raw `process.created` events and
/// policy decision / tamper events to [`Intake`].
#[derive(Clone, Debug)]
pub struct EvaluatingSink {
    evaluator: Arc<ExecutionEvaluator>,
    intake: Intake,
    exclusions: Option<Arc<Mutex<crate::perf::exclusions::Exclusions>>>,
    monitoring_excluded: Arc<AtomicU64>,
    own: Arc<super::own::OwnTools>,
}

impl EvaluatingSink {
    /// Creates an evaluating sink backed by `evaluator` and `intake`.
    #[must_use]
    pub fn new(evaluator: Arc<ExecutionEvaluator>, intake: Intake) -> Self {
        Self {
            evaluator,
            intake,
            exclusions: None,
            monitoring_excluded: Arc::new(AtomicU64::new(0)),
            own: Arc::default(),
        }
    }

    /// Attaches live validated performance exclusions (#65).
    ///
    /// Monitoring exclusions only suppress raw `process.created` telemetry
    /// emission after policy evaluation and evaluator process-tree tracking
    /// have already run; they never bypass execution evaluation.
    #[must_use]
    pub fn with_exclusions(
        mut self,
        exclusions: Arc<Mutex<crate::perf::exclusions::Exclusions>>,
    ) -> Self {
        self.exclusions = Some(exclusions);
        self
    }

    /// Number of raw `process.created` telemetry events suppressed by
    /// monitoring exclusions (#65).
    #[must_use]
    pub fn monitoring_excluded(&self) -> u64 {
        self.monitoring_excluded.load(Ordering::Relaxed)
    }

    /// The underlying evaluator.
    #[must_use]
    pub fn evaluator(&self) -> &Arc<ExecutionEvaluator> {
        &self.evaluator
    }

    fn is_monitoring_excluded(&self, process: &super::tree::ProcInfo, events: &[Event]) -> bool {
        let Some(exclusions) = &self.exclusions else {
            return false;
        };
        let check_path = process
            .image_path_normalised
            .as_deref()
            .unwrap_or(&process.image_path);
        let now_secs = self.evaluator.now_unix_secs();
        let mut sha256 = events
            .iter()
            .find_map(|ev| ev.file.as_ref()?.hashes.sha256.map(|h| h.to_string()));
        let needs_hash = sha256.is_none()
            && exclusions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .has_sha256_monitoring_exclusion(now_secs);
        if needs_hash {
            sha256 = self.evaluator.file_sha256(check_path);
        }
        let skipped = exclusions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .skip_monitoring(check_path, sha256.as_deref(), now_secs);
        if skipped {
            self.monitoring_excluded.fetch_add(1, Ordering::Relaxed);
        }
        skipped
    }
}

impl TelemetrySink for EvaluatingSink {
    fn offer(&self, event: TelemetryEvent) -> bool {
        let mut output = self.evaluator.evaluate_event(&event);
        let mut all_ok = output.learning != Some(Observed::Dropped);
        let own = self.own.is_own(&event);
        if own {
            output
                .events
                .retain(|e| !matches!(e.outcome, EventOutcome::Allowed | EventOutcome::Info));
        }
        if let TelemetryEvent::ProcessStart { process, ancestry } = &event
            && !own
            && !self.is_monitoring_excluded(process, &output.events)
        {
            if let Some(mut created) = Intake::process_created(process, ancestry) {
                let mut description = created.description.as_str().to_owned();
                for observation in &output.events {
                    if observation.event_type == EventType::ExecDecision {
                        created.policy.clone_from(&observation.policy);
                        created.file.clone_from(&observation.file);
                        created.mode = observation.mode;
                        description.push(' ');
                        description.push_str(observation.description.as_str());
                    } else if observation.action.as_str() == "masquerade" {
                        description.push(' ');
                        description.push_str(observation.description.as_str());
                    }
                }
                if let Ok(summary) = palisade_proto::events::Description::new(description) {
                    created.description = summary;
                }
                all_ok &= self.intake.offer(created);
            } else {
                all_ok = false;
            }
        }
        if !own && matches!(event, TelemetryEvent::ProcessStop { .. }) {
            all_ok &= TelemetrySink::offer(&self.intake, event);
        }
        for ev in output.events {
            // Capture suppression metadata before moving `ev` into intake so
            // OS-duplicate suppression keys are recorded only after intake
            // accepts the engine decision (#58).
            let decision_key = matches!(
                ev.event_type,
                EventType::ExecDecision | EventType::LibraryDecision | EventType::DriverDecision
            )
            .then(|| {
                let pid = ev.process.as_ref()?.pid?;
                let sha256 = ev.file.as_ref()?.hashes.sha256?;
                Some((pid, sha256, ev.ts.unix_micros()))
            })
            .flatten();
            if self.intake.offer(ev) {
                if let (Some(feed), Some((pid, sha256, ts))) =
                    (&self.evaluator.decision_feed, decision_key)
                {
                    feed.record(pid, sha256, ts);
                }
                self.evaluator
                    .counters
                    .emitted
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.evaluator
                    .counters
                    .dropped
                    .fetch_add(1, Ordering::Relaxed);
                all_ok = false;
            }
        }
        all_ok
    }

    fn on_session_change(&self, change: crate::control::SessionChange, session_id: u32) {
        use crate::control::SessionChange;
        match change {
            SessionChange::Logon => {
                self.evaluator
                    .on_session_logon(session_id, self.evaluator.clock.now_utc().0);
            }
            SessionChange::Logoff | SessionChange::Terminate => {
                self.evaluator.on_session_logoff(session_id);
            }
            _ => {}
        }
    }
}

fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, remainder) = trimmed.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for (slot, chunk) in out.iter_mut().zip(chunks) {
        let s = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn build_dll_host_info(
    process_key: Option<ProcessKey>,
    tracked: Option<&TrackedProcess>,
) -> crate::enforce::dll::HostProcessInfo {
    match tracked {
        Some(proc_rec) => crate::enforce::dll::HostProcessInfo {
            pid: process_key.map_or(0, |k| k.pid),
            image_path: proc_rec.image_path.to_string(),
            sha256: proc_rec.sha256,
            publisher: proc_rec.publisher.clone(),
            is_elevated: proc_rec.token.elevated == Some(true),
            is_system: proc_rec.token.is_system() == Some(true),
            approved_by_strong_identity: proc_rec.approved_by_strong_identity,
            origin_installer_id: None,
            approved_session_id: None,
        },
        None => crate::enforce::dll::HostProcessInfo {
            pid: process_key.map_or(0, |k| k.pid),
            image_path: String::new(),
            sha256: None,
            publisher: None,
            is_elevated: false,
            is_system: false,
            approved_by_strong_identity: false,
            origin_installer_id: None,
            approved_session_id: None,
        },
    }
}

fn rule_authorizes_by_strong_identity(
    doc: &palisade_policy::model::PolicyDocument,
    decision: &Decision,
) -> bool {
    use palisade_policy::decision::ReasonCode;
    if decision.outcome() != PolicyOutcome::Allowed {
        return false;
    }
    match decision.reason_code() {
        ReasonCode::SelfAllow => true,
        ReasonCode::ExplicitAllow => {
            let Some(matched) = decision.matched_rule() else {
                return false;
            };
            doc.rule_sets
                .iter()
                .flat_map(|rs| &rs.rules)
                .find(|r| r.id == matched.rule_id)
                .is_some_and(|rule| match_requires_strong_identity(&rule.match_))
        }
        _ => false,
    }
}

fn match_requires_strong_identity(node: &palisade_policy::model::Match) -> bool {
    use palisade_policy::model::{Match, Strength};
    match node {
        Match::Criterion(c) => {
            c.operator.is_positive()
                && !c.field.is_weak_hash()
                && (c.field.strength() == Some(Strength::Strong)
                    || (c.field.is_signer() && c.field.strength() == Some(Strength::Medium)))
        }
        Match::All(children) => children.iter().any(match_requires_strong_identity),
        Match::Any(children) => {
            !children.is_empty() && children.iter().all(match_requires_strong_identity)
        }
        Match::Not(_) | Match::Ref(_) => false,
    }
}

fn com_audit_required_tiers(
    com_audit: Option<&(
        Arc<crate::enforce::com::ComIndex>,
        Arc<Vec<crate::enforce::com::ComRule>>,
    )>,
    path: &str,
) -> Tiers {
    let Some((index, rules)) = com_audit else {
        return Tiers::EMPTY;
    };
    if index.registrations_for_server_path(path).is_empty() {
        return Tiers::EMPTY;
    }
    let mut tiers = Tiers::EMPTY;
    for rule in rules.iter() {
        if rule.server_binary_sha256.is_some() {
            tiers.insert(Tier::Hash);
        }
        if rule.server_binary_publisher.is_some() {
            tiers.insert(Tier::Classify);
            tiers.insert(Tier::Hash);
            tiers.insert(Tier::Trust);
        }
    }
    tiers
}

fn normalize_dir_for_compare(dir: &str) -> String {
    let mut s = dir.trim().replace('/', "\\").to_ascii_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        s.push('\\');
    }
    s
}

fn build_dll_load_request(
    path: &str,
    host_image_path: &str,
    host_cwd: Option<&str>,
    identity: Option<&FileIdentity>,
    facts: &palisade_policy::facts::ObjectFacts,
) -> crate::enforce::dll::LibraryLoadRequest {
    let sha256 = facts
        .get(PolicyField::HashSha256)
        .and_then(parse_sha256_hex);
    let publisher = identity.and_then(|id| {
        id.trusted_signer()
            .and_then(|s| s.publisher_dn.clone().or_else(|| s.publisher_name.clone()))
    });
    let product_name = facts
        .get(PolicyField::MetaProductName)
        .map(ToOwned::to_owned);
    let non_admin_writable = facts.path.as_ref().and_then(|p| p.user_writable);
    let lib_dir = path
        .replace('/', "\\")
        .rsplit_once('\\')
        .map(|(d, _)| normalize_dir_for_compare(d))
        .unwrap_or_default();
    let host_dir = host_image_path
        .replace('/', "\\")
        .rsplit_once('\\')
        .map(|(d, _)| normalize_dir_for_compare(d))
        .unwrap_or_default();
    let cwd_dir = host_cwd
        .map(normalize_dir_for_compare)
        .filter(|d| !d.is_empty());
    let loaded_from_cwd_or_app_dir = !lib_dir.is_empty()
        && ((!host_dir.is_empty() && lib_dir == host_dir)
            || cwd_dir.as_deref().is_some_and(|cwd| lib_dir == cwd));

    crate::enforce::dll::LibraryLoadRequest {
        path: path.to_owned(),
        sha256,
        publisher,
        product_name,
        is_resource_only: false,
        non_admin_writable,
        origin_installer_id: None,
        loaded_from_cwd_or_app_dir,
    }
}

fn format_dll_audit_message(
    path: &str,
    host_path: &str,
    decision: &crate::enforce::dll::DllDecision,
) -> String {
    let findings: Vec<&'static str> = decision
        .audit_findings
        .iter()
        .map(|f| match f {
            crate::enforce::dll::DllAuditFinding::SearchOrderHijack { .. } => "search_order_hijack",
            crate::enforce::dll::DllAuditFinding::ElevatedWritableLibrary { .. } => {
                "elevated_writable_library"
            }
        })
        .collect();
    format!(
        "User-mode DLL audit ({:?}) for `{path}` loaded by `{host_path}` (rule={:?}, findings={findings:?}).",
        decision.reason, decision.rule_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_fileid::identity::identify_bytes;

    fn empty_id() -> FileIdentity {
        let ctx = IdentityContext::untrusted(0);
        identify_bytes(b"", None, Tiers::EMPTY, &ctx)
    }

    #[test]
    fn only_the_component_stores_own_patch_of_the_same_image_is_a_hotpatch() {
        const MAIN: &str = r"C:\Windows\System32\conhost.exe";
        let store = &format!(
            r"C:\Windows\WinSxS\amd64{}10.0.26100.33922_none_919b8fa2d96d6aa0\1",
            crate::profile::os_ids::HOTPATCH_COMPONENT
        );
        assert!(is_os_hotpatch(
            MAIN,
            &format!(r"{store}\conhost_hotpatch.exe")
        ));
        assert!(is_os_hotpatch(
            &format!(r"\\?\{MAIN}"),
            &format!(r"\\?\{store}\conhost_hotpatch.exe")
        ));
        for (main, loaded) in [
            (MAIN, format!(r"{store}\sshd_hotpatch.exe")),
            (MAIN, format!(r"{store}\conhost.exe")),
            (MAIN, format!(r"{store}\..\..\Temp\conhost_hotpatch.exe")),
            (MAIN, format!(r"{store}\..\1\conhost_hotpatch.exe")),
            (MAIN, r"C:\Windows\Temp\conhost_hotpatch.exe".into()),
            (
                MAIN,
                r"C:\Windows\WinSxS\amd64_other_1\conhost_hotpatch.exe".into(),
            ),
            (
                MAIN,
                store.replace(r"C:\", r"D:\") + r"\conhost_hotpatch.exe",
            ),
            (
                r"C:\Apps\conhost.exe",
                format!(r"{store}\conhost_hotpatch.exe"),
            ),
            // User-writable subdirectory spoofing `\Windows\` must never suppress tamper alerts.
            (
                r"C:\Users\eve\Windows\app.exe",
                format!(
                    r"C:\Users\eve\Windows\WinSxS\amd64{}1\1\app_hotpatch.exe",
                    crate::profile::os_ids::HOTPATCH_COMPONENT
                ),
            ),
            (
                r"C:/Users/eve/Windows/app.exe",
                format!(
                    r"C:/Users/eve/Windows/WinSxS/amd64{}1/1/app_hotpatch.exe",
                    crate::profile::os_ids::HOTPATCH_COMPONENT
                ),
            ),
            // UNC path must never match as an OS volume root.
            (
                r"\\attacker\share\Windows\app.exe",
                format!(
                    r"\\attacker\share\Windows\WinSxS\amd64{}1\1\app_hotpatch.exe",
                    crate::profile::os_ids::HOTPATCH_COMPONENT
                ),
            ),
            // Strict WinSxS hotpatch slot structure: missing slot, nested dir, non-numeric slot, or ADS.
            (
                MAIN,
                format!(
                    r"C:\Windows\WinSxS\amd64{}1\conhost_hotpatch.exe",
                    crate::profile::os_ids::HOTPATCH_COMPONENT
                ),
            ),
            (MAIN, format!(r"{store}\nested\conhost_hotpatch.exe")),
            (
                MAIN,
                format!(
                    r"C:\Windows\WinSxS\amd64{}1\slotA\conhost_hotpatch.exe",
                    crate::profile::os_ids::HOTPATCH_COMPONENT
                ),
            ),
            (MAIN, format!(r"{store}\conhost_hotpatch.exe:alt")),
        ] {
            assert!(!is_os_hotpatch(main, &loaded), "{main} {loaded}");
        }

        // Configured %WINDIR% anchors hotpatches to the real OS volume.
        let c_win = [normalize_path(r"C:\Windows")];
        assert!(is_os_hotpatch_in(
            MAIN,
            &format!(r"{store}\conhost_hotpatch.exe"),
            &c_win
        ));
        assert!(!is_os_hotpatch_in(
            r"D:\Windows\System32\conhost.exe",
            &(store.replace(r"C:\", r"D:\") + r"\conhost_hotpatch.exe"),
            &c_win
        ));
    }

    #[test]
    fn policy_receives_remote_client_and_partial_session_facts() {
        let user = User {
            session_id: Some(42),
            session: Some(palisade_proto::events::TerminalSession {
                kind: TerminalSessionKind::RemoteDesktop,
                client_hostname: Some(Name::new("CLIENT-42").unwrap()),
                client_ip: Some("2001:db8::42".parse().unwrap()),
                client_build: Some(20348),
            }),
            ..User::default()
        };
        assert_eq!(
            session_context(Some(&user)),
            SessionContext {
                id: Some(42),
                session_type: Some(SessionType::Rdp),
                is_remote: Some(true),
                client_hostname: Some("CLIENT-42".into()),
                client_ip: "2001:db8::42".parse().ok(),
            }
        );
        assert_eq!(
            session_context(Some(&User {
                session: None,
                ..user
            })),
            SessionContext {
                id: Some(42),
                ..SessionContext::default()
            }
        );
    }

    #[test]
    fn tiers_for_fact_set_maps_every_round() {
        assert_eq!(tiers_for_fact_set(FactSet::HASHES), Tiers::only(Tier::Hash));
        assert_eq!(
            tiers_for_fact_set(FactSet::VOLUME),
            Tiers::only(Tier::Context)
        );
        let sig = tiers_for_fact_set(FactSet::SIGNERS);
        assert!(sig.contains(Tier::Classify));
        assert!(sig.contains(Tier::Hash));
        assert!(sig.contains(Tier::Trust));
        let meta = tiers_for_fact_set(FactSet::METADATA);
        assert!(meta.contains(Tier::Classify));
        assert!(meta.contains(Tier::Deep));
        assert_eq!(
            tiers_for_fact_set(FactSet::PATH_ACL),
            Tiers::only(Tier::Context)
        );
    }

    #[test]
    fn identity_cache_evicts_oldest_when_full() {
        let mut cache = IdentityCache::new(2);
        let k1 = IdentityCacheKey::new(r"C:\a.exe", None);
        let k2 = IdentityCacheKey::new(r"C:\b.exe", None);
        let k3 = IdentityCacheKey::new(r"C:\c.exe", None);

        cache.insert(k1.clone(), Tiers::only(Tier::Stat), empty_id());
        cache.insert(k2.clone(), Tiers::only(Tier::Stat), empty_id());
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_some());
        assert_eq!(cache.hits(), 1);

        cache.insert(k3.clone(), Tiers::only(Tier::Hash), empty_id());
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1).is_none());
        assert!(cache.get(&k2).is_some());
        assert!(cache.get(&k3).is_some());
        assert_eq!(cache.misses(), 1);

        // Shrinking evicts the oldest half of entries while keeping the newest.
        assert_eq!(cache.shrink(), 1);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(&k2).is_none());
        assert!(cache.get(&k3).is_some());
    }

    #[test]
    fn monitoring_exclusions_suppress_raw_telemetry_without_bypassing_evaluation_or_sha256() {
        use crate::perf::exclusions::{Exclusion, ExclusionKind, Exclusions, Protected};
        use crate::pipeline::intake::channel;
        use crate::policy_cache::BoundedSink;
        use crate::telemetry::tree::ProcInfo;
        use palisade_core::platform::MonotonicTime;
        use palisade_policy::engine::EngineConfig;
        use palisade_proto::events::EventType;
        use std::time::Duration;

        #[derive(Debug)]
        struct FixedClock(i64);
        impl Clock for FixedClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(self.0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        #[derive(Debug)]
        struct MapIdentifier(BTreeMap<String, Vec<u8>>);
        impl FileIdentifier for MapIdentifier {
            fn identify(
                &self,
                path: &str,
                tiers: Tiers,
                _admin_sids: &AdminSids,
            ) -> Option<FileIdentity> {
                let bytes = self.0.get(path)?;
                let ctx = IdentityContext::untrusted(0);
                Some(identify_bytes(bytes, Some(path), tiers, &ctx))
            }
        }

        let worker_path = r"C:\Program Files\Build\worker.exe";
        let hash_path = r"C:\Program Files\Build\hash-match.exe";
        let child_path = r"C:\Program Files\Build\tool.exe";
        let worker_bytes = b"MZworker-binary".to_vec();
        let hash_bytes = b"MZhash-excluded-binary".to_vec();
        let child_bytes = b"MZchild-binary".to_vec();
        let hash_hex = palisade_proto::comms::repo::content_sha256(&hash_bytes).to_string();

        let mut files = BTreeMap::new();
        files.insert(worker_path.to_owned(), worker_bytes);
        files.insert(hash_path.to_owned(), hash_bytes);
        files.insert(child_path.to_owned(), child_bytes);

        let policy_cache = Arc::new(PolicyCache::unenrolled(
            EngineConfig::default(),
            Arc::new(BoundedSink::default()),
        ));
        policy_cache.load_startup(Timestamp::from_unix_micros(100_000_000).unwrap());
        let clock: Arc<dyn Clock + Send + Sync> = Arc::new(FixedClock(100_000_000));
        let evaluator = Arc::new(ExecutionEvaluator::new(
            policy_cache,
            Arc::new(MapIdentifier(files)),
            clock,
            VolumeMap::new(),
            PathVariables::default(),
        ));
        let (intake, outlet) = channel(64, 64);
        let (ex_set, refused) = Exclusions::build(
            vec![
                Exclusion {
                    kind: ExclusionKind::Monitoring,
                    pattern: worker_path.to_owned(),
                    owner: "admin".to_owned(),
                    reason: "build worker".to_owned(),
                    created_at: 0,
                    expires_at: 86_400,
                },
                Exclusion {
                    kind: ExclusionKind::Monitoring,
                    pattern: format!("sha256:{hash_hex}"),
                    owner: "admin".to_owned(),
                    reason: "hashed worker".to_owned(),
                    created_at: 0,
                    expires_at: 86_400,
                },
            ],
            &Protected::standard("C:"),
            0,
        );
        assert!(refused.is_empty(), "{refused:?}");
        let sink = EvaluatingSink::new(Arc::clone(&evaluator), intake)
            .with_exclusions(Arc::new(Mutex::new(ex_set)));

        let mk_proc = |pid: u32, parent_pid: u32, created: i64, path: &str| {
            let mut info = ProcInfo::new(
                ProcessKey {
                    pid,
                    created: UtcTime(created),
                },
                parent_pid,
                path.to_owned(),
            );
            info.image_path_normalised = Some(path.to_owned());
            Box::new(info)
        };

        // 1. Path-excluded process (even with empty ancestry / full-tree path):
        // raw `process.created` is suppressed, but execution evaluation STILL runs
        // and emits `ExecDecision`, and the evaluator tracks this parent process.
        let worker_key = ProcessKey {
            pid: 10,
            created: UtcTime(100_000_000),
        };
        assert!(sink.offer(TelemetryEvent::ProcessStart {
            process: mk_proc(10, 4, 100_000_000, worker_path),
            ancestry: Vec::new(),
        }));
        assert_eq!(sink.monitoring_excluded(), 1);
        let mut drained = Vec::new();
        while let Some(ev) = outlet.recv(Duration::ZERO) {
            drained.push(ev.event_type);
        }
        assert!(
            !drained.contains(&EventType::ProcessCreated),
            "path-excluded process must suppress raw process.created: {drained:?}"
        );
        assert!(
            drained.contains(&EventType::ExecDecision),
            "path-excluded process must still be evaluated: {drained:?}"
        );

        // 2. SHA-256-excluded process: matched by executable hash, suppressing
        // raw `process.created` while still emitting `ExecDecision`.
        assert!(sink.offer(TelemetryEvent::ProcessStart {
            process: mk_proc(11, 4, 100_000_000, hash_path),
            ancestry: Vec::new(),
        }));
        assert_eq!(sink.monitoring_excluded(), 2);
        let mut hash_drained = Vec::new();
        while let Some(ev) = outlet.recv(Duration::ZERO) {
            hash_drained.push(ev.event_type);
        }
        assert!(!hash_drained.contains(&EventType::ProcessCreated));
        assert!(hash_drained.contains(&EventType::ExecDecision));

        // 3. Child of excluded parent: emits both `process.created` and
        // `ExecDecision`, and evaluator still resolves its parent!
        assert!(sink.offer(TelemetryEvent::ProcessStart {
            process: mk_proc(20, 10, 100_000_100, child_path),
            ancestry: vec![worker_key],
        }));
        assert_eq!(sink.monitoring_excluded(), 2);
        let mut child_drained = Vec::new();
        while let Some(ev) = outlet.recv(Duration::ZERO) {
            child_drained.push(ev);
        }
        assert!(
            child_drained
                .iter()
                .any(|e| e.event_type == EventType::ProcessCreated)
        );
        assert!(
            child_drained
                .iter()
                .any(|e| e.event_type == EventType::ExecDecision)
        );
        assert!(
            evaluator
                .processes
                .lock()
                .unwrap()
                .contains_key(&worker_key),
            "excluded parent must remain tracked in evaluator state"
        );
    }

    #[test]
    fn dll_evaluator_and_com_audit_emit_findings_in_driver_absent_image_load_path() {
        use crate::enforce::com::{ComIndex, ComProvider, ComRegistration, ComRule, RegistryHive};
        use crate::enforce::dll::{
            DllAuditFinding, DllDecisionReason, DllPolicyConfig, HostMatcher, HostScopedDllRule,
            LibraryMatcher,
        };
        use crate::telemetry::tree::{ProcInfo, TokenFacts};
        use palisade_core::driver_abi::VerdictAction;
        use palisade_core::platform::MonotonicTime;
        use palisade_policy::engine::EngineConfig;

        struct TestClock(i64);
        impl Clock for TestClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(self.0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        #[derive(Debug)]
        struct StubId;
        impl FileIdentifier for StubId {
            fn identify(
                &self,
                _path: &str,
                _tiers: Tiers,
                _admin_sids: &AdminSids,
            ) -> Option<FileIdentity> {
                Some(empty_id())
            }
        }

        let policy_cache = Arc::new(PolicyCache::unenrolled(
            EngineConfig::default(),
            Arc::new(crate::policy_cache::BoundedSink::new(16)),
        ));

        #[derive(Debug, Default)]
        struct MutableCwdProbe(Mutex<BTreeMap<ProcessKey, String>>);
        impl ProcessCwdProbe for MutableCwdProbe {
            fn current_dir(&self, process: ProcessKey) -> Option<String> {
                self.0.lock().unwrap().get(&process).cloned()
            }
        }

        let mut com_index = ComIndex::new();
        com_index.upsert(ComRegistration {
            clsid: "{72C24DD5-D70A-438B-8A42-98424B88AFB8}".into(),
            appid: Some("{11111111-1111-1111-1111-111111111111}".into()),
            display_name: Some("BlockedComUser".into()),
            inproc_server32: Some(r"C:\Users\alice\Downloads\version.dll".into()),
            local_server32: None,
            hive: RegistryHive::Hkcu,
        });
        com_index.upsert(ComRegistration {
            clsid: "{72C24DD5-D70A-438B-8A42-98424B88AFB8}".into(),
            appid: Some("{22222222-2222-2222-2222-222222222222}".into()),
            display_name: Some("BlockedComMachine".into()),
            inproc_server32: Some(r"C:\Users\alice\Downloads\version.dll".into()),
            local_server32: None,
            hive: RegistryHive::Hklm,
        });
        let com_rules = vec![ComRule {
            id: "deny-com-clsid".into(),
            action: VerdictAction::Deny,
            is_blocklist: true,
            clsid: "{72C24DD5-D70A-438B-8A42-98424B88AFB8}".into(),
            appid: None,
            display_name_glob: None,
            server_binary_sha256: None,
            server_binary_publisher: None,
            host_glob: None,
            provider: ComProvider::AllHosts,
        }];

        let cwd_probe = Arc::new(MutableCwdProbe::default());
        let evaluator = ExecutionEvaluator::new(
            policy_cache,
            Arc::new(StubId),
            Arc::new(TestClock(1_800_000_000_000_000)),
            VolumeMap::default(),
            PathVariables::default(),
        )
        .with_dll_policy(DllPolicyConfig {
            rules: vec![HostScopedDllRule {
                rule_id: "deny-host-dll".into(),
                action: VerdictAction::Deny,
                is_blocklist: false,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::PathGlob {
                    pattern: r"*\admin_tool.exe".into(),
                },
                library: LibraryMatcher::FileName {
                    name: "plugin.dll".into(),
                },
            }],
            ..Default::default()
        })
        .with_com_audit(Arc::new(com_index), Arc::new(com_rules))
        .with_cwd_probe(cwd_probe.clone());

        // Start elevated host process in `C:\StartDir`, then simulate a directory
        // change (`SetCurrentDirectory`) to `C:\Users\alice\Downloads` before image load.
        let host_key = ProcessKey {
            pid: 7001,
            created: UtcTime(1_800_000_000_000_000),
        };
        let mut proc = ProcInfo::new(host_key, 4, r"C:\Apps\admin_tool.exe".into());
        proc.image_path_normalised = Some(r"C:\Apps\admin_tool.exe".into());
        proc.cwd = Some(r"C:\StartDir".into());
        proc.token = TokenFacts {
            user_sid: Some("S-1-5-21-1-1001".into()),
            elevated: Some(true),
            ..Default::default()
        };
        let _ = evaluator.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(proc),
            ancestry: Vec::new(),
        });
        cwd_probe
            .0
            .lock()
            .unwrap()
            .insert(host_key, r"C:\Users\alice\Downloads".into());

        // 1. Host-scoped DLL deny emits audit-only LibraryDecision finding.
        let out_scoped = evaluator.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
            process: Some(host_key),
            user: None,
            kind: ImageKind::Library,
            image_path: r"C:\Apps\plugin.dll".into(),
            image_path_normalised: Some(r"C:\Apps\plugin.dll".into()),
            base: 0x1000,
            size: 4096,
            checksum: 0,
            time_date_stamp: 0,
            time: UtcTime(1_800_000_000_100_000),
        }));
        assert_eq!(
            out_scoped.dll_decision.as_ref().map(|d| d.reason),
            Some(DllDecisionReason::ExplicitDeny)
        );
        assert!(out_scoped.events.iter().any(|e| {
            e.event_type == EventType::LibraryDecision
                && e.outcome == EventOutcome::Audited
                && e.action.as_str() == "dll_audit_finding"
        }));

        // 1b. Loading `version.dll` from the stale start-time CWD (`C:\StartDir`)
        //     must NOT trigger SearchOrderHijack after the process changed directories.
        let out_stale_cwd = evaluator.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
            process: Some(host_key),
            user: None,
            kind: ImageKind::Library,
            image_path: r"C:\StartDir\version.dll".into(),
            image_path_normalised: Some(r"C:\StartDir\version.dll".into()),
            base: 0x1800,
            size: 4096,
            checksum: 0,
            time_date_stamp: 0,
            time: UtcTime(1_800_000_000_150_000),
        }));
        assert!(
            !out_stale_cwd
                .dll_decision
                .as_ref()
                .unwrap()
                .audit_findings
                .iter()
                .any(|f| matches!(f, DllAuditFinding::SearchOrderHijack { .. })),
            "stale start-time CWD must not trigger SearchOrderHijack after chdir"
        );

        // 1c. Loading `version.dll` from the application directory (`C:\Apps`) still
        //     triggers SearchOrderHijack even when the process CWD is elsewhere.
        let out_app_dir = evaluator.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
            process: Some(host_key),
            user: None,
            kind: ImageKind::Library,
            image_path: r"C:\Apps\version.dll".into(),
            image_path_normalised: Some(r"C:\Apps\version.dll".into()),
            base: 0x1900,
            size: 4096,
            checksum: 0,
            time_date_stamp: 0,
            time: UtcTime(1_800_000_000_175_000),
        }));
        assert!(
            out_app_dir
                .dll_decision
                .as_ref()
                .unwrap()
                .audit_findings
                .iter()
                .any(|f| matches!(f, DllAuditFinding::SearchOrderHijack { .. })),
            "application-directory SearchOrderHijack detection must remain active"
        );

        // 2. Elevated host loading shadowing `version.dll` from its load-time CWD with
        //    unknown ACL emits SearchOrderHijack, ElevatedWritableLibrary, and candidate
        //    COM audits distinguishing HKCU and HKLM registrations + AppIDs!
        let out_hijack = evaluator.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
            process: Some(host_key),
            user: None,
            kind: ImageKind::Library,
            image_path: r"C:\Users\alice\Downloads\version.dll".into(),
            image_path_normalised: Some(r"C:\Users\alice\Downloads\version.dll".into()),
            base: 0x2000,
            size: 4096,
            checksum: 0,
            time_date_stamp: 0,
            time: UtcTime(1_800_000_000_200_000),
        }));
        let dec = out_hijack.dll_decision.as_ref().unwrap();
        assert_eq!(dec.reason, DllDecisionReason::ElevatedHijackBlocked);
        assert!(
            dec.audit_findings
                .iter()
                .any(|f| matches!(f, DllAuditFinding::SearchOrderHijack { .. }))
        );
        assert!(
            dec.audit_findings
                .iter()
                .any(|f| matches!(f, DllAuditFinding::ElevatedWritableLibrary { .. }))
        );
        let com_events: Vec<&Event> = out_hijack
            .events
            .iter()
            .filter(|e| {
                e.event_type == EventType::ComDecision
                    && e.outcome == EventOutcome::Audited
                    && e.action.as_str() == "com_candidate_audit"
            })
            .collect();
        assert_eq!(com_events.len(), 2);
        assert!(com_events.iter().any(|e| {
            let d = e.description.as_str();
            d.contains("candidate registration audit")
                && d.contains("hive=HKCU")
                && d.contains("{11111111-1111-1111-1111-111111111111}")
        }));
        assert!(com_events.iter().any(|e| {
            let d = e.description.as_str();
            d.contains("candidate registration audit")
                && d.contains("hive=HKLM")
                && d.contains("{22222222-2222-2222-2222-222222222222}")
        }));
    }

    #[test]
    fn dll_and_com_tier_acquisition_metadata_and_cwd_guards() {
        use crate::enforce::com::{ComIndex, ComProvider, ComRegistration, ComRule, RegistryHive};
        use crate::enforce::dll::{
            DllAuditFinding, DllPolicyConfig, HostMatcher, HostScopedDllRule, LibraryMatcher,
        };
        use crate::telemetry::tree::{ProcInfo, TokenFacts};
        use palisade_core::driver_abi::VerdictAction;
        use palisade_core::platform::MonotonicTime;
        use palisade_policy::engine::EngineConfig;
        use palisade_policy::model::{Criterion, Match, Operator};

        struct TestClock(i64);
        impl Clock for TestClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(self.0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        #[derive(Debug, Default)]
        struct RecordingId {
            seen: Mutex<Vec<(String, Tiers)>>,
        }
        impl FileIdentifier for RecordingId {
            fn identify(
                &self,
                path: &str,
                tiers: Tiers,
                _admin_sids: &AdminSids,
            ) -> Option<FileIdentity> {
                self.seen.lock().unwrap().push((path.to_owned(), tiers));
                Some(empty_id())
            }
        }

        // Thread 10: match_requires_strong_identity rejects path-only / negated rules
        // and accepts positive hash or verified publisher criteria.
        let path_only = Match::Criterion(Criterion {
            field: PolicyField::PathFull,
            operator: Operator::Equals,
            values: vec![r"C:\Apps\tool.exe".into()],
            case_sensitive: None,
            anchored: None,
            match_ads: None,
            include_sub_ous: None,
            safety_critical: false,
            signer: None,
            target: None,
            value_name: None,
            arg_index: None,
            evaluate: None,
            set: None,
        });
        let hash_crit = Match::Criterion(Criterion {
            field: PolicyField::HashSha256,
            operator: Operator::Equals,
            values: vec!["a".repeat(64)],
            case_sensitive: None,
            anchored: None,
            match_ads: None,
            include_sub_ous: None,
            safety_critical: false,
            signer: None,
            target: None,
            value_name: None,
            arg_index: None,
            evaluate: None,
            set: None,
        });
        let publisher_crit = Match::Criterion(Criterion {
            field: PolicyField::SignerPublisher,
            operator: Operator::Equals,
            values: vec!["CN=Acme Corp".into()],
            case_sensitive: None,
            anchored: None,
            match_ads: None,
            include_sub_ous: None,
            safety_critical: false,
            signer: None,
            target: None,
            value_name: None,
            arg_index: None,
            evaluate: None,
            set: None,
        });
        assert!(!match_requires_strong_identity(&path_only));
        assert!(match_requires_strong_identity(&hash_crit));
        assert!(match_requires_strong_identity(&publisher_crit));
        assert!(match_requires_strong_identity(&Match::All(vec![
            path_only.clone(),
            hash_crit.clone()
        ])));
        assert!(!match_requires_strong_identity(&Match::Any(vec![
            path_only, hash_crit
        ])));

        // Thread 11 + 12 + 13: DLL/COM extra tiers are acquired independently of main
        // policy, COM audit populates appid/display_name/provider, and missing CWD
        // does not falsely assert `loaded_from_cwd_or_app_dir`.
        let policy_cache = Arc::new(PolicyCache::unenrolled(
            EngineConfig::default(),
            Arc::new(crate::policy_cache::BoundedSink::new(16)),
        ));
        let recording = Arc::new(RecordingId::default());

        let mut com_index = ComIndex::new();
        com_index.upsert(ComRegistration {
            clsid: "{11111111-2222-3333-4444-555555555555}".into(),
            appid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".into()),
            display_name: Some("Acme.ScriptHelper".into()),
            inproc_server32: Some(r"D:\Plugins\version.dll".into()),
            local_server32: None,
            hive: RegistryHive::Hklm,
        });
        // Scoped Allow requires appid + display_name + ScriptHost provider;
        // if any of those were omitted, evaluate_com_activation would Deny and emit ComDecision!
        let com_rules = vec![ComRule {
            id: "allow-acme-scripthost".into(),
            action: VerdictAction::Allow,
            is_blocklist: false,
            clsid: "{11111111-2222-3333-4444-555555555555}".into(),
            appid: Some("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}".into()),
            display_name_glob: Some("Acme.*".into()),
            server_binary_sha256: None,
            server_binary_publisher: None,
            host_glob: None,
            provider: ComProvider::ScriptHost,
        }];

        let evaluator = ExecutionEvaluator::new(
            policy_cache,
            recording.clone(),
            Arc::new(TestClock(1_800_000_000_000_000)),
            VolumeMap::default(),
            PathVariables::default(),
        )
        .with_dll_policy(DllPolicyConfig {
            rules: vec![HostScopedDllRule {
                rule_id: "host-sha-lib-pub-prod".into(),
                action: VerdictAction::Allow,
                is_blocklist: false,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::Sha256 { digest: [0x11; 32] },
                library: LibraryMatcher::Publisher {
                    subject: "CN=Acme".into(),
                    product: Some("Acme Suite".into()),
                },
            }],
            ..Default::default()
        })
        .with_com_audit(Arc::new(com_index), Arc::new(com_rules));

        // Start elevated `wscript.exe` with NO known CWD (`cwd: None`).
        let host_key = ProcessKey {
            pid: 8001,
            created: UtcTime(1_800_000_000_000_000),
        };
        let mut proc = ProcInfo::new(host_key, 4, r"C:\Windows\System32\wscript.exe".into());
        proc.image_path_normalised = Some(r"C:\Windows\System32\wscript.exe".into());
        proc.cwd = None;
        proc.token = TokenFacts {
            user_sid: Some("S-1-5-21-1-1001".into()),
            elevated: Some(true),
            ..Default::default()
        };
        let _ = evaluator.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(proc),
            ancestry: Vec::new(),
        });

        // Load `D:\Plugins\version.dll` (neither host_dir nor known CWD).
        let out = evaluator.evaluate_event(&TelemetryEvent::ImageLoad(ImageLoad {
            process: Some(host_key),
            user: None,
            kind: ImageKind::Library,
            image_path: r"D:\Plugins\version.dll".into(),
            image_path_normalised: Some(r"D:\Plugins\version.dll".into()),
            base: 0x3000,
            size: 4096,
            checksum: 0,
            time_date_stamp: 0,
            time: UtcTime(1_800_000_000_100_000),
        }));

        // Thread 11: verify host acquired Tier::Hash and library acquired Hash|Trust|Deep|Context.
        let seen = recording.seen.lock().unwrap();
        assert!(seen.iter().any(|(p, t)| {
            p.eq_ignore_ascii_case(r"C:\Windows\System32\wscript.exe") && t.contains(Tier::Hash)
        }));
        assert!(seen.iter().any(|(p, t)| {
            p.eq_ignore_ascii_case(r"D:\Plugins\version.dll")
                && t.contains(Tier::Hash)
                && t.contains(Tier::Trust)
                && t.contains(Tier::Deep)
                && t.contains(Tier::Context)
        }));

        // Thread 12: scoped COM Allow matched via appid + display_name + ScriptHost -> NO ComDecision deny!
        assert!(
            !out.events
                .iter()
                .any(|e| e.event_type == EventType::ComDecision),
            "scoped COM allow rule must match using registration appid/display_name and inferred ScriptHost provider"
        );

        // Thread 13: with cwd=None and lib_dir != host_dir, SearchOrderHijack must NOT fire.
        let dec = out.dll_decision.as_ref().unwrap();
        assert!(
            !dec.audit_findings
                .iter()
                .any(|f| matches!(f, DllAuditFinding::SearchOrderHijack { .. })),
            "missing CWD must not falsely claim SearchOrderHijack for unrelated directory"
        );
    }

    #[test]
    fn supplemental_read_failure_preserves_established_policy_identity_and_hash() {
        use crate::enforce::dll::{
            DllPolicyConfig, HostMatcher, HostScopedDllRule, LibraryMatcher,
        };
        use crate::telemetry::tree::ProcInfo;
        use palisade_core::driver_abi::VerdictAction;
        use palisade_core::platform::MonotonicTime;
        use palisade_policy::engine::EngineConfig;

        struct TestClock(i64);
        impl Clock for TestClock {
            fn now_utc(&self) -> UtcTime {
                UtcTime(self.0)
            }
            fn monotonic(&self) -> MonotonicTime {
                MonotonicTime(0)
            }
        }

        #[derive(Debug)]
        struct FailOnTrustId;
        impl FileIdentifier for FailOnTrustId {
            fn identify(
                &self,
                _path: &str,
                tiers: Tiers,
                _admin_sids: &AdminSids,
            ) -> Option<FileIdentity> {
                if tiers.contains(Tier::Trust) {
                    return None;
                }
                let ctx = IdentityContext::untrusted(0);
                Some(identify_bytes(
                    b"established-host-bytes",
                    None,
                    Tiers::only(Tier::Hash),
                    &ctx,
                ))
            }
        }

        let policy_cache = Arc::new(PolicyCache::unenrolled(
            EngineConfig::default(),
            Arc::new(crate::policy_cache::BoundedSink::new(16)),
        ));
        let evaluator = ExecutionEvaluator::new(
            policy_cache,
            Arc::new(FailOnTrustId),
            Arc::new(TestClock(1_800_000_000_000_000)),
            VolumeMap::default(),
            PathVariables::default(),
        )
        .with_dll_policy(DllPolicyConfig {
            rules: vec![HostScopedDllRule {
                rule_id: "host-pub-rule".into(),
                action: VerdictAction::Allow,
                is_blocklist: false,
                exempt_from_elevated_hijack_check: false,
                host: HostMatcher::Publisher {
                    subject: "CN=Acme".into(),
                },
                library: LibraryMatcher::FileName {
                    name: "helper.dll".into(),
                },
            }],
            ..Default::default()
        });

        let host_key = ProcessKey {
            pid: 9001,
            created: UtcTime(1_800_000_000_000_000),
        };
        let mut proc = ProcInfo::new(host_key, 4, r"C:\Apps\host.exe".into());
        proc.image_path_normalised = Some(r"C:\Apps\host.exe".into());
        let out = evaluator.evaluate_event(&TelemetryEvent::ProcessStart {
            process: Box::new(proc),
            ancestry: Vec::new(),
        });

        let exec_ev = out
            .events
            .iter()
            .find(|e| e.event_type == EventType::ExecDecision)
            .expect("ExecDecision must be emitted");
        assert!(
            exec_ev
                .file
                .as_ref()
                .and_then(|f| f.hashes.sha256)
                .is_some(),
            "supplemental Trust read failure must preserve established SHA-256 on decision event"
        );
        let tracked = evaluator
            .processes
            .lock()
            .unwrap()
            .get(&host_key)
            .cloned()
            .expect("host process must remain tracked");
        assert!(
            tracked.sha256.is_some(),
            "supplemental Trust read failure must preserve tracked host SHA-256"
        );
        assert!(
            tracked.publisher.is_none(),
            "unavailable supplemental Trust fact must remain unknown"
        );
    }
}
