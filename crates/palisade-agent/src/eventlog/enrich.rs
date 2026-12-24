//! Bounded async E03 T3+ file-identity enrichment for `OsCiDecision` events (#58).
//!
//! When an OS Code Integrity decision arrives (3076/3077/3089, etc.), the OS
//! log carries the hashes and signer fields the kernel logged, but may omit
//! PE version resources, additional digests, timestamps, or full chain details
//! if the file is still present on disk.
//!
//! [`AsyncCiEnricher`] offloads T0–T3+ inspection (`palisade_fileid::identity`)
//! to a bounded background worker so event-log ingestion is **never** blocked:
//!
//! - Non-CI or pathless events bypass the worker immediately.
//! - If the enrichment queue is full, the event bypasses enrichment immediately
//!   and is forwarded unmodified (counted in [`EnrichStats::queue_full_bypassed`]).
//! - If the file was deleted before enrichment runs, the event passes through
//!   unmodified (counted in [`EnrichStats::not_found`]).
//! - **TOCTOU guard**: if the event already carries a SHA-256 digest and the
//!   on-disk file's SHA-256 differs, enrichment is refused and the event is
//!   left untouched (counted in [`EnrichStats::hash_mismatch`]).
//! - OS-reported fields are never overwritten; only missing fields are filled.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::UNIX_EPOCH;

use palisade_core::platform::Clock;
use palisade_fileid::identity::{FileIdentity, IdentifyError, IdentityContext, Tiers, identify};
use palisade_proto::events::{
    BoundedVec, Event, EventType, HexBytes, LongText, MAX_SIGNERS, Name, Signer, SourceKind,
    Timestamp,
};
use tokio::sync::mpsc::{self, error::TrySendError};

/// Default bounded queue depth for pending async CI enrichment jobs.
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
/// Default maximum number of cached [`FileIdentity`] records kept in memory.
pub const DEFAULT_CACHE_CAPACITY: usize = 1024;

/// Returns `true` when `event` is an OS Code Integrity decision event with a
/// file path eligible for async T3+ file-identity enrichment.
#[must_use]
pub fn is_ci_decision(event: &Event) -> bool {
    let is_ci_source = event
        .source
        .as_ref()
        .is_some_and(|s| s.kind == SourceKind::OsCodeIntegrity);
    if !is_ci_source {
        return false;
    }
    let is_decision = matches!(
        event.event_type,
        EventType::ExecDecision
            | EventType::LibraryDecision
            | EventType::DriverDecision
            | EventType::ScriptDecision
            | EventType::InstallerDecision
    );
    is_decision && decision_file_path(event).is_some()
}

/// Extracts the best available filesystem path from `event.file`.
#[must_use]
pub fn decision_file_path(event: &Event) -> Option<&str> {
    let file = event.file.as_ref()?;
    file.path_normalised
        .as_ref()
        .map(palisade_proto::events::LongText::as_str)
        .or_else(|| {
            file.path
                .as_ref()
                .map(palisade_proto::events::LongText::as_str)
        })
        .filter(|p| !p.is_empty())
}

/// Outcome of merging a [`FileIdentity`] into an `OsCiDecision` [`Event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergeOutcome {
    /// At least one missing field on `event.file` was populated.
    Enriched,
    /// The file matched, but all enrichable fields were already populated.
    NoMissingFields,
    /// The on-disk SHA-256 disagreed with the event's recorded SHA-256 (TOCTOU);
    /// nothing was modified.
    HashMismatch,
}

/// Merges missing file-identity attributes from `identity` into `event.file`
/// without overwriting any field already reported by the OS log.
///
/// Refuses the merge (returning [`MergeOutcome::HashMismatch`]) when both the
/// event and `identity` carry a SHA-256 digest and they disagree.
#[must_use]
pub fn merge_file_identity(event: &mut Event, identity: &FileIdentity) -> MergeOutcome {
    let Some(file) = event.file.as_mut() else {
        return MergeOutcome::NoMissingFields;
    };

    let identity_sha256 = identity
        .content_sha256
        .as_deref()
        .or_else(|| identity.hashes.computed().and_then(|h| h.sha256.as_deref()));

    if let (Some(expected), Some(actual)) = (file.hashes.sha256.as_ref(), identity_sha256)
        && !expected.to_string().eq_ignore_ascii_case(actual)
    {
        return MergeOutcome::HashMismatch;
    }

    let mut changed = false;

    if file.size.is_none()
        && let Some(&size) = identity.size.computed()
    {
        file.size = Some(size);
        changed = true;
    }

    if let Some(ts) = identity.timestamps.computed() {
        if file.created.is_none()
            && let Some(secs) = ts.created
            && let Some(parsed) = Timestamp::from_unix_micros(secs.saturating_mul(1_000_000))
        {
            file.created = Some(parsed);
            changed = true;
        }
        if file.modified.is_none()
            && let Some(secs) = ts.modified
            && let Some(parsed) = Timestamp::from_unix_micros(secs.saturating_mul(1_000_000))
        {
            file.modified = Some(parsed);
            changed = true;
        }
    }

    if let Some(hashes) = identity.hashes.computed() {
        if file.hashes.sha256.is_none()
            && let Some(s) = hashes.sha256.as_deref()
            && let Ok(parsed) = s.to_ascii_lowercase().parse()
        {
            file.hashes.sha256 = Some(parsed);
            changed = true;
        }
        if file.hashes.sha1.is_none()
            && let Some(s) = hashes.sha1.as_deref()
            && let Ok(parsed) = s.to_ascii_lowercase().parse()
        {
            file.hashes.sha1 = Some(parsed);
            changed = true;
        }
        if file.hashes.md5.is_none()
            && let Some(s) = hashes.md5.as_deref()
            && let Ok(parsed) = s.to_ascii_lowercase().parse()
        {
            file.hashes.md5 = Some(parsed);
            changed = true;
        }
        if let Some(auth) = hashes.authenticode.computed() {
            if file.hashes.authenticode_sha256.is_none()
                && let Some(s) = auth.sha256.as_deref()
                && let Ok(parsed) = s.to_ascii_lowercase().parse()
            {
                file.hashes.authenticode_sha256 = Some(parsed);
                changed = true;
            }
            if file.hashes.authenticode_sha1.is_none()
                && let Some(s) = auth.sha1.as_deref()
                && let Ok(parsed) = s.to_ascii_lowercase().parse()
            {
                file.hashes.authenticode_sha1 = Some(parsed);
                changed = true;
            }
        }
    } else if file.hashes.sha256.is_none()
        && let Some(s) = identity.content_sha256.as_deref()
        && let Ok(parsed) = s.to_ascii_lowercase().parse()
    {
        file.hashes.sha256 = Some(parsed);
        changed = true;
    }

    if let Some(v) = identity.version() {
        changed |= fill_name(
            &mut file.version_info.original_filename,
            v.original_file_name.as_deref(),
        );
        changed |= fill_name(
            &mut file.version_info.internal_name,
            v.internal_name.as_deref(),
        );
        changed |= fill_name(
            &mut file.version_info.product_name,
            v.product_name.as_deref(),
        );
        changed |= fill_name(&mut file.version_info.company, v.company_name.as_deref());
        changed |= fill_name(
            &mut file.version_info.file_version,
            v.file_version.as_deref().or(v.file_version_quad.as_deref()),
        );
        changed |= fill_name(
            &mut file.version_info.product_version,
            v.product_version
                .as_deref()
                .or(v.product_version_quad.as_deref()),
        );
        changed |= fill_name(
            &mut file.version_info.description,
            v.file_description.as_deref(),
        );
    }

    if file.signers.is_empty() {
        let mut extracted = Vec::new();
        if let Some(sigs) = identity.signatures.computed() {
            for sig in sigs.iter().take(MAX_SIGNERS) {
                if let Some(signer) = signer_from_summary(sig) {
                    extracted.push(signer);
                }
            }
        }
        if extracted.is_empty()
            && let Some(ts) = identity.trusted_signer()
            && let Some(signer) = signer_from_trusted(ts)
        {
            extracted.push(signer);
        }
        if !extracted.is_empty()
            && let Ok(bounded) = BoundedVec::new(extracted)
        {
            file.signers = bounded;
            changed = true;
        }
    }

    if changed {
        MergeOutcome::Enriched
    } else {
        MergeOutcome::NoMissingFields
    }
}

fn fill_name(target: &mut Option<Name>, raw: Option<&str>) -> bool {
    if target.is_some() {
        return false;
    }
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let clipped = clip_chars(val, 256);
    if let Ok(name) = Name::new(clipped) {
        *target = Some(name);
        return true;
    }
    false
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn parse_hex_bytes(raw: &str) -> Option<HexBytes> {
    raw.trim().to_ascii_lowercase().parse().ok()
}

fn signer_from_summary(sig: &palisade_fileid::identity::SignatureSummary) -> Option<Signer> {
    let chain = sig.chain.as_ref();
    let leaf = chain.and_then(|c| c.leaf.as_ref());
    let pca = chain.and_then(|c| c.pca.as_ref());
    let signer = Signer {
        publisher: leaf
            .and_then(|c| c.subject_cn.as_deref().or(c.subject_o.as_deref()))
            .and_then(|s| Name::new(clip_chars(s, 256)).ok()),
        issuer: leaf
            .and_then(|c| c.issuer_cn.as_deref())
            .or_else(|| pca.and_then(|c| c.subject_cn.as_deref()))
            .and_then(|s| Name::new(clip_chars(s, 256)).ok()),
        leaf_thumbprint: leaf.and_then(|c| parse_hex_bytes(&c.sha256_thumbprint)),
        tbs_hash: leaf
            .and_then(|c| c.tbs_hash.as_deref())
            .and_then(parse_hex_bytes),
        issuer_tbs_hash: pca
            .and_then(|c| c.tbs_hash.as_deref())
            .and_then(parse_hex_bytes),
        chain_valid: Some(sig.trusted),
        timestamp: sig
            .trusted_signing_time
            .and_then(|secs| Timestamp::from_unix_micros(secs.saturating_mul(1_000_000))),
        signature_type: None,
        signing_level: None,
        verification_error: None,
    };
    (!signer.is_empty()).then_some(signer)
}

fn signer_from_trusted(ts: &palisade_fileid::identity::TrustedSigner) -> Option<Signer> {
    let signer = Signer {
        publisher: ts
            .publisher_name
            .as_deref()
            .and_then(|s| Name::new(clip_chars(s, 256)).ok()),
        issuer: ts
            .pca
            .as_ref()
            .and_then(|c| c.subject_cn.as_deref())
            .and_then(|s| Name::new(clip_chars(s, 256)).ok()),
        leaf_thumbprint: ts
            .leaf
            .as_ref()
            .and_then(|c| parse_hex_bytes(&c.sha256_thumbprint)),
        tbs_hash: ts
            .leaf
            .as_ref()
            .and_then(|c| c.tbs_hash.as_deref())
            .and_then(parse_hex_bytes),
        issuer_tbs_hash: ts
            .pca
            .as_ref()
            .and_then(|c| c.tbs_hash.as_deref())
            .and_then(parse_hex_bytes),
        chain_valid: Some(true),
        timestamp: None,
        signature_type: None,
        signing_level: None,
        verification_error: None,
    };
    (!signer.is_empty()).then_some(signer)
}

/// Testable backend for computing T0–T3+ file identity on disk (#58).
pub trait FileIdentityEnricher: Send + Sync {
    /// Computes T0–T3+ identity for `path`.
    ///
    /// Returns `Ok(None)` when the file is no longer present on disk or is not
    /// a regular file.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for unexpected read or filesystem errors.
    fn identify_t3(&self, path: &Path) -> io::Result<Option<FileIdentity>>;

    /// `path` with a drive letter instead of its NT device, if that is known.
    fn drive_path(&self, _path: &str) -> Option<String> {
        None
    }
}

/// Fills the normalised paths of a decision the OS logged. It names files by
/// device, which neither people nor searches for `C:\...` recognise.
fn fill_drive_paths(event: &mut Event, enricher: &dyn FileIdentityEnricher) {
    let fill = |from: Option<&LongText>, to: &mut Option<LongText>| {
        if to.is_none()
            && let Some(path) = from.and_then(|p| enricher.drive_path(p.as_str()))
        {
            *to = LongText::new(path).ok();
        }
    };
    if let Some(file) = &mut event.file {
        fill(file.path.as_ref(), &mut file.path_normalised);
    }
    if let Some(process) = &mut event.process {
        fill(
            process.image_path.as_ref(),
            &mut process.image_path_normalised,
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct StampKey {
    path: PathBuf,
    size: u64,
    modified_secs: Option<u64>,
    modified_nanos: Option<u32>,
}

struct BoundedIdentityCache {
    capacity: usize,
    entries: HashMap<StampKey, FileIdentity>,
    order: VecDeque<StampKey>,
}

impl BoundedIdentityCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &StampKey) -> Option<FileIdentity> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: StampKey, value: FileIdentity) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.entries.entry(key.clone())
        {
            entry.insert(value);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, value);
    }
}

/// Production [`FileIdentityEnricher`] backed by `palisade_fileid::identity`
/// with a bounded stamp-keyed in-memory cache so unchanged files are not
/// repeatedly re-hashed or re-verified (#58).
pub struct FileIdEnricher {
    clock: Arc<dyn Clock + Send + Sync>,
    tiers: Tiers,
    volumes: palisade_core::path::VolumeMap,
    cache: Mutex<BoundedIdentityCache>,
    cache_hits: AtomicU64,
}

impl std::fmt::Debug for FileIdEnricher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileIdEnricher")
            .field("tiers", &self.tiers)
            .field("cache_hits", &self.cache_hits.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl FileIdEnricher {
    /// Creates an enricher running `Tiers::EXECUTION` (T0–T3) with
    /// [`DEFAULT_CACHE_CAPACITY`].
    #[must_use]
    pub fn new(clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self::with_tiers(clock, Tiers::EXECUTION, DEFAULT_CACHE_CAPACITY)
    }

    /// Creates an enricher with explicit `tiers` and cache capacity.
    #[must_use]
    pub fn with_tiers(
        clock: Arc<dyn Clock + Send + Sync>,
        tiers: Tiers,
        cache_capacity: usize,
    ) -> Self {
        Self {
            clock,
            tiers,
            volumes: palisade_core::path::VolumeMap::new(),
            cache: Mutex::new(BoundedIdentityCache::new(cache_capacity)),
            cache_hits: AtomicU64::new(0),
        }
    }

    /// Attaches a [`palisade_core::path::VolumeMap`] so NT device paths
    /// (`\Device\HarddiskVolumeN\...`) from Code Integrity events are mapped
    /// to Win32 drive paths before disk identification (#58).
    #[must_use]
    pub fn with_volume_map(mut self, volumes: palisade_core::path::VolumeMap) -> Self {
        self.volumes = volumes;
        self
    }

    /// Resolves an event file path to an OS-readable path, translating NT
    /// device paths via `self.volumes`. Returns `Err(InvalidInput)` when an
    /// NT device path cannot be mapped to any mounted drive.
    fn resolve_path(&self, path: &Path) -> io::Result<PathBuf> {
        let Some(raw) = path.to_str() else {
            return Ok(path.to_path_buf());
        };
        if raw.starts_with(r"\Device\") || raw.starts_with(r"\device\") {
            let norm = palisade_core::path::normalize_with(raw, &self.volumes);
            if norm.kind() == palisade_core::path::PathKind::Device {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unresolvable NT device path: {raw}"),
                ));
            }
            return Ok(PathBuf::from(norm.as_str()));
        }
        Ok(path.to_path_buf())
    }

    /// Number of enrichment lookups satisfied from the in-memory stamp cache.
    #[must_use]
    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Relaxed)
    }
}

/// Synchronously enriches an eligible `OsCiDecision` event in place via
/// `enricher`, preserving the event's captured owner and outbox durability (#58).
pub fn enrich_ci_event_in_place(
    event: &mut Event,
    enricher: &dyn FileIdentityEnricher,
) -> Option<MergeOutcome> {
    if !is_ci_decision(event) {
        return None;
    }
    fill_drive_paths(event, enricher);
    let path_str = decision_file_path(event)?.to_owned();
    match enricher.identify_t3(Path::new(&path_str)) {
        Ok(Some(identity)) => {
            let outcome = merge_file_identity(event, &identity);
            if outcome == MergeOutcome::HashMismatch {
                tracing::debug!(
                    event_id = %event.event_id,
                    "skipped CI identity enrichment due to SHA-256 mismatch (TOCTOU)"
                );
            }
            Some(outcome)
        }
        Ok(None) => None,
        Err(e) => {
            tracing::debug!(error = %e, "CI identity enrichment error; forwarding unenriched event");
            None
        }
    }
}

impl FileIdentityEnricher for FileIdEnricher {
    fn drive_path(&self, path: &str) -> Option<String> {
        if !path.starts_with(r"\Device\") {
            return None;
        }
        let resolved = self.resolve_path(Path::new(path)).ok()?;
        resolved.to_str().map(str::to_owned)
    }

    fn identify_t3(&self, path: &Path) -> io::Result<Option<FileIdentity>> {
        let resolved = self.resolve_path(path)?;
        let path = resolved.as_path();
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        if !meta.is_file() {
            return Ok(None);
        }
        let mod_dur = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        let key = StampKey {
            path: path.to_path_buf(),
            size: meta.len(),
            modified_secs: mod_dur.map(|d| d.as_secs()),
            modified_nanos: mod_dur.map(|d| d.subsec_nanos()),
        };
        if let Some(cached) = self
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
        {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Some(cached));
        }
        let now_secs = self.clock.now_utc().0 / 1_000_000;
        let ctx = IdentityContext::untrusted(now_secs);
        match identify(path, self.tiers, &ctx) {
            Ok(identity) => {
                self.cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(key, identity.clone());
                Ok(Some(identity))
            }
            Err(IdentifyError::NotAFile) => Ok(None),
            Err(IdentifyError::Open(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(IdentifyError::Open(e)) => Err(e),
            Err(e) => Err(io::Error::other(format!("fileid identify failed: {e:?}"))),
        }
    }
}

/// Counters reported by [`AsyncCiEnricher`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnrichStats {
    /// Eligible `OsCiDecision` events accepted into the async enrichment queue.
    pub enqueued: u64,
    /// Events that gained at least one missing field from on-disk T3+ identity.
    pub enriched: u64,
    /// Events whose target file was no longer on disk when enrichment ran.
    pub not_found: u64,
    /// Events whose on-disk SHA-256 disagreed with the event SHA-256 (TOCTOU).
    pub hash_mismatch: u64,
    /// Enrichment attempts that hit an unexpected I/O error.
    pub errors: u64,
    /// Eligible events forwarded unmodified because the bounded queue was full.
    pub queue_full_bypassed: u64,
    /// Non-CI or pathless events forwarded without hitting the enrichment worker.
    pub bypassed_non_ci: u64,
}

#[derive(Default)]
struct AtomicStats {
    enqueued: AtomicU64,
    enriched: AtomicU64,
    not_found: AtomicU64,
    hash_mismatch: AtomicU64,
    errors: AtomicU64,
    queue_full_bypassed: AtomicU64,
    bypassed_non_ci: AtomicU64,
}

impl AtomicStats {
    fn snapshot(&self) -> EnrichStats {
        EnrichStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            enriched: self.enriched.load(Ordering::Relaxed),
            not_found: self.not_found.load(Ordering::Relaxed),
            hash_mismatch: self.hash_mismatch.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            queue_full_bypassed: self.queue_full_bypassed.load(Ordering::Relaxed),
            bypassed_non_ci: self.bypassed_non_ci.load(Ordering::Relaxed),
        }
    }
}

/// Immediate, non-blocking outcome of [`AsyncCiEnricher::submit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Queued for background T3+ enrichment.
    Enqueued,
    /// Not an eligible `OsCiDecision`; forwarded immediately.
    BypassedNonCi,
    /// Enrichment queue was full; forwarded immediately without blocking.
    QueueFullBypassed,
    /// Downstream output channel was full or closed; event could not be forwarded.
    OutputUnavailable,
}

/// Non-blocking handle to the bounded async E03 T3+ enrichment worker (#58).
#[derive(Clone)]
pub struct AsyncCiEnricher {
    work_tx: mpsc::Sender<Event>,
    out_tx: mpsc::Sender<Event>,
    stats: Arc<AtomicStats>,
}

impl std::fmt::Debug for AsyncCiEnricher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncCiEnricher")
            .field("stats", &self.stats.snapshot())
            .finish_non_exhaustive()
    }
}

impl AsyncCiEnricher {
    /// Spawns a bounded background enrichment worker backed by `enricher`.
    ///
    /// Returns the non-blocking submitter handle and the receiver of completed
    /// (enriched or bypassed) events. Dropping all [`AsyncCiEnricher`] handles
    /// drains pending work and terminates the worker cleanly.
    #[must_use]
    pub fn spawn(
        enricher: Arc<dyn FileIdentityEnricher>,
        queue_capacity: usize,
    ) -> (Self, mpsc::Receiver<Event>) {
        Self::spawn_on(&tokio::runtime::Handle::current(), enricher, queue_capacity)
    }

    /// Like [`Self::spawn`], spawning the worker on an explicit Tokio runtime
    /// `handle` so callers on dedicated blocking threads can start enrichment
    /// without entering a runtime context (#58).
    #[must_use]
    pub fn spawn_on(
        handle: &tokio::runtime::Handle,
        enricher: Arc<dyn FileIdentityEnricher>,
        queue_capacity: usize,
    ) -> (Self, mpsc::Receiver<Event>) {
        let cap = queue_capacity.max(1);
        let (work_tx, mut work_rx) = mpsc::channel::<Event>(cap);
        let (out_tx, out_rx) = mpsc::channel::<Event>(cap.saturating_mul(2).max(16));
        let stats = Arc::new(AtomicStats::default());
        let worker_stats = Arc::clone(&stats);
        let worker_out = out_tx.clone();

        handle.spawn(async move {
            while let Some(mut event) = work_rx.recv().await {
                fill_drive_paths(&mut event, &*enricher);
                if let Some(path_str) = decision_file_path(&event).map(str::to_owned) {
                    let backend = Arc::clone(&enricher);
                    let path = PathBuf::from(path_str);
                    let res = tokio::task::spawn_blocking(move || backend.identify_t3(&path)).await;
                    match res {
                        Ok(Ok(Some(identity))) => {
                            match merge_file_identity(&mut event, &identity) {
                                MergeOutcome::Enriched => {
                                    worker_stats.enriched.fetch_add(1, Ordering::Relaxed);
                                }
                                MergeOutcome::NoMissingFields => {}
                                MergeOutcome::HashMismatch => {
                                    worker_stats.hash_mismatch.fetch_add(1, Ordering::Relaxed);
                                    tracing::debug!(
                                        event_id = %event.event_id,
                                        "skipped async CI identity enrichment due to SHA-256 mismatch (TOCTOU)"
                                    );
                                }
                            }
                        }
                        Ok(Ok(None)) => {
                            worker_stats.not_found.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Err(e)) => {
                            worker_stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(error = %e, "async CI identity enrichment I/O error");
                        }
                        Err(e) => {
                            worker_stats.errors.fetch_add(1, Ordering::Relaxed);
                            tracing::debug!(error = %e, "async CI identity enrichment task join error");
                        }
                    }
                }
                if worker_out.send(event).await.is_err() {
                    break;
                }
            }
        });

        (
            Self {
                work_tx,
                out_tx,
                stats,
            },
            out_rx,
        )
    }

    /// Submits `event` without blocking.
    ///
    /// Eligible `OsCiDecision` events enter the bounded enrichment queue; if
    /// the queue is full (or the event is not a CI decision), `event` is
    /// forwarded directly to the output channel.
    #[must_use]
    pub fn submit(&self, event: Event) -> SubmitOutcome {
        if !is_ci_decision(&event) {
            self.stats.bypassed_non_ci.fetch_add(1, Ordering::Relaxed);
            return match self.out_tx.try_send(event) {
                Ok(()) => SubmitOutcome::BypassedNonCi,
                Err(_) => SubmitOutcome::OutputUnavailable,
            };
        }
        match self.work_tx.try_send(event) {
            Ok(()) => {
                self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
                SubmitOutcome::Enqueued
            }
            Err(TrySendError::Full(ev) | TrySendError::Closed(ev)) => {
                self.stats
                    .queue_full_bypassed
                    .fetch_add(1, Ordering::Relaxed);
                match self.out_tx.try_send(ev) {
                    Ok(()) => SubmitOutcome::QueueFullBypassed,
                    Err(_) => SubmitOutcome::OutputUnavailable,
                }
            }
        }
    }

    /// Submits an eligible `OsCiDecision` event for non-blocking background
    /// enrichment, returning `Err(event)` untouched if the event is not a CI
    /// decision or the downstream output channel is unavailable so callers can
    /// fall back to direct synchronous delivery without loss (#58).
    #[allow(clippy::result_large_err)]
    pub fn try_submit_ci(&self, event: Event) -> Result<SubmitOutcome, Event> {
        if !is_ci_decision(&event) {
            return Err(event);
        }
        match self.work_tx.try_send(event) {
            Ok(()) => {
                self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
                Ok(SubmitOutcome::Enqueued)
            }
            Err(TrySendError::Full(ev) | TrySendError::Closed(ev)) => {
                self.stats
                    .queue_full_bypassed
                    .fetch_add(1, Ordering::Relaxed);
                match self.out_tx.try_send(ev) {
                    Ok(()) => Ok(SubmitOutcome::QueueFullBypassed),
                    Err(TrySendError::Full(ev) | TrySendError::Closed(ev)) => Err(ev),
                }
            }
        }
    }

    /// Snapshot of enrichment counters.
    #[must_use]
    pub fn stats(&self) -> EnrichStats {
        self.stats.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use palisade_core::platform::{MonotonicTime, UtcTime};
    use palisade_proto::events::{File, Hashes, LongText, Sha256Hex, Source, Uuid7};

    use super::*;

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(0)
        }
    }

    fn uuid(n: u64) -> Uuid7 {
        let mut b = [0u8; 16];
        b[8..].copy_from_slice(&n.to_be_bytes());
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn ci_decision_event(path: &str, sha256: Option<&str>) -> Event {
        let mut event = Event::from_json(
            &serde_json::json!({
                "schema_version": "1.9.0",
                "event_id": uuid(1),
                "ts": "2026-11-24T03:15:22.000000Z",
                "clock_synced": true,
                "seq": 1,
                "tenant_id": uuid(2),
                "host": { "id": uuid(3) },
                "event_type": "exec.decision",
                "category": "execution",
                "action": "audit_block",
                "outcome": "audited",
                "severity": 4,
                "description": "OS code integrity audit decision",
                "process": { "pid": 4 },
                "file": { "path": path },
            })
            .to_string(),
        )
        .unwrap();
        event.source = Some(Source {
            kind: SourceKind::OsCodeIntegrity,
            event_id: Some(3076),
            record_id: Some(10),
            channel: None,
            activity_id: None,
            format: None,
            rule_name: None,
        });
        let mut hashes = Hashes::default();
        if let Some(s) = sha256 {
            hashes.sha256 = Some(s.parse::<Sha256Hex>().unwrap());
        }
        event.file = Some(File {
            path: Some(LongText::new(path).unwrap()),
            hashes,
            ..Default::default()
        });
        event
    }

    #[tokio::test]
    async fn enriches_present_file_and_hits_cache_on_repeat() {
        let dir = std::env::temp_dir().join(format!("palisade-enrich-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sample = dir.join("sample.bin");
        let payload = b"hello palisade fileid enrichment test payload";
        std::fs::write(&sample, payload).unwrap();

        let clock = Arc::new(FixedClock(1_700_000_000_000_000));
        let backend = Arc::new(FileIdEnricher::new(clock));
        let (enricher, mut rx) = AsyncCiEnricher::spawn(Arc::clone(&backend) as _, 8);

        let path_str = sample.to_string_lossy().into_owned();
        let ev1 = ci_decision_event(&path_str, None);
        assert_eq!(enricher.submit(ev1), SubmitOutcome::Enqueued);

        let enriched1 = rx.recv().await.unwrap();
        let f1 = enriched1.file.as_ref().unwrap();
        assert_eq!(f1.size, Some(payload.len() as u64));
        assert!(f1.hashes.sha256.is_some());
        assert_eq!(enricher.stats().enriched, 1);
        assert_eq!(backend.cache_hits(), 0);

        // Second submission for the unchanged file hits the stamp cache!
        let expected_sha = f1.hashes.sha256.as_ref().unwrap().to_string();
        let ev2 = ci_decision_event(&path_str, Some(&expected_sha));
        assert_eq!(enricher.submit(ev2), SubmitOutcome::Enqueued);
        let enriched2 = rx.recv().await.unwrap();
        assert_eq!(
            enriched2.file.as_ref().unwrap().size,
            Some(payload.len() as u64)
        );
        assert_eq!(backend.cache_hits(), 1);

        // TOCTOU: mismatched SHA-256 refuses merge and preserves event untouched.
        let wrong_sha = "f".repeat(64);
        let ev3 = ci_decision_event(&path_str, Some(&wrong_sha));
        assert_eq!(enricher.submit(ev3), SubmitOutcome::Enqueued);
        let untouched = rx.recv().await.unwrap();
        assert_eq!(untouched.file.as_ref().unwrap().size, None);
        assert_eq!(
            untouched
                .file
                .as_ref()
                .unwrap()
                .hashes
                .sha256
                .as_ref()
                .unwrap()
                .to_string(),
            wrong_sha
        );
        assert_eq!(enricher.stats().hash_mismatch, 1);

        // Deleted file passes through unmodified and increments not_found.
        std::fs::remove_file(&sample).unwrap();
        let ev4 = ci_decision_event(&path_str, None);
        assert_eq!(enricher.submit(ev4), SubmitOutcome::Enqueued);
        let missing = rx.recv().await.unwrap();
        assert_eq!(missing.file.as_ref().unwrap().size, None);
        assert_eq!(enricher.stats().not_found, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn full_queue_never_blocks_and_bypasses_immediately() {
        struct BlockingEnricher(Arc<Barrier>);
        impl FileIdentityEnricher for BlockingEnricher {
            fn identify_t3(&self, _path: &Path) -> io::Result<Option<FileIdentity>> {
                self.0.wait();
                Ok(None)
            }
        }

        let barrier = Arc::new(Barrier::new(2));
        let backend = Arc::new(BlockingEnricher(Arc::clone(&barrier)));
        let (enricher, mut rx) = AsyncCiEnricher::spawn(backend, 1);

        // Submit enough events to occupy the worker + fill the 1-slot queue + overflow.
        let mut outcomes = Vec::new();
        for i in 0..4 {
            let ev = ci_decision_event(&format!("/nonexistent/{i}.exe"), None);
            outcomes.push(enricher.submit(ev));
            // Give the worker a brief yield after the first item so it picks it up and blocks.
            if i == 0 {
                tokio::task::yield_now().await;
            }
        }
        assert!(
            outcomes.contains(&SubmitOutcome::QueueFullBypassed),
            "expected at least one immediate bypass when queue full, got {outcomes:?}"
        );
        assert!(enricher.stats().queue_full_bypassed >= 1);

        // Unblock the worker for all enqueued items.
        let enqueued = enricher.stats().enqueued;
        drop(enricher);
        let unblocker = tokio::task::spawn_blocking(move || {
            for _ in 0..enqueued {
                barrier.wait();
            }
        });

        let mut received = 0usize;
        while rx.recv().await.is_some() {
            received += 1;
        }
        unblocker.await.unwrap();
        assert_eq!(received, 4, "zero events lost even under queue overflow");
    }

    #[tokio::test]
    async fn non_ci_event_bypasses_enrichment_immediately() {
        let clock = Arc::new(FixedClock(1_700_000_000_000_000));
        let backend = Arc::new(FileIdEnricher::new(clock));
        let (enricher, mut rx) = AsyncCiEnricher::spawn(backend, 4);

        let mut ev = ci_decision_event("/tmp/x.exe", None);
        ev.source.as_mut().unwrap().kind = SourceKind::OsSecurity;
        assert_eq!(enricher.submit(ev), SubmitOutcome::BypassedNonCi);
        let out = rx.recv().await.unwrap();
        assert_eq!(out.source.unwrap().kind, SourceKind::OsSecurity);
        assert_eq!(enricher.stats().bypassed_non_ci, 1);
        assert_eq!(enricher.stats().enqueued, 0);
    }

    #[test]
    fn file_id_enricher_resolves_nt_device_paths_and_rejects_unmapped_devices() {
        let clock = Arc::new(FixedClock(1_700_000_000_000_000));
        let mut volumes = palisade_core::path::VolumeMap::new();
        volumes.insert(r"\Device\HarddiskVolume3", 'C');
        let enricher = FileIdEnricher::new(clock).with_volume_map(volumes);

        let mapped = enricher
            .resolve_path(Path::new(
                r"\Device\HarddiskVolume3\Windows\System32\cmd.exe",
            ))
            .unwrap();
        assert_eq!(mapped, PathBuf::from(r"C:\Windows\System32\cmd.exe"));

        let mut event = ci_decision_event(r"\Device\HarddiskVolume3\Lab\tool.exe", None);
        enrich_ci_event_in_place(&mut event, &enricher);
        let file = event.file.as_ref().unwrap();
        assert_eq!(
            file.path_normalised.as_ref().unwrap().as_str(),
            r"C:\Lab\tool.exe"
        );

        let err = enricher
            .resolve_path(Path::new(r"\Device\HarddiskVolume99\missing.exe"))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
