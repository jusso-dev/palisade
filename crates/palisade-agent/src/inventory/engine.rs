//! The inventory engine: the initial scan, reconciliation and change
//! tracking of one volume, over a [`VolumeSource`] and an [`Identifier`].
//!
//! The source is the OS: on Windows the master file table and the change
//! journal (`palisade_fileid::win::journal`); in tests, a scripted volume.
//! The engine itself is portable, so every path through it is tested on any
//! OS.
//!
//! - [`Engine::scan`] lists every file of a volume in batches, keeps the
//!   candidates ([`super::scope::InventoryScope::candidate`]), and records
//!   them. It saves a [`ScanCheckpoint`] every [`CHECKPOINT_FILES`] files
//!   or [`CHECKPOINT_INTERVAL`], so a restart resumes instead of starting
//!   again, and asks the [`Throttle`] before every batch: the resource
//!   budgets (#65) plug in there.
//! - [`Engine::poll`] reads the journal from the saved cursor and applies
//!   the changes ([`super::track`]). If the journal was replaced, or
//!   wrapped past the cursor, it reconciles the volume instead (a scan
//!   with [`Discovery::Rescan`] that marks files no longer listed as
//!   deleted) and reports that it did.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_fileid::fsctx::ntfs::JournalData;
use palisade_fileid::fsctx::volume::LocationClass;
use palisade_fileid::identity::ContentReadBudget;

use super::entry::{
    Discovery, EntryKey, EntryState, IdentitySummary, InvEntry, PolicyEvalSummary, StreamSummary,
    WriterProcess,
};
use super::scope::{Candidate, InventoryScope};
use super::store::{InventoryStore, JournalCursor, ScanCheckpoint, StoreError};
use super::track::{self, Action, Change, Coalescer, DeltaKind};
use super::watch::{DirectoryWatcher, events_to_changes};

/// A checkpoint is saved at least every this many files.
pub const CHECKPOINT_FILES: u64 = 10_000;
/// A checkpoint is saved at least this often.
pub const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30);

/// One file or folder a volume listing returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its 128-bit ID.
    pub file_id: [u8; 16],
    /// Its full path, if the source could resolve it.
    pub path: Option<String>,
    /// Whether it is a folder.
    pub directory: bool,
}

/// A failed read of the volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceError {
    /// The saved cursor can no longer be read: the journal was deleted,
    /// replaced or wrapped. The volume must be reconciled.
    CursorLost,
    /// Any other failure, with its reason.
    Other(String),
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CursorLost => f.write_str("the change journal cursor is no longer readable"),
            Self::Other(m) => f.write_str(m),
        }
    }
}

/// What happened to a catalog (`.cat`) file under a watched catalog directory (#51, #60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CatalogChangeKind {
    /// A new catalog file appeared.
    Added,
    /// An existing catalog file was rewritten or renamed.
    Modified,
    /// A catalog file was deleted.
    Removed,
}

/// Forwarded notification of a change in a catalog directory (#51, #60).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogChange {
    /// Full path of the catalog file.
    pub path: String,
    /// What happened to it.
    pub kind: CatalogChangeKind,
}

/// Receives catalog directory change notifications for the `#51` catalog index.
pub trait CatalogChangeSink: Send + Sync {
    /// Called when a `.cat` file under `InventoryScope::catalog_dirs` is added,
    /// modified, renamed, or deleted.
    fn on_catalog_change(&self, change: CatalogChange);
}

/// One volume, as the engine reads it.
pub trait VolumeSource {
    /// The volume's serial number.
    fn serial(&self) -> u64;
    /// Whether this volume is a fixed local volume (#480). `None` if unknown.
    fn is_fixed_volume(&self) -> Option<bool> {
        None
    }
    /// Volume location classification (OS, fixed, removable, network, #60).
    fn location_class(&self) -> Option<LocationClass> {
        None
    }
    /// The journal's state, or `None` if the volume keeps no journal (FAT,
    /// exFAT, network): it is then rescanned on a schedule instead.
    fn journal(&mut self) -> Result<Option<JournalData>, SourceError>;
    /// One batch of the volume's files from `start` (0 for the first), or
    /// `None` when every file has been listed. The cursor returned must be
    /// passed back to continue.
    fn list(
        &mut self,
        start: u64,
        high_usn: i64,
    ) -> Result<Option<(u64, Vec<Listed>)>, SourceError>;
    /// Changes from `cursor`, and the cursor to continue from.
    fn changes(&mut self, cursor: JournalCursor) -> Result<(i64, Vec<Change>), SourceError>;
    /// The full path of the file with `file_id`, from its ID, never a
    /// path a user could have swapped. `None` if it is gone.
    fn resolve(&mut self, file_id: [u8; 16]) -> Option<String>;
}

/// What identifying a file found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identified {
    /// The file's identity, and whether its location is user-writable
    /// (`None` if that could not be assessed).
    Known {
        /// Its identity summary.
        summary: Box<IdentitySummary>,
        /// Its location's writability.
        user_writable: Option<bool>,
    },
    /// It was not read, on purpose (a cloud placeholder, or a deferral).
    Deferred,
    /// It could not be read.
    Unreadable(String),
    /// It is gone.
    Gone,
}

/// Computes identities, through `palisade_fileid` (#55), opening each file
/// by its ID. Called off the async workers.
pub trait Identifier {
    /// Identifies the file with `key`: its content kind, hashes and trust,
    /// and its location's writability.
    fn identify(&mut self, key: EntryKey) -> Identified;

    /// Background scan of one file. The native backend charges actual reads;
    /// identifiers without a content reader account for the completed file.
    /// A pause leaves this item uncommitted for replay.
    fn identify_for_scan(
        &mut self,
        key: EntryKey,
        budget: &mut dyn ContentReadBudget,
    ) -> Option<Identified> {
        let result = self.identify(key);
        if let Identified::Known { summary, .. } = &result
            && let Some(size) = summary.size
        {
            budget.record(size);
        }
        Some(result)
    }

    /// Re-evaluates certificate validity and trust for `key` during a
    /// consistency check with `reevaluate_cert_validity` (#60). Defaults to
    /// [`Self::identify`].
    fn reevaluate_trust(&mut self, key: EntryKey) -> Identified {
        self.identify(key)
    }

    /// Enumerates and sniffs NTFS alternate data streams for `key` when
    /// `ads_scan` is enabled (#60). Returns an empty vector on file systems
    /// or mocks without streams.
    fn enumerate_streams(&mut self, _key: EntryKey, _path: &str) -> Vec<StreamSummary> {
        Vec::new()
    }
}

/// The seam for the resource budgets (#65).
pub trait Throttle {
    /// The optional per-read budget used during a listing scan.
    fn read_budget(&mut self) -> Option<&mut dyn ContentReadBudget> {
        None
    }

    /// Waits, if needed, before the next batch of about `files` files.
    /// Returns `false` to stop the work for now (a stop was requested, or
    /// the budget says not now); the checkpoint lets it resume.
    fn admit(&mut self, files: usize) -> bool;

    /// Admit a page of the initial baseline with its operator-selected pacing.
    fn admit_initial_page(&mut self, files: usize) -> bool {
        self.admit(files)
    }

    /// Check between files without charging another batch or sleeping.
    fn interrupted(&mut self) -> bool {
        false
    }

    /// Before the next file in a listing page, pay any read budget due.
    /// The default only checks whether the scan should stop.
    fn admit_file(&mut self) -> bool {
        !self.interrupted()
    }
}

/// A throttle that admits everything.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unthrottled;

impl Throttle for Unthrottled {
    fn admit(&mut self, _files: usize) -> bool {
        true
    }
}

/// What a scan did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// Files listed (candidates or not).
    pub listed: u64,
    /// Entries added.
    pub added: u64,
    /// Entries marked deleted, by a reconciliation.
    pub deleted: u64,
    /// OS-vendor-signed files under `\Windows` counted locally and suppressed
    /// from individual upload (`skip_os_vendor_signed_in_windir`, #60).
    pub suppressed_os_vendor: u64,
    /// The scan finished; `false` if the throttle stopped it.
    pub complete: bool,
    /// Changes to report (#62).
    pub deltas: Vec<(EntryKey, DeltaKind)>,
}

/// What one poll did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Changes were read and applied.
    Applied {
        /// Changes to report (#62).
        deltas: Vec<(EntryKey, DeltaKind)>,
    },
    /// The volume keeps no journal: rescan it on the periodic schedule.
    NoJournal,
    /// The cursor was lost, so the volume was reconciled.
    Reconciled(ScanReport),
    /// The volume has never been scanned, or its scan was interrupted:
    /// scan it first.
    NeedsScan,
}

/// The inventory of one volume.
pub struct Engine {
    /// The scope.
    pub scope: InventoryScope,
    /// Coalesces changes between polls.
    pub coalescer: Coalescer,
    /// Read position may run ahead of the durable cursor while files are
    /// still open or their coalescing window has not expired.
    read_cursor: Option<JournalCursor>,
    /// Optional catalog-directory change sink (#51, #60).
    catalog_sink: Option<Arc<dyn CatalogChangeSink>>,
    /// Set whenever a change touches an installer package (`.msi`, `.msp`,
    /// `.msix`, `.appx`, etc.), cleared via [`Self::take_installer_event`].
    installer_event_seen: bool,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("scope", &self.scope)
            .field("coalescer", &self.coalescer)
            .field("read_cursor", &self.read_cursor)
            .field("installer_event_seen", &self.installer_event_seen)
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// An engine with this scope.
    #[must_use]
    pub fn new(scope: &InventoryScope) -> Self {
        Self {
            scope: scope.clone(),
            coalescer: Coalescer::default(),
            read_cursor: None,
            catalog_sink: None,
            installer_event_seen: false,
        }
    }

    /// Forwards catalog-directory `.cat` changes to `sink` (#51, #60).
    #[must_use]
    pub fn with_catalog_sink(mut self, sink: Arc<dyn CatalogChangeSink>) -> Self {
        self.catalog_sink = Some(sink);
        self
    }

    /// Attaches or replaces the catalog-directory change sink (#51, #60).
    pub fn set_catalog_sink(&mut self, sink: Option<Arc<dyn CatalogChangeSink>>) {
        self.catalog_sink = sink;
    }

    /// Returns and clears whether an installer package change was observed
    /// since the last check (triggers a software inventory refresh, #60).
    pub fn take_installer_event(&mut self) -> bool {
        std::mem::take(&mut self.installer_event_seen)
    }

    /// Replaces the engine's excluded path prefixes, for live policy
    /// updates (`exclusions.inventory_exclusions`).
    pub fn set_exclude_paths(&mut self, paths: Vec<String>) {
        self.scope.exclude_paths = paths;
    }

    /// Updates whether Hyper-V Cluster Shared Volumes are included in scans (#68).
    pub fn set_scan_cluster_shared_volumes(&mut self, enabled: bool) {
        self.scope.scan_cluster_shared_volumes = enabled;
    }

    /// Replaces the engine's scope settings from active policy and governor
    /// exclusions (#60, #68).
    pub fn apply_policy_scope(
        &mut self,
        base: &InventoryScope,
        policy: Option<&palisade_policy::model::InventorySettings>,
        extra_excludes: &[String],
    ) {
        self.scope.apply_policy(base, policy, extra_excludes);
    }

    /// Scans `source` into `store`, resuming from a saved checkpoint.
    /// `discovery` is [`Discovery::InitialScan`] for the first scan and
    /// [`Discovery::Rescan`] for a reconciliation, which also marks entries
    /// no longer listed as deleted.
    #[allow(clippy::too_many_arguments)]
    pub fn scan(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        clock: &dyn Fn() -> (UtcTime, MonotonicTime),
        discovery: Discovery,
    ) -> Result<ScanReport, ScanError> {
        self.scan_with_options(source, store, identifier, throttle, clock, discovery, true)
    }

    /// Scans `source` into `store`, controlling whether newly discovered files
    /// are inserted into the store (`mark_new_files`, used by consistency Level 3).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_with_options(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        clock: &dyn Fn() -> (UtcTime, MonotonicTime),
        discovery: Discovery,
        mark_new_files: bool,
    ) -> Result<ScanReport, ScanError> {
        let serial = source.serial();
        let location_class = if discovery == Discovery::Removable {
            Some(LocationClass::Removable)
        } else {
            source.location_class()
        };
        let fixed_volume = if discovery == Discovery::Removable {
            Some(false)
        } else {
            source.is_fixed_volume()
        };
        let (now, mut last_save) = clock();
        let mut checkpoint = match store.checkpoint(serial)? {
            Some(c) => c,
            None => {
                let start = match source.journal()? {
                    Some(j) => JournalCursor {
                        journal_id: j.journal_id,
                        next_usn: j.next_usn,
                    },
                    None => JournalCursor {
                        journal_id: 0,
                        next_usn: i64::MAX,
                    },
                };
                let c = ScanCheckpoint {
                    reconcile: discovery == Discovery::Rescan,
                    next_reference: 0,
                    start,
                    files_seen: 0,
                };
                store.set_checkpoint(serial, Some(c))?;
                c
            }
        };
        let mut report = ScanReport::default();
        let discovery = if checkpoint.reconcile {
            Discovery::Rescan
        } else {
            discovery
        };
        // A reconciliation that resumes has lost the set of IDs listed
        // before the restart, so it never marks deletions from a partial
        // view: it rescans from the start instead.
        let mut seen = BTreeSet::new();
        if discovery == Discovery::Rescan && checkpoint.next_reference != 0 {
            checkpoint.next_reference = 0;
            checkpoint.files_seen = 0;
        }
        let mut saved_at_files = checkpoint.files_seen;
        loop {
            let admitted = match discovery {
                Discovery::InitialScan => throttle.admit_initial_page(1024),
                _ => throttle.admit(1024),
            };
            if !admitted {
                store.set_checkpoint(serial, Some(checkpoint))?;
                return Ok(report);
            }
            let Some((next, raw_batch)) =
                source.list(checkpoint.next_reference, checkpoint.start.next_usn)?
            else {
                break;
            };
            // Prioritise PE files first (especially in folders with >1,000 files),
            // followed by scripts, installers, and remaining candidates (#60).
            let batch = self
                .scope
                .order_batch(raw_batch, |item| item.path.as_deref());
            let files_before_page = checkpoint.files_seen;
            let mut page_complete = true;
            for item in batch {
                if !throttle.admit_file() {
                    page_complete = false;
                    break;
                }
                report.listed += 1;
                checkpoint.files_seen += 1;
                let key = EntryKey {
                    volume_serial: serial,
                    file_id: item.file_id,
                };
                if item.directory {
                    continue;
                }
                if discovery == Discovery::Rescan {
                    seen.insert(key);
                }
                if !self.record_listed(
                    store,
                    identifier,
                    throttle,
                    key,
                    item,
                    fixed_volume,
                    location_class,
                    now,
                    discovery,
                    mark_new_files,
                    &mut report,
                )? {
                    page_complete = false;
                    break;
                }
            }
            if !page_complete {
                // Re-list this opaque page. A partial identity is never committed.
                checkpoint.files_seen = files_before_page;
                store.set_checkpoint(serial, Some(checkpoint))?;
                return Ok(report);
            }
            checkpoint.next_reference = next;
            let (_, mono) = clock();
            let elapsed = mono.0.saturating_sub(last_save.0);
            if checkpoint.files_seen - saved_at_files >= CHECKPOINT_FILES
                || elapsed >= u64::try_from(CHECKPOINT_INTERVAL.as_micros()).unwrap_or(u64::MAX)
            {
                store.set_checkpoint(serial, Some(checkpoint))?;
                saved_at_files = checkpoint.files_seen;
                last_save = mono;
            }
        }
        if discovery == Discovery::Rescan {
            for key in store.keys_on(serial)? {
                if seen.contains(&key) {
                    continue;
                }
                if let Some(mut e) = store.get(&key)?
                    && e.state != EntryState::Deleted
                {
                    e.state = EntryState::Deleted;
                    e.deleted_at = Some(now);
                    e.stale = true;
                    store.put(e)?;
                    report.deleted += 1;
                    report.deltas.push((key, DeltaKind::Deleted));
                }
            }
        }
        // The scan is complete: changes since it started come from the
        // journal.
        if checkpoint.start.journal_id != 0 || checkpoint.start.next_usn != i64::MAX {
            store.set_cursor(serial, checkpoint.start)?;
        } else {
            store.clear_cursor(serial)?;
        }
        store.set_checkpoint(serial, None)?;
        report.complete = true;
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_listed(
        &self,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        key: EntryKey,
        item: Listed,
        fixed_volume: Option<bool>,
        location_class: Option<LocationClass>,
        now: UtcTime,
        discovery: Discovery,
        mark_new_files: bool,
        report: &mut ScanReport,
    ) -> Result<bool, StoreError> {
        let scope = &self.scope;
        let mut identify = |entry: &mut InvEntry| {
            let result = match throttle.read_budget() {
                Some(budget) => identifier.identify_for_scan(entry.key, budget),
                None => Some(identifier.identify(entry.key)),
            };
            if let Some(result) = result {
                apply_identity(entry, result, scope, identifier);
                true
            } else {
                false
            }
        };
        let Some(path) = item.path else {
            if discovery == Discovery::Rescan
                && let Some(mut entry) = store.get(&key)?
            {
                if !identify(&mut entry) {
                    return Ok(false);
                }
                store.put(entry)?;
            }
            return Ok(true);
        };
        if self.scope.excludes(&path) {
            return Ok(true);
        }
        let existing = store.get(&key)?;
        let user_writable = existing
            .as_ref()
            .is_none_or(InvEntry::in_user_writable_location);
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path);
        let cand = self.scope.candidate(name, user_writable);
        if cand.is_none() {
            // Even when the main file extension is inert, scan alternate data
            // streams when `ads_scan` is enabled so hidden executable ADS are
            // still inventoried (#60).
            if self.scope.ads_scan {
                let streams = identifier.enumerate_streams(key, &path);
                if streams.iter().any(|s| s.executable_content == Some(true)) {
                    let mut entry = existing
                        .unwrap_or_else(|| InvEntry::new(key, path.clone(), now, discovery));
                    entry.fixed_volume = entry.fixed_volume.or(fixed_volume);
                    entry.location_class = entry.location_class.or(location_class);
                    entry.state = EntryState::Present;
                    entry.deleted_at = None;
                    entry.aged_out = false;
                    let mut summary = entry.identity.take().unwrap_or_default();
                    summary.alternate_streams = streams;
                    entry.identity = Some(summary);
                    entry.stale = false;
                    if !mark_new_files && store.get(&key)?.is_none() {
                        return Ok(true);
                    }
                    let is_new = store.get(&key)?.is_none();
                    store.put(entry)?;
                    if is_new {
                        report.added += 1;
                        report.deltas.push((key, DeltaKind::Added));
                    }
                }
            }
            return Ok(true);
        }
        match existing {
            Some(mut e) => {
                // Known: keep its identity unless it moved or was deleted.
                let moved = e.move_to(path);
                if e.state == EntryState::Deleted {
                    e.state = EntryState::Present;
                    e.deleted_at = None;
                    e.stale = true;
                }
                e.aged_out = false;
                if e.location_class.is_none() {
                    e.location_class = location_class;
                }
                if moved {
                    e.user_writable_location = None;
                }
                // The old journal may have missed writes to this file.
                if discovery == Discovery::Rescan && !identify(&mut e) {
                    return Ok(false);
                }
                if e.suppressed_from_upload {
                    report.suppressed_os_vendor += 1;
                }
                store.put(e)?;
                if moved {
                    report.deltas.push((key, DeltaKind::Renamed));
                }
                Ok(true)
            }
            None => {
                if !mark_new_files {
                    return Ok(true);
                }
                let mut e = InvEntry::new(key, path, now, discovery);
                e.fixed_volume = fixed_volume;
                e.location_class = location_class;
                if !identify(&mut e) {
                    return Ok(false);
                }
                // Phase 1: a file whose content (and any ADS) cannot run code is not kept.
                if e.identity.as_ref().is_some_and(|i| {
                    !i.has_executable_content() && i.executable_content == Some(false)
                }) {
                    return Ok(true);
                }
                if e.suppressed_from_upload {
                    report.suppressed_os_vendor += 1;
                }
                let suppressed = e.suppressed_from_upload;
                store.put(e)?;
                report.added += 1;
                if !suppressed {
                    report.deltas.push((key, DeltaKind::Added));
                }
                Ok(true)
            }
        }
    }

    /// Polls a non-USN [`DirectoryWatcher`] (FAT, exFAT, network shares) and
    /// applies ready changes through the same coalescing and identification
    /// pipeline (#60). Triggers a reconciliation scan if the watcher reports
    /// buffer overflow.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_watcher(
        &mut self,
        watcher: &mut dyn DirectoryWatcher,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        clock: &dyn Fn() -> (UtcTime, MonotonicTime),
    ) -> Result<PollOutcome, ScanError> {
        let serial = source.serial();
        let events = watcher
            .poll_events()
            .map_err(|e| ScanError::Source(SourceError::Other(e.to_string())))?;
        let (changes, overflow) = events_to_changes(serial, &events);
        if overflow {
            return self.reconcile(source, store, identifier, throttle, clock);
        }
        let (now, mono) = clock();
        for change in changes {
            let key = change.key;
            let invalidation = self.coalescer.push(change, mono);
            track::invalidate(store, &key, invalidation)?;
        }
        let deltas = self.apply_ready_changes(source, store, identifier, now, mono)?;
        Ok(PollOutcome::Applied { deltas })
    }

    /// Reads and applies the changes since the saved cursor.
    #[allow(clippy::too_many_arguments)]
    pub fn poll(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        clock: &dyn Fn() -> (UtcTime, MonotonicTime),
    ) -> Result<PollOutcome, ScanError> {
        let serial = source.serial();
        if store.checkpoint(serial)?.is_some() {
            return Ok(PollOutcome::NeedsScan);
        }
        let Some(cursor) = store.cursor(serial)? else {
            return Ok(match source.journal()? {
                Some(_) if store.keys_on(serial)?.is_empty() => PollOutcome::NeedsScan,
                Some(_) => self.reconcile(source, store, identifier, throttle, clock)?,
                None => PollOutcome::NoJournal,
            });
        };
        let journal = source.journal()?;
        let resumable = journal.is_some_and(|j| j.can_resume(cursor.journal_id, cursor.next_usn));
        if !resumable {
            return self.reconcile(source, store, identifier, throttle, clock);
        }
        // After an error, replay from the store on the next poll. A crash
        // also restarts from there, including any uncommitted change.
        let read = self
            .read_cursor
            .take()
            .filter(|r| r.journal_id == cursor.journal_id && r.next_usn >= cursor.next_usn)
            .unwrap_or(cursor);
        let (next, changes) = match source.changes(read) {
            Ok(c) => c,
            Err(SourceError::CursorLost) => {
                return self.reconcile(source, store, identifier, throttle, clock);
            }
            Err(e) => return Err(e.into()),
        };
        let (now, mono) = clock();
        for change in changes {
            let key = change.key;
            let invalidation = self.coalescer.push_from(change, mono, read.next_usn);
            track::invalidate(store, &key, invalidation)?;
        }
        let deltas = self.apply_ready_changes(source, store, identifier, now, mono)?;
        let committed = self.coalescer.earliest_usn().unwrap_or(next);
        if committed > cursor.next_usn {
            store.set_cursor(
                serial,
                JournalCursor {
                    next_usn: committed,
                    ..cursor
                },
            )?;
        }
        self.read_cursor = Some(JournalCursor {
            next_usn: next,
            ..cursor
        });
        Ok(PollOutcome::Applied { deltas })
    }

    fn apply_ready_changes(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        now: UtcTime,
        mono: MonotonicTime,
    ) -> Result<Vec<(EntryKey, DeltaKind)>, StoreError> {
        let mut deltas = Vec::new();
        for c in self.coalescer.ready(mono) {
            if let Some(delta) = self.apply_coalesced(source, store, identifier, c, now)? {
                deltas.push(delta);
            }
        }
        Ok(deltas)
    }

    fn apply_coalesced(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        mut c: track::Coalesced,
        now: UtcTime,
    ) -> Result<Option<(EntryKey, DeltaKind)>, StoreError> {
        if c.directory {
            let applied = track::apply(store, &c, now)?;
            self.follow_up(source, store, identifier, &c, applied.action)?;
            return Ok(applied.delta.map(|d| (c.key, d)));
        }

        if c.path.is_none() && !c.flags.contains(track::ChangeFlags::DELETED) {
            c.path = source.resolve(c.key.file_id);
        }
        let existing = store.get(&c.key)?;
        let observed_path = c
            .path
            .as_deref()
            .or_else(|| existing.as_ref().map(|e| e.path.as_str()));
        if let Some(p) = observed_path {
            self.maybe_forward_catalog(p, c.flags);
            let name = p.rsplit(['\\', '/']).next().unwrap_or(p);
            if self.scope.candidate(name, true) == Some(Candidate::Installer) {
                self.installer_event_seen = true;
            }
        }

        if c.flags.contains(track::ChangeFlags::DELETED) {
            let applied = track::apply(store, &c, now)?;
            self.follow_up(source, store, identifier, &c, applied.action)?;
            return Ok(applied.delta.map(|d| (c.key, d)));
        }

        let Some(path) = observed_path.map(str::to_owned) else {
            return Ok(None);
        };

        // Enforce scope exclusions: skip new entries and tombstone existing
        // entries that moved into an excluded path.
        if self.scope.excludes(&path) {
            if let Some(mut e) = existing
                && e.state != EntryState::Deleted
            {
                e.state = EntryState::Deleted;
                e.deleted_at = Some(now);
                e.stale = true;
                store.put(e)?;
                return Ok(Some((c.key, DeltaKind::Deleted)));
            }
            return Ok(None);
        }

        // Enforce candidate prefilter (matching full scans): inert-extension
        // files are kept only when `ads_scan` discovers an executable ADS.
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path);
        if self.scope.candidate(name, true).is_none() {
            if self.scope.ads_scan {
                let streams = identifier.enumerate_streams(c.key, &path);
                if streams.iter().any(|s| s.executable_content == Some(true)) {
                    let is_new = existing.is_none();
                    let mut entry = existing.unwrap_or_else(|| {
                        InvEntry::new(c.key, path.clone(), now, Discovery::Change)
                    });
                    let moved = !is_new && entry.move_to(path);
                    entry.fixed_volume = entry.fixed_volume.or_else(|| source.is_fixed_volume());
                    entry.location_class = entry.location_class.or_else(|| source.location_class());
                    entry.state = EntryState::Present;
                    entry.deleted_at = None;
                    entry.aged_out = false;
                    entry.last_modified = Some(now);
                    let mut summary = entry.identity.take().unwrap_or_default();
                    summary.alternate_streams = streams;
                    entry.identity = Some(summary);
                    entry.stale = false;
                    store.put(entry)?;
                    let delta = if is_new {
                        DeltaKind::Added
                    } else if moved {
                        DeltaKind::Renamed
                    } else {
                        DeltaKind::Modified
                    };
                    return Ok(Some((c.key, delta)));
                }
            }
            if let Some(mut e) = existing
                && e.state != EntryState::Deleted
            {
                e.state = EntryState::Deleted;
                e.deleted_at = Some(now);
                e.stale = true;
                store.put(e)?;
                return Ok(Some((c.key, DeltaKind::Deleted)));
            }
            return Ok(None);
        }

        // Identify brand-new candidates before touching the store so
        // non-executable unknown-extension files (including `inventory.sqlite3-wal`)
        // never write to SQLite or emit deltas.
        if existing.is_none() {
            let mut e = InvEntry::new(c.key, path, now, Discovery::Change);
            e.last_modified = Some(now);
            e.fixed_volume = source.is_fixed_volume();
            e.location_class = source.location_class();
            identify_into(&mut e, &self.scope, identifier);
            if e.state == EntryState::Deleted || is_non_executable_entry(&e) {
                return Ok(None);
            }
            let suppressed = e.suppressed_from_upload;
            store.put(e)?;
            return Ok((!suppressed).then_some((c.key, DeltaKind::Added)));
        }

        let was_deleted = existing
            .as_ref()
            .is_some_and(|e| e.state == EntryState::Deleted);
        let applied = track::apply(store, &c, now)?;
        let dropped = self.follow_up(source, store, identifier, &c, applied.action)?;
        if dropped {
            return Ok((!was_deleted).then_some((c.key, DeltaKind::Deleted)));
        }
        let suppressed = store.get(&c.key)?.is_some_and(|e| e.suppressed_from_upload);
        if suppressed {
            return Ok(None);
        }
        Ok(applied.delta.map(|d| (c.key, d)))
    }

    fn maybe_forward_catalog(&self, path: &str, flags: track::ChangeFlags) {
        let Some(sink) = &self.catalog_sink else {
            return;
        };
        if !self.scope.is_catalog_path(path) {
            return;
        }
        let kind = if flags.contains(track::ChangeFlags::DELETED) {
            CatalogChangeKind::Removed
        } else if flags.contains(track::ChangeFlags::CREATED) {
            CatalogChangeKind::Added
        } else {
            CatalogChangeKind::Modified
        };
        sink.on_catalog_change(CatalogChange {
            path: path.to_owned(),
            kind,
        });
    }

    fn follow_up(
        &self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        change: &track::Coalesced,
        action: Action,
    ) -> Result<bool, StoreError> {
        match action {
            Action::Identify | Action::ReassessLocation => {
                if let Some(mut e) = store.get(&change.key)? {
                    if e.fixed_volume.is_none() {
                        e.fixed_volume = source.is_fixed_volume();
                    }
                    if e.location_class.is_none() {
                        e.location_class = source.location_class();
                    }
                    identify_into(&mut e, &self.scope, identifier);
                    if is_non_executable_entry(&e) {
                        store.remove(&change.key)?;
                        return Ok(true);
                    }
                    store.put(e)?;
                }
            }
            Action::Directory => {
                if let Some(folder) = source.resolve(change.key.file_id) {
                    track::invalidate_under(store, change.key.volume_serial, &folder)?;
                }
            }
            Action::ResolvePath | Action::None => {}
        }
        Ok(false)
    }

    fn reconcile(
        &mut self,
        source: &mut dyn VolumeSource,
        store: &mut dyn InventoryStore,
        identifier: &mut dyn Identifier,
        throttle: &mut dyn Throttle,
        clock: &dyn Fn() -> (UtcTime, MonotonicTime),
    ) -> Result<PollOutcome, ScanError> {
        let serial = source.serial();
        self.read_cursor = None;
        tracing::warn!(
            volume = serial,
            "change journal cursor lost; reconciling the volume"
        );
        // Held changes are applied first, so none is lost.
        let (now, _) = clock();
        for c in self.coalescer.drain() {
            let _ = self.apply_coalesced(source, store, identifier, c, now)?;
        }
        store.clear_cursor(serial)?;
        let report = self.scan(
            source,
            store,
            identifier,
            throttle,
            clock,
            Discovery::Rescan,
        )?;
        Ok(PollOutcome::Reconciled(report))
    }
}

/// Joins an execution event (#59) onto the inventory entry identified by `key`,
/// updating `last_executed` and rolling `exec_count_7d`. Returns `true` if the
/// entry existed and was updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_execution(
    store: &mut dyn InventoryStore,
    key: &EntryKey,
    at: UtcTime,
) -> Result<bool, StoreError> {
    let Some(mut entry) = store.get(key)? else {
        return Ok(false);
    };
    entry.record_execution(at);
    store.put(entry)?;
    Ok(true)
}

/// Joins an execution event (#59) by case-insensitive path onto matching
/// inventory entries, updating `last_executed` and `exec_count_7d`. Returns
/// how many entries were updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_execution_by_path(
    store: &mut dyn InventoryStore,
    path: &str,
    at: UtcTime,
) -> Result<usize, StoreError> {
    update_by_path(store, path, |entry| entry.record_execution(at))
}

/// Joins a Kernel-File ETW writer process (#59, #60) onto the entry for `key`.
/// Returns `true` if the entry existed and was updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_writer(
    store: &mut dyn InventoryStore,
    key: &EntryKey,
    writer: WriterProcess,
) -> Result<bool, StoreError> {
    let Some(mut entry) = store.get(key)? else {
        return Ok(false);
    };
    entry.set_writer(writer);
    store.put(entry)?;
    Ok(true)
}

/// Joins a Kernel-File ETW writer process (#59, #60) by case-insensitive path
/// onto matching inventory entries. Returns how many entries were updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_writer_by_path(
    store: &mut dyn InventoryStore,
    path: &str,
    writer: &WriterProcess,
) -> Result<usize, StoreError> {
    update_by_path(store, path, |entry| entry.set_writer(writer.clone()))
}

/// Joins a policy evaluation summary (#60) onto the entry for `key`.
/// Returns `true` if the entry existed and was updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_policy_eval(
    store: &mut dyn InventoryStore,
    key: &EntryKey,
    eval: PolicyEvalSummary,
) -> Result<bool, StoreError> {
    let Some(mut entry) = store.get(key)? else {
        return Ok(false);
    };
    entry.set_policy_eval(eval);
    store.put(entry)?;
    Ok(true)
}

/// Joins a policy evaluation summary (#60) by case-insensitive path onto
/// matching inventory entries. Returns how many entries were updated.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn record_policy_eval_by_path(
    store: &mut dyn InventoryStore,
    path: &str,
    eval: &PolicyEvalSummary,
) -> Result<usize, StoreError> {
    update_by_path(store, path, |entry| entry.set_policy_eval(eval.clone()))
}

fn update_by_path(
    store: &mut dyn InventoryStore,
    path: &str,
    mut update: impl FnMut(&mut InvEntry),
) -> Result<usize, StoreError> {
    let mut updated = 0usize;
    for mut entry in store.entries_at(path)? {
        update(&mut entry);
        store.put(entry)?;
        updated += 1;
    }
    Ok(updated)
}

/// Whether `e` has a current classification confirming neither the default
/// stream nor any alternate data stream contains executable content.
fn is_non_executable_entry(e: &InvEntry) -> bool {
    e.identity
        .as_ref()
        .is_some_and(|i| !i.has_executable_content() && i.executable_content == Some(false))
}

/// Identifies `e` and records the result on it.
fn identify_into(e: &mut InvEntry, scope: &InventoryScope, identifier: &mut dyn Identifier) {
    apply_identity(e, identifier.identify(e.key), scope, identifier);
}

fn apply_identity(
    e: &mut InvEntry,
    result: Identified,
    scope: &InventoryScope,
    identifier: &mut dyn Identifier,
) {
    match result {
        Identified::Known {
            mut summary,
            user_writable,
        } => {
            if scope.ads_scan && summary.alternate_streams.is_empty() {
                let streams = identifier.enumerate_streams(e.key, &e.path);
                if !streams.is_empty() {
                    summary.alternate_streams = streams;
                }
            }
            e.suppressed_from_upload = scope.is_os_vendor_signed_in_windir(&e.path, &summary);
            e.identity = Some(*summary);
            e.user_writable_location = user_writable;
            e.state = EntryState::Present;
            e.stale = false;
            e.aged_out = false;
        }
        Identified::Deferred => {
            e.state = EntryState::Deferred;
            e.stale = true;
            e.suppressed_from_upload = false;
        }
        Identified::Unreadable(reason) => {
            tracing::debug!(path = %e.path, %reason, "inventory could not read a file");
            e.state = EntryState::Unreadable;
            e.stale = true;
            e.suppressed_from_upload = false;
        }
        Identified::Gone => {
            e.state = EntryState::Deleted;
            e.stale = true;
            e.suppressed_from_upload = false;
        }
    }
}

/// Why a scan or poll failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// The store failed.
    Store(StoreError),
    /// The volume could not be read.
    Source(SourceError),
}

impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "inventory store: {e}"),
            Self::Source(e) => write!(f, "volume read: {e}"),
        }
    }
}

impl std::error::Error for ScanError {}

impl From<StoreError> for ScanError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl From<SourceError> for ScanError {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}

#[cfg(test)]
mod tests;
