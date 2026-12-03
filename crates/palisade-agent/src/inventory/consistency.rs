//! Inventory consistency checks (levels 0–3) and entry ageing (#60).
//!
//! - **Level 0**: verifies store readability and checks each volume's saved
//!   USN journal cursor against the live journal.
//! - **Level 1**: Level 0 plus re-verifying a deterministic sample of known
//!   present files (detecting silent hash drift or missing files).
//! - **Level 2**: Level 0 plus rehashing/re-identifying every known present
//!   file on the volume.
//! - **Level 3**: full rescan of the volume to discover new files, mark
//!   deleted files, and verify known entries.
//!
//! Options:
//! - [`ConsistencyOptions::reevaluate_cert_validity`]: forces trust and
//!   certificate validity re-evaluation on checked files and records signing
//!   state changes.
//! - [`ConsistencyOptions::mark_new_files`]: on Level 3, records newly
//!   discovered files with [`Discovery::Rescan`] and emits [`DeltaKind::Added`].
//!
//! [`age_entries`] ages inactive non-present entries older than `age_out_days`
//! (default 90) out of the uploaded active set while keeping recently executed
//! or present files active.

#![forbid(unsafe_code)]

use std::time::Duration;

use palisade_core::platform::{MonotonicTime, UtcTime};

use super::engine::{Engine, Identified, Identifier, ScanError, Throttle, VolumeSource};
use super::entry::{Discovery, EntryKey, EntryState, InvEntry};
use super::scope::DEFAULT_CONSISTENCY_CHECK_DAYS;
use super::store::{InventoryStore, StoreError};
use super::track::DeltaKind;

/// Default sample size for Level 1 consistency checks.
pub const DEFAULT_LEVEL1_SAMPLE_SIZE: usize = 100;

/// Depth of an inventory consistency check (#60).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsistencyLevel {
    /// Verify the database and USN journal cursors.
    Level0,
    /// Re-verify a deterministic sample of hashes for known files.
    Level1,
    /// Rehash every known file on the volume.
    Level2,
    /// Full rescan of the volume for new, changed, and missing files.
    Level3,
}

/// Options controlling one consistency check run (#60).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyOptions {
    /// Depth of the check.
    pub level: ConsistencyLevel,
    /// Re-evaluate certificate validity / trust status on checked files.
    pub reevaluate_cert_validity: bool,
    /// On Level 3, add and flag newly discovered files in the store.
    pub mark_new_files: bool,
    /// Maximum entries sampled on [`ConsistencyLevel::Level1`].
    pub sample_size: usize,
}

impl Default for ConsistencyOptions {
    fn default() -> Self {
        Self {
            level: ConsistencyLevel::Level1,
            reevaluate_cert_validity: false,
            mark_new_files: true,
            sample_size: DEFAULT_LEVEL1_SAMPLE_SIZE,
        }
    }
}

/// Outcome of one consistency check run (#60).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsistencyReport {
    /// Level executed.
    pub level: Option<ConsistencyLevel>,
    /// Whether the volume's saved USN journal cursor is still valid (or the
    /// volume has no journal).
    pub cursors_valid: bool,
    /// Known entries verified.
    pub checked: u64,
    /// Known entries whose SHA-256 hash changed since last recorded.
    pub hash_mismatches: u64,
    /// Known entries whose signing state or signer changed.
    pub cert_changes: u64,
    /// Known entries found gone on disk and marked [`EntryState::Deleted`].
    pub missing_marked_deleted: u64,
    /// New files discovered on Level 3.
    pub new_files: u64,
    /// Deltas produced during the check.
    pub deltas: Vec<(EntryKey, DeltaKind)>,
}

/// Tracks the weekly scheduled consistency check cadence plus on-demand
/// requests (#60).
#[derive(Debug, Clone)]
pub struct ConsistencySchedule {
    interval: Duration,
    last_run: Option<MonotonicTime>,
    pending_on_demand: Option<ConsistencyOptions>,
}

impl ConsistencySchedule {
    /// Creates a schedule with the given interval in days.
    #[must_use]
    pub fn from_days(days: u32) -> Self {
        let secs = u64::from(days.max(1)).saturating_mul(86_400);
        Self {
            interval: Duration::from_secs(secs),
            last_run: None,
            pending_on_demand: None,
        }
    }

    /// Requests an on-demand consistency check with `options` on the next tick.
    pub fn request(&mut self, options: ConsistencyOptions) {
        self.pending_on_demand = Some(options);
    }

    /// Returns the check options to run at `now`, if one is due (either
    /// on-demand or because the weekly interval elapsed).
    pub fn take_due(&mut self, now: MonotonicTime) -> Option<ConsistencyOptions> {
        if let Some(opts) = self.pending_on_demand.take() {
            self.last_run = Some(now);
            return Some(opts);
        }
        let interval_us = u64::try_from(self.interval.as_micros()).unwrap_or(u64::MAX);
        match self.last_run {
            None => {
                // Anchor the first weekly window on first tick rather than
                // running immediately after the initial scan.
                self.last_run = Some(now);
                None
            }
            Some(prev) if now.0.saturating_sub(prev.0) >= interval_us => {
                self.last_run = Some(now);
                Some(ConsistencyOptions::default())
            }
            Some(_) => None,
        }
    }
}

impl Default for ConsistencySchedule {
    fn default() -> Self {
        Self::from_days(DEFAULT_CONSISTENCY_CHECK_DAYS)
    }
}

/// Deterministic subset selection for Level 1 sampling: spreads `sample_size`
/// evenly across `keys` so coverage is repeatable across runs.
fn select_sample(keys: &[EntryKey], sample_size: usize) -> Vec<EntryKey> {
    if sample_size == 0 || keys.is_empty() {
        return Vec::new();
    }
    if keys.len() <= sample_size {
        return keys.to_vec();
    }
    let mut out = Vec::with_capacity(sample_size);
    for i in 0..sample_size {
        let idx = i.saturating_mul(keys.len()) / sample_size;
        if let Some(&key) = keys.get(idx) {
            out.push(key);
        }
    }
    out
}

/// Runs a consistency check of the requested depth against one volume (#60).
///
/// # Errors
///
/// Returns [`ScanError`] if the store or volume source fails.
#[allow(clippy::too_many_arguments)]
pub fn run_consistency_check(
    engine: &mut Engine,
    source: &mut dyn VolumeSource,
    store: &mut dyn InventoryStore,
    identifier: &mut dyn Identifier,
    throttle: &mut dyn Throttle,
    clock: &dyn Fn() -> (UtcTime, MonotonicTime),
    options: &ConsistencyOptions,
) -> Result<ConsistencyReport, ScanError> {
    let serial = source.serial();
    let (now, _) = clock();
    let mut report = ConsistencyReport {
        level: Some(options.level),
        cursors_valid: true,
        ..ConsistencyReport::default()
    };

    // Level 0: verify store access and USN cursor validity.
    let _ = store.len()?;
    if let Some(journal) = source.journal()? {
        report.cursors_valid = match store.cursor(serial)? {
            Some(cursor) => journal.can_resume(cursor.journal_id, cursor.next_usn),
            None => store.keys_on(serial)?.is_empty(),
        };
    }

    if options.level == ConsistencyLevel::Level0 {
        return Ok(report);
    }

    if options.level == ConsistencyLevel::Level3 {
        let before_keys = store.keys_on(serial)?;
        let before_count = before_keys.len();
        let scan = engine.scan_with_options(
            source,
            store,
            identifier,
            throttle,
            clock,
            Discovery::Rescan,
            options.mark_new_files,
        )?;
        report.checked = scan.listed;
        report.new_files = scan.added;
        report.missing_marked_deleted = scan.deleted;
        report.deltas.extend(scan.deltas);
        if options.reevaluate_cert_validity && before_count > 0 {
            reevaluate_present_entries(
                store,
                identifier,
                throttle,
                &before_keys,
                now,
                true,
                &mut report,
            )?;
        }
        // After a completed full rescan, the cursor has been refreshed.
        if scan.complete {
            report.cursors_valid = true;
        }
        return Ok(report);
    }

    // Level 1 (sample) or Level 2 (all known present entries).
    let mut present_keys = Vec::new();
    for key in store.keys_on(serial)? {
        if let Some(entry) = store.get(&key)?
            && entry.state == EntryState::Present
        {
            present_keys.push(key);
        }
    }
    let targets = match options.level {
        ConsistencyLevel::Level1 => select_sample(&present_keys, options.sample_size),
        ConsistencyLevel::Level2 => present_keys,
        ConsistencyLevel::Level0 | ConsistencyLevel::Level3 => Vec::new(),
    };
    reevaluate_present_entries(
        store,
        identifier,
        throttle,
        &targets,
        now,
        options.reevaluate_cert_validity,
        &mut report,
    )?;

    Ok(report)
}

fn reevaluate_present_entries(
    store: &mut dyn InventoryStore,
    identifier: &mut dyn Identifier,
    throttle: &mut dyn Throttle,
    keys: &[EntryKey],
    now: UtcTime,
    reevaluate_cert_validity: bool,
    report: &mut ConsistencyReport,
) -> Result<(), StoreError> {
    for &key in keys {
        if !throttle.admit_file() {
            break;
        }
        let Some(mut entry) = store.get(&key)? else {
            continue;
        };
        if entry.state != EntryState::Present {
            continue;
        }
        let prev_sha = entry.identity.as_ref().and_then(|i| i.sha256.clone());
        let prev_signing = entry
            .identity
            .as_ref()
            .map(|i| (i.signing_state.clone(), i.signer.clone()));

        let result = if reevaluate_cert_validity {
            identifier.reevaluate_trust(key)
        } else {
            identifier.identify(key)
        };
        report.checked += 1;

        match result {
            Identified::Known {
                summary,
                user_writable,
            } => {
                let hash_changed = prev_sha.is_some() && prev_sha != summary.sha256;
                let cert_changed = prev_signing.is_some()
                    && prev_signing
                        != Some((summary.signing_state.clone(), summary.signer.clone()));
                if hash_changed {
                    report.hash_mismatches += 1;
                    entry.last_modified = Some(now);
                    report.deltas.push((key, DeltaKind::Modified));
                } else if cert_changed {
                    report.cert_changes += 1;
                    report.deltas.push((key, DeltaKind::StateChanged));
                }
                entry.identity = Some(*summary);
                entry.user_writable_location = user_writable;
                entry.state = EntryState::Present;
                entry.stale = false;
                store.put(entry)?;
            }
            Identified::Gone => {
                entry.state = EntryState::Deleted;
                entry.deleted_at = Some(now);
                entry.stale = true;
                store.put(entry)?;
                report.missing_marked_deleted += 1;
                report.deltas.push((key, DeltaKind::Deleted));
            }
            Identified::Unreadable(_) => {
                entry.state = EntryState::Unreadable;
                entry.stale = true;
                store.put(entry)?;
                report.deltas.push((key, DeltaKind::StateChanged));
            }
            Identified::Deferred => {
                entry.state = EntryState::Deferred;
                entry.stale = true;
                store.put(entry)?;
            }
        }
    }
    Ok(())
}

/// Ages inactive non-present entries out of the uploaded active set (#60).
///
/// Any entry whose `state != EntryState::Present` and whose most recent
/// timestamp (`last_executed`, `deleted_at`, `last_modified`, or `first_seen`)
/// is strictly before `now - age_out_days` is marked [`InvEntry::aged_out`]
/// so it leaves the uploaded active set while remaining available for history.
/// Returns the keys newly aged out in this pass.
///
/// # Errors
///
/// Returns [`StoreError`] if reading or updating the store fails.
pub fn age_entries(
    store: &mut dyn InventoryStore,
    now: UtcTime,
    age_out_days: u32,
) -> Result<Vec<EntryKey>, StoreError> {
    const PAGE: usize = 1_000;
    let window_micros = i64::from(age_out_days).saturating_mul(86_400_000_000);
    let cutoff = UtcTime(now.0.saturating_sub(window_micros));

    let mut aged = Vec::new();
    let mut after = None;
    loop {
        let page = store.entries_after(after.as_ref(), PAGE)?;
        let Some(last) = page.last().map(|e| e.key) else {
            break;
        };
        for mut entry in page {
            if entry.aged_out || entry.state == EntryState::Present {
                continue;
            }
            let last_activity = latest_activity(&entry);
            if last_activity < cutoff {
                entry.aged_out = true;
                let k = entry.key;
                store.put(entry)?;
                aged.push(k);
            }
        }
        after = Some(last);
    }
    Ok(aged)
}

fn latest_activity(entry: &InvEntry) -> UtcTime {
    let mut best = entry.first_seen;
    for ts in [entry.last_modified, entry.last_executed, entry.deleted_at]
        .into_iter()
        .flatten()
    {
        if ts > best {
            best = ts;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use palisade_fileid::fsctx::ntfs::JournalData;

    use super::*;
    use crate::inventory::engine::{Listed, SourceError, Unthrottled};
    use crate::inventory::entry::IdentitySummary;
    use crate::inventory::scope::InventoryScope;
    use crate::inventory::store::{JournalCursor, MemoryStore};
    use crate::inventory::track::Change;

    const SERIAL: u64 = 55;
    const DAY_US: i64 = 86_400_000_000;

    fn fid(n: u8) -> [u8; 16] {
        let mut out = [0; 16];
        out[0] = n;
        out
    }

    fn key(n: u8) -> EntryKey {
        EntryKey {
            volume_serial: SERIAL,
            file_id: fid(n),
        }
    }

    struct MockVol {
        files: BTreeMap<u8, String>,
        journal: Option<JournalData>,
    }

    impl VolumeSource for MockVol {
        fn serial(&self) -> u64 {
            SERIAL
        }
        fn journal(&mut self) -> Result<Option<JournalData>, SourceError> {
            Ok(self.journal)
        }
        fn list(&mut self, start: u64, _: i64) -> Result<Option<(u64, Vec<Listed>)>, SourceError> {
            if start > 0 {
                return Ok(None);
            }
            let items = self
                .files
                .iter()
                .map(|(&n, path)| Listed {
                    file_id: fid(n),
                    path: Some(path.clone()),
                    directory: false,
                })
                .collect();
            Ok(Some((1, items)))
        }
        fn changes(&mut self, _: JournalCursor) -> Result<(i64, Vec<Change>), SourceError> {
            Ok((100, Vec::new()))
        }
        fn resolve(&mut self, id: [u8; 16]) -> Option<String> {
            self.files.get(&id[0]).cloned()
        }
    }

    struct ScriptedId {
        by_id: BTreeMap<u8, Identified>,
        trust_calls: u32,
    }

    impl Identifier for ScriptedId {
        fn identify(&mut self, key: EntryKey) -> Identified {
            self.by_id
                .get(&key.file_id[0])
                .cloned()
                .unwrap_or(Identified::Gone)
        }

        fn reevaluate_trust(&mut self, key: EntryKey) -> Identified {
            self.trust_calls += 1;
            self.identify(key)
        }
    }

    fn known(sha: &str, signing: &str, signer: Option<&str>) -> Identified {
        Identified::Known {
            summary: Box::new(IdentitySummary {
                kind: Some("pe".into()),
                executable_content: Some(true),
                size: Some(128),
                sha256: Some(sha.into()),
                signing_state: Some(signing.into()),
                signer: signer.map(str::to_owned),
                ..Default::default()
            }),
            user_writable: Some(false),
        }
    }

    #[test]
    fn consistency_levels_0_through_3_detect_cursor_hash_cert_and_new_files() {
        let mut files = BTreeMap::new();
        let mut by_id = BTreeMap::new();
        for n in 1..=6u8 {
            files.insert(n, format!(r"C:\Apps\f{n}.exe"));
            by_id.insert(
                n,
                known(&format!("{n:064x}"), "trusted", Some("Example Co")),
            );
        }
        let mut vol = MockVol {
            files,
            journal: Some(JournalData {
                journal_id: 10,
                first_usn: 0,
                next_usn: 100,
                lowest_valid_usn: 50,
                max_usn: i64::MAX,
                maximum_size: 1 << 20,
            }),
        };
        let mut id = ScriptedId {
            by_id,
            trust_calls: 0,
        };
        let mut store = MemoryStore::default();
        let mut engine = Engine::new(&InventoryScope::default());
        let clock = || (UtcTime(1_000_000), MonotonicTime(0));

        // Initial scan populates 6 files and saves cursor at next_usn = 100.
        let init = engine
            .scan(
                &mut vol,
                &mut store,
                &mut id,
                &mut Unthrottled,
                &clock,
                Discovery::InitialScan,
            )
            .unwrap();
        assert_eq!(init.added, 6);

        // Level 0 with valid cursor -> ok.
        let r0 = run_consistency_check(
            &mut engine,
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            &ConsistencyOptions {
                level: ConsistencyLevel::Level0,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(r0.cursors_valid);
        assert_eq!(r0.checked, 0);

        // Wrap journal past saved cursor -> Level 0 flags invalid cursor.
        vol.journal.as_mut().unwrap().lowest_valid_usn = 200;
        let r0_bad = run_consistency_check(
            &mut engine,
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            &ConsistencyOptions {
                level: ConsistencyLevel::Level0,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!r0_bad.cursors_valid);
        vol.journal.as_mut().unwrap().lowest_valid_usn = 50;

        // Level 1 samples a deterministic subset (3 of 6).
        let r1 = run_consistency_check(
            &mut engine,
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            &ConsistencyOptions {
                level: ConsistencyLevel::Level1,
                sample_size: 3,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r1.checked, 3);
        assert_eq!(r1.hash_mismatches, 0);

        // Mutate file 2's hash, revoke file 3's cert, delete file 4 on disk.
        id.by_id.insert(
            2,
            known(&format!("{:064x}", 0xff), "trusted", Some("Example Co")),
        );
        id.by_id.insert(
            3,
            known(&format!("{:064x}", 3), "revoked", Some("Example Co")),
        );
        id.by_id.remove(&4);

        // Level 2 with reevaluate_cert_validity checks all 6 and catches all 3 anomalies.
        let r2 = run_consistency_check(
            &mut engine,
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            &ConsistencyOptions {
                level: ConsistencyLevel::Level2,
                reevaluate_cert_validity: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r2.checked, 6);
        assert_eq!(r2.hash_mismatches, 1);
        assert_eq!(r2.cert_changes, 1);
        assert_eq!(r2.missing_marked_deleted, 1);
        assert_eq!(id.trust_calls, 6);

        // Add brand-new file 7 on disk and remove file 4 from listing; Level 3 with mark_new_files=true finds it.
        vol.files.remove(&4);
        vol.files.insert(7, r"C:\Apps\new7.exe".into());
        id.by_id.insert(
            7,
            known(&format!("{:064x}", 7), "trusted", Some("Example Co")),
        );
        let r3 = run_consistency_check(
            &mut engine,
            &mut vol,
            &mut store,
            &mut id,
            &mut Unthrottled,
            &clock,
            &ConsistencyOptions {
                level: ConsistencyLevel::Level3,
                reevaluate_cert_validity: false,
                mark_new_files: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(r3.new_files, 1);
        assert!(store.get(&key(7)).unwrap().is_some());
    }

    #[test]
    fn ageing_retires_inactive_non_present_entries_after_age_out_days() {
        let mut store = MemoryStore::default();
        let now = UtcTime(120 * DAY_US);

        // 1. Deleted 100 days ago, never executed -> ages out.
        let mut old_deleted = InvEntry::new(
            key(1),
            r"C:\old.exe".into(),
            UtcTime(1),
            Discovery::InitialScan,
        );
        old_deleted.state = EntryState::Deleted;
        old_deleted.deleted_at = Some(UtcTime(20 * DAY_US));
        store.put(old_deleted).unwrap();

        // 2. Deleted 100 days ago, but executed 10 days ago -> stays active.
        let mut recent_exec = InvEntry::new(
            key(2),
            r"C:\exec.exe".into(),
            UtcTime(1),
            Discovery::InitialScan,
        );
        recent_exec.state = EntryState::Deleted;
        recent_exec.deleted_at = Some(UtcTime(20 * DAY_US));
        recent_exec.last_executed = Some(UtcTime(110 * DAY_US));
        store.put(recent_exec).unwrap();

        // 3. Present file from day 1 -> stays active.
        let present = InvEntry::new(
            key(3),
            r"C:\live.exe".into(),
            UtcTime(1),
            Discovery::InitialScan,
        );
        store.put(present).unwrap();

        // 4. Unreadable file inactive for 95 days -> ages out.
        let mut unreadable = InvEntry::new(
            key(4),
            r"C:\locked.exe".into(),
            UtcTime(25 * DAY_US),
            Discovery::Change,
        );
        unreadable.state = EntryState::Unreadable;
        store.put(unreadable).unwrap();

        let aged = age_entries(&mut store, now, 90).unwrap();
        assert_eq!(aged, vec![key(1), key(4)]);
        assert!(store.get(&key(1)).unwrap().unwrap().aged_out);
        assert!(!store.get(&key(2)).unwrap().unwrap().aged_out);
        assert!(!store.get(&key(3)).unwrap().unwrap().aged_out);
        assert!(store.get(&key(4)).unwrap().unwrap().aged_out);
        // Second pass is idempotent.
        assert!(age_entries(&mut store, now, 90).unwrap().is_empty());
    }
}
