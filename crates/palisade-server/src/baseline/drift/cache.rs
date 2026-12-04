//! Incremental per-device drift cache (#77, #481).
//!
//! Instead of re-scanning up to 250,000 baseline entries and a device's full
//! inventory on every delta, [`DriftCache`] indexes the reference baseline once
//! and updates each cached device incrementally as [`DriftDelta`]s or wire
//! [`InventoryBatch`]es arrive.
//!
//! Every incremental update re-evaluates only the buckets, normalised paths,
//! and content hashes touched by the delta, producing results identical to a
//! full [`super::compare`].

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::comms::inventory::{BatchKind, DeltaOp, InventoryBatch};
use palisade_proto::comms::repo::IdentityContent;
use palisade_proto::events::{HostId, Sha256Hex, Uuid7};

use super::{
    Change, DeviceDrift, ExecMismatch, Finding, MatchBy, Metrics, Options, entry_exec_mismatches,
    finding, sort_exec_mismatches, sort_findings,
};
use crate::apps::FileFacts;
use crate::baseline::{Baseline, Entry, Filter, Inventory, InventoryFile, identity_extras};
use crate::enrol::inventory::device_path_key;

/// One incremental update to a cached device's inventory or execution state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriftDelta {
    /// A file is present (added or replaced) on the device.
    Present(Box<InventoryFile>),
    /// A file was removed (tombstoned) at `path`.
    Removed {
        /// The raw or normalised on-disk path that was removed.
        path: String,
    },
    /// Execution or block activity was observed for `sha256` on the device.
    Execution {
        /// The file's SHA-256.
        sha256: Sha256Hex,
        /// Whether the file ran or loaded without prevention.
        executed: bool,
        /// Whether policy blocked or would-block an execution attempt.
        blocked: bool,
    },
    /// Updates whether the device's inventory is partial (`missing_unknown`).
    SetPartial(bool),
}

impl DriftDelta {
    /// Convenience constructor for [`Self::Present`].
    #[must_use]
    pub fn present(file: InventoryFile) -> Self {
        Self::Present(Box::new(file))
    }
}

/// Cached O(1) drift counters and metrics for one device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CachedDeviceSummary {
    /// Added files.
    pub added: u64,
    /// Changed files.
    pub changed: u64,
    /// Missing files.
    pub missing: u64,
    /// Moved files.
    pub moved: u64,
    /// Execution-status mismatch count.
    pub exec_mismatches: u64,
    /// Drift metrics.
    pub metrics: Metrics,
    /// Whether the device's inventory is partial.
    pub missing_unknown: bool,
}

#[derive(Clone, Debug)]
struct ReferenceIndex {
    filter: Filter,
    entries: Vec<Entry>,
    /// First reference entry index for each content hash.
    first_by_hash: BTreeMap<Sha256Hex, usize>,
    /// First reference entry index for each content hash whose missing finding
    /// passes scope and report filters (used under `MatchBy::Content`).
    first_missing_by_hash: BTreeMap<Sha256Hex, usize>,
    /// All reference entry indices for each content hash.
    by_hash: BTreeMap<Sha256Hex, Vec<usize>>,
    /// All reference entry indices for each normalised path.
    by_path: BTreeMap<String, Vec<usize>>,
}

impl ReferenceIndex {
    fn new(entries: &[Entry], filter: Filter, options: &Options) -> Self {
        let owned: Vec<Entry> = entries.to_vec();
        let mut first_by_hash = BTreeMap::new();
        let mut first_missing_by_hash = BTreeMap::new();
        let mut by_hash: BTreeMap<Sha256Hex, Vec<usize>> = BTreeMap::new();
        let mut by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, e) in owned.iter().enumerate() {
            first_by_hash.entry(e.sha256).or_insert(idx);
            if !first_missing_by_hash.contains_key(&e.sha256)
                && filter.keeps(e)
                && options.filters.accepts_approval(true)
                && finding(Change::Missing, None, Some(e.clone()), false, options)
                    .is_some_and(|f| options.filters.keeps(&f))
            {
                first_missing_by_hash.insert(e.sha256, idx);
            }
            by_hash.entry(e.sha256).or_default().push(idx);
            if let Some(p) = &e.path {
                by_path.entry(p.clone()).or_default().push(idx);
            }
        }
        Self {
            filter,
            entries: owned,
            first_by_hash,
            first_missing_by_hash,
            by_hash,
            by_path,
        }
    }
}

type BucketKey = (Option<String>, Sha256Hex);

#[derive(Clone, Debug)]
struct RawRecord {
    file: InventoryFile,
    entry: Entry,
    bucket: Option<BucketKey>,
}

#[derive(Clone, Debug, Default)]
struct BucketState {
    /// Physical keys contributing to this report bucket.
    members: BTreeSet<String>,
    /// Count of members with `executed == true`.
    executed_count: usize,
    /// Count of members with `blocked == true`.
    blocked_count: usize,
}

#[derive(Clone, Debug)]
struct CachedDevice {
    device: HostId,
    name: Option<String>,
    group: Option<Uuid7>,
    arch: Option<String>,
    partial: bool,
    /// Physical path key (or `sha256:<hex>` for pathless records) -> record.
    raw: BTreeMap<String, RawRecord>,
    /// Hash -> physical keys having that hash (for fast execution-event updates).
    raw_by_hash: BTreeMap<Sha256Hex, BTreeSet<String>>,
    /// Filtered, normalised buckets matching `drift::compare`.
    buckets: BTreeMap<BucketKey, BucketState>,
    /// Number of active buckets with each SHA-256.
    cur_hashes: BTreeMap<Sha256Hex, usize>,
    /// Active hashes at each normalised path (only populated for `Some(path)`).
    cur_paths: BTreeMap<String, BTreeMap<Sha256Hex, usize>>,
    /// Cached kept findings for current device buckets (`Added`/`Changed`/`Moved`).
    current_findings: BTreeMap<BucketKey, Finding>,
    /// Cached kept `Missing` findings keyed by reference entry index.
    missing_findings: BTreeMap<usize, Finding>,
    /// Cached `exec_mismatch` items keyed by bucket.
    exec_mismatches: BTreeMap<BucketKey, Vec<ExecMismatch>>,
    /// Cached counts and metrics kept in sync on every delta.
    summary: CachedDeviceSummary,
}

impl CachedDevice {
    fn new(
        device: HostId,
        name: Option<String>,
        group: Option<Uuid7>,
        arch: Option<String>,
        partial: bool,
    ) -> Self {
        Self {
            device,
            name,
            group,
            arch,
            partial,
            raw: BTreeMap::new(),
            raw_by_hash: BTreeMap::new(),
            buckets: BTreeMap::new(),
            cur_hashes: BTreeMap::new(),
            cur_paths: BTreeMap::new(),
            current_findings: BTreeMap::new(),
            missing_findings: BTreeMap::new(),
            exec_mismatches: BTreeMap::new(),
            summary: CachedDeviceSummary {
                missing_unknown: partial,
                ..CachedDeviceSummary::default()
            },
        }
    }

    fn record_finding_added(&mut self, f: &Finding) {
        match f.change {
            Change::Added => self.summary.added = self.summary.added.saturating_add(1),
            Change::Changed => self.summary.changed = self.summary.changed.saturating_add(1),
            Change::Missing => self.summary.missing = self.summary.missing.saturating_add(1),
            Change::Moved => self.summary.moved = self.summary.moved.saturating_add(1),
        }
        if f.change != Change::Moved {
            self.summary.metrics.drift = self.summary.metrics.drift.saturating_add(1);
            self.summary.metrics.weighted_drift = self
                .summary
                .metrics
                .weighted_drift
                .saturating_add(u64::from(f.weight));
            self.summary.metrics.risk_drift = self
                .summary
                .metrics
                .risk_drift
                .saturating_add(u64::from(f.risk));
        }
    }

    fn record_finding_removed(&mut self, f: &Finding) {
        match f.change {
            Change::Added => self.summary.added = self.summary.added.saturating_sub(1),
            Change::Changed => self.summary.changed = self.summary.changed.saturating_sub(1),
            Change::Missing => self.summary.missing = self.summary.missing.saturating_sub(1),
            Change::Moved => self.summary.moved = self.summary.moved.saturating_sub(1),
        }
        if f.change != Change::Moved {
            self.summary.metrics.drift = self.summary.metrics.drift.saturating_sub(1);
            self.summary.metrics.weighted_drift = self
                .summary
                .metrics
                .weighted_drift
                .saturating_sub(u64::from(f.weight));
            self.summary.metrics.risk_drift = self
                .summary
                .metrics
                .risk_drift
                .saturating_sub(u64::from(f.risk));
        }
    }
}

/// Incremental per-device drift cache for one reference baseline and [`Options`].
#[derive(Clone, Debug)]
pub struct DriftCache {
    reference: ReferenceIndex,
    options: Options,
    devices: BTreeMap<HostId, CachedDevice>,
}

fn physical_key(file: &InventoryFile) -> String {
    match &file.path {
        Some(p) => device_path_key(p),
        None => format!("sha256:{}", file.sha256),
    }
}

impl DriftCache {
    /// Builds a cache against `reference_entries` and `filter` with `options`.
    #[must_use]
    pub fn new(reference_entries: &[Entry], filter: Filter, options: Options) -> Self {
        let reference = ReferenceIndex::new(reference_entries, filter, &options);
        Self {
            reference,
            options,
            devices: BTreeMap::new(),
        }
    }

    /// Builds a cache directly from a stored [`Baseline`].
    #[must_use]
    pub fn from_baseline(baseline: &Baseline, options: Options) -> Self {
        Self::new(&baseline.entries, baseline.filter.clone(), options)
    }

    /// Number of devices currently held in the cache.
    #[must_use]
    pub fn cached_devices(&self) -> usize {
        self.devices.len()
    }

    /// Removes a device from the cache.
    pub fn evict_device(&mut self, device: HostId) -> bool {
        self.devices.remove(&device).is_some()
    }

    /// Seeds or resets a device's cached drift state from a full [`Inventory`].
    pub fn seed_device(&mut self, inventory: &Inventory) {
        let mut dev = CachedDevice::new(
            inventory.device,
            inventory.name.clone(),
            inventory.group,
            inventory.arch.clone(),
            inventory.partial,
        );
        let mut dirty_buckets = BTreeSet::new();
        let mut dirty_paths = BTreeSet::new();
        let mut dirty_hashes = BTreeSet::new();
        for f in &inventory.files {
            self.insert_raw_file(
                &mut dev,
                f.clone(),
                &mut dirty_buckets,
                &mut dirty_paths,
                &mut dirty_hashes,
            );
        }
        for key in dirty_buckets {
            self.reconcile_bucket(&mut dev, &key);
        }
        if !dev.partial {
            self.recompute_all_missing(&mut dev);
        }
        self.devices.insert(inventory.device, dev);
    }

    /// Incrementally applies `deltas` to an already-seeded device (or returns
    /// `None` if `device` is not in the cache yet).
    pub fn apply_deltas(
        &mut self,
        device: HostId,
        deltas: &[DriftDelta],
    ) -> Option<CachedDeviceSummary> {
        let mut dev = self.devices.remove(&device)?;
        let mut dirty_buckets = BTreeSet::new();
        let mut dirty_paths = BTreeSet::new();
        let mut dirty_hashes = BTreeSet::new();
        let mut partial_changed = false;

        for delta in deltas {
            match delta {
                DriftDelta::Present(file) => {
                    self.insert_raw_file(
                        &mut dev,
                        file.as_ref().clone(),
                        &mut dirty_buckets,
                        &mut dirty_paths,
                        &mut dirty_hashes,
                    );
                }
                DriftDelta::Removed { path } => {
                    let pkey = device_path_key(path);
                    self.remove_raw_key(
                        &mut dev,
                        &pkey,
                        &mut dirty_buckets,
                        &mut dirty_paths,
                        &mut dirty_hashes,
                    );
                }
                DriftDelta::Execution {
                    sha256,
                    executed,
                    blocked,
                } => {
                    if let Some(pkeys) = dev.raw_by_hash.get(sha256).cloned() {
                        for pkey in pkeys {
                            if let Some(rec) = dev.raw.get_mut(&pkey) {
                                let was_exec = rec.file.executed;
                                let was_blocked = rec.file.blocked;
                                rec.file.executed |= *executed;
                                rec.file.blocked |= *blocked;
                                if let Some(bkey) = &rec.bucket
                                    && let Some(bucket) = dev.buckets.get_mut(bkey)
                                {
                                    if !was_exec && rec.file.executed {
                                        bucket.executed_count =
                                            bucket.executed_count.saturating_add(1);
                                    }
                                    if !was_blocked && rec.file.blocked {
                                        bucket.blocked_count =
                                            bucket.blocked_count.saturating_add(1);
                                    }
                                    dirty_buckets.insert(bkey.clone());
                                }
                            }
                        }
                    }
                }
                DriftDelta::SetPartial(partial) => {
                    if dev.partial != *partial {
                        dev.partial = *partial;
                        dev.summary.missing_unknown = *partial;
                        partial_changed = true;
                    }
                }
            }
        }

        for key in &dirty_buckets {
            self.reconcile_bucket(&mut dev, key);
        }

        if partial_changed {
            if dev.partial {
                let old = std::mem::take(&mut dev.missing_findings);
                for f in old.values() {
                    dev.record_finding_removed(f);
                }
            } else {
                self.recompute_all_missing(&mut dev);
            }
        } else if !dev.partial {
            self.reconcile_missing(&mut dev, &dirty_paths, &dirty_hashes);
        }

        let summary = dev.summary;
        self.devices.insert(device, dev);
        Some(summary)
    }

    /// Incrementally applies a wire [`InventoryBatch`] (#480) to `device`.
    ///
    /// For [`BatchKind::Delta`] batches, only the entries in the batch are
    /// reconciled. For a final [`BatchKind::Snapshot`] batch when the device is
    /// already cached, the device's `partial` flag is cleared after applying
    /// the entries (call [`Self::seed_device`] when replacing a full multi-batch
    /// snapshot from [`crate::enrol::DeviceInventorySnapshot`]).
    pub fn apply_inventory_batch(
        &mut self,
        device: HostId,
        batch: &InventoryBatch,
        identity: &dyn Fn(&Sha256Hex) -> Option<IdentityContent>,
    ) -> Option<CachedDeviceSummary> {
        let mut deltas = Vec::with_capacity(batch.entries.len() + 1);
        for d in batch.entries.as_slice() {
            match d.op {
                DeltaOp::Present => {
                    let Some(sha256) = d.sha256 else {
                        continue;
                    };
                    let mut f = InventoryFile::new(sha256);
                    if let Some(c) = identity(&sha256) {
                        f.facts = FileFacts::from_content(&c);
                        (f.size, f.authenticode_sha256) = identity_extras(&c);
                    }
                    f.facts.sha256 = Some(sha256);
                    f.path = Some(d.path.as_str().to_owned());
                    if d.authenticode_sha256.is_some() {
                        f.authenticode_sha256 = d.authenticode_sha256;
                    }
                    if d.size.is_some() {
                        f.size = d.size;
                    }
                    f.fixed_volume = d.fixed_volume;
                    f.user_writable = d.user_writable;
                    deltas.push(DriftDelta::present(f));
                }
                DeltaOp::Removed => {
                    deltas.push(DriftDelta::Removed {
                        path: d.path.as_str().to_owned(),
                    });
                }
            }
        }
        if matches!(batch.kind, BatchKind::Snapshot { final_batch: true }) {
            deltas.push(DriftDelta::SetPartial(false));
        }
        self.apply_deltas(device, &deltas)
    }

    /// Returns the cached O(1) summary counters and metrics for `device`.
    #[must_use]
    pub fn device_summary(&self, device: HostId) -> Option<CachedDeviceSummary> {
        self.devices.get(&device).map(|d| d.summary)
    }

    /// Materialises the cached [`DeviceDrift`] for `device` without scanning
    /// unchanged files.
    #[must_use]
    pub fn device_drift(&self, device: HostId) -> Option<DeviceDrift> {
        let dev = self.devices.get(&device)?;
        let mut findings: Vec<Finding> = dev
            .current_findings
            .values()
            .chain(dev.missing_findings.values())
            .cloned()
            .collect();
        sort_findings(&mut findings);
        let mut exec_mismatch: Vec<ExecMismatch> = dev
            .exec_mismatches
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect();
        sort_exec_mismatches(&mut exec_mismatch);
        Some(DeviceDrift {
            device: dev.device,
            name: dev.name.clone(),
            findings,
            exec_mismatch,
            added: dev.summary.added,
            changed: dev.summary.changed,
            missing: dev.summary.missing,
            moved: dev.summary.moved,
            metrics: dev.summary.metrics,
            missing_unknown: dev.summary.missing_unknown,
        })
    }

    /// Reconstructs the current [`Inventory`] held in the cache for `device`
    /// (useful for verification and diagnostics).
    #[must_use]
    pub fn device_inventory(&self, device: HostId) -> Option<Inventory> {
        let dev = self.devices.get(&device)?;
        Some(Inventory {
            device: dev.device,
            name: dev.name.clone(),
            group: dev.group,
            arch: dev.arch.clone(),
            files: dev.raw.values().map(|r| r.file.clone()).collect(),
            partial: dev.partial,
        })
    }

    fn insert_raw_file(
        &self,
        dev: &mut CachedDevice,
        file: InventoryFile,
        dirty_buckets: &mut BTreeSet<BucketKey>,
        dirty_paths: &mut BTreeSet<String>,
        dirty_hashes: &mut BTreeSet<Sha256Hex>,
    ) {
        let pkey = physical_key(&file);
        self.remove_raw_key(dev, &pkey, dirty_buckets, dirty_paths, dirty_hashes);

        let entry = Entry::from_file(&file);
        let content_only = self.options.match_by == MatchBy::Content;
        let bucket = if self.reference.filter.keeps(&entry) {
            let norm_path = entry.path.clone().filter(|_| !content_only);
            let bkey = (norm_path.clone(), entry.sha256);
            let state = dev.buckets.entry(bkey.clone()).or_default();
            let was_empty = state.members.is_empty();
            state.members.insert(pkey.clone());
            if file.executed {
                state.executed_count = state.executed_count.saturating_add(1);
            }
            if file.blocked {
                state.blocked_count = state.blocked_count.saturating_add(1);
            }
            if was_empty {
                *dev.cur_hashes.entry(entry.sha256).or_insert(0) += 1;
                if let Some(p) = &norm_path {
                    *dev.cur_paths
                        .entry(p.clone())
                        .or_default()
                        .entry(entry.sha256)
                        .or_insert(0) += 1;
                    dirty_paths.insert(p.clone());
                }
                dirty_hashes.insert(entry.sha256);
            }
            dirty_buckets.insert(bkey.clone());
            Some(bkey)
        } else {
            None
        };

        dev.raw_by_hash
            .entry(file.sha256)
            .or_default()
            .insert(pkey.clone());
        dev.raw.insert(
            pkey,
            RawRecord {
                file,
                entry,
                bucket,
            },
        );
    }

    fn remove_raw_key(
        &self,
        dev: &mut CachedDevice,
        pkey: &str,
        dirty_buckets: &mut BTreeSet<BucketKey>,
        dirty_paths: &mut BTreeSet<String>,
        dirty_hashes: &mut BTreeSet<Sha256Hex>,
    ) {
        let Some(old) = dev.raw.remove(pkey) else {
            return;
        };
        if let Some(set) = dev.raw_by_hash.get_mut(&old.file.sha256) {
            set.remove(pkey);
            if set.is_empty() {
                dev.raw_by_hash.remove(&old.file.sha256);
            }
        }
        let Some(bkey) = old.bucket else {
            return;
        };
        let mut emptied = false;
        if let Some(state) = dev.buckets.get_mut(&bkey) {
            state.members.remove(pkey);
            if old.file.executed {
                state.executed_count = state.executed_count.saturating_sub(1);
            }
            if old.file.blocked {
                state.blocked_count = state.blocked_count.saturating_sub(1);
            }
            if state.members.is_empty() {
                emptied = true;
            }
        }
        if emptied {
            dev.buckets.remove(&bkey);
            if let Some(c) = dev.cur_hashes.get_mut(&old.entry.sha256) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    dev.cur_hashes.remove(&old.entry.sha256);
                }
            }
            if let Some(p) = &bkey.0 {
                if let Some(pmap) = dev.cur_paths.get_mut(p) {
                    if let Some(c) = pmap.get_mut(&old.entry.sha256) {
                        *c = c.saturating_sub(1);
                        if *c == 0 {
                            pmap.remove(&old.entry.sha256);
                        }
                    }
                    if pmap.is_empty() {
                        dev.cur_paths.remove(p);
                    }
                }
                dirty_paths.insert(p.clone());
            }
            dirty_hashes.insert(old.entry.sha256);
        }
        dirty_buckets.insert(bkey);
    }

    fn reconcile_bucket(&self, dev: &mut CachedDevice, bkey: &BucketKey) {
        if let Some(old_f) = dev.current_findings.remove(bkey) {
            dev.record_finding_removed(&old_f);
        }
        if let Some(old_em) = dev.exec_mismatches.remove(bkey) {
            dev.summary.exec_mismatches = dev
                .summary
                .exec_mismatches
                .saturating_sub(old_em.len() as u64);
        }
        let Some(state) = dev.buckets.get(bkey) else {
            return;
        };
        let mut members = state.members.iter().filter_map(|key| dev.raw.get(key));
        let Some(first) = members.next() else {
            return;
        };
        let mut representative = super::CurrentCopy {
            entry: first.entry.clone(),
            raw_path: first.file.path.as_deref(),
        };
        for member in members {
            representative.include(&member.entry, member.file.path.as_deref());
        }
        let e = &representative.entry;
        let executed = state.executed_count > 0;
        let blocked = state.blocked_count > 0;

        let by_path = self.options.match_by != MatchBy::Content;
        let by_content = self.options.match_by != MatchBy::Location;

        let at_path = e
            .path
            .as_deref()
            .filter(|_| by_path)
            .map(|p| self.reference.by_path.get(p));
        let raw_finding = match at_path {
            Some(Some(idxs))
                if idxs.iter().any(|&i| {
                    self.reference
                        .entries
                        .get(i)
                        .is_some_and(|r| r.sha256 == e.sha256)
                }) =>
            {
                None
            }
            Some(Some(idxs)) => finding(
                Change::Changed,
                Some(e.clone()),
                idxs.first()
                    .and_then(|&i| self.reference.entries.get(i))
                    .cloned(),
                executed,
                &self.options,
            ),
            Some(None) if by_content && self.reference.first_by_hash.contains_key(&e.sha256) => {
                let from = self
                    .reference
                    .first_by_hash
                    .get(&e.sha256)
                    .and_then(|&i| self.reference.entries.get(i))
                    .cloned();
                finding(
                    Change::Moved,
                    Some(e.clone()),
                    from,
                    executed,
                    &self.options,
                )
            }
            Some(None) => finding(
                Change::Added,
                Some(e.clone()),
                None,
                executed,
                &self.options,
            ),
            None if self.reference.first_by_hash.contains_key(&e.sha256) => None,
            None => finding(
                Change::Added,
                Some(e.clone()),
                None,
                executed,
                &self.options,
            ),
        };

        let approved = raw_finding.is_none();
        let mismatches = entry_exec_mismatches(e, executed, blocked, approved, &self.options);
        if !mismatches.is_empty() {
            dev.summary.exec_mismatches = dev
                .summary
                .exec_mismatches
                .saturating_add(mismatches.len() as u64);
            dev.exec_mismatches.insert(bkey.clone(), mismatches);
        }

        if let Some(f) = raw_finding
            && self.options.filters.accepts_approval(approved)
            && self.options.filters.keeps(&f)
        {
            dev.record_finding_added(&f);
            dev.current_findings.insert(bkey.clone(), f);
        }
    }

    fn recompute_all_missing(&self, dev: &mut CachedDevice) {
        let old = std::mem::take(&mut dev.missing_findings);
        for f in old.values() {
            dev.record_finding_removed(f);
        }
        let content_only = self.options.match_by == MatchBy::Content;
        if content_only {
            for &idx in self.reference.first_missing_by_hash.values() {
                self.reconcile_missing_idx(dev, idx);
            }
        } else {
            for idx in 0..self.reference.entries.len() {
                self.reconcile_missing_idx(dev, idx);
            }
        }
    }

    fn reconcile_missing(
        &self,
        dev: &mut CachedDevice,
        dirty_paths: &BTreeSet<String>,
        dirty_hashes: &BTreeSet<Sha256Hex>,
    ) {
        let content_only = self.options.match_by == MatchBy::Content;
        let mut candidate_idxs = BTreeSet::new();
        if content_only {
            for h in dirty_hashes {
                if let Some(&idx) = self.reference.first_missing_by_hash.get(h) {
                    candidate_idxs.insert(idx);
                }
            }
        } else {
            for p in dirty_paths {
                if let Some(idxs) = self.reference.by_path.get(p) {
                    candidate_idxs.extend(idxs.iter().copied());
                }
            }
            for h in dirty_hashes {
                if let Some(idxs) = self.reference.by_hash.get(h) {
                    candidate_idxs.extend(idxs.iter().copied());
                }
            }
        }
        for idx in candidate_idxs {
            self.reconcile_missing_idx(dev, idx);
        }
    }

    fn reconcile_missing_idx(&self, dev: &mut CachedDevice, idx: usize) {
        if let Some(old_f) = dev.missing_findings.remove(&idx) {
            dev.record_finding_removed(&old_f);
        }
        let Some(r) = self.reference.entries.get(idx) else {
            return;
        };
        if !self.reference.filter.keeps(r) {
            return;
        }
        let by_path = self.options.match_by != MatchBy::Content;
        let by_content = self.options.match_by != MatchBy::Location;
        let path_here = r
            .path
            .as_deref()
            .filter(|_| by_path)
            .map(|p| dev.cur_paths.contains_key(p));
        let gone = match path_here {
            Some(true) => false,
            Some(false) => !by_content || !dev.cur_hashes.contains_key(&r.sha256),
            None => !dev.cur_hashes.contains_key(&r.sha256),
        };
        if gone
            && let Some(f) = finding(Change::Missing, None, Some(r.clone()), false, &self.options)
            && self.options.filters.accepts_approval(true)
            && self.options.filters.keeps(&f)
        {
            dev.record_finding_added(&f);
            dev.missing_findings.insert(idx, f);
        }
    }
}
