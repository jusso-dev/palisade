//! Process-lineage tracking for containment (#173) and elevation (#154).
//!
//! The lineage service is shared by containment (E14), image load control
//! (E08) and elevation hardening (E12):
//!
//! - [`LineageTracker`] (this module): containment profiles following a
//!   process tree.
//! - [`tree`]: the elevated-process tree, PID-reuse-safe with an LRU of
//!   exited processes.
//! - [`indirect`]: correlating launches through the task scheduler, WMI and
//!   out-of-process COM with the process that asked for them, and the
//!   vectors that cannot be attributed.
//! - [`staging`]: protected copies for `launch_from_protected_copy`.
//! - [`expiry`]: the grant-expiry warnings and tree termination.
//!
//! Containment profiles follow a process tree: a profile with
//! `inherit: descendants` applies to everything a contained process
//! starts, and to everything those start. The OS's parent process ID is
//! not enough to follow a tree: IDs are reused, the parent recorded for a
//! process can be spoofed (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), and
//! brokers (WMI, the task scheduler, the service manager, out-of-process
//! COM servers, the shell, the secondary logon service) start processes
//! on another process's behalf. [`LineageTracker`] keeps its own table.
//!
//! # Keys
//!
//! A process is identified by a [`LineageKey`]: the boot it ran in, and
//! its [`ProcessKey`] (process ID and kernel creation time). A reused
//! process ID has a later creation time, so it is a different key. When
//! only an ID is known (the parent ID of a start event), it resolves to
//! the process with that ID that was created at or before the moment in
//! question and had not exited before it ([`LineageTracker::resolve`]).
//!
//! # Inheritance
//!
//! Each entry carries its own [`Contained`] records, copied down from its
//! parent when it starts, so a child's containment never depends on its
//! ancestors still being in the table. A record reaches a child when its
//! profile inherits to `descendants`, or to `children` and the parent is
//! the record's root. When a process has a declared parent and a
//! different real creator, it gets the union of both lineages and a
//! [`LineageEvent::ParentMismatch`]. When a broker started it for a
//! requester and `follow_brokered_launches` is on, it also gets the
//! requester's lineage. Profiles the launch decision listed as
//! uninherited (`break_inheritance`) are dropped, with a
//! [`LineageEvent::InheritanceBroken`] for the audit trail.
//!
//! A process whose declared parent is not in the table has
//! [`Lineage::Unknown`] and, under `unknown_lineage_stance: contain`, the
//! configured profiles: containment fails closed.
//!
//! # Bounds
//!
//! Exited processes are evicted [`LineageConfig::exited_ttl`] after they
//! exit (10 minutes by default). The table holds at most
//! [`LineageConfig::capacity`] entries (200 000 by default): when full,
//! the earliest-exited entry goes first, and only then the oldest live
//! one. [`LineageMetrics`] counts every eviction.
//!
//! # Restart
//!
//! [`LineageTracker::persist`] writes the table as JSON, and
//! [`LineageTracker::restore`] reads it back and reconciles it with a
//! snapshot of the live processes. Entries from another boot, or a store
//! that does not parse, are discarded; snapshot processes whose lineage
//! cannot then be traced get [`Lineage::Unknown`].

#![forbid(unsafe_code)]

pub mod expiry;
pub mod indirect;
pub mod staging;
pub mod tree;

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::containment::{Applied, Inherit, ProfileSet};
use palisade_policy::model::ContainmentProfileRef;
use serde::{Deserialize, Serialize};

/// The default exited-entry lifetime: 10 minutes, in microseconds.
pub const DEFAULT_EXITED_TTL_MICROS: i64 = 10 * 60 * 1_000_000;
/// The default table capacity.
pub const DEFAULT_CAPACITY: usize = 200_000;
/// The most ancestors [`LineageTracker::ancestry`] returns.
pub const MAX_ANCESTRY: usize = 64;
/// The persisted format's version.
pub const PERSIST_VERSION: u32 = 1;

/// Identifies one boot of the machine, so keys from another boot are never
/// matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BootId(pub u64);

/// A process, unique across boots: the boot, the process ID and its
/// creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LineageKey {
    /// The boot.
    pub boot: BootId,
    /// The process ID and creation time.
    pub process: ProcessKey,
}

/// A reference to another process from a start event: a full key when
/// the source gives one (the driver's creation callback), or only an ID
/// (the kernel process trace provider's parent ID).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessRef {
    /// A full key.
    Key(ProcessKey),
    /// A process ID, resolved at the child's creation time.
    Pid(u32),
}

/// A process that starts processes for others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Broker {
    /// WMI `Win32_Process.Create`.
    Wmi,
    /// The task scheduler.
    TaskScheduler,
    /// A service created through the service control manager.
    ServiceManager,
    /// An out-of-process COM server (DCOM activation).
    ComServer,
    /// `ShellExecute` through the shell.
    Shell,
    /// The secondary logon service (`runas`).
    SecondaryLogon,
}

/// A launch a broker made on another process's behalf, as the OS
/// attributes it (the WMI activity trace's client process, the task
/// scheduler trace, the service manager's RPC caller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrokeredLaunch {
    /// The broker.
    pub broker: Broker,
    /// The process that asked for the launch.
    pub requester: ProcessRef,
}

/// A process start, from the driver or the kernel process trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessStart {
    /// The new process.
    pub key: ProcessKey,
    /// The parent the OS records, which the creator can choose.
    pub parent: Option<ProcessRef>,
    /// The process that really created it, when it differs from `parent`
    /// or the source reports it.
    pub creator: Option<ProcessRef>,
    /// Set when a broker started it for another process.
    pub brokered: Option<BrokeredLaunch>,
    /// The image path.
    pub image_path: String,
    /// The image identity (E03), such as its SHA-256 in hex.
    pub image_identity: Option<String>,
    /// The command line.
    pub command_line: Option<String>,
    /// The user's SID.
    pub user_sid: Option<String>,
    /// The session ID.
    pub session: Option<u32>,
    /// Profiles that target the process itself
    /// ([`ProfileSet::targets`]).
    pub direct: Vec<Applied>,
    /// Profiles the parent's launch decision let this child leave
    /// (`break_inheritance`).
    pub uninherited: Vec<ContainmentProfileRef>,
}

impl ProcessStart {
    /// A start of `key` from `image_path`, with nothing else known.
    #[must_use]
    pub fn new(key: ProcessKey, image_path: impl Into<String>) -> Self {
        Self {
            key,
            parent: None,
            creator: None,
            brokered: None,
            image_path: image_path.into(),
            image_identity: None,
            command_line: None,
            user_sid: None,
            session: None,
            direct: Vec::new(),
            uninherited: Vec::new(),
        }
    }
}

/// Whether a process's ancestry is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lineage {
    /// Its parent was found in the table.
    Known,
    /// It has no parent (such as the kernel's own processes).
    Root,
    /// Its parent was not in the table: it started before the agent, or
    /// its parent was evicted.
    Unknown,
}

/// One profile containing a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contained {
    /// The profile.
    pub profile: ContainmentProfileRef,
    /// How far it reaches.
    pub inherit: Inherit,
    /// The process the profile was applied to.
    #[serde(with = "key_text")]
    pub root: ProcessKey,
    /// How far below the root this process is (`0` for the root).
    pub depth: u32,
}

impl Contained {
    /// Whether the record reaches a child of the process holding it.
    #[must_use]
    pub const fn reaches_child(&self) -> bool {
        match self.inherit {
            Inherit::None => false,
            Inherit::Children => self.depth == 0,
            Inherit::Descendants => true,
        }
    }

    /// How far the record can still reach: larger is further.
    fn reach(&self) -> (u8, i64) {
        let rank = match self.inherit {
            Inherit::None => 0,
            Inherit::Children => 1,
            Inherit::Descendants => 2,
        };
        let depth = if matches!(self.inherit, Inherit::Descendants) {
            0
        } else {
            -i64::from(self.depth)
        };
        (rank, depth)
    }
}

/// One process in the table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEntry {
    /// The process.
    #[serde(with = "key_text")]
    pub key: ProcessKey,
    /// The declared parent, resolved.
    #[serde(with = "opt_key_text", default)]
    pub parent: Option<ProcessKey>,
    /// The real creator, resolved, when it differs from the parent.
    #[serde(with = "opt_key_text", default)]
    pub creator: Option<ProcessKey>,
    /// The requester of a brokered launch, resolved.
    #[serde(with = "opt_key_text", default)]
    pub requester: Option<ProcessKey>,
    /// The broker, for a brokered launch.
    #[serde(default)]
    pub broker: Option<Broker>,
    /// Whether the ancestry is known.
    pub lineage: Lineage,
    /// The image path.
    pub image_path: String,
    /// The image identity.
    #[serde(default)]
    pub image_identity: Option<String>,
    /// The command line.
    #[serde(default)]
    pub command_line: Option<String>,
    /// The user's SID.
    #[serde(default)]
    pub user_sid: Option<String>,
    /// The session ID.
    #[serde(default)]
    pub session: Option<u32>,
    /// The profiles containing it, sorted by profile ID.
    pub contained: Vec<Contained>,
    /// When it exited, in microseconds since the epoch.
    #[serde(default)]
    pub exited_at: Option<i64>,
}

impl LineageEntry {
    /// The profile IDs containing the process.
    #[must_use]
    pub fn profiles(&self) -> Vec<ContainmentProfileRef> {
        self.contained.iter().map(|c| c.profile).collect()
    }

    /// The root and depth of `profile`'s containment, for
    /// `containment.decision` events.
    #[must_use]
    pub fn containment_root(&self, profile: ContainmentProfileRef) -> Option<(ProcessKey, u32)> {
        self.contained
            .iter()
            .find(|c| c.profile == profile)
            .map(|c| (c.root, c.depth))
    }
}

/// Something the tracker noticed that is reported as an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineageEvent {
    /// `containment.lineage.parent_mismatch`: the declared parent is not
    /// the real creator.
    ParentMismatch {
        /// The new process.
        child: ProcessKey,
        /// The parent it declared.
        declared: Option<ProcessKey>,
        /// The process that created it.
        creator: Option<ProcessKey>,
    },
    /// A broker started the process for a contained requester, and the
    /// requester's containment was applied.
    BrokeredLaunch {
        /// The new process.
        child: ProcessKey,
        /// The broker.
        broker: Broker,
        /// The requester.
        requester: ProcessKey,
    },
    /// `containment.inheritance.broken`: the child left these profiles
    /// through a `break_inheritance` exception.
    InheritanceBroken {
        /// The new process.
        child: ProcessKey,
        /// The profiles it left.
        profiles: Vec<ContainmentProfileRef>,
    },
    /// The process's lineage is unknown.
    UnknownLineage {
        /// The process.
        child: ProcessKey,
        /// The profiles applied under `unknown_lineage_stance: contain`.
        contained_with: Vec<ContainmentProfileRef>,
    },
}

/// Settings of a [`LineageTracker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineageConfig {
    /// Apply a brokered launch's requester's containment to the child.
    pub follow_brokered_launches: bool,
    /// The profiles a process of unknown lineage is contained with.
    pub unknown_lineage_profiles: Vec<ContainmentProfileRef>,
    /// The most entries the table holds (at least one).
    pub capacity: usize,
    /// How long an exited entry stays, in microseconds.
    pub exited_ttl: i64,
}

impl Default for LineageConfig {
    fn default() -> Self {
        Self {
            follow_brokered_launches: true,
            unknown_lineage_profiles: Vec::new(),
            capacity: DEFAULT_CAPACITY,
            exited_ttl: DEFAULT_EXITED_TTL_MICROS,
        }
    }
}

impl LineageConfig {
    /// The settings a profile set implies, with the default bounds.
    #[must_use]
    pub fn from_profiles(profiles: &ProfileSet) -> Self {
        Self {
            follow_brokered_launches: profiles.settings().follow_brokered_launches,
            unknown_lineage_profiles: profiles.unknown_lineage_profiles(),
            ..Self::default()
        }
    }
}

/// Counters of a [`LineageTracker`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LineageMetrics {
    /// Entries held.
    pub entries: usize,
    /// Of them, live.
    pub live: usize,
    /// Starts recorded.
    pub started: u64,
    /// Duplicate starts ignored.
    pub duplicate_starts: u64,
    /// Exited entries evicted after their lifetime.
    pub evicted_expired: u64,
    /// Exited entries evicted because the table was full.
    pub evicted_capacity_exited: u64,
    /// Live entries evicted because the table was full.
    pub evicted_capacity_live: u64,
    /// Starts with unknown lineage.
    pub unknown_lineage: u64,
    /// Parent mismatches seen.
    pub parent_mismatches: u64,
    /// Brokered launches whose requester's containment was applied.
    pub brokered_followed: u64,
    /// Children that left a profile through `break_inheritance`.
    pub inheritance_broken: u64,
}

/// The process-lineage table.
#[derive(Clone, Debug)]
pub struct LineageTracker {
    boot: BootId,
    config: LineageConfig,
    entries: BTreeMap<ProcessKey, LineageEntry>,
    /// Exited entries by exit time.
    exited: BTreeSet<(i64, ProcessKey)>,
    /// Live entries by creation time.
    live: BTreeSet<(UtcTime, ProcessKey)>,
    metrics: LineageMetrics,
}

/// What [`LineageTracker::start`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartOutcome {
    /// The profiles containing the new process.
    pub profiles: Vec<ContainmentProfileRef>,
    /// The events to report.
    pub events: Vec<LineageEvent>,
}

fn merge(into: &mut Vec<Contained>, record: Contained) {
    match into.iter_mut().find(|c| c.profile == record.profile) {
        Some(existing) => {
            if record.reach() > existing.reach() {
                *existing = record;
            }
        }
        None => into.push(record),
    }
}

impl LineageTracker {
    /// An empty table for `boot`.
    #[must_use]
    pub fn new(boot: BootId, config: LineageConfig) -> Self {
        Self {
            boot,
            config,
            entries: BTreeMap::new(),
            exited: BTreeSet::new(),
            live: BTreeSet::new(),
            metrics: LineageMetrics::default(),
        }
    }

    /// The boot this table belongs to.
    #[must_use]
    pub const fn boot(&self) -> BootId {
        self.boot
    }

    /// Replaces the settings, as a policy update does. A smaller capacity
    /// takes effect at the next start.
    pub fn set_config(&mut self, config: LineageConfig) {
        self.config = config;
    }

    /// The settings.
    #[must_use]
    pub const fn config(&self) -> &LineageConfig {
        &self.config
    }

    /// The counters.
    #[must_use]
    pub fn metrics(&self) -> LineageMetrics {
        LineageMetrics {
            entries: self.entries.len(),
            live: self.live.len(),
            ..self.metrics
        }
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// One entry, if `key` is from this boot and held.
    #[must_use]
    pub fn get(&self, key: LineageKey) -> Option<&LineageEntry> {
        (key.boot == self.boot)
            .then(|| self.entries.get(&key.process))
            .flatten()
    }

    /// One entry of this boot.
    #[must_use]
    pub fn entry(&self, key: ProcessKey) -> Option<&LineageEntry> {
        self.entries.get(&key)
    }

    /// The profiles containing `key`. A process not in the table is
    /// treated as of unknown lineage.
    #[must_use]
    pub fn profiles(&self, key: ProcessKey) -> Vec<ContainmentProfileRef> {
        match self.entries.get(&key) {
            Some(e) => e.profiles(),
            None => self.config.unknown_lineage_profiles.clone(),
        }
    }

    /// Resolves a reference to a process that existed at `at`: the full
    /// key if held, or the latest process with that ID created at or
    /// before `at` that had not exited before it.
    #[must_use]
    pub fn resolve(&self, reference: ProcessRef, at: UtcTime) -> Option<ProcessKey> {
        match reference {
            ProcessRef::Key(k) => self.entries.contains_key(&k).then_some(k),
            ProcessRef::Pid(pid) => {
                let lo = ProcessKey {
                    pid,
                    created: UtcTime(i64::MIN),
                };
                let hi = ProcessKey { pid, created: at };
                self.entries
                    .range(lo..=hi)
                    .rev()
                    .find(|(_, e)| e.exited_at.is_none_or(|x| x >= at.0))
                    .map(|(k, _)| *k)
            }
        }
    }

    /// The ancestors of `key` along declared-or-creator parents, nearest
    /// first, at most [`MAX_ANCESTRY`].
    #[must_use]
    pub fn ancestry(&self, key: ProcessKey) -> Vec<ProcessKey> {
        let mut out = Vec::new();
        let mut cur = self.entries.get(&key);
        while let Some(e) = cur {
            let Some(next) = e.creator.or(e.parent) else {
                break;
            };
            if out.len() >= MAX_ANCESTRY || out.contains(&next) || next == key {
                break;
            }
            out.push(next);
            cur = self.entries.get(&next);
        }
        out
    }

    fn inherited_from(&self, key: ProcessKey, into: &mut Vec<Contained>) {
        if let Some(parent) = self.entries.get(&key) {
            for c in parent.contained.iter().filter(|c| c.reaches_child()) {
                merge(
                    into,
                    Contained {
                        depth: c.depth.saturating_add(1),
                        ..*c
                    },
                );
            }
        }
    }

    /// Records a process start, and returns the profiles containing it and
    /// the events to report. A second start for a key already held is
    /// ignored and returns the profiles held.
    pub fn start(&mut self, start: ProcessStart, now: UtcTime) -> StartOutcome {
        let key = start.key;
        if let Some(e) = self.entries.get(&key) {
            self.metrics.duplicate_starts = self.metrics.duplicate_starts.saturating_add(1);
            return StartOutcome {
                profiles: e.profiles(),
                events: Vec::new(),
            };
        }
        self.sweep(now);
        let mut events = Vec::new();
        let at = key.created;
        let parent = start
            .parent
            .and_then(|r| self.resolve(r, at))
            .filter(|p| *p != key);
        let creator = start
            .creator
            .and_then(|r| self.resolve(r, at))
            .filter(|p| *p != key);
        let requester = start
            .brokered
            .and_then(|b| self.resolve(b.requester, at))
            .filter(|p| *p != key);

        let mut contained: Vec<Contained> = Vec::new();
        if let Some(p) = parent {
            self.inherited_from(p, &mut contained);
        }
        let mismatch = match (start.parent, start.creator) {
            (_, None) => false,
            (Some(ProcessRef::Key(d)), Some(ProcessRef::Key(c))) => d != c,
            (Some(ProcessRef::Pid(d)), Some(ProcessRef::Pid(c))) => d != c,
            _ => parent != creator,
        };
        if let Some(c) = creator {
            self.inherited_from(c, &mut contained);
        }
        if mismatch {
            self.metrics.parent_mismatches = self.metrics.parent_mismatches.saturating_add(1);
            events.push(LineageEvent::ParentMismatch {
                child: key,
                declared: parent,
                creator,
            });
        }
        if let (Some(b), Some(r)) = (start.brokered, requester)
            && self.config.follow_brokered_launches
        {
            let before = contained.len();
            self.inherited_from(r, &mut contained);
            let requester_contained = self
                .entries
                .get(&r)
                .is_some_and(|e| e.contained.iter().any(Contained::reaches_child));
            if requester_contained || contained.len() != before {
                self.metrics.brokered_followed = self.metrics.brokered_followed.saturating_add(1);
                events.push(LineageEvent::BrokeredLaunch {
                    child: key,
                    broker: b.broker,
                    requester: r,
                });
            }
        }
        if !start.uninherited.is_empty() {
            let dropped: Vec<ContainmentProfileRef> = contained
                .iter()
                .filter(|c| start.uninherited.contains(&c.profile))
                .map(|c| c.profile)
                .collect();
            contained.retain(|c| !start.uninherited.contains(&c.profile));
            if !dropped.is_empty() {
                self.metrics.inheritance_broken = self.metrics.inheritance_broken.saturating_add(1);
                events.push(LineageEvent::InheritanceBroken {
                    child: key,
                    profiles: dropped,
                });
            }
        }

        // The declared parent was given but is not known, and neither is
        // a creator: the tree above this process is lost.
        let lineage = if parent.is_some() || creator.is_some() {
            Lineage::Known
        } else if start.parent.is_none() && start.creator.is_none() {
            Lineage::Root
        } else {
            Lineage::Unknown
        };
        if lineage == Lineage::Unknown {
            self.metrics.unknown_lineage = self.metrics.unknown_lineage.saturating_add(1);
            for profile in &self.config.unknown_lineage_profiles {
                merge(
                    &mut contained,
                    Contained {
                        profile: *profile,
                        inherit: Inherit::Descendants,
                        root: key,
                        depth: 0,
                    },
                );
            }
            events.push(LineageEvent::UnknownLineage {
                child: key,
                contained_with: self.config.unknown_lineage_profiles.clone(),
            });
        }
        for applied in &start.direct {
            merge(
                &mut contained,
                Contained {
                    profile: applied.profile,
                    inherit: applied.inherit,
                    root: key,
                    depth: 0,
                },
            );
        }
        contained.sort_by_key(|c| c.profile);

        let entry = LineageEntry {
            key,
            parent,
            creator: creator.filter(|c| Some(*c) != parent),
            requester,
            broker: start.brokered.map(|b| b.broker),
            lineage,
            image_path: start.image_path,
            image_identity: start.image_identity,
            command_line: start.command_line,
            user_sid: start.user_sid,
            session: start.session,
            contained,
            exited_at: None,
        };
        let profiles = entry.profiles();
        self.make_room();
        self.live.insert((key.created, key));
        self.entries.insert(key, entry);
        self.metrics.started = self.metrics.started.saturating_add(1);
        StartOutcome { profiles, events }
    }

    fn make_room(&mut self) {
        let capacity = self.config.capacity.max(1);
        while self.entries.len() >= capacity {
            if let Some(first) = self.exited.pop_first() {
                self.entries.remove(&first.1);
                self.metrics.evicted_capacity_exited =
                    self.metrics.evicted_capacity_exited.saturating_add(1);
            } else if let Some(first) = self.live.pop_first() {
                self.entries.remove(&first.1);
                self.metrics.evicted_capacity_live =
                    self.metrics.evicted_capacity_live.saturating_add(1);
            } else {
                break;
            }
        }
    }

    /// Records that `key` exited at `at`. Its entry stays for
    /// [`LineageConfig::exited_ttl`], so a late event can still be
    /// attributed.
    pub fn exit(&mut self, key: ProcessKey, at: UtcTime) {
        if let Some(e) = self.entries.get_mut(&key)
            && e.exited_at.is_none()
        {
            e.exited_at = Some(at.0);
            self.live.remove(&(key.created, key));
            self.exited.insert((at.0, key));
        }
    }

    /// Evicts exited entries older than the lifetime. Returns how many.
    pub fn sweep(&mut self, now: UtcTime) -> usize {
        let mut n = 0;
        while let Some(&(at, key)) = self.exited.first() {
            if now.0.saturating_sub(at) < self.config.exited_ttl {
                break;
            }
            self.exited.pop_first();
            self.entries.remove(&key);
            n += 1;
        }
        self.metrics.evicted_expired = self
            .metrics
            .evicted_expired
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        n
    }

    /// The table as JSON, for the agent's state folder.
    pub fn persist(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(&Persisted {
            version: PERSIST_VERSION,
            boot: self.boot,
            entries: self.entries.values().cloned().collect(),
        })
    }

    /// Rebuilds the table on start: the persisted table, if it parses and
    /// is from `boot`, reconciled with `snapshot`, the processes running
    /// now. A persisted process missing from the snapshot is marked
    /// exited at `now`. A snapshot process not in the persisted table is
    /// recorded as a start, oldest first, so it inherits from a parent
    /// that is known, and gets [`Lineage::Unknown`] otherwise.
    pub fn restore(
        boot: BootId,
        config: LineageConfig,
        persisted: Option<&str>,
        snapshot: Vec<ProcessStart>,
        now: UtcTime,
    ) -> (Self, Vec<LineageEvent>) {
        let mut tracker = Self::new(boot, config);
        let held: Vec<LineageEntry> = persisted
            .and_then(|text| serde_json::from_str::<Persisted>(text).ok())
            .filter(|p| p.version == PERSIST_VERSION && p.boot == boot)
            .map(|p| p.entries)
            .unwrap_or_default();
        let running: BTreeSet<ProcessKey> = snapshot.iter().map(|s| s.key).collect();
        for mut e in held {
            if e.exited_at.is_none() && !running.contains(&e.key) {
                e.exited_at = Some(now.0);
            }
            match e.exited_at {
                Some(at) => {
                    tracker.exited.insert((at, e.key));
                }
                None => {
                    tracker.live.insert((e.key.created, e.key));
                }
            }
            tracker.entries.insert(e.key, e);
        }
        tracker.sweep(now);
        let mut snapshot = snapshot;
        snapshot.sort_by_key(|s| (s.key.created, s.key.pid));
        let mut events = Vec::new();
        for s in snapshot {
            if tracker.entries.contains_key(&s.key) {
                continue;
            }
            events.extend(tracker.start(s, now).events);
        }
        (tracker, events)
    }
}

#[derive(Serialize, Deserialize)]
struct Persisted {
    version: u32,
    boot: BootId,
    entries: Vec<LineageEntry>,
}

mod key_text {
    use palisade_core::platform::ProcessKey;
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(k: &ProcessKey, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(k)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<ProcessKey, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

mod opt_key_text {
    use palisade_core::platform::ProcessKey;
    use serde::{Deserialize, Deserializer, Serializer};

    #[expect(
        clippy::ref_option,
        reason = "serde's `with` passes a reference to the field"
    )]
    pub(super) fn serialize<S: Serializer>(
        k: &Option<ProcessKey>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match k {
            Some(k) => s.collect_str(k),
            None => s.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<ProcessKey>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|t| t.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests;
