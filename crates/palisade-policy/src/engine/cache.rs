//! Bounded, sharded LRU decision cache (#42).
//!
//! [`CacheKey`] keys on `(file identity, object type, subject key, context key, object key, policy generation)`.
//! [`cacheable`] excludes decisions resting on unknown facts, prompts, active override sessions,
//! `learning` mode, or untrusted clocks. Expiry uses the monotonic clock.

use std::collections::HashMap;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::context::{
    ContextFact, EvaluationContext, normalize_principal, normalize_principal_into, normalize_sid,
    normalize_sid_into,
};
use crate::decision::{Decision, Directives, RULE_REFS_INLINE, RuleRef};
use crate::facts::{ObjectFacts, PathVariable, PathVariables};
use crate::model::{ElevationAuth, Field, Match, Mode, Notify, ObjectType, Operator, Rule};
use crate::ops::scratch::with_buffer;
use crate::unknown::VolumeKind;
use palisade_core::path::NormalizedPath;

/// Identity of the file a cached decision applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileIdentity {
    /// Volume identity, change stamp (USN or mtime), and size.
    File {
        /// Volume serial number.
        volume_serial: u64,
        /// File ID on the volume (128 bits on ReFS).
        file_id: u128,
        /// Change journal USN or last-write time.
        change_stamp: u64,
        /// File size in bytes.
        size: u64,
    },
    /// Content SHA-256 digest when already known.
    Sha256([u8; 32]),
}

impl FileIdentity {
    /// Returns `(volume_serial, file_id)` for per-file invalidation, or `None` for a SHA-256 identity.
    #[must_use]
    pub const fn file_key(&self) -> Option<(u64, u128)> {
        match self {
            Self::File {
                volume_serial,
                file_id,
                ..
            } => Some((*volume_serial, *file_id)),
            Self::Sha256(_) => None,
        }
    }
}

/// Key for one cached decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// File identity.
    pub file: FileIdentity,
    /// Object type.
    pub object_type: ObjectType,
    /// Hash of token SIDs tested by the policy ([`KeyPlan::subject_key`]).
    pub subject: u64,
    /// Hash of policy-read context facts ([`KeyPlan::context_key`]) and device state.
    pub context: u64,
    /// Hash of non-content path facts ([`object_key`]).
    pub object: u64,
    /// Policy snapshot generation.
    pub policy: u64,
}

/// Memory budget and shard count of a [`DecisionCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    /// Maximum counted bytes across all shards (default 32 MiB).
    pub max_bytes: usize,
    /// Shard count, each with its own lock (rounded up to a power of two).
    pub shards: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: 32 << 20,
            shards: 16,
        }
    }
}

/// Cache counters and current occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// Lookups that found a live entry.
    pub hits: u64,
    /// Lookups that missed or found an expired entry.
    pub misses: u64,
    /// Entries inserted.
    pub inserts: u64,
    /// Entries evicted for size limits.
    pub evictions: u64,
    /// Entries removed by invalidation or expiry.
    pub invalidations: u64,
    /// Entries currently stored.
    pub entries: u64,
    /// Bytes currently counted for stored entries.
    pub bytes: u64,
}

impl CacheStats {
    /// Returns hits as a fraction of total lookups in `[0, 1]`, or `0.0` if none.
    #[must_use]
    pub fn hit_ratio(&self) -> f64 {
        let lookups = self.hits.saturating_add(self.misses);
        if lookups == 0 {
            0.0
        } else {
            #[allow(clippy::cast_precision_loss)]
            let ratio = self.hits as f64 / lookups as f64;
            ratio
        }
    }
}

/// Fixed overhead counted per cached entry besides its decision heap usage.
pub const ENTRY_OVERHEAD: usize = 2 * core::mem::size_of::<Slot>() + 64;

/// Returns whether `decision` may be cached.
#[must_use]
pub fn cacheable(decision: &Decision, rests_on_unknown: bool, session_active: bool) -> bool {
    let d: &Directives = decision.directives();
    !(rests_on_unknown
        || session_active
        || decision.mode() == Mode::Learning
        || decision.unhandled()
        || d.prompt.is_some()
        || d.request.is_some()
        || d.elevation
            .as_ref()
            .is_some_and(|e| e.reason_prompt.is_some() || e.auth != ElevationAuth::None)
        || decision.effects().notify == Notify::Custom)
}

pub(crate) fn decision_bytes(d: &Decision) -> usize {
    let refs = core::mem::size_of::<RuleRef>();
    let strings =
        |v: &[String]| v.iter().map(String::capacity).sum::<usize>() + core::mem::size_of_val(v);
    let spilled = |n: usize| if n > RULE_REFS_INLINE { n * refs } else { 0 };
    let (e, dir) = (d.effects(), d.directives());
    core::mem::size_of::<Decision>()
        + spilled(d.overridden().len())
        + spilled(d.annotations().len())
        + e.notification_text.as_ref().map_or(0, String::capacity)
        + e.help_url.as_ref().map_or(0, String::capacity)
        + strings(&e.tags)
        + dir
            .trust_sources
            .iter()
            .map(|g| core::mem::size_of_val(g) + strings(&g.scope_paths))
            .sum::<usize>()
        + dir
            .elevation
            .as_ref()
            .and_then(|e| e.reason_prompt.as_ref())
            .map_or(0, String::capacity)
}

const NIL: u32 = u32::MAX;

#[derive(Debug)]
struct Slot {
    key: CacheKey,
    decision: Arc<Decision>,
    session: Option<u32>,
    expires: u64,
    bytes: usize,
    prev: u32,
    next: u32,
}

#[derive(Debug, Default)]
struct Shard {
    map: HashMap<CacheKey, u32>,
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    bytes: usize,
}

impl Shard {
    fn new() -> Self {
        Self {
            head: NIL,
            tail: NIL,
            ..Self::default()
        }
    }

    fn slot(&mut self, i: u32) -> Option<&mut Slot> {
        self.slots.get_mut(i as usize).and_then(Option::as_mut)
    }

    fn unlink(&mut self, i: u32) {
        let Some((prev, next)) = self.slot(i).map(|s| (s.prev, s.next)) else {
            return;
        };
        match self.slot(prev) {
            Some(p) => p.next = next,
            None => self.head = next,
        }
        match self.slot(next) {
            Some(n) => n.prev = prev,
            None => self.tail = prev,
        }
    }

    fn push_front(&mut self, i: u32) {
        let head = self.head;
        if let Some(s) = self.slot(i) {
            s.prev = NIL;
            s.next = head;
        }
        match self.slot(head) {
            Some(h) => h.prev = i,
            None => self.tail = i,
        }
        self.head = i;
    }

    fn remove(&mut self, i: u32) -> Option<Slot> {
        self.unlink(i);
        let slot = self.slots.get_mut(i as usize)?.take()?;
        self.map.remove(&slot.key);
        self.bytes = self.bytes.saturating_sub(slot.bytes);
        self.free.push(i);
        Some(slot)
    }

    fn get(&mut self, key: &CacheKey, now: u64) -> Lookup {
        let Some(&i) = self.map.get(key) else {
            return Lookup::Miss;
        };
        if self.slot(i).is_none_or(|s| s.expires <= now) {
            self.remove(i);
            return Lookup::Expired;
        }
        self.unlink(i);
        self.push_front(i);
        self.slot(i)
            .map_or(Lookup::Miss, |s| Lookup::Hit(Arc::clone(&s.decision)))
    }

    fn insert(&mut self, slot: Slot, budget: usize) -> Option<u64> {
        if slot.bytes > budget {
            return None;
        }
        if let Some(&old) = self.map.get(&slot.key) {
            self.remove(old);
        }
        let mut evicted = 0;
        while self.bytes.saturating_add(slot.bytes) > budget && self.tail != NIL {
            let tail = self.tail;
            self.remove(tail);
            evicted += 1;
        }
        self.bytes = self.bytes.saturating_add(slot.bytes);
        let key = slot.key;
        let i = match self.free.pop() {
            Some(i) => {
                if let Some(s) = self.slots.get_mut(i as usize) {
                    *s = Some(slot);
                }
                i
            }
            None => {
                self.slots.push(Some(slot));
                u32::try_from(self.slots.len() - 1).unwrap_or(NIL)
            }
        };
        self.map.insert(key, i);
        self.push_front(i);
        Some(evicted)
    }

    fn retain(&mut self, mut keep: impl FnMut(&Slot) -> bool) -> u64 {
        let doomed: Vec<u32> = self
            .map
            .values()
            .copied()
            .filter(|&i| {
                self.slots
                    .get(i as usize)
                    .and_then(Option::as_ref)
                    .is_some_and(|s| !keep(s))
            })
            .collect();
        for &i in &doomed {
            self.remove(i);
        }
        u64::try_from(doomed.len()).unwrap_or(u64::MAX)
    }
}

enum Lookup {
    Hit(Arc<Decision>),
    Miss,
    Expired,
}

fn lock_shard(m: &Mutex<Shard>) -> MutexGuard<'_, Shard> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sharded LRU cache shared across evaluation threads.
#[derive(Debug)]
pub struct DecisionCache {
    shards: Box<[Mutex<Shard>]>,
    budget: usize,
    hasher: RandomState,
    hits: AtomicU64,
    misses: AtomicU64,
    inserts: AtomicU64,
    evictions: AtomicU64,
    invalidations: AtomicU64,
}

impl DecisionCache {
    /// Creates an empty cache with `config`.
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        let n = config.shards.clamp(1, 1024).next_power_of_two();
        Self {
            shards: (0..n).map(|_| Mutex::new(Shard::new())).collect(),
            budget: config.max_bytes / n,
            hasher: RandomState::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            inserts: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    fn shard(&self, key: &CacheKey) -> &Mutex<Shard> {
        let h = self.hasher.hash_one(key.file);
        let mask = u64::try_from(self.shards.len() - 1).unwrap_or(0);
        &self.shards[usize::try_from(h & mask).unwrap_or(0)]
    }

    /// Looks up a live decision for `key` at monotonic microsecond timestamp `now`.
    pub fn get(&self, key: &CacheKey, now: u64) -> Option<Arc<Decision>> {
        match lock_shard(self.shard(key)).get(key, now) {
            Lookup::Hit(d) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(d)
            }
            Lookup::Expired => {
                self.invalidations.fetch_add(1, Ordering::Relaxed);
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
            Lookup::Miss => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Stores `decision` until monotonic microsecond timestamp `expires`, skipping entries exceeding one shard's budget.
    pub fn insert(
        &self,
        key: CacheKey,
        decision: Arc<Decision>,
        session: Option<u32>,
        expires: u64,
    ) {
        let bytes = ENTRY_OVERHEAD.saturating_add(decision_bytes(&decision));
        let slot = Slot {
            key,
            decision,
            session,
            expires,
            bytes,
            prev: NIL,
            next: NIL,
        };
        if let Some(evicted) = lock_shard(self.shard(&key)).insert(slot, self.budget) {
            self.inserts.fetch_add(1, Ordering::Relaxed);
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
    }

    fn retain_all(&self, keep: impl Fn(&Slot) -> bool) {
        let removed: u64 = self
            .shards
            .iter()
            .map(|s| lock_shard(s).retain(&keep))
            .sum();
        self.invalidations.fetch_add(removed, Ordering::Relaxed);
    }

    /// Removes every entry.
    pub fn purge(&self) {
        self.retain_all(|_| false);
    }

    /// Removes every entry for `(volume_serial, file_id)` under any change stamp.
    pub fn invalidate_file(&self, volume_serial: u64, file_id: u128) {
        self.retain_all(|s| s.key.file.file_key() != Some((volume_serial, file_id)));
    }

    /// Removes every entry keyed by `sha256`.
    pub fn invalidate_hash(&self, sha256: &[u8; 32]) {
        self.retain_all(|s| s.key.file != FileIdentity::Sha256(*sha256));
    }

    /// Removes every entry created in `session`.
    pub fn invalidate_session(&self, session: u32) {
        self.retain_all(|s| s.session != Some(session));
    }

    /// Removes every entry whose policy generation differs from `current`.
    pub fn retain_generation(&self, current: u64) {
        self.retain_all(|s| s.key.policy == current);
    }

    /// Returns current cache statistics and occupancy.
    #[must_use]
    pub fn stats(&self) -> CacheStats {
        let (mut entries, mut bytes) = (0u64, 0u64);
        for shard in &*self.shards {
            let guard = lock_shard(shard);
            entries += u64::try_from(guard.map.len()).unwrap_or(u64::MAX);
            bytes += u64::try_from(guard.bytes).unwrap_or(u64::MAX);
        }
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            inserts: self.inserts.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            invalidations: self.invalidations.load(Ordering::Relaxed),
            entries,
            bytes,
        }
    }
}

/// Hashes path, volume, ACL, and path-variable facts not fixed by file identity.
#[must_use]
pub fn object_key(facts: &ObjectFacts, variables: &PathVariables, seed: &KeySeed) -> u64 {
    let mut h = seed.hasher(1);
    match &facts.path {
        None => 0u8.hash(&mut h),
        Some(p) => {
            // This runs on every cache lookup (#589). The flags and the
            // presence of every optional string go into one word, so SipHash
            // gets a few writes instead of one per field. The word records
            // which optional strings follow, and each string ends with
            // `str`'s `0xff` terminator, so the encoding stays unambiguous.
            let media = p.media_mount.as_ref();
            let root = media.and_then(|m| m.root.as_deref());
            let alias = p.alias.as_ref().map(NormalizedPath::as_str);
            let (drive_type, bus, requested) = (
                p.drive_type.as_deref(),
                p.bus.as_deref(),
                p.requested.as_deref(),
            );
            let flags = 1u64
                | u64::from(p.short_name_unresolved) << 1
                | u64::from(p.fold_unknown) << 2
                | u64::from(p.case_sensitive_dir) << 3
                | tri_bits(p.user_writable) << 4
                | tri_bits(p.user_can_change_acl) << 6
                | volume_bits(p.volume) << 8
                | u64::from(drive_type.is_some()) << 11
                | u64::from(bus.is_some()) << 12
                | u64::from(requested.is_some()) << 13
                | u64::from(media.is_some()) << 14
                | u64::from(root.is_some()) << 15
                | tri_bits(media.and_then(|m| m.removable)) << 16
                | tri_bits(media.and_then(|m| m.hot)) << 18
                | u64::from(alias.is_some()) << 20;
            h.write_u64(flags);
            p.path.as_str().hash(&mut h);
            for s in [drive_type, bus, requested, root, alias]
                .into_iter()
                .flatten()
            {
                s.hash(&mut h);
            }
        }
    }
    for v in PathVariable::ALL {
        for base in variables.get(v) {
            base.as_str().hash(&mut h);
        }
        0xffu8.hash(&mut h);
    }
    h.finish()
}

/// Two bits for an optional flag: 0 unknown, 1 false, 2 true.
fn tri_bits(v: Option<bool>) -> u64 {
    v.map_or(0, |b| 1 + u64::from(b))
}

/// Three bits for an optional volume kind; 0 is unknown.
const fn volume_bits(v: Option<VolumeKind>) -> u64 {
    match v {
        None => 0,
        Some(VolumeKind::Fixed) => 1,
        Some(VolumeKind::Removable) => 2,
        Some(VolumeKind::Optical) => 3,
        Some(VolumeKind::Network) => 4,
    }
}

/// Precomputed plan of context and principal facts a policy reads (#42).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyPlan {
    principals: Vec<String>,
    principal_fields: Vec<Field>,
    all_principals: bool,
    fields: Vec<Field>,
}

impl KeyPlan {
    /// Computes the key plan for `rules`.
    #[must_use]
    pub fn of<'r>(rules: impl IntoIterator<Item = &'r Rule>) -> Self {
        let mut plan = Self::default();
        let mut fields = std::collections::BTreeSet::new();
        for rule in rules {
            let mut stack = vec![&rule.match_];
            while let Some(node) = stack.pop() {
                stack.extend(node.children());
                let Match::Criterion(c) = node else { continue };
                if !c.field.is_context() {
                    continue;
                }
                match c.field {
                    Field::UserSid | Field::UserPrimaryGroup
                        if matches!(c.operator, Operator::Equals | Operator::NotEquals) =>
                    {
                        plan.principals
                            .extend(c.values.iter().filter_map(|v| normalize_sid(v)));
                        plan.principal_fields.push(c.field);
                    }
                    Field::UserGroups | Field::DeviceGroups
                        if matches!(c.operator, Operator::MemberOf | Operator::NotMemberOf) =>
                    {
                        plan.principals
                            .extend(c.values.iter().filter_map(|v| normalize_principal(v)));
                        plan.principal_fields.push(c.field);
                        fields.insert(c.field);
                    }
                    Field::UserSid
                    | Field::UserPrimaryGroup
                    | Field::UserGroups
                    | Field::DeviceGroups => {
                        plan.all_principals = true;
                    }
                    other => {
                        fields.insert(other);
                    }
                }
            }
        }
        plan.principals.sort();
        plan.principals.dedup();
        plan.principal_fields.sort();
        plan.principal_fields.dedup();
        plan.fields = fields.into_iter().collect();
        plan
    }

    /// Hashes policy-relevant principal facts from `ctx` without allocating once buffers are warm.
    #[must_use]
    pub fn subject_key(&self, ctx: &EvaluationContext, seed: &KeySeed) -> u64 {
        let mut h = seed.hasher(3);
        let (u, d) = (&ctx.user, &ctx.device);
        if self.all_principals {
            with_buffer(|canon| {
                for v in [&u.sid, &u.primary_group] {
                    match v {
                        None => 0u8.hash(&mut h),
                        Some(v) if normalize_sid_into(v, canon) => {
                            (1u8, canon.as_str()).hash(&mut h)
                        }
                        Some(_) => 2u8.hash(&mut h),
                    }
                }
                for set in [&u.groups, &d.groups] {
                    match set {
                        None => 0u8.hash(&mut h),
                        Some(members) => {
                            let sum = members.iter().fold(0u64, |acc, m| {
                                let mut e = seed.hasher(4);
                                if normalize_principal_into(m, canon) {
                                    canon.as_str().hash(&mut e);
                                } else {
                                    0xffu8.hash(&mut e);
                                }
                                acc.wrapping_add(e.finish())
                            });
                            (1u8, sum, members.len()).hash(&mut h);
                        }
                    }
                }
            });
            return h.finish();
        }
        if self.principal_fields.is_empty() {
            return h.finish();
        }
        with_buffer(|canon| {
            for &field in &self.principal_fields {
                match field {
                    Field::UserSid | Field::UserPrimaryGroup => {
                        let v = if field == Field::UserSid {
                            &u.sid
                        } else {
                            &u.primary_group
                        };
                        match v {
                            None => 0u8.hash(&mut h),
                            Some(v) if normalize_sid_into(v, canon) => {
                                (
                                    1u8,
                                    self.principals
                                        .binary_search_by(|p| p.as_str().cmp(canon))
                                        .ok(),
                                )
                                    .hash(&mut h);
                            }
                            Some(_) => 2u8.hash(&mut h),
                        }
                    }
                    _ => {
                        let set = if field == Field::UserGroups {
                            &u.groups
                        } else {
                            &d.groups
                        };
                        match set {
                            None => 0u8.hash(&mut h),
                            Some(members) => {
                                let mut malformed = false;
                                with_bits(self.principals.len(), |held| {
                                    for m in members {
                                        if !normalize_principal_into(m, canon) {
                                            malformed = true;
                                            continue;
                                        }
                                        if let Ok(i) = self
                                            .principals
                                            .binary_search_by(|p| p.as_str().cmp(canon))
                                            && let Some(word) = held.get_mut(i / 64)
                                        {
                                            *word |= 1 << (i % 64);
                                        }
                                    }
                                    (1u8, &*held, malformed).hash(&mut h);
                                });
                            }
                        }
                    }
                }
            }
        });
        h.finish()
    }

    /// Hashes non-principal context facts read by the policy without allocating.
    #[must_use]
    pub fn context_key(&self, ctx: &EvaluationContext, seed: &KeySeed) -> u64 {
        let mut h = seed.hasher(2);
        for &field in &self.fields {
            field.hash(&mut h);
            if !matches!(field, Field::UserGroups | Field::DeviceGroups) && !field.is_probe() {
                hash_context_fact(ctx, field, seed, &mut h);
            }
        }
        if self.fields.iter().any(|f| f.is_probe()) {
            for (key, probe) in ctx.probes.iter() {
                (key, probe).hash(&mut h);
            }
        }
        h.finish()
    }
}

fn hash_context_fact(ctx: &EvaluationContext, field: Field, seed: &KeySeed, h: &mut KeyHasher) {
    match ctx.fact(field) {
        None => 0u8.hash(h),
        Some(ContextFact::Text(t)) => (1u8, t).hash(h),
        Some(ContextFact::Names(a, b)) => (2u8, a, b).hash(h),
        Some(ContextFact::Set(s)) => {
            let sum = s.iter().fold(0u64, |acc, m| {
                let mut e = seed.hasher(4);
                m.hash(&mut e);
                acc.wrapping_add(e.finish())
            });
            (3u8, sum, s.len()).hash(h);
        }
        Some(ContextFact::Bool(b)) => (4u8, b).hash(h),
        Some(ContextFact::Session(t)) => (5u8, t).hash(h),
        Some(ContextFact::Number(n)) => (6u8, n).hash(h),
        Some(ContextFact::Level(l)) => (7u8, l).hash(h),
        Some(ContextFact::Ip(ip)) => (8u8, ip).hash(h),
        Some(ContextFact::Ips(ips)) => (9u8, ips).hash(h),
        Some(ContextFact::Macs(macs)) => (10u8, macs).hash(h),
        Some(ContextFact::Weekday(d)) => (11u8, d).hash(h),
        Some(ContextFact::Minute(m)) => (12u8, m).hash(h),
        Some(ContextFact::Date(d)) => (13u8, d).hash(h),
        Some(ContextFact::Args(a)) => (14u8, a).hash(h),
        Some(ContextFact::TextList(items)) => (15u8, items).hash(h),
        Some(ContextFact::Ancestors(proc_ctx, attr)) => {
            16u8.hash(h);
            for a in proc_ctx
                .ancestors
                .iter()
                .take(crate::context::MAX_ANCESTOR_DEPTH)
            {
                a.attr(attr).hash(h);
            }
            proc_ctx.parent.attr(attr).hash(h);
            proc_ctx.grandparent.attr(attr).hash(h);
            proc_ctx.creator.attr(attr).hash(h);
        }
    }
}

thread_local! {
    static BITS: core::cell::RefCell<Vec<u64>> = const { core::cell::RefCell::new(Vec::new()) };
}

fn with_bits<R>(n: usize, f: impl FnOnce(&mut [u64]) -> R) -> R {
    let mut buf = BITS.try_with(|b| b.take()).unwrap_or_default();
    buf.clear();
    buf.resize(n.div_ceil(64), 0);
    let out = f(&mut buf);
    if buf.capacity() <= 8 * 1024 {
        let _ = BITS.try_with(|b| *b.borrow_mut() = buf);
    }
    out
}

/// Random SipHash seed used to key cache-key hashes per engine instance.
#[derive(Clone, Debug)]
pub struct KeySeed(RandomState);

impl KeySeed {
    /// Creates a new random seed.
    #[must_use]
    pub fn new() -> Self {
        Self(RandomState::new())
    }

    fn hasher(&self, domain: u8) -> KeyHasher {
        let mut h = self.0.build_hasher();
        domain.hash(&mut h);
        KeyHasher(h)
    }
}

impl Default for KeySeed {
    fn default() -> Self {
        Self::new()
    }
}

struct KeyHasher(DefaultHasher);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0.finish()
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
    }
}
