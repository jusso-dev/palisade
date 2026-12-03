//! Per-rule lock-free hit counters and 1 KiB HyperLogLog distinct-object sketches (#40).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::decision::{Decision, RuleRef};
use crate::model::{PolicyId, RuleId, Timestamp};

const HLL_BITS: u32 = 10;
const HLL_REGISTERS: usize = 1 << HLL_BITS;
const MAX_RANK: u32 = 64 - HLL_BITS + 1;

#[derive(Debug)]
struct Sketch {
    registers: Box<[AtomicU8]>,
}

impl Sketch {
    fn new() -> Self {
        Self {
            registers: (0..HLL_REGISTERS).map(|_| AtomicU8::new(0)).collect(),
        }
    }

    fn add(&self, hash: u64) {
        let index = usize::try_from(hash >> (64 - HLL_BITS)).unwrap_or(0);
        let rest = (hash << HLL_BITS) | (1 << (HLL_BITS - 1));
        let rank = u8::try_from(rest.leading_zeros() + 1).unwrap_or(u8::MAX);
        if let Some(r) = self.registers.get(index)
            && r.load(Ordering::Relaxed) < rank
        {
            r.fetch_max(rank, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        self.registers
            .iter()
            .map(|r| r.load(Ordering::Relaxed))
            .collect()
    }

    fn restore(&self, registers: &[u8]) {
        for (r, v) in self.registers.iter().zip(registers) {
            r.fetch_max(*v, Ordering::Relaxed);
        }
    }

    fn valid(registers: &[u8]) -> bool {
        registers.len() == HLL_REGISTERS && registers.iter().all(|r| u32::from(*r) <= MAX_RANK)
    }

    fn clear(&self) {
        for r in &*self.registers {
            r.store(0, Ordering::Relaxed);
        }
    }
}

/// HyperLogLog cardinality estimate with small-range correction (`None` unless 1024 registers, each <= 55).
#[must_use]
pub fn estimate(registers: &[u8]) -> Option<u64> {
    if !Sketch::valid(registers) {
        return None;
    }
    let m = f64::from(u32::try_from(registers.len()).ok()?);
    let alpha = 0.7213 / (1.0 + 1.079 / m);
    let sum: f64 = registers.iter().map(|r| 2f64.powi(-i32::from(*r))).sum();
    let raw = alpha * m * m / sum;
    let zeros = registers.iter().filter(|r| **r == 0).count();
    let value = if raw <= 2.5 * m && zeros > 0 {
        m * (m / f64::from(u32::try_from(zeros).unwrap_or(u32::MAX))).ln()
    } else {
        raw
    };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let n = value.round() as u64;
    Some(n)
}

/// Merges sketches via register-wise maximum (`None` if any sketch is malformed).
#[must_use]
pub fn merge<'a>(sketches: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<u8>> {
    let mut out = vec![0u8; HLL_REGISTERS];
    for s in sketches {
        if !Sketch::valid(s) {
            return None;
        }
        for (o, v) in out.iter_mut().zip(s) {
            *o = (*o).max(*v);
        }
    }
    Some(out)
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        let mut text = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            text.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
            text.push(char::from(b"0123456789abcdef"[usize::from(b & 0xf)]));
        }
        s.serialize_str(&text)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        let b = text.as_bytes();
        if b.len() % 2 != 0 {
            return Err(serde::de::Error::custom("odd number of hex digits"));
        }
        b.chunks(2)
            .map(|p| Some(digit(p[0])? << 4 | digit(p[1])?))
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| serde::de::Error::custom("expected lowercase hex"))
    }
}

/// 64-bit FNV-1a + splitmix64 key for [`Counters::hit_key`].
#[must_use]
pub fn object_key(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

#[derive(Debug)]
struct Slot {
    rule: RuleRef,
    total: AtomicU64,
    reported: AtomicU64,
    last_matched: AtomicI64,
    objects: Sketch,
}

/// The hit counters of one evaluator's rules.
#[derive(Debug)]
pub struct Counters {
    policy_id: PolicyId,
    revision: u64,
    slots: Vec<Slot>,
    index: BTreeMap<RuleId, usize>,
    restored: AtomicBool,
    observed_since: Mutex<Option<Timestamp>>,
}

/// One rule's counters in a report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleHits {
    /// The rule.
    pub rule_id: RuleId,
    /// Hits since the counters were created (or restored from).
    pub hits_total: u64,
    /// Hits since the previous report.
    pub hits_since_report: u64,
    /// The last match, if any.
    pub last_matched_at: Option<Timestamp>,
    /// The estimated number of distinct objects matched.
    pub distinct_objects: u64,
    /// The sketch's 1024 registers, as hex, for merging across devices ([`merge`]).
    #[serde(with = "hex_bytes")]
    pub sketch: Vec<u8>,
}

/// A report of every rule's counters, or a snapshot for a restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HitReport {
    /// The policy.
    pub policy_id: PolicyId,
    /// The bundle revision the counters belong to.
    pub revision: u64,
    /// Hex SHA-256 of the bundle running these counters, when known by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_hash: Option<String>,
    /// When the report was taken.
    pub at: Timestamp,
    /// Whether this is a restart snapshot ([`Counters::snapshot`]) rather than a sent report.
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub snapshot: bool,
    /// Beginning of known continuous observation by these live counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_since: Option<Timestamp>,
    /// Every rule with at least one hit, by rule ID.
    pub rules: Vec<RuleHits>,
}

impl Counters {
    pub(crate) fn new(policy_id: PolicyId, revision: u64, rules: Vec<RuleRef>) -> Self {
        let index = rules
            .iter()
            .enumerate()
            .rev()
            .map(|(i, r)| (r.rule_id, i))
            .collect();
        Self {
            policy_id,
            revision,
            index,
            restored: AtomicBool::new(false),
            observed_since: Mutex::new(None),
            slots: rules
                .into_iter()
                .map(|rule| Slot {
                    rule,
                    total: AtomicU64::new(0),
                    reported: AtomicU64::new(0),
                    last_matched: AtomicI64::new(i64::MIN),
                    objects: Sketch::new(),
                })
                .collect(),
        }
    }

    /// How many rules are counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Whether no rules are counted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// The ordinal of a rule, if it is counted.
    #[must_use]
    pub fn ordinal(&self, rule_id: RuleId) -> Option<usize> {
        self.index.get(&rule_id).copied()
    }

    /// The ordinal of a rule a decision names, if it is of this policy revision and counted.
    #[must_use]
    pub fn ordinal_of(&self, r: &RuleRef) -> Option<usize> {
        (r.policy_id == self.policy_id && r.policy_revision == self.revision)
            .then(|| self.ordinal(r.rule_id))
            .flatten()
    }

    /// Records one hit of the rule at `ordinal` on `object` at `at`; out-of-range ordinals are ignored.
    pub fn hit(&self, ordinal: usize, object: &[u8], at: Timestamp) {
        self.hit_key(ordinal, object_key(object), at);
    }

    /// Records one hit using a precomputed [`object_key`].
    #[inline]
    pub fn hit_key(&self, ordinal: usize, key: u64, at: Timestamp) {
        let Some(slot) = self.slots.get(ordinal) else {
            return;
        };
        slot.total.fetch_add(1, Ordering::Relaxed);
        if slot.last_matched.load(Ordering::Relaxed) < at.0 {
            slot.last_matched.fetch_max(at.0, Ordering::Relaxed);
        }
        slot.objects.add(key);
    }

    /// Records the deciding rule and every annotation of `decision`.
    pub fn record(&self, decision: &Decision, object: &[u8], at: Timestamp) {
        let key = object_key(object);
        for r in decision
            .matched_rule()
            .into_iter()
            .chain(decision.annotations())
        {
            if let Some(i) = self.ordinal_of(r) {
                self.hit_key(i, key, at);
            }
        }
    }

    /// Takes a report at `at`, and starts a new `hits_since_report` period.
    pub fn report(&self, at: Timestamp) -> HitReport {
        self.report_inner(at, true)
    }

    fn report_inner(&self, at: Timestamp, advance: bool) -> HitReport {
        let mut start = self
            .observed_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let observed_since = advance.then(|| *start.get_or_insert(at));
        let mut rules: Vec<RuleHits> = self
            .slots
            .iter()
            .filter_map(|s| {
                let total = s.total.load(Ordering::Relaxed);
                let before = if advance {
                    s.reported.swap(total, Ordering::Relaxed)
                } else {
                    s.reported.load(Ordering::Relaxed)
                };
                (total > 0).then(|| {
                    let sketch = s.objects.snapshot();
                    let last = s.last_matched.load(Ordering::Relaxed);
                    RuleHits {
                        rule_id: s.rule.rule_id,
                        hits_total: total,
                        hits_since_report: total.saturating_sub(before),
                        last_matched_at: (last != i64::MIN).then_some(Timestamp(last)),
                        distinct_objects: estimate(&sketch).unwrap_or(0),
                        sketch,
                    }
                })
            })
            .collect();
        rules.sort_by_key(|r| r.rule_id);
        HitReport {
            policy_id: self.policy_id,
            revision: self.revision,
            bundle_hash: None,
            at,
            snapshot: !advance,
            observed_since,
            rules,
        }
    }

    /// Takes a restart snapshot without advancing the report period.
    #[must_use]
    pub fn snapshot(&self, at: Timestamp) -> HitReport {
        self.report_inner(at, false)
    }

    /// Restores a snapshot or last report once if policy/revision match and sketches are valid.
    pub fn restore(&self, report: &HitReport) -> bool {
        if report.policy_id != self.policy_id
            || report.revision != self.revision
            || report
                .rules
                .iter()
                .any(|r| !Sketch::valid(&r.sketch) || r.hits_since_report > r.hits_total)
            || self
                .restored
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        for r in &report.rules {
            if let Some(slot) = self.ordinal(r.rule_id).and_then(|i| self.slots.get(i)) {
                slot.total.fetch_add(r.hits_total, Ordering::Relaxed);
                let pending = if report.snapshot {
                    r.hits_since_report
                } else {
                    0
                };
                slot.reported
                    .fetch_add(r.hits_total - pending, Ordering::Relaxed);
                if let Some(t) = r.last_matched_at {
                    slot.last_matched.fetch_max(t.0, Ordering::Relaxed);
                }
                slot.objects.restore(&r.sketch);
            }
        }
        true
    }

    /// Clears every counter.
    pub fn clear(&self) {
        *self
            .observed_since
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        for s in &self.slots {
            s.total.store(0, Ordering::Relaxed);
            s.reported.store(0, Ordering::Relaxed);
            s.last_matched.store(i64::MIN, Ordering::Relaxed);
            s.objects.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refs(n: u8) -> Vec<RuleRef> {
        let policy_id: PolicyId = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".parse().unwrap();
        let rule_set_id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001".parse().unwrap();
        (0..n)
            .map(|i| RuleRef {
                rule_id: format!("01936b2e-{i:04x}-7b3d-9f21-0a1b2c3d4e61")
                    .parse()
                    .unwrap(),
                display_id: None,
                rule_set_id,
                policy_id,
                policy_revision: 4,
            })
            .collect()
    }

    fn counters(n: u8) -> Counters {
        let r = refs(n);
        Counters::new(r[0].policy_id, 4, r)
    }

    #[test]
    fn coverage_restarts_after_clear_or_restore_and_legacy_reports_still_decode() {
        let live = counters(2);
        assert_eq!(
            live.report(Timestamp(10)).observed_since,
            Some(Timestamp(10))
        );
        let latest = live.report(Timestamp(100));
        assert_eq!(latest.observed_since, Some(Timestamp(10)));
        assert_eq!(live.snapshot(Timestamp(101)).observed_since, None);
        let mut legacy = serde_json::to_value(&latest).unwrap();
        legacy.as_object_mut().unwrap().remove("observed_since");
        let restored = counters(2);
        assert!(restored.restore(&serde_json::from_value(legacy).unwrap()));
        assert_eq!(
            restored.report(Timestamp(150)).observed_since,
            Some(Timestamp(150))
        );
        live.clear();
        assert_eq!(
            live.report(Timestamp(200)).observed_since,
            Some(Timestamp(200))
        );
    }

    #[test]
    fn hits_totals_and_last_match() {
        let c = counters(3);
        for (ord, obj, ts) in [(1, b"a", 10), (1, b"a", 5), (1, b"b", 20), (9, b"x", 30)] {
            c.hit(ord, obj, Timestamp(ts));
        }
        let r = c.report(Timestamp(100));
        assert_eq!(r.rules.len(), 1);
        let h = &r.rules[0];
        assert_eq!(
            (
                h.hits_total,
                h.hits_since_report,
                h.last_matched_at,
                h.distinct_objects
            ),
            (3, 3, Some(Timestamp(20)), 2)
        );
        c.hit(1, b"c", Timestamp(40));
        let r = c.report(Timestamp(200));
        assert_eq!(
            (r.rules[0].hits_total, r.rules[0].hits_since_report),
            (4, 1)
        );
    }

    #[test]
    fn a_restart_restores_the_last_report() {
        let c = counters(2);
        for i in 0..50u32 {
            c.hit(0, &i.to_le_bytes(), Timestamp(i64::from(i)));
        }
        let _ = c.report(Timestamp(90));
        for i in 50..55u32 {
            c.hit(0, &i.to_le_bytes(), Timestamp(i64::from(i)));
        }
        let saved = c.snapshot(Timestamp(100));
        assert_eq!(saved.rules[0].hits_since_report, 5);
        let saved: HitReport =
            serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();

        let after = counters(2);
        assert!(after.restore(&saved));
        after.hit(0, b"new", Timestamp(200));
        let r = after.report(Timestamp(300));
        assert_eq!(
            (
                r.rules[0].hits_total,
                r.rules[0].hits_since_report,
                r.rules[0].last_matched_at
            ),
            (56, 6, Some(Timestamp(200)))
        );
        assert!(r.rules[0].distinct_objects >= 53);

        // Malformed sketches and mismatched revisions are refused cleanly.
        let mut bad = saved.clone();
        bad.rules[0].sketch.truncate(10);
        let fresh = counters(2);
        assert!(!fresh.restore(&bad) && fresh.report(Timestamp(0)).rules.is_empty());
        bad.rules[0].sketch = vec![200; 1024];
        assert!(!fresh.restore(&bad) && estimate(&[200; 1024]).is_none());

        let a = r.rules[0].sketch.clone();
        assert_eq!(
            estimate(&merge([a.as_slice(), a.as_slice()]).unwrap()),
            estimate(&a)
        );
        assert!(!Counters::new(refs(1)[0].policy_id, 5, refs(1)).restore(&saved));
    }

    #[test]
    fn counters_restore_once() {
        let c = counters(1);
        c.hit(0, b"a", Timestamp(10));
        let saved = c.snapshot(Timestamp(20));
        let after = counters(1);
        assert!(after.restore(&saved) && !after.restore(&saved));
        let r = after.report(Timestamp(30));
        assert_eq!(
            (r.rules[0].hits_total, r.rules[0].hits_since_report),
            (1, 1)
        );
        // A refused malformed restore does not consume the single restore.
        let fresh = counters(1);
        let mut bad = saved.clone();
        bad.rules[0].sketch.truncate(3);
        assert!(!fresh.restore(&bad) && fresh.restore(&saved));
    }

    #[test]
    fn the_sketch_estimates_within_a_few_percent() {
        let c = counters(1);
        for i in 0..20_000u32 {
            c.hit(0, &i.to_le_bytes(), Timestamp(0));
        }
        let n = c.report(Timestamp(0)).rules[0].distinct_objects;
        assert!((18_800..=21_200).contains(&n), "{n}");
        assert_eq!(c.slots[0].objects.registers.len(), 1024);
    }

    #[test]
    fn counters_are_shared_across_threads() {
        let c = std::sync::Arc::new(counters(1));
        let handles: Vec<_> = (0..4u8)
            .map(|t| {
                let c = c.clone();
                std::thread::spawn(move || {
                    for i in 0..1000u32 {
                        c.hit(0, &[t, (i % 7) as u8], Timestamp(i64::from(i)));
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(c.report(Timestamp(0)).rules[0].hits_total, 4000);
    }
}
