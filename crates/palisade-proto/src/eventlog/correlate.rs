//! Grouping decision records with their per-signature records (#58).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::events::{Guid, MAX_SIGNERS};
use crate::mapping::Record;

/// How long a decision waits for its signature records, in microseconds.
pub const DEFAULT_WAIT: u64 = 2_000_000;
/// The most groups waiting at once.
pub const MAX_PENDING: usize = 4096;
/// The default rate limit, in records a second.
pub const DEFAULT_RATE: u32 = 2000;

/// Which records belong together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pairing {
    /// The decision event IDs.
    pub decisions: &'static [u32],
    /// Event IDs the OS writes before a decision, about the same file in the
    /// same activity. One is held, and dropped if the decision arrives.
    pub preliminary: &'static [u32],
    /// The signature record's event ID.
    pub signature: u32,
    /// The signature-count field on a companion or, for some inputs, the decision.
    pub count_field: &'static str,
}

/// The code integrity pairing: 3076 and 3077 with 3089. The OS precedes a
/// policy's block with a 3033, or 3034 when it audits, for the signing level
/// the file missed.
pub const CODE_INTEGRITY: Pairing = Pairing {
    decisions: &[3076, 3077],
    preliminary: &[3033, 3034],
    signature: 3089,
    count_field: "TotalSignatureCount",
};

/// The script host pairing in the rule-collection log: 8028 and 8029 with 8038.
pub const SCRIPT_HOSTS: Pairing = Pairing {
    decisions: &[8028, 8029],
    preliminary: &[],
    signature: 8038,
    count_field: "TotalSignatureCount",
};

/// A decision with its signature records, ready for mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The decision, or any other record that needs no correlation.
    pub record: Record,
    /// Its signature records, ordered by signature index.
    pub signatures: Vec<Record>,
    /// Whether the group was released before every announced signature arrived (time out, or the pending table was full).
    pub incomplete: bool,
}

/// What the correlator has dropped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CorrelatorStats {
    /// Signature records whose decision never arrived.
    pub orphan_signatures: u64,
    /// Signature records past a group's limit.
    pub excess_signatures: u64,
    /// Replayed signatures with an index already present in the same group.
    pub duplicate_signatures: u64,
    /// Companions with missing, inconsistent or out-of-range count/index fields.
    pub invalid_signatures: u64,
    /// Groups released early because the table was full.
    pub evicted: u64,
    /// Groups released incomplete after the wait.
    pub timed_out: u64,
}

impl Group {
    /// A record with no signatures, complete.
    fn alone(record: Record) -> Self {
        Self {
            record,
            signatures: Vec::new(),
            incomplete: false,
        }
    }
}

struct Pending {
    decision: Option<Record>,
    /// Stands in for the decision if none arrives.
    preliminary: Option<Record>,
    signatures: BTreeMap<u32, Record>,
    companion_count: Option<u32>,
    deadline: u64,
}

/// The correlator for one pairing.
pub struct Correlator {
    pairing: Pairing,
    wait: u64,
    pending: BTreeMap<Guid, Pending>,
    order: BTreeSet<(u64, Guid)>,
    discarded_signatures: Vec<Record>,
    stats: CorrelatorStats,
}

impl std::fmt::Debug for Correlator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Correlator")
            .field("pending", &self.pending.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Correlator {
    /// A correlator for `pairing` that waits `wait` microseconds.
    #[must_use]
    pub fn new(pairing: Pairing, wait: u64) -> Self {
        Self {
            pairing,
            wait,
            pending: BTreeMap::new(),
            order: BTreeSet::new(),
            discarded_signatures: Vec::new(),
            stats: CorrelatorStats::default(),
        }
    }

    /// Drains any previously buffered signature companions discarded by the most
    /// recent [`push`](Self::push) call (for example when a later decision
    /// announced a different signature count).
    pub fn take_discarded_signatures(&mut self) -> Vec<Record> {
        std::mem::take(&mut self.discarded_signatures)
    }

    /// What has been dropped so far.
    #[must_use]
    pub const fn stats(&self) -> CorrelatorStats {
        self.stats
    }

    /// How many groups are waiting.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Takes one record, at monotonic time `now` (microseconds), and returns the groups it releases.
    pub fn push(&mut self, record: Record, now: u64) -> Vec<Group> {
        self.discarded_signatures.clear();
        let mut out = self.expire(now);
        let is_decision = self.pairing.decisions.contains(&record.event_id);
        let is_signature = record.event_id == self.pairing.signature;
        let is_preliminary = self.pairing.preliminary.contains(&record.event_id);
        if !is_decision && !is_signature && !is_preliminary {
            out.push(Group::alone(record));
            return out;
        }
        let Some(activity) = record
            .activity_id
            .filter(|id| *id != Guid::from_bytes([0; 16]))
        else {
            if is_signature {
                // A signature record with no activity ID can never be
                // matched.
                self.stats.orphan_signatures += 1;
            } else if is_preliminary {
                out.push(Group::alone(record));
            } else {
                // Nor can a decision's signatures: release it as it is.
                let incomplete = number(&record, self.pairing.count_field) != Some(0);
                out.push(Group {
                    incomplete,
                    ..Group::alone(record)
                });
            }
            return out;
        };
        let signature = if is_signature {
            let Some(position) =
                signature_position(&record, self.pairing.count_field, &mut self.stats)
            else {
                return out;
            };
            Some(position)
        } else {
            None
        };
        if !self.pending.contains_key(&activity) {
            if self.pending.len() >= MAX_PENDING
                && let Some(g) = self.evict_oldest()
            {
                out.push(g);
            }
            let deadline = now.saturating_add(self.wait);
            self.pending.insert(
                activity,
                Pending {
                    decision: None,
                    preliminary: None,
                    signatures: BTreeMap::new(),
                    companion_count: None,
                    deadline,
                },
            );
            self.order.insert((deadline, activity));
        }
        let Some(p) = self.pending.get_mut(&activity) else {
            return out;
        };
        if let Some((count, index)) = signature {
            let decision_count = p
                .decision
                .as_ref()
                .and_then(|d| number(d, self.pairing.count_field));
            if p.companion_count.is_some_and(|previous| previous != count)
                || decision_count.is_some_and(|dc| dc != count)
            {
                self.stats.invalid_signatures += 1;
            } else if let std::collections::btree_map::Entry::Vacant(entry) =
                p.signatures.entry(index)
            {
                p.companion_count = Some(count);
                entry.insert(record);
            } else {
                self.stats.duplicate_signatures += 1;
            }
        } else if is_preliminary {
            if let Some(previous) = p.preliminary.replace(record) {
                out.push(Group::alone(previous));
            }
        } else {
            let decision_count = number(&record, self.pairing.count_field);
            if let Some(previous) = p.decision.replace(record) {
                // A second decision cannot own signatures already attributed to the first.
                out.push(Group {
                    record: previous,
                    signatures: std::mem::take(&mut p.signatures).into_values().collect(),
                    incomplete: true,
                });
                p.companion_count = None;
            } else if p.preliminary.take().is_some() {
                // The signatures so far came with the preliminary record. The
                // decision repeats them.
                p.signatures.clear();
                p.companion_count = None;
            } else if let Some(dc) = decision_count
                && p.companion_count.is_some_and(|cc| cc != dc)
            {
                // Buffered companions announced a different signature count than
                // the decision itself; discard them so they cannot forge a
                // complete signature set.
                let dropped = u64::try_from(p.signatures.len()).unwrap_or(u64::MAX);
                self.stats.invalid_signatures =
                    self.stats.invalid_signatures.saturating_add(dropped);
                self.discarded_signatures
                    .extend(std::mem::take(&mut p.signatures).into_values());
                p.companion_count = None;
            }
        }
        if let Some(decision) = p.decision.as_ref() {
            let count = p
                .companion_count
                .or_else(|| number(decision, self.pairing.count_field));
            if count.is_some_and(|n| p.signatures.len() as u64 >= u64::from(n))
                && let Some(mut group) = self.release(activity)
            {
                group.incomplete = false;
                out.push(group);
            }
        }
        out
    }

    /// Releases the groups whose wait has ended by `now`.
    pub fn expire(&mut self, now: u64) -> Vec<Group> {
        let mut out = Vec::new();
        while let Some(&(deadline, activity)) = self.order.first() {
            if deadline > now {
                break;
            }
            if let Some(g) = self.release(activity) {
                // A preliminary record that stands alone is complete.
                self.stats.timed_out += u64::from(g.incomplete);
                out.push(g);
            }
        }
        out
    }

    /// Releases every waiting group (on shutdown).
    pub fn flush(&mut self) -> Vec<Group> {
        self.discarded_signatures.clear();
        let keys: Vec<Guid> = self.pending.keys().copied().collect();
        self.order.clear();
        keys.into_iter().filter_map(|k| self.release(k)).collect()
    }

    fn evict_oldest(&mut self) -> Option<Group> {
        let (_, activity) = *self.order.first()?;
        self.stats.evicted += 1;
        self.release(activity)
    }

    fn release(&mut self, activity: Guid) -> Option<Group> {
        let p = self.pending.remove(&activity)?;
        self.order.remove(&(p.deadline, activity));
        match (p.decision, p.preliminary) {
            (Some(record), _) => Some(Group {
                record,
                signatures: p.signatures.into_values().collect(),
                incomplete: true,
            }),
            // No decision came: the record stands for itself, with its own
            // signatures.
            (None, Some(record)) => Some(Group {
                record,
                signatures: p.signatures.into_values().collect(),
                incomplete: false,
            }),
            (None, None) => {
                self.stats.orphan_signatures = self
                    .stats
                    .orphan_signatures
                    .saturating_add(u64::try_from(p.signatures.len()).unwrap_or(u64::MAX));
                None
            }
        }
    }
}

/// Numeric event-data values can be decimal or prefixed hexadecimal.
fn number(record: &Record, field: &str) -> Option<u32> {
    let raw = record.fields.get(field)?.trim();
    match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
            u32::from_str_radix(hex, 16).ok()
        }
        Some(_) => None,
        None if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) => raw.parse().ok(),
        None => None,
    }
}

/// Validate the companion before it can occupy a pending slot or evict a decision.
fn signature_position(
    record: &Record,
    count_field: &str,
    stats: &mut CorrelatorStats,
) -> Option<(u32, u32)> {
    let Some(count) = number(record, count_field) else {
        stats.invalid_signatures += 1;
        return None;
    };
    if u64::from(count) > MAX_SIGNERS as u64 {
        stats.excess_signatures += 1;
        return None;
    }
    if count == 0 {
        // The unsigned marker carries a hash; no signer index is required.
        return Some((0, 0));
    }
    if let Some(index) = number(record, "Signature").filter(|&i| i < count) {
        return Some((count, index));
    }
    stats.invalid_signatures += 1;
    None
}

/// A token bucket: at most `rate` records a second, with bursts of up to one second's worth.
#[derive(Clone, Debug)]
pub struct RateLimiter {
    rate: u64,
    tokens: u64,
    last: u64,
    dropped: u64,
}

impl RateLimiter {
    /// A full bucket for `rate` records a second (at least 1).
    #[must_use]
    pub fn new(rate: u32) -> Self {
        let rate = u64::from(rate.max(1));
        Self {
            rate,
            tokens: rate * 1_000_000,
            last: 0,
            dropped: 0,
        }
    }

    /// Whether a record at monotonic time `now` (microseconds) may pass.
    pub fn allow(&mut self, now: u64) -> bool {
        let cap = self.rate * 1_000_000;
        let elapsed = now.saturating_sub(self.last);
        self.last = self.last.max(now);
        self.tokens = self
            .tokens
            .saturating_add(elapsed.saturating_mul(self.rate))
            .min(cap);
        // One record costs a million token units (one second / rate).
        if self.tokens >= 1_000_000 {
            self.tokens -= 1_000_000;
            true
        } else {
            self.dropped += 1;
            false
        }
    }

    /// How many records were refused.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]

    use std::collections::BTreeMap;

    use crate::events::Timestamp;

    use super::*;

    fn guid(n: u8) -> Guid {
        format!("a244370e-44c9-4c06-b551-f6016e5630{n:02x}")
            .parse()
            .unwrap()
    }

    fn rec(id: u32, activity: Option<u8>, fields: &[(&str, &str)]) -> Record {
        Record {
            event_id: id,
            time_created: Timestamp::from_unix_micros(0).unwrap(),
            record_id: None,
            channel: None,
            activity_id: activity.map(guid),
            fields: fields
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    fn decision(activity: u8, count: &str) -> Record {
        rec(3076, Some(activity), &[("TotalSignatureCount", count)])
    }
    fn sig(activity: u8, index: &str, count: &str) -> Record {
        rec(
            3089,
            Some(activity),
            &[("Signature", index), ("TotalSignatureCount", count)],
        )
    }
    fn c() -> Correlator {
        Correlator::new(CODE_INTEGRITY, DEFAULT_WAIT)
    }

    #[test]
    fn a_decision_waits_for_every_signature() {
        let mut c = c();
        assert!(c.push(decision(1, "2"), 0).is_empty() && c.push(sig(1, "0", "2"), 10).is_empty());
        let out = c.push(sig(1, "1", "2"), 20);
        assert!(
            out.len() == 1
                && out[0].signatures.len() == 2
                && !out[0].incomplete
                && c.pending() == 0
        );
        assert!(format!("{c:?}").contains("Correlator"));
    }

    /// The order a Windows Server 2025 machine wrote a block in.
    #[test]
    fn the_record_before_a_block_is_not_a_second_block() {
        let mut c = c();
        assert!(c.push(rec(3033, Some(1), &[]), 0).is_empty());
        assert!(c.push(sig(1, "0", "0"), 1).is_empty());
        assert!(c.push(rec(3077, Some(1), &[]), 2).is_empty());
        let out = c.push(sig(1, "0", "0"), 3);
        assert_eq!(out.len(), 1);
        assert!(out[0].record.event_id == 3077 && !out[0].incomplete);
        assert_eq!((c.pending(), c.stats()), (0, CorrelatorStats::default()));

        // Without a decision it is reported itself, after the wait.
        c.push(rec(3033, Some(2), &[]), 10);
        c.push(sig(2, "0", "0"), 11);
        let out = c.expire(10 + DEFAULT_WAIT);
        assert!(out.len() == 1 && out[0].record.event_id == 3033 && !out[0].incomplete);
        // With no activity nothing can follow it.
        assert_eq!(c.push(rec(3033, None, &[]), 20 + DEFAULT_WAIT).len(), 1);
        assert_eq!(c.stats(), CorrelatorStats::default());
    }

    #[test]
    fn signatures_may_come_first() {
        let mut c = c();
        assert!(c.push(sig(1, "0", "1"), 0).is_empty());
        let out = c.push(decision(1, "1"), 5);
        assert!(out.len() == 1 && out[0].signatures.len() == 1);
    }

    #[test]
    fn a_missing_signature_times_out_incomplete() {
        let mut c = c();
        c.push(decision(1, "3"), 0);
        c.push(sig(1, "0", "3"), 1);
        assert!(c.expire(DEFAULT_WAIT - 1).is_empty());
        let out = c.expire(DEFAULT_WAIT);
        assert!(out.len() == 1 && out[0].incomplete && c.stats().timed_out == 1);
        c.push(decision(2, "1"), 10 * DEFAULT_WAIT);
        assert_eq!(c.push(rec(3001, None, &[]), 20 * DEFAULT_WAIT).len(), 2);
    }

    #[test]
    fn orphans_and_unpaired_records_are_handled() {
        let mut c = c();
        let out = c.push(rec(3099, None, &[]), 0);
        assert!(out.len() == 1 && !out[0].incomplete);
        assert_eq!(
            c.push(rec(3077, None, &[("TotalSignatureCount", "1")]), 0)
                .len(),
            1
        );
        let out = c.push(decision(5, "0"), 0);
        assert!(out.len() == 1 && !out[0].incomplete);
        assert!(c.push(decision(5, "x"), 0).is_empty() && c.flush()[0].incomplete);
        assert!(c.push(rec(3089, None, &[]), 0).is_empty());
        c.push(sig(7, "0", "2"), 0);
        c.push(sig(7, "1", "2"), 0);
        assert!(c.expire(DEFAULT_WAIT).is_empty() && c.stats().orphan_signatures == 3);
    }

    #[test]
    fn a_repeated_decision_releases_the_first() {
        let mut c = c();
        c.push(decision(1, "1"), 0);
        let out = c.push(decision(1, "1"), 1);
        assert!(out.len() == 1 && out[0].incomplete && c.push(sig(1, "0", "1"), 2).len() == 1);
    }

    #[test]
    fn limits_are_counted() {
        let mut c = c();
        c.push(decision(1, "999"), 0);
        assert!(
            c.push(sig(1, "0", "999"), 1).is_empty()
                && c.stats().excess_signatures == 1
                && c.expire(DEFAULT_WAIT)[0].incomplete
        );
        let mut c = Correlator::new(CODE_INTEGRITY, DEFAULT_WAIT);
        for i in 0..MAX_PENDING {
            let mut d = decision(u8::try_from(i % 200).unwrap(), "1");
            d.activity_id = Some(format!("a244370e-44c9-4c06-b551-{i:012x}").parse().unwrap());
            c.push(d, 0);
        }
        assert_eq!(c.pending(), MAX_PENDING);
        let out = c.push(decision(255, "1"), 1);
        assert!(out.len() == 1 && out[0].incomplete && c.stats().evicted == 1);
        assert!(c.flush().len() == MAX_PENDING && c.pending() == 0);
    }

    #[test]
    fn bad_and_replayed_companions_do_not_complete_or_lose_the_decision() {
        let mut c = c();
        assert!(c.push(sig(2, "0", "bad"), 0).is_empty() && c.pending() == 0);
        assert!(c.push(rec(3076, Some(1), &[]), 0).is_empty());
        for (index, count) in [("0", "2"), ("0", "2"), ("2", "2"), ("1", "3"), ("1", "bad")] {
            assert!(c.push(sig(1, index, count), 0).is_empty());
        }
        assert_eq!(
            (c.stats().duplicate_signatures, c.stats().invalid_signatures),
            (1, 4)
        );
        let out = c.push(sig(1, "1", "2"), 10);
        assert!(
            out.len() == 1
                && out[0].signatures.len() == 2
                && !out[0].incomplete
                && c.order.is_empty()
        );
    }

    #[test]
    fn an_unsigned_companion_without_an_index_completes_either_arrival_order() {
        for first in [true, false] {
            let mut c = c();
            let (d, u) = (
                rec(3076, Some(1), &[]),
                rec(
                    3089,
                    Some(1),
                    &[("TotalSignatureCount", "0"), ("Hash", "01")],
                ),
            );
            let (a, b) = if first { (d, u) } else { (u, d) };
            assert!(c.push(a, 0).is_empty());
            let out = c.push(b, 9);
            assert!(
                out.len() == 1
                    && out[0].signatures[0].fields["Hash"] == "01"
                    && !out[0].incomplete
                    && c.flush().is_empty()
            );
        }
    }

    #[test]
    fn script_host_pairing_works_the_same() {
        let mut c = Correlator::new(SCRIPT_HOSTS, DEFAULT_WAIT);
        c.push(rec(8028, Some(1), &[("TotalSignatureCount", "1")]), 0);
        let out = c.push(
            rec(
                8038,
                Some(1),
                &[("TotalSignatureCount", "1"), ("Signature", "0")],
            ),
            1,
        );
        assert!(out.len() == 1 && out[0].record.event_id == 8028);
    }

    #[test]
    fn the_rate_limiter_bounds_bursts_and_refills() {
        let mut r = RateLimiter::new(10);
        assert_eq!(
            ((0..20).filter(|_| r.allow(0)).count(), r.dropped()),
            (10, 10)
        );
        assert!(r.allow(100_000) && !r.allow(100_000) && !r.allow(50_000));
        assert_eq!((0..30).filter(|_| r.allow(100_000_000)).count(), 10);
        let mut z = RateLimiter::new(0);
        assert!(z.allow(0) && !z.allow(0));
    }

    #[test]
    fn companion_count_mismatch_against_decision_and_signed_hex_are_rejected() {
        // Decision arrives first with count=2; companion claiming count=0 or 1 must not complete it.
        let mut c1 = c();
        assert!(c1.push(decision(1, "2"), 0).is_empty());
        assert!(c1.push(sig(1, "0", "0"), 1).is_empty());
        assert!(c1.push(sig(1, "0", "1"), 2).is_empty());
        assert!(c1.push(sig(1, "0x+0", "0x+2"), 3).is_empty());
        assert_eq!(c1.stats().invalid_signatures, 3);
        assert_eq!(c1.pending(), 1);
        assert!(c1.push(sig(1, "0", "2"), 4).is_empty());
        let out = c1.push(sig(1, "1", "2"), 5);
        assert_eq!(out.len(), 1);
        assert!(!out[0].incomplete && out[0].signatures.len() == 2);

        // Companion arrives first with count=1; decision arrives with count=2 -> companion discarded.
        let mut c2 = c();
        let mut bad_sig = sig(2, "0", "1");
        bad_sig.record_id = Some(10);
        assert!(c2.push(bad_sig, 0).is_empty());
        assert!(c2.push(decision(2, "2"), 1).is_empty());
        let discarded = c2.take_discarded_signatures();
        assert_eq!(discarded.len(), 1);
        assert_eq!(discarded[0].record_id, Some(10));
        assert!(c2.take_discarded_signatures().is_empty());
        assert_eq!(c2.stats().invalid_signatures, 1);
        assert_eq!(c2.pending(), 1);
        let expired = c2.expire(DEFAULT_WAIT);
        assert_eq!(expired.len(), 1);
        assert!(expired[0].incomplete && expired[0].signatures.is_empty());
    }
}
