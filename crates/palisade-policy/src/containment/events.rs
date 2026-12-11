//! Containment events and their rate limit (#173).

use std::collections::BTreeMap;

use serde::Serialize;

use super::compile::{ContainmentDecision, Outcome};
use super::model::{Operation, SectionKind};
use crate::model::ContainmentProfileRef;

/// The `containment.decision` event type.
pub const DECISION_EVENT: &str = "containment.decision";
/// The `containment.lineage.parent_mismatch` event type.
pub const PARENT_MISMATCH_EVENT: &str = "containment.lineage.parent_mismatch";
/// The `containment.profile.expired` event type, which the server emits.
pub const PROFILE_EXPIRED_EVENT: &str = "containment.profile.expired";
/// The `containment.inheritance.broken` event type: a child started
/// uncontained through a `break_inheritance` exception.
pub const INHERITANCE_BROKEN_EVENT: &str = "containment.inheritance.broken";

/// A `containment.decision` event. Process keys are the agent's text
/// form, so this crate does not depend on how the agent keys processes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecisionEvent {
    /// Always [`DECISION_EVENT`].
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `allow`, `deny` or `audit`.
    pub outcome: Outcome,
    /// The deciding profile.
    pub profile: Option<ContainmentProfileRef>,
    /// The deciding section.
    pub section: SectionKind,
    /// The deciding exception's position, `None` for the stance.
    pub exception_index: Option<usize>,
    /// The resource, as the agent saw it.
    pub resource: String,
    /// The operation.
    pub operation: Operation,
    /// The contained process.
    pub process_key: String,
    /// The root of its contained tree.
    pub root_process_key: String,
    /// Its depth below the root (`0` for the root).
    pub lineage_depth: u32,
}

impl DecisionEvent {
    /// Builds the event for a decision.
    #[must_use]
    pub fn new(
        decision: &ContainmentDecision,
        section: SectionKind,
        operation: Operation,
        resource: String,
        process_key: String,
        root_process_key: String,
        lineage_depth: u32,
    ) -> Self {
        Self {
            kind: DECISION_EVENT,
            outcome: decision.outcome,
            profile: decision.decided_by.map(|v| v.profile),
            section,
            exception_index: decision.decided_by.and_then(|v| v.exception),
            resource,
            operation,
            process_key,
            root_process_key,
            lineage_depth,
        }
    }
}

/// Counters of a [`RateLimiter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RateCounters {
    /// Events let through.
    pub emitted: u64,
    /// Events suppressed inside the interval.
    pub suppressed: u64,
    /// Keys dropped because the table was full.
    pub evicted: u64,
}

/// At most one event per key per interval, over a bounded table. Time is
/// passed in, so the limiter is deterministic.
#[derive(Clone, Debug)]
pub struct RateLimiter<K: Ord + Clone> {
    interval_secs: i64,
    capacity: usize,
    last: BTreeMap<K, i64>,
    counters: RateCounters,
}

impl<K: Ord + Clone> RateLimiter<K> {
    /// A limiter of one event per `interval_secs` per key, remembering at
    /// most `capacity` keys (at least one).
    #[must_use]
    pub fn new(interval_secs: u32, capacity: usize) -> Self {
        Self {
            interval_secs: i64::from(interval_secs),
            capacity: capacity.max(1),
            last: BTreeMap::new(),
            counters: RateCounters::default(),
        }
    }

    /// Whether an event for `key` at `now` may be emitted. Records it if
    /// so.
    pub fn allow(&mut self, key: &K, now: i64) -> bool {
        if let Some(prev) = self.last.get_mut(key) {
            if now.saturating_sub(*prev) < self.interval_secs && now >= *prev {
                self.counters.suppressed = self.counters.suppressed.saturating_add(1);
                return false;
            }
            *prev = now;
        } else {
            if self.last.len() >= self.capacity {
                self.last
                    .retain(|_, t| now.saturating_sub(*t) < self.interval_secs);
                if self.last.len() >= self.capacity {
                    let oldest = self
                        .last
                        .iter()
                        .min_by_key(|(_, t)| **t)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = oldest {
                        self.last.remove(&k);
                        self.counters.evicted = self.counters.evicted.saturating_add(1);
                    }
                }
            }
            self.last.insert(key.clone(), now);
        }
        self.counters.emitted = self.counters.emitted.saturating_add(1);
        true
    }

    /// The counters.
    #[must_use]
    pub const fn counters(&self) -> RateCounters {
        self.counters
    }

    /// The number of keys held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.last.len()
    }

    /// Whether no keys are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }
}
