//! Propagation threshold crossings on accepted execution evidence (#76).
use super::PropagationParams;
use crate::apps::{Evidence, evidence::Execution};
use crate::enrol::events::TenantJournal;
use crate::enrol::{EnrolStore, FileRepository, MemoryRepository, MemoryStore};
use crate::inbox::scan::{FileDecision, decide_sightings};
use crate::lookback::routes::published;
use palisade_policy::{evaluate::Evaluator, model::Mode};
use palisade_proto::events::{Event, EventMode, HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::Clock;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

const FILES_PER_TENANT: usize = 128;
const DEVICES_PER_FILE: usize = 256;
const ALERTS_PER_TENANT: usize = 128;

/// Evidence whose distinct-device count crossed the threshold.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PropagationSource {
    /// Accepted execution or module decision events.
    ExecutionEvent,
    /// Directly reported files in currently committed inventories.
    CurrentInventory,
}

/// An alert emitted by an accepted agent upload at the first threshold crossing.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename = "PropagatingFile")]
pub struct PropagationAlert {
    /// Scope of the evidence in this timeline.
    pub source: PropagationSource,
    /// Enrolled group in which the file spread.
    pub group: Uuid7,
    /// File digest.
    pub sha256: Sha256Hex,
    /// Server observation time.
    pub emitted_at: Timestamp,
    /// A group device reported a block or would-block, or the policy explicitly denied the file.
    pub blocked: bool,
    /// Group devices first seen with the file within the window, oldest first.
    pub timeline: Vec<(Timestamp, HostId)>,
}

#[derive(Clone, Copy, Debug)]
struct Seen {
    first: Timestamp,
    blocked_at: Option<Timestamp>,
}
type FileSpread = BTreeMap<HostId, Seen>;

// The bounded Bloom filter avoids scanning the retained journal for every new hash
// after the cache fills. A false positive only causes an exact journal read.
#[derive(Default, Debug)]
struct EvictedFiles(Vec<u64>);

impl EvictedFiles {
    const WORDS: usize = 1 << 14;

    fn bits(hash: &Sha256Hex) -> impl Iterator<Item = (usize, u64)> {
        hash.as_bytes()
            .as_chunks::<4>()
            .0
            .iter()
            .take(3)
            .map(|[hi, mid, lo, _]| {
                let bit =
                    (usize::from(*hi) << 12) | (usize::from(*mid) << 4) | usize::from(*lo & 15);
                (bit / 64, 1_u64 << (bit % 64))
            })
    }

    fn record(&mut self, hash: Sha256Hex) {
        if self.0.is_empty() {
            self.0.resize(Self::WORDS, 0);
        }
        for (index, mask) in Self::bits(&hash) {
            if let Some(word) = self.0.get_mut(index) {
                *word |= mask;
            }
        }
    }

    fn may_contain(&self, hash: Sha256Hex) -> bool {
        !self.0.is_empty()
            && Self::bits(&hash)
                .all(|(index, mask)| self.0.get(index).is_some_and(|word| *word & mask != 0))
    }
}

#[derive(Default, Debug)]
pub(crate) struct TenantAlerts {
    files: BTreeMap<Sha256Hex, FileSpread>,
    evicted: EvictedFiles,
    alerts: VecDeque<PropagationAlert>,
    pub(super) inventory: super::inventory_alerts::CurrentPresence,
}

/// A read-only dependency on the current enrollment, policy and verified file identity.
pub(crate) struct AlertSources {
    pub store: Arc<MemoryStore>,
    pub repo: Arc<MemoryRepository>,
    pub clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for AlertSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertSources").finish_non_exhaustive()
    }
}

fn observe(file: &mut FileSpread, event: &Execution) {
    let (first, last, _) = event.observations();
    let seen = file.entry(event.device).or_insert(Seen {
        first,
        blocked_at: None,
    });
    seen.first = seen.first.min(first);
    if event.blocked {
        seen.blocked_at = Some(seen.blocked_at.map_or(last, |v| v.max(last)));
    }
}

impl TenantAlerts {
    pub(crate) fn for_group(&self, group: Uuid7) -> Vec<PropagationAlert> {
        self.alerts
            .iter()
            .filter(|a| a.group == group)
            .cloned()
            .collect()
    }

    pub(super) fn record(&mut self, tenant: TenantId, alert: PropagationAlert) {
        tracing::warn!(event = "PropagatingFile", tenant = %tenant.0, group = %alert.group,
            sha256 = %alert.sha256, source = ?alert.source, devices = alert.timeline.len(),
            blocked = alert.blocked, "file propagation crossed its threshold");
        if self.alerts.len() == ALERTS_PER_TENANT {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert);
    }

    /// Called under the journal's commit lock, after the fallible file append.
    /// All prior events are visible, and the current event has not yet been inserted.
    pub(crate) fn accept(
        &mut self,
        source: &AlertSources,
        journal: &TenantJournal,
        event: &Event,
        exec: &Execution,
    ) -> bool {
        let now = source.clock.now();
        let (first, last, _) = exec.observations();
        if first > now || last > now {
            return false;
        }
        let tenant = event.tenant_id;
        let Some(device) = source
            .store
            .device(exec.device)
            .filter(|d| d.tenant == tenant && !d.revoked)
        else {
            return false;
        };
        let mut file = self.files.remove(&exec.sha256).unwrap_or_else(|| {
            let mut result = FileSpread::new();
            if self.evicted.may_contain(exec.sha256) {
                // Eviction only costs a read; it never makes an old device newly seen.
                for row in journal.values() {
                    let e = &row.event;
                    if row.propagation_observation
                        && e.file.as_ref().and_then(|f| f.hashes.sha256) == Some(exec.sha256)
                        && let Some((past, _)) = Execution::from_event(e)
                    {
                        observe(&mut result, &past);
                    }
                }
            }
            result
        });
        let previously = file.get(&exec.device).copied();
        observe(&mut file, exec);
        let params = PropagationParams::default();
        let since = now
            .unix_micros()
            .saturating_sub(i64::from(params.window_hours) * 3_600_000_000);
        // A repeated device cannot increase spread. Backdated arrivals can move its
        // first sighting out of the window but cannot create a new crossing.
        if previously.is_none() && first.unix_micros() >= since {
            let members = source.store.group_activity(tenant, device.group);
            let active = members
                .values()
                .filter(|at| super::within(**at, now, 30))
                .count();
            let threshold = params.threshold(active);
            let mut timeline = Vec::with_capacity(threshold);
            let mut observed_block = false;
            let mut count = 0;
            for (id, seen) in &file {
                if !members.contains_key(id) {
                    continue;
                }
                observed_block |= seen
                    .blocked_at
                    .is_some_and(|at| at.unix_micros() >= since && at <= now);
                if seen.first.unix_micros() >= since && seen.first <= now {
                    count += 1;
                    if count > threshold {
                        break;
                    }
                    timeline.push((seen.first, *id));
                }
            }
            if count == threshold
                && let Some(blocked) = eligibility(
                    source,
                    event,
                    exec,
                    device.group,
                    observed_block,
                    journal,
                    &members,
                )
            {
                timeline.sort_unstable();
                let alert = PropagationAlert {
                    source: PropagationSource::ExecutionEvent,
                    group: device.group,
                    sha256: exec.sha256,
                    emitted_at: now,
                    blocked,
                    timeline,
                };
                self.record(tenant, alert);
            }
        }
        if file.len() <= DEVICES_PER_FILE {
            if self.files.len() == FILES_PER_TENANT
                && let Some((old, _)) = self.files.pop_first()
            {
                self.evicted.record(old);
            }
            self.files.insert(exec.sha256, file);
        } else {
            self.evicted.record(exec.sha256);
        }
        true
    }
}

// A block reported by an enrolled agent is evidence in its own right. For other
// observations use the group's published rules and the repository's verified identity.
fn eligibility(
    source: &AlertSources,
    event: &Event,
    exec: &Execution,
    group: Uuid7,
    blocked: bool,
    journal: &TenantJournal,
    members: &BTreeMap<HostId, Timestamp>,
) -> Option<bool> {
    if blocked {
        return Some(true);
    }
    let published = match published(&source.store, event.tenant_id, group) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return matches!(event.mode, Some(EventMode::Audit | EventMode::Learning))
                .then_some(false);
        }
        Err(e) => {
            tracing::warn!(error = %e, "propagation policy unavailable");
            return None;
        }
    };
    let eval = Evaluator::with_library(&published.0, &published.1).ok()?;
    let mut evidence = Evidence::default();
    evidence.add_event(event);
    if let Some(identity) = source.repo.identity(event.tenant_id, &exec.sha256) {
        evidence.add_identity(exec.sha256, &identity.content);
    }
    let facts = evidence.files.get(&exec.sha256)?;
    // Evaluate the triggering location first. Hash/publisher rules resolve before any
    // historical read. A path-only allow must cover every observed location in the group.
    let current = evidence
        .sightings
        .get(&exec.sha256)
        .into_iter()
        .flatten()
        .cloned();
    let past = journal.iter().filter_map(|((host, _), row)| {
        if !row.propagation_observation
            || !members.contains_key(host)
            || row.event.file.as_ref().and_then(|f| f.hashes.sha256) != Some(exec.sha256)
        {
            return None;
        }
        Execution::from_event(&row.event)?.1
    });
    match decide_sightings(Some(&eval), facts, current.chain(past)) {
        FileDecision::Denied { .. } => Some(true),
        FileDecision::Allowed { .. } => None,
        _ if matches!(eval.policy().mode, Mode::Audit | Mode::Learning) => Some(false),
        _ => None,
    }
}
