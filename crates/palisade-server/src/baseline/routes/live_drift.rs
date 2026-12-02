//! Per-device comparison state for immutable captures. Readers take ownership of
//! a slot while comparing. Concurrent readers can reseed independently. Each
//! reuse checks the store's active generation and contiguous commit history.
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::{
    Baseline, DevBaselines, DeviceRecord, Evidence, HostId, Options, TenantId, Uuid7, drift,
};
use crate::baseline::{full_device_inventory, uploaded_files};
use crate::enrol::repo::FileRepository;

const MAX_SLOTS: usize = 32;
// Include the reference index in each slot's cost. Larger inputs still receive
// the full report without retaining a second copy of their inventory.
const MAX_ENTRIES: usize = 250_000;

#[derive(PartialEq)]
struct Key {
    tenant: TenantId,
    device: HostId,
    group: Uuid7,
    name: String,
    baseline: Uuid7,
    options: Options,
    // Assigned group reports enrich only from this device's events. Tenant
    // reports can use identity facts seen on another device.
    device_evidence: bool,
    event_count: usize,
    identity_revision: u64,
}

struct Slot {
    key: Key,
    generation: u64,
    seq: u64,
    entries: usize,
    cache: drift::DriftCache,
}

/// Bounded, process-local cache shared by live baseline reports.
#[derive(Default)]
pub struct LiveDrift(Mutex<VecDeque<Slot>>);

impl LiveDrift {
    fn take(&self, key: &Key) -> Option<Slot> {
        let mut slots = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = slots.iter().position(|s| &s.key == key)?;
        slots.remove(idx)
    }

    fn put(&self, slot: Slot) {
        let mut slots = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.retain(|s| s.key != slot.key);
        let mut entries = slot.entries + slots.iter().map(|s| s.entries).sum::<usize>();
        while slots.len() >= MAX_SLOTS || entries > MAX_ENTRIES {
            let Some(old) = slots.pop_front() else { return };
            entries -= old.entries;
        }
        slots.push_back(slot);
    }
}

pub(in crate::baseline) struct ReportEvidence {
    facts: Evidence,
    device_only: bool,
    event_count: usize,
}

impl DevBaselines {
    pub(in crate::baseline) fn report_evidence(
        &self,
        device: Option<HostId>,
    ) -> Arc<ReportEvidence> {
        let events = match device {
            Some(id) => self.events.device_events(self.tenant, id, |_| true),
            None => self
                .events
                .events()
                .into_iter()
                .filter(|e| e.tenant_id == self.tenant)
                .collect(),
        };
        let mut facts = Evidence::default();
        for event in &events {
            facts.add_event(event);
        }
        Arc::new(ReportEvidence {
            facts,
            device_only: device.is_some(),
            event_count: events.len(),
        })
    }

    pub(in crate::baseline) async fn report_device(
        &self,
        baseline: Arc<Baseline>,
        member: DeviceRecord,
        evidence: Arc<ReportEvidence>,
        options: &Options,
    ) -> Result<drift::DeviceDrift, super::Refusal> {
        let device = member.device;
        let key = Key {
            tenant: self.tenant,
            device,
            group: member.group,
            name: member.hostname.clone(),
            baseline: baseline.id,
            options: options.clone(),
            device_evidence: evidence.device_only,
            event_count: evidence.event_count,
            identity_revision: self.repo.identity_revision(self.tenant),
        };
        let state = self.clone();
        let cached = self.drift_cache.take(&key).and_then(|slot| {
            let update = self.device_inventories.as_ref()?.changes_since(
                self.tenant,
                device,
                slot.generation,
                slot.seq,
            )?;
            (baseline.entries.len() + update.live_count <= MAX_ENTRIES).then_some((slot, update))
        });
        let snapshot = if cached.is_none()
            && let Some(store) = &self.device_inventories
        {
            store
                .device_inventory(self.tenant, device)
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        tokio::task::spawn_blocking(move || {
            let identity =
                |sha: &super::Sha256Hex| state.repo.identity(state.tenant, sha).map(|i| i.content);
            let slot = if let Some((mut slot, update)) = cached {
                let mut changes: Vec<_> = update
                    .removed
                    .into_iter()
                    .map(|path| drift::DriftDelta::Removed { path })
                    .collect();
                if !update.present.is_empty() {
                    changes.extend(
                        uploaded_files(device, &update.present, &evidence.facts, &identity)
                            .into_iter()
                            .map(drift::DriftDelta::present),
                    );
                }
                slot.cache.apply_deltas(device, &changes);
                slot.seq = update.seq;
                slot.entries = baseline.entries.len() + update.live_count;
                slot
            } else {
                let inventory = match &snapshot {
                    Some(snap) => full_device_inventory(
                        device,
                        Some(member.hostname),
                        Some(member.group),
                        snap,
                        &evidence.facts,
                        &identity,
                    ),
                    None => state.observed_inventory(member, &evidence.facts),
                };
                baseline
                    .validate_arch(inventory.arch.as_deref())
                    .map_err(|e| {
                        super::Refusal::new(super::StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                    })?;
                let entries = baseline.entries.len() + inventory.files.len();
                let Some(snap) = snapshot.filter(|s| s.complete && entries <= MAX_ENTRIES) else {
                    return Ok(drift::compare(
                        super::Reference {
                            entries: &baseline.entries,
                            filter: &baseline.filter,
                        },
                        &inventory,
                        &key.options,
                    ));
                };
                let mut cache = drift::DriftCache::from_baseline(&baseline, key.options.clone());
                cache.seed_device(&inventory);
                Slot {
                    key,
                    generation: snap.generation,
                    seq: snap.acked_seq,
                    entries,
                    cache,
                }
            };
            let drift = slot.cache.device_drift(device).ok_or_else(|| {
                super::Refusal::new(
                    super::StatusCode::INTERNAL_SERVER_ERROR,
                    "missing seeded drift state",
                )
            })?;
            state.drift_cache.put(slot);
            Ok(drift)
        })
        .await
        .map_err(|_| {
            super::Refusal::new(
                super::StatusCode::INTERNAL_SERVER_ERROR,
                "drift comparison failed",
            )
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::fixture::{device, uuid};

    #[test]
    fn eviction_limits_both_report_count_and_combined_file_count() {
        let cache = LiveDrift::default();
        let slot = |n, entries| Slot {
            key: Key {
                tenant: TenantId(uuid(1)),
                device: device(n),
                group: uuid(2),
                name: String::new(),
                baseline: uuid(3),
                options: Options::default(),
                device_evidence: true,
                event_count: 0,
                identity_revision: 0,
            },
            generation: 1,
            seq: 1,
            entries,
            cache: drift::DriftCache::new(&[], Default::default(), Options::default()),
        };
        for n in 0..=u32::try_from(MAX_SLOTS).unwrap() {
            cache.put(slot(n, 1));
        }
        assert!(cache.take(&slot(0, 1).key).is_none());
        let first = cache.take(&slot(1, 1).key).unwrap();
        cache.put(first);
        cache.put(slot(99, MAX_ENTRIES - 1));
        let slots = cache.0.lock().unwrap();
        let devices: Vec<_> = slots.iter().map(|s| s.key.device).collect();
        assert_eq!(devices, [device(1), device(99)]);
    }
}
