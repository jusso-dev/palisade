//! Bounded per-device comparison state shared by baseline-backed reports.
use super::{
    Baseline, Inventory,
    drift::{self, Options},
    uploaded_files,
};
use crate::{apps::Evidence, enrol::inventory::InventoryUpdate};
use palisade_proto::{
    comms::repo::IdentityContent,
    events::{HostId, Sha256Hex, TenantId, Uuid7},
};
use std::collections::VecDeque;
use std::sync::Mutex;

const MAX_SLOTS: usize = 32;
// Include the reference index in each slot's cost. Larger inputs still receive
// the full report without retaining a second copy of their inventory.
pub(super) const MAX_ENTRIES: usize = 250_000;

#[derive(PartialEq)]
pub(super) enum EvidenceRevision {
    Memory {
        device_only: bool,
        events: usize,
        identities: u64,
    },
    Postgres {
        events: [u8; 32],
        identities: i64,
    },
}

#[derive(PartialEq)]
pub(super) struct Key {
    pub(super) tenant: TenantId,
    pub(super) device: HostId,
    pub(super) group: Uuid7,
    pub(super) name: String,
    pub(super) baseline: Uuid7,
    pub(super) options: Options,
    pub(super) evidence: EvidenceRevision,
}

pub(super) struct Slot {
    pub(super) key: Key,
    pub(super) generation: u64,
    pub(super) seq: u64,
    pub(super) entries: usize,
    pub(super) cache: drift::DriftCache,
}

/// Bounded, process-local cache shared by live baseline reports.
#[derive(Default)]
pub struct LiveDrift(Mutex<VecDeque<Slot>>);

impl LiveDrift {
    pub(super) fn take(&self, key: &Key) -> Option<Slot> {
        let mut slots = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let idx = slots.iter().position(|s| &s.key == key)?;
        slots.remove(idx)
    }

    pub(super) fn put(&self, slot: Slot) {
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

impl Slot {
    pub(super) fn seed(
        key: Key,
        baseline: &Baseline,
        inventory: &Inventory,
        generation: u64,
        seq: u64,
    ) -> Self {
        let mut cache = drift::DriftCache::from_baseline(baseline, key.options.clone());
        cache.seed_device(inventory);
        Self {
            key,
            generation,
            seq,
            entries: baseline.entries.len() + inventory.files.len(),
            cache,
        }
    }

    pub(super) fn update(
        &mut self,
        update: InventoryUpdate,
        reference_entries: usize,
        evidence: &Evidence,
        identity: &dyn Fn(&Sha256Hex) -> Option<IdentityContent>,
    ) {
        let device = self.key.device;
        let mut changes: Vec<_> = update
            .removed
            .into_iter()
            .map(|path| drift::DriftDelta::Removed { path })
            .collect();
        if !update.present.is_empty() {
            changes.extend(
                uploaded_files(device, &update.present, evidence, identity)
                    .into_iter()
                    .map(drift::DriftDelta::present),
            );
        }
        self.cache.apply_deltas(device, &changes);
        self.seq = update.seq;
        self.entries = reference_entries + update.live_count;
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
                evidence: EvidenceRevision::Memory {
                    device_only: true,
                    events: 0,
                    identities: 0,
                },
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
