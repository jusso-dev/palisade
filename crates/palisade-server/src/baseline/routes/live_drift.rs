use super::{Baseline, DevBaselines, DeviceRecord, Evidence, HostId, Options, drift};
use crate::baseline::{
    full_device_inventory,
    live::{EvidenceRevision, Key, MAX_ENTRIES, Slot},
};
use crate::enrol::repo::FileRepository;
use std::sync::Arc;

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
            evidence: EvidenceRevision::Memory {
                device_only: evidence.device_only,
                events: evidence.event_count,
                identities: self.repo.identity_revision(self.tenant),
            },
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
                slot.update(update, baseline.entries.len(), &evidence.facts, &identity);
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
                Slot::seed(key, &baseline, &inventory, snap.generation, snap.acked_seq)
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
