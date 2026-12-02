//! Live propagation of directly observed files in committed device inventories.
use super::PropagationParams;
use super::alerts::{AlertSources, PropagationAlert, PropagationSource, TenantAlerts};
use crate::apps::{FileFacts, Sighting};
use crate::enrol::inventory::DeviceInventoryEntry;
use crate::enrol::{EnrolStore, FileRepository};
use crate::inbox::scan::{FileDecision, decide_sightings};
use crate::lookback::routes::published;
use palisade_policy::{evaluate::Evaluator, model::Mode};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use std::collections::BTreeMap;

/// Each touched path's final disposition, grouped by digest for atomic alias updates.
#[derive(Default)]
pub(crate) struct InventoryChanges(BTreeMap<Sha256Hex, BTreeMap<String, Option<Sighting>>>);

impl InventoryChanges {
    pub(crate) fn remove(&mut self, file: &DeviceInventoryEntry) {
        self.0
            .entry(file.sha256)
            .or_default()
            .insert(file.path_key.clone(), None);
    }

    pub(crate) fn present(&mut self, device: HostId, file: &DeviceInventoryEntry) {
        self.0.entry(file.sha256).or_default().insert(
            file.path_key.clone(),
            Some(Sighting {
                device,
                path: Some(file.path.clone()),
                fixed_volume: file.fixed_volume,
                user_writable: file.user_writable,
                first_seen: Some(file.observed_at),
            }),
        );
    }
}

#[derive(Default, Debug)]
struct DevicePresence {
    since: Option<Timestamp>,
    paths: BTreeMap<String, Sighting>,
}

#[derive(Default, Debug)]
struct CurrentFile {
    devices: BTreeMap<HostId, DevicePresence>,
    // At most one unclassified crossing per group; its original devices must remain present.
    awaiting_identity: BTreeMap<Uuid7, Vec<HostId>>,
}

/// One entry per directly confirmed live path. Tombstones and snapshot replacements
/// remove their entries. The source inventory enforces its per-device path limit.
#[derive(Default, Debug)]
pub(super) struct CurrentPresence(BTreeMap<Sha256Hex, CurrentFile>);

impl CurrentPresence {
    fn update(
        &mut self,
        device: HostId,
        changes: InventoryChanges,
        now: Timestamp,
    ) -> Vec<Sha256Hex> {
        let mut added = Vec::new();
        for (hash, paths) in changes.0 {
            let file = self.0.entry(hash).or_default();
            let current = file.devices.entry(device).or_default();
            let previous = current.since;
            for (path, sighting) in paths {
                if let Some(s) = sighting
                    && let Some(at) = s.first_seen.filter(|at| *at <= now)
                {
                    current.since = Some(current.since.map_or(at, |first| first.min(at)));
                    current.paths.insert(path, s);
                } else {
                    current.paths.remove(&path);
                }
            }
            let still_present = !current.paths.is_empty();
            let since = current.since;
            if !still_present {
                file.awaiting_identity
                    .retain(|_, cohort| !cohort.contains(&device));
                file.devices.remove(&device);
                if file.devices.is_empty() {
                    self.0.remove(&hash);
                }
            } else if previous.is_none() && since.is_some() {
                added.push(hash);
            }
        }
        added
    }
}

impl TenantAlerts {
    pub(crate) fn commit_inventory(
        &mut self,
        source: &AlertSources,
        tenant: TenantId,
        device: HostId,
        changes: InventoryChanges,
        now: Timestamp,
    ) {
        let added = self.inventory.update(device, changes, now);
        if added.is_empty() {
            return;
        }
        let Some(enrolled) = source
            .store
            .device(device)
            .filter(|d| d.tenant == tenant && !d.revoked)
        else {
            return;
        };
        let group = enrolled.group;
        let members = source.store.group_activity(tenant, group);
        let params = PropagationParams::default();
        let active = members
            .values()
            .filter(|at| super::within(**at, now, 30))
            .count();
        let threshold = params.threshold(active);
        let since = now
            .unix_micros()
            .saturating_sub(i64::from(params.window_hours) * 3_600_000_000);
        let Ok(Some((policy, sets))) = published(&source.store, tenant, group) else {
            return;
        };
        let Ok(eval) = Evaluator::with_library(&policy, &sets) else {
            return;
        };
        for sha256 in added {
            let Some(file) = self.inventory.0.get_mut(&sha256) else {
                continue;
            };
            let owners = &file.devices;
            let recent = |at: Timestamp| at.unix_micros() >= since && at <= now;
            if !owners
                .get(&device)
                .and_then(|d| d.since)
                .is_some_and(recent)
            {
                continue;
            }
            let mut timeline: Vec<_> = owners
                .iter()
                .filter_map(|(id, d)| {
                    let at = d.since?;
                    (members.contains_key(id) && recent(at)).then_some((at, *id))
                })
                .take(threshold + 1)
                .collect();
            if timeline.len() != threshold {
                continue;
            }
            timeline.sort_unstable();
            file.awaiting_identity.remove(&group);
            let Some(facts) = typed_facts(source, tenant, sha256) else {
                file.awaiting_identity
                    .insert(group, timeline.into_iter().map(|(_, id)| id).collect());
                continue;
            };
            let Some(blocked) = classify(file, &eval, &facts, &members) else {
                continue;
            };
            self.record(
                tenant,
                PropagationAlert {
                    source: PropagationSource::CurrentInventory,
                    group,
                    sha256,
                    emitted_at: now,
                    blocked,
                    timeline,
                },
            );
        }
    }

    pub(crate) fn inventory_identity(
        &mut self,
        source: &AlertSources,
        tenant: TenantId,
        sha256: Sha256Hex,
        now: Timestamp,
    ) {
        let Some(file) = self.inventory.0.get_mut(&sha256) else {
            return;
        };
        if file.awaiting_identity.is_empty() {
            return;
        }
        let Some(facts) = typed_facts(source, tenant, sha256) else {
            return;
        };
        let pending = std::mem::take(&mut file.awaiting_identity);
        let mut alerts = Vec::new();
        for (group, cohort) in pending {
            let members = source.store.group_activity(tenant, group);
            let params = PropagationParams::default();
            let active = members
                .values()
                .filter(|at| super::within(**at, now, 30))
                .count();
            let from = now
                .unix_micros()
                .saturating_sub(i64::from(params.window_hours) * 3_600_000_000);
            let mut timeline: Vec<_> = cohort
                .iter()
                .filter_map(|id| {
                    let at = file.devices.get(id)?.since?;
                    (at.unix_micros() >= from && at <= now && members.contains_key(id))
                        .then_some((at, *id))
                })
                .collect();
            if timeline.len() != cohort.len() || timeline.len() < params.threshold(active) {
                continue;
            }
            timeline.sort_unstable();
            let Ok(Some((policy, sets))) = published(&source.store, tenant, group) else {
                continue;
            };
            let Ok(eval) = Evaluator::with_library(&policy, &sets) else {
                continue;
            };
            if let Some(blocked) = classify(file, &eval, &facts, &members) {
                alerts.push(PropagationAlert {
                    source: PropagationSource::CurrentInventory,
                    group,
                    sha256,
                    emitted_at: now,
                    blocked,
                    timeline,
                });
            }
        }
        for alert in alerts {
            self.record(tenant, alert);
        }
    }
}

fn typed_facts(source: &AlertSources, tenant: TenantId, sha256: Sha256Hex) -> Option<FileFacts> {
    // Inventory paths do not prove a file's policy object type.
    let identity = source.repo.identity(tenant, &sha256)?;
    let mut facts = FileFacts::from_content(&identity.content);
    facts.sha256 = Some(sha256);
    crate::recommend::draft::object_type(&facts)?;
    Some(facts)
}

fn classify(
    file: &CurrentFile,
    eval: &Evaluator<'_>,
    facts: &FileFacts,
    members: &BTreeMap<HostId, Timestamp>,
) -> Option<bool> {
    let paths = file
        .devices
        .iter()
        .filter(|(id, _)| members.contains_key(id))
        .flat_map(|(_, d)| d.paths.values());
    classification(eval, decide_sightings(Some(eval), facts, paths))
}

pub(super) fn classification(eval: &Evaluator<'_>, decision: FileDecision) -> Option<bool> {
    match decision {
        FileDecision::Denied { .. } => Some(true),
        FileDecision::Allowed { .. } => None,
        _ if matches!(eval.policy().mode, Mode::Audit | Mode::Learning) => Some(false),
        _ => None,
    }
}
