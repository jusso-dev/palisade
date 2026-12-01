//! Learning results and approval requests carry file hashes. Joins preserve one row per subject.
use super::{EvidenceSource, Item, Kind, NotLearnedEvidence, scan::Scan};
use crate::apps::{Evidence, FileFacts, FileKind, Sighting};
use crate::recommend::review;
use palisade_proto::events::{
    DeviceType, Event, EventType, LearningStatus, ObjectType, Sha256Hex, Uuid7,
};
use std::collections::{BTreeMap, BTreeSet};

/// A learning observation is a sighting. Counting it as a run would invent execution history.
pub(super) fn add_learning_sighting(evidence: &mut Evidence, event: &Event) {
    let (EventType::LearningItem, Some(learning), Some(file)) =
        (event.event_type, &event.learning, &event.file)
    else {
        return;
    };
    let Some(hash) = file.hashes.sha256 else {
        return;
    };
    evidence.add_sighting(
        hash,
        Sighting {
            device: event.host.id,
            path: file
                .path_normalised
                .as_ref()
                .or(file.path.as_ref())
                .map(|p| p.as_str().to_owned()),
            fixed_volume: file.device_type.map(|v| v == DeviceType::Fixed),
            user_writable: file.user_writable_location,
            first_seen: Some(learning.first_seen),
        },
    );
    let (kind, script_kind) = match file.object_type {
        Some(ObjectType::Executable) => (FileKind::Exe, None),
        Some(ObjectType::Library) => (FileKind::Dll, None),
        Some(ObjectType::Driver) => (FileKind::Driver, None),
        Some(ObjectType::Installer) => (FileKind::Installer, None),
        Some(ObjectType::PackagedApp) => (FileKind::Package, None),
        Some(ObjectType::Script(kind)) => (FileKind::Script, Some(kind.as_str().to_owned())),
        _ => return,
    };
    evidence.files.entry(hash).or_insert_with(|| FileFacts {
        sha256: Some(hash),
        kind: Some(kind),
        script_kind,
        ..FileFacts::default()
    });
}

pub(super) fn link_events(scan: &mut Scan, events: &[Event]) {
    let mut learning = BTreeMap::new();
    let mut requests: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for event in events {
        let Some(hash) = event.file.as_ref().and_then(|f| f.hashes.sha256) else {
            continue;
        };
        if event.event_type == EventType::LearningItem
            && let Some(result) = &event.learning
        {
            let order = (event.ts, event.event_id);
            let latest = learning
                .entry((hash, event.host.id))
                .or_insert((order, result));
            if order > latest.0 {
                *latest = (order, result);
            }
        }
        if let Some(id) = event.approval.as_ref().and_then(|a| a.request_id) {
            requests.entry(hash).or_default().insert(id);
        }
    }
    let learning_files: BTreeSet<_> = learning.keys().map(|(hash, _)| *hash).collect();
    let mut not_learned = BTreeMap::<_, Vec<_>>::new();
    for ((hash, device), (_, result)) in learning {
        if result.status == LearningStatus::NotLearned {
            not_learned
                .entry(hash)
                .or_default()
                .push(NotLearnedEvidence {
                    device,
                    window_revision: result.window_revision,
                    location: result.location.clone(),
                    reason: result.reason.clone(),
                });
        }
    }
    for c in &mut scan.candidates {
        c.linked.not_learned_evidence = c
            .files
            .iter()
            .filter_map(|hash| {
                not_learned
                    .get(hash)
                    .map(|records| (*hash, records.clone()))
            })
            .collect();
        c.linked.not_learned_files = c.linked.not_learned_evidence.keys().copied().collect();
        for hash in &c.dimensions.files {
            if learning_files.contains(hash) {
                c.dimensions.sources.insert(EvidenceSource::Learning);
            }
            if let Some(ids) = requests.get(hash) {
                c.dimensions.sources.insert(EvidenceSource::ApprovalRequest);
                c.linked.related_request_ids.extend(ids);
            }
        }
        if c.kind == Kind::Unmanaged && !c.linked.not_learned_files.is_empty() {
            c.kind = Kind::NotLearned;
        }
    }
}

pub(super) fn held_by_file(
    group: Option<Uuid7>,
    reviews: &[review::Item],
) -> BTreeMap<Sha256Hex, BTreeSet<Uuid7>> {
    let mut held: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for r in reviews
        .iter()
        .filter(|r| r.destination.group == group && r.status == review::Status::Held)
    {
        for hash in &r.files {
            held.entry(*hash).or_default().insert(r.id);
        }
    }
    held
}

pub(super) fn link_held(item: &mut Item, held: &BTreeMap<Sha256Hex, BTreeSet<Uuid7>>) {
    item.linked.held_reviews = item
        .files
        .iter()
        .filter_map(|f| held.get(f))
        .flatten()
        .copied()
        .collect();
    if item.linked.held_reviews.is_empty() {
        item.dimensions
            .sources
            .remove(&EvidenceSource::HeldRecommendation);
    } else {
        item.dimensions
            .sources
            .insert(EvidenceSource::HeldRecommendation);
        if item.kind == Kind::Unmanaged {
            item.kind = Kind::HeldRecommendation;
        }
    }
}
