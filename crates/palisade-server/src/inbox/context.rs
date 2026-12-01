//! Learning results and approval requests carry file hashes. Joins preserve one row per subject.
use super::{EvidenceSource, Item, Kind, NotLearnedEvidence, scan::Scan};
use crate::recommend::review;
use palisade_proto::events::{Event, EventType, LearningStatus, Sha256Hex, Uuid7};
use std::collections::{BTreeMap, BTreeSet};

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
