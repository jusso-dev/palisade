//! Combining every provider's verdict into one advisory status.
//!
//! The combined status is the worst one any counted verdict gives, in the
//! order `malicious > suspicious > pua > unknown > clean`. A verdict counts
//! when its confidence, scaled by its provider's weight, reaches the
//! threshold. Verdicts that disagree are listed, so the console can show
//! them, and verdicts below the threshold are kept as ignored.

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::events::Sha256Hex;
use serde::{Deserialize, Serialize};

use super::{Detections, ProviderId, Status, Verdict};

/// How verdicts combine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Weight of each provider in percent (default 100). Weight 0 turns a
    /// provider's verdicts into information only.
    pub weights: BTreeMap<ProviderId, u8>,
    /// The weighted confidence a verdict needs to count, 0 to 100.
    pub min_confidence: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            weights: BTreeMap::new(),
            min_confidence: 30,
        }
    }
}

impl Settings {
    /// A verdict's confidence after its provider's weight.
    #[must_use]
    pub fn weighted(&self, v: &Verdict) -> u8 {
        let w = u16::from(
            self.weights
                .get(&v.provider)
                .copied()
                .unwrap_or(100)
                .min(100),
        );
        let c = u16::from(v.confidence.min(100)) * w / 100;
        u8::try_from(c).unwrap_or(100)
    }
}

/// The combined view of one file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregate {
    /// The file.
    pub hash: Sha256Hex,
    /// The worst counted status; `unknown` when nothing counted.
    pub status: Status,
    /// The highest weighted confidence among verdicts with that status.
    pub confidence: u8,
    /// The providers whose counted verdicts gave that status.
    pub decided_by: Vec<ProviderId>,
    /// Counted verdicts by status, when they disagree.
    pub disagreements: BTreeMap<Status, Vec<ProviderId>>,
    /// Verdicts below the confidence threshold.
    pub ignored: Vec<ProviderId>,
    /// The highest detection ratio, by matched count.
    pub detections: Option<Detections>,
    /// Every threat name, once.
    pub threat_names: Vec<String>,
}

impl Aggregate {
    /// Whether a recommendation covering the file needs manual review.
    #[must_use]
    pub const fn needs_review(&self) -> bool {
        self.status.needs_review()
    }
}

/// Combines `verdicts` about `hash` (verdicts about other files are ignored).
#[must_use]
pub fn combine(hash: Sha256Hex, verdicts: &[Verdict], settings: &Settings) -> Aggregate {
    let mut by_status: BTreeMap<Status, Vec<ProviderId>> = BTreeMap::new();
    let mut ignored = Vec::new();
    let mut confidence: BTreeMap<Status, u8> = BTreeMap::new();
    let mut detections: Option<Detections> = None;
    let mut names = BTreeSet::new();
    for v in verdicts.iter().filter(|v| v.hash == hash) {
        let w = settings.weighted(v);
        if w < settings.min_confidence || w == 0 {
            ignored.push(v.provider.clone());
            continue;
        }
        by_status
            .entry(v.status)
            .or_default()
            .push(v.provider.clone());
        let c = confidence.entry(v.status).or_default();
        *c = (*c).max(w);
        if let Some(d) = v.detections
            && detections.is_none_or(|x| d.matched > x.matched)
        {
            detections = Some(d);
        }
        names.extend(v.threat_names.iter().cloned());
    }
    for ids in by_status.values_mut() {
        ids.sort();
        ids.dedup();
    }
    ignored.sort();
    ignored.dedup();
    let (status, decided_by) = by_status
        .iter()
        .next_back()
        .map_or((Status::Unknown, Vec::new()), |(s, ids)| (*s, ids.clone()));
    Aggregate {
        hash,
        status,
        confidence: confidence.get(&status).copied().unwrap_or(0),
        decided_by,
        disagreements: if by_status.len() > 1 {
            by_status
        } else {
            BTreeMap::new()
        },
        ignored,
        detections,
        threat_names: names.into_iter().collect(),
    }
}
