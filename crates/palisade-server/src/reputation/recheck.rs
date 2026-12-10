//! Re-checking allowed hashes, the events reputation raises, and the
//! optional block-on-malicious deny rule.
//!
//! Hashes the policy allows are looked up again every
//! `recheck_interval_secs` (weekly by default). When one that was not
//! malicious turns malicious, [`changes`] raises
//! `detection.reputation.changed` and lists every enabled rule that allows
//! it, so the rule can be reviewed (ISM-1582). Nothing here changes a rule.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::evaluate::Evaluator;
use palisade_policy::model::{
    Action, Metadata, PolicyDocument, Rule, RuleId, RuleMetadata, RuleSetId,
};
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::{Aggregate, Detections, ProviderId, Status, Verdict, add_secs};
use crate::apps::Evidence;
use crate::recommend::draft;

/// The event type of a lookup result.
pub const FILE_REPUTATION: &str = "file.reputation";
/// The event type of an allowed file that turned malicious.
pub const REPUTATION_CHANGED: &str = "detection.reputation.changed";

/// One provider's line in a `file.reputation` event or an approval panel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictLine {
    /// The provider.
    pub provider: ProviderId,
    /// Its status.
    pub status: Status,
    /// Its confidence.
    pub confidence: u8,
    /// `matched/total`, when the provider counts scanners.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_ratio: Option<String>,
}

/// A `file.reputation` event, and what an approval panel shows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReputation {
    /// Always [`FILE_REPUTATION`].
    #[serde(rename = "type")]
    pub event_type: String,
    /// The file.
    pub sha256: Sha256Hex,
    /// The combined, advisory status.
    pub status: Status,
    /// The highest detection ratio, `matched/total`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection_ratio: Option<String>,
    /// Threat names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threat_names: Vec<String>,
    /// Each provider's answer.
    pub verdicts: Vec<VerdictLine>,
    /// Providers that disagree, by status.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disagreements: BTreeMap<Status, Vec<ProviderId>>,
    /// Always true: reputation never allows anything.
    pub advisory: bool,
}

impl FileReputation {
    /// The event for a combined view and the verdicts behind it.
    #[must_use]
    pub fn new(agg: &Aggregate, verdicts: &[Verdict]) -> Self {
        Self {
            event_type: FILE_REPUTATION.to_owned(),
            sha256: agg.hash,
            status: agg.status,
            detection_ratio: agg.detections.as_ref().map(Detections::ratio),
            threat_names: agg.threat_names.clone(),
            verdicts: verdicts
                .iter()
                .filter(|v| v.hash == agg.hash)
                .map(|v| VerdictLine {
                    provider: v.provider.clone(),
                    status: v.status,
                    confidence: v.confidence,
                    detection_ratio: v.detections.as_ref().map(Detections::ratio),
                })
                .collect(),
            disagreements: agg.disagreements.clone(),
            advisory: true,
        }
    }
}

/// A rule that allows a flagged file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AllowingRule {
    /// Its rule set.
    pub rule_set_id: RuleSetId,
    /// The rule.
    pub rule_id: RuleId,
    /// Its name.
    pub name: String,
}

/// A `detection.reputation.changed` alert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationChanged {
    /// Always [`REPUTATION_CHANGED`].
    #[serde(rename = "type")]
    pub event_type: String,
    /// The file.
    pub sha256: Sha256Hex,
    /// The status before the re-check; `None` when it had none.
    pub from: Option<Status>,
    /// The status now.
    pub to: Status,
    /// The providers that say so.
    pub decided_by: Vec<ProviderId>,
    /// Every enabled rule that allows the file.
    pub allowing_rules: Vec<AllowingRule>,
}

/// The allowed hashes due for a re-check: never checked, or last checked at
/// least `interval_secs` ago.
#[must_use]
pub fn due(
    allowed: &BTreeSet<Sha256Hex>,
    last_checked: &BTreeMap<Sha256Hex, Timestamp>,
    interval_secs: i64,
    now: Timestamp,
) -> Vec<Sha256Hex> {
    allowed
        .iter()
        .filter(|h| {
            last_checked
                .get(h)
                .is_none_or(|t| add_secs(*t, interval_secs.max(1)) <= now)
        })
        .copied()
        .collect()
}

/// Every enabled permitting rule of `doc` that allows the file `hash`, as
/// enforce mode would decide it from its stored facts. A file without stored
/// facts cannot be matched and gets no rules.
#[must_use]
pub fn allowing_rules(
    doc: &PolicyDocument,
    hash: &Sha256Hex,
    evidence: &Evidence,
) -> Vec<AllowingRule> {
    let Some(facts) = evidence.files.get(hash) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for set in &doc.rule_sets {
        for rule in set
            .rules
            .iter()
            .filter(|r| r.enabled && r.action.kind().permits())
        {
            let Ok(validated) = draft::validate(std::slice::from_ref(rule)) else {
                continue;
            };
            let Ok(e) = Evaluator::new(&validated) else {
                continue;
            };
            if draft::allows(&e, facts, None) {
                out.push(AllowingRule {
                    rule_set_id: set.id,
                    rule_id: rule.id,
                    name: rule.name.clone(),
                });
            }
        }
    }
    out.sort();
    out
}

/// The alerts for files that the re-check found malicious and that were not
/// malicious before. `previous` is each file's earlier combined status.
#[must_use]
pub fn changes(
    previous: &BTreeMap<Sha256Hex, Status>,
    current: &BTreeMap<Sha256Hex, Aggregate>,
    doc: &PolicyDocument,
    evidence: &Evidence,
) -> Vec<ReputationChanged> {
    current
        .values()
        .filter(|a| a.status == Status::Malicious)
        .filter(|a| previous.get(&a.hash) != Some(&Status::Malicious))
        .map(|a| ReputationChanged {
            event_type: REPUTATION_CHANGED.to_owned(),
            sha256: a.hash,
            from: previous.get(&a.hash).copied(),
            to: a.status,
            decided_by: a.decided_by.clone(),
            allowing_rules: allowing_rules(doc, &a.hash, evidence),
        })
        .collect()
}

/// The deny rule the block-on-malicious tenant setting generates for a file
/// whose combined status is malicious, with its provenance. `None` for any
/// other status: reputation only ever produces a deny.
#[must_use]
pub fn block_rule(
    agg: &Aggregate,
    new_id: &mut dyn FnMut() -> Uuid7,
    now: Timestamp,
) -> Option<Rule> {
    if agg.status != Status::Malicious {
        return None;
    }
    let providers: Vec<&str> = agg.decided_by.iter().map(ProviderId::as_str).collect();
    let mut justification = format!(
        "Generated by the block-on-malicious reputation setting: {} rated {} by {}",
        agg.hash,
        agg.status,
        providers.join(", ")
    );
    if let Some(d) = &agg.detections {
        justification.push_str(&format!(", {} detections", d.ratio()));
    }
    let secs = now.unix_micros().div_euclid(1_000_000);
    let tree = draft::equals_chunks(
        palisade_policy::model::Field::HashSha256,
        &[agg.hash.to_string()],
    )
    .into_iter()
    .next()?;
    Some(Rule {
        id: RuleId(new_id()),
        display_id: None,
        name: format!("Deny reputation-malicious {}", &agg.hash.to_string()[..16]),
        description: Some("Advisory reputation deny; see the justification.".to_owned()),
        enabled: true,
        activates_at: None,
        expires_at: None,
        on_expire: palisade_policy::model::OnExpire::default(),
        object_types: Vec::new(),
        match_: tree,
        catch_all: false,
        attribute: false,
        action: Action::deny(),
        effects: palisade_policy::model::Effects::default(),
        order: None,
        priority: None,
        enforcement_override: palisade_policy::model::EnforcementOverride::default(),
        scope: None,
        metadata: RuleMetadata::from(Metadata {
            justification: Some(justification.chars().take(4096).collect()),
            created_at: Some(palisade_policy::model::Timestamp(secs)),
            tags: vec!["reputation".to_owned(), "generated".to_owned()],
            ..Metadata::default()
        }),
    })
}
