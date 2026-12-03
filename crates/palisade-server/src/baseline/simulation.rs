//! Simulator coverage for the generated allowlist and reviewed group drafts.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::{
    decision::Outcome,
    model::Field,
    trace::simulate::{
        FactsSnapshot, SimOutcome, Simulator, SnapshotFacts, SnapshotSigner, SnapshotSignerStatus,
    },
    validate::ValidatedPolicy,
};
use serde::Serialize;

use super::{
    Baseline, Entry,
    signed::{TrustSourceCompilation, entry_object_type},
};

/// Each allow is attributed to the rule that actually decided the snapshot.
/// The remaining outcomes include audit, prompts and disabled devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Coverage {
    /// Total snapshots evaluated by the simulator.
    pub evaluated: usize,
    /// Counts per simulator outcome.
    pub outcomes: BTreeMap<SimOutcome, usize>,
    /// Number of snapshots that would be blocked under enforce mode.
    pub would_block: usize,
    /// Number of allows decided by a compiled publisher+product signer rule.
    pub signer_rule_allows: usize,
    /// Number of allows decided by a compiled SHA-256 hash remainder rule.
    pub hash_rule_allows: usize,
}

impl Coverage {
    /// Replays `batches` of [`FactsSnapshot`]s through `palisade_policy::trace::simulate::Simulator`
    /// against `policy` and attributes each allow to `compilation`'s signer or hash rules.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if the simulator cannot be constructed or fails to evaluate.
    pub fn replay(
        policy: &ValidatedPolicy,
        compilation: &TrustSourceCompilation,
        batches: impl IntoIterator<Item = Vec<FactsSnapshot>>,
    ) -> Result<Self, String> {
        let mut coverage = Self::default();
        let (signers, hashes) = compilation.rules.split_at(compilation.signer_rule_count);
        let signers: BTreeSet<_> = signers.iter().map(|r| r.id).collect();
        let hashes: BTreeSet<_> = hashes.iter().map(|r| r.id).collect();
        let simulator = Simulator::new(policy).map_err(|e| e.to_string())?;
        for snapshots in batches {
            for decision in simulator
                .decide_all(&snapshots)
                .map_err(|e| e.to_string())?
            {
                coverage.evaluated += 1;
                *coverage
                    .outcomes
                    .entry(SimOutcome::of(decision.as_ref()))
                    .or_default() += 1;
                if let Some(decision) = decision {
                    coverage.would_block +=
                        usize::from(decision.would_have_been() == Outcome::Blocked);
                    if decision.outcome() == Outcome::Allowed
                        && let Some(rule) = decision.matched_rule()
                    {
                        coverage.signer_rule_allows += usize::from(signers.contains(&rule.rule_id));
                        coverage.hash_rule_allows += usize::from(hashes.contains(&rule.rule_id));
                    }
                }
            }
        }
        Ok(coverage)
    }
}

/// Baseline entries retain the facts needed by the isolated hash and
/// publisher/product allowlist. Source-specific signer criteria, paths, user
/// and device context require independent snapshots for a group policy.
///
/// # Errors
///
/// Returns a diagnostic message if the compiled rules fail validation or simulation.
pub fn inventory(
    baseline: &Baseline,
    compilation: &TrustSourceCompilation,
) -> Result<Coverage, String> {
    let policy = crate::recommend::draft::validate(&compilation.rules).map_err(|e| e.join(", "))?;
    // Keep snapshot and decision storage bounded even for a full 250k-entry capture.
    let batches = baseline
        .entries
        .chunks(1024)
        .enumerate()
        .map(|(batch, entries)| {
            entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| snapshot(batch * 1024 + i, e))
                .collect()
        });
    Coverage::replay(&policy, compilation, batches)
}

fn snapshot(index: usize, e: &Entry) -> Option<FactsSnapshot> {
    let object_type = entry_object_type(e)?;
    let mut facts = SnapshotFacts::default();
    facts.values.insert(Field::HashSha256, e.sha256.to_string());
    if let Some(product) = e
        .version_product
        .as_ref()
        .or(e.product.as_ref())
        .filter(|s| !s.is_empty())
    {
        facts.values.insert(Field::MetaProductName, product.clone());
    }
    facts.signers = e.signer.as_ref().map(|publisher| {
        vec![SnapshotSigner {
            status: SnapshotSignerStatus::Valid,
            catalog: false, // Generated publisher rules accept either signature source.
            publisher: Some(publisher.clone()),
            issuer: None,
            leaf_thumbprint_sha256: None,
            leaf_thumbprint_sha1: None,
            leaf_tbs_hash: None,
            timestamp: None,
        }]
    });
    Some(FactsSnapshot {
        event_id: index.to_string(),
        device_id: None,
        timestamp: None,
        object_type,
        facts,
        variables: Default::default(),
        context: Default::default(),
        device_state: Default::default(),
        recorded: None,
    })
}
