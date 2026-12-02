//! Pinned, independently labelled goodware. All records and identities stay offline.
use super::*;
use crate::apps::fixture::{device, event, ids};
use crate::apps::{FileFacts, FileKind};
use crate::recommend::draft;
use palisade_policy::model::{Field, Match, Operator, Rule};
use palisade_policy::trace::simulate::{Candidate, Change, FactsSnapshot, Simulator};
use palisade_proto::comms::repo::{IdentityContent, IdentityUpload, LibVersion, Trigger};
use palisade_proto::events::Sha256Hex;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Pilot {
    captures: BTreeMap<String, Vec<Start>>,
    inventory: BTreeMap<Sha256Hex, Option<IdentityContent>>,
}

#[derive(Deserialize)]
struct Start {
    record: u64,
    device: String,
    time: Timestamp,
    // Every start in the pinned logs has a flat SHA-256. A missing hash stops replay.
    sha256: Sha256Hex,
    path: String,
    product: Option<String>,
    version: Option<String>,
    signed: Option<bool>,
}

fn digest(bytes: &[u8]) -> Sha256Hex {
    Sha256Hex::from_bytes(Sha256::digest(bytes).into())
}

// The independent signed label is reserved for scoring. Only the exact fileid join
// can put a verified signer into the reconstructed decision event.
fn event_file(start: &Start, identity: Option<&FileFacts>) -> Value {
    let mut file =
        json!({"path":start.path, "object_type":"executable", "hashes":{"sha256":start.sha256}});
    for (field, value) in [
        (
            "product_name",
            identity
                .and_then(|f| f.product_name.as_ref())
                .or(start.product.as_ref()),
        ),
        (
            "file_version",
            identity
                .and_then(|f| f.file_version.as_ref())
                .or(start.version.as_ref()),
        ),
    ] {
        if let Some(v) = value.filter(|v| !v.is_empty() && *v != "-") {
            file["version_info"][field] = json!(v);
        }
    }
    if let Some(f) = identity
        && let Some(publisher) = &f.publisher
    {
        let mut signer = json!({"publisher": publisher, "chain_valid":true});
        if let Some(tbs) = &f.signer_tbs {
            signer["tbs_hash"] = json!(tbs);
        }
        file["signers"] = json!([signer]);
    }
    file
}

pub(super) fn publisher_product(rule: &Rule) -> bool {
    let Match::All(parts) = &rule.match_ else {
        return false;
    };
    let requires = |field| {
        parts.iter().any(|part| matches!(part, Match::Criterion(c) if c.field == field && c.operator == Operator::Equals))
    };
    requires(Field::SignerPublisher)
        && requires(Field::MetaProductName)
        && !requires(Field::HashSha256)
}

pub(super) fn allowed(snapshots: &[FactsSnapshot], rules: &[Rule]) -> BTreeSet<String> {
    let base = draft::validate(&[]).unwrap();
    let candidate = Candidate::Document(Box::new(draft::validate(rules).unwrap().into_document()));
    Simulator::new(&base)
        .unwrap()
        .events(snapshots, Some(&candidate))
        .unwrap()
        .into_iter()
        .filter(|r| r.change == Change::NewlyAllowed)
        .map(|r| r.event_id)
        .collect()
}

async fn measure(
    name: &str,
    starts: &[Start],
    pilot: &Pilot,
    inventory: &BTreeMap<Sha256Hex, FileFacts>,
) -> Vec<Value> {
    let tenant = TenantId(uuid(1));
    let now = starts.last().unwrap().time;
    let mut state = dev_state(tenant, Arc::default());
    state.clock = Arc::new(FixedClock(now));
    let mut observed = BTreeSet::new();
    let mut matched = BTreeSet::new();
    let mut signed = BTreeSet::new();
    let mut ids_to_hash = BTreeMap::new();
    let mut snapshots = Vec::new();
    let mut next = ids();
    let mut prev = None;
    let host = starts[0].device.split('.').next().unwrap();
    let mut records = BTreeSet::new();
    for (seq, start) in starts.iter().enumerate() {
        // The AD machine's local log spans its domain join (short name and FQDN).
        assert_eq!(start.device.split('.').next(), Some(host));
        assert!(records.insert(start.record));
        let sha = start.sha256;
        if observed.insert(sha)
            && let Some(Some(content)) = pilot.inventory.get(&sha)
        {
            assert_eq!(content.sha256(), Some(sha));
            state.repo.put_identity(
                tenant,
                device(1),
                &IdentityUpload {
                    sha256: sha,
                    content: content.clone(),
                    trigger: Trigger::FirstExecution,
                    observation: None,
                    refresh: false,
                },
                LibVersion::new("0.1.0").unwrap(),
                start.time,
            );
            matched.insert(sha);
        }
        let id = next();
        let mut fields = json!({"tenant_id":tenant, "seq":seq, "event_id":id, "ts":start.time,
            "description":"Projected goodware process start.", "outcome":"audited",
            "file":event_file(start, inventory.get(&sha))});
        if let Some(hash) = prev {
            fields["prev_hash"] = json!(hash);
        }
        let e = event("exec.decision", 1, fields);
        prev = Some(digest(e.to_canonical_json().unwrap().as_bytes()));
        state.events.store(tenant, device(1), &e).unwrap();
        snapshots.push(crate::lookback::replay::snapshot(&e).unwrap());
        ids_to_hash.insert(id.to_string(), sha);
        if start.signed == Some(true) {
            signed.insert(sha);
        }
    }
    let controls: Vec<_> = inventory
        .iter()
        .filter(|(hash, f)| !observed.contains(hash) && f.kind == Some(FileKind::Exe))
        .collect();
    let mut measurements = Vec::new();
    for preference in [Preference::default(), Preference::UpdateTolerant] {
        // Separate review stores. Neither run inherits decisions or rules from the other.
        state.store = Arc::new(MemoryReview::default());
        let body = if preference == Preference::default() {
            json!({})
        } else {
            json!({"preference":preference})
        };
        let run = every_recommendation::post(&state.clone().routes(), "run", body).await;
        let items: Vec<Item> = serde_json::from_value(run["stored_items"].clone()).unwrap();
        let rules: Vec<_> = items.iter().flat_map(|i| i.rules.iter().cloned()).collect();
        let product_rules: Vec<_> = rules
            .iter()
            .filter(|r| publisher_product(r))
            .cloned()
            .collect();
        let all = allowed(&snapshots, &rules);
        let pp = allowed(&snapshots, &product_rules);
        let signed_files = |ids: &BTreeSet<String>| -> BTreeSet<Sha256Hex> {
            ids.iter()
                .map(|id| ids_to_hash[id])
                .filter(|h| signed.contains(h))
                .collect()
        };
        let bare = rules
            .iter()
            .filter(|r| {
                guard::check_rule(r, &Settings::default()).iter().any(|f| {
                    matches!(
                        f.id,
                        guard::GuardId::BarePublisher | guard::GuardId::RestrictedPublisher
                    )
                })
            })
            .count();
        let policy = draft::validate(&rules).unwrap();
        let evaluator = Evaluator::new(&policy).unwrap();
        let collateral: Vec<_> = controls
            .iter()
            .filter(|(_, f)| draft::allows(&evaluator, f, None))
            .map(|(h, _)| h)
            .collect();
        let outside: BTreeSet<_> = items
            .iter()
            .flat_map(|i| {
                let sim = i.simulation.as_ref().unwrap();
                assert!(sim.error.is_none() && i.approvals.is_empty() && i.change.is_none());
                &sim.outside
            })
            .collect();
        let report = json!({
            "capture":name, "preference":preference, "starts":starts.len(), "distinct_files":observed.len(),
            "paired_starts":starts.iter().filter(|s| matched.contains(&s.sha256)).count(), "paired_files":matched.len(),
            "allowed":all.len(), "signed_files":signed.len(), "covered_signed":signed_files(&all).len(),
            "publisher_product_signed":signed_files(&pp).len(), "bare":bare, "rules":rules.len(),
            "proposals":items.len(), "held":items.iter().filter(|i| i.status == Status::Held).count(),
            "outside_observed":outside, "inventory_controls":controls.len(), "collateral":collateral
        });
        println!("paired-pilot {report}");
        measurements.push(report);
    }
    measurements
}

#[tokio::test]
#[ignore = "requires pinned Nextron logs and native pilot archives; see docs/testing.md"]
async fn independently_labelled_windows_recommendation_coverage() {
    let bytes = std::fs::read(std::env::var_os("PAL_PAIRED_PILOT").unwrap()).unwrap();
    assert_eq!(
        digest(&bytes).to_string(),
        "0682fd493f5d61bff4772e3892293a52b010a69be8217ab0dedec3e3b06af748"
    );
    let pilot: Pilot = serde_json::from_slice(&bytes).unwrap();
    let inventory = pilot
        .inventory
        .iter()
        .filter_map(|(h, rec)| {
            let content = rec.as_ref()?;
            assert_eq!(content.sha256(), Some(*h));
            Some((*h, FileFacts::from_content(content)))
        })
        .collect();
    let mut reports = Vec::new();
    for (name, starts) in &pilot.captures {
        reports.extend(measure(name, starts, &pilot, &inventory).await);
    }
    let expected: Vec<Value> =
        include_str!("../../../../tests/fixtures/recommend/paired-results.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    assert_eq!(reports, expected);
}
