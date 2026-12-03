//! Opt-in hosted workload. Native labels and replay facts are independent of fileid.
use super::paired_pilot::{allowed, publisher_product};
use super::*;
use crate::apps::fixture::{device, event, ids};
use palisade_policy::trace::simulate::FactsSnapshot;
use palisade_proto::comms::repo::{IdentityContent, IdentityUpload, LibVersion, Trigger};
use palisade_proto::events::Sha256Hex;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

mod inventory;

const PLAN: &[u8] = include_bytes!("../../../../tests/fixtures/recommend/hosted-cohort.json");

#[derive(Deserialize)]
struct Plan {
    images: Vec<Image>,
}

#[derive(Deserialize)]
struct Image {
    root: String,
    path: String,
    training: usize,
    held_out: usize,
}

#[derive(Deserialize)]
struct Native {
    path: String,
    sha256: Sha256Hex,
    status: String,
    publisher: Option<String>,
    tbs: Option<String>,
    catalog: bool,
    product: Option<String>,
    version: Option<String>,
}

impl Native {
    fn snapshot(&self, id: String) -> FactsSnapshot {
        let mut values = json!({"hash.sha256": self.sha256});
        if let Some(product) = &self.product {
            values["meta.product_name"] = json!(product);
        }
        if let Some(version) = &self.version {
            values["meta.file_version"] = json!(version);
        }
        let signers = match self.status.as_str() {
            "Valid" => {
                assert!(self.publisher.as_ref().is_some_and(|p| !p.is_empty()));
                json!([{"status": if self.catalog { "catalog_signed" } else { "valid" },
                    "publisher": self.publisher, "catalog": self.catalog, "leaf_tbs_hash": self.tbs}])
            }
            "NotSigned" => json!([]),
            _ => serde_json::Value::Null,
        };
        serde_json::from_value(json!({
            "event_id": id, "object_type": "executable", "facts":{"values":values,"signers":signers,"path":(!self.path.is_empty()).then(|| json!({"path":self.path}))}
        }))
        .unwrap()
    }
}

#[derive(Deserialize)]
struct Start {
    image: String,
    phase: String,
    process_path: String,
    pid: u32,
    time: Timestamp,
    sha256: Sha256Hex,
}

#[derive(Deserialize)]
struct Capture {
    schema: String,
    plan_sha256: Sha256Hex,
    roots: BTreeMap<String, String>,
    native: BTreeMap<String, Native>,
    events: Vec<Start>,
    identities: Vec<serde_json::Value>,
}

async fn measure(capture: &Capture) -> Vec<serde_json::Value> {
    assert_eq!(capture.schema, "palisade.recommend.hosted-capture.v2");
    assert_eq!(
        capture.plan_sha256,
        Sha256Hex::from_bytes(Sha256::digest(PLAN).into())
    );
    let plan: Plan = serde_json::from_slice(PLAN).unwrap();
    assert_eq!(capture.native.len(), plan.images.len());
    let hashes: BTreeSet<_> = capture.native.values().map(|label| label.sha256).collect();
    assert_eq!(hashes.len(), plan.images.len(), "ambiguous held-out image");
    for image in &plan.images {
        let path = format!(r"{}\{}", capture.roots[&image.root], image.path);
        assert!(
            path.eq_ignore_ascii_case(&capture.native[&image.path].path),
            "unexpected planned image"
        );
    }
    let mut identities = BTreeMap::new();
    for identity in &capture.identities {
        assert_eq!(identity["schema"], "fileid.v1");
        assert_eq!(identity["hashes"]["status"], "computed");
        let hash: Sha256Hex =
            serde_json::from_value(identity["hashes"]["value"]["sha256"].clone()).unwrap();
        let label = capture
            .native
            .values()
            .find(|label| label.sha256 == hash)
            .unwrap();
        assert!(
            identity["path"]
                .as_str()
                .is_some_and(|p| p.eq_ignore_ascii_case(&label.path)),
            "fileid path differs from the locked image"
        );
        let content = IdentityContent::from_record(identity.clone()).unwrap();
        assert_eq!(content.sha256(), Some(hash));
        assert!(
            identities.insert(hash, content).is_none(),
            "duplicate fileid"
        );
    }

    let trusted: BTreeSet<_> = identities
        .iter()
        .filter_map(|(&hash, content)| {
            crate::apps::FileFacts::from_content(content)
                .publisher
                .map(|_| hash)
        })
        .collect();
    let mut training = Vec::new();
    let mut probes = Vec::new();
    let mut controls = BTreeSet::new();
    let mut signed = BTreeSet::new();
    let mut event_hash = BTreeMap::new();
    let mut process_keys = BTreeSet::new();
    let mut expected = Vec::new();
    for phase in ["training", "held_out"] {
        for image in &plan.images {
            let n = &capture.native[&image.path];
            let count = if phase == "training" {
                image.training
            } else {
                image.held_out
            };
            expected.extend(std::iter::repeat_n((phase, &image.path), count));
            if phase == "held_out" && image.held_out == 0 && image.training == 0 {
                controls.insert(image.path.clone());
                probes.push(n.snapshot(image.path.clone()));
            }
        }
    }
    assert_eq!(
        expected.len(),
        capture.events.len(),
        "incomplete launch cohort"
    );
    assert!(
        capture
            .events
            .windows(2)
            .all(|pair| pair[0].time <= pair[1].time),
        "launch receipts out of order"
    );
    for ((phase, image), e) in expected.into_iter().zip(&capture.events) {
        assert_eq!((phase, image), (e.phase.as_str(), &e.image));
        let native = &capture.native[image];
        assert!(
            e.pid != 0 && process_keys.insert((e.pid, e.time)),
            "duplicate process start"
        );
        assert!(
            native.path.eq_ignore_ascii_case(&e.process_path),
            "unexpected process image"
        );
        assert_eq!(native.sha256, e.sha256);
        if phase == "training" {
            training.push(e);
        } else {
            let id = format!("{}-{}", e.pid, e.time.unix_micros());
            if native.status == "Valid" {
                signed.insert(e.sha256);
            }
            event_hash.insert(id.clone(), e.sha256);
            probes.push(native.snapshot(id));
        }
    }

    let mut measurements = Vec::new();
    for preference in [Preference::default(), Preference::UpdateTolerant] {
        let items = proposals(&training, capture, &identities, preference).await;
        let rules: Vec<_> = items.iter().flat_map(|i| i.rules.iter().cloned()).collect();
        let pp: Vec<_> = rules
            .iter()
            .filter(|r| publisher_product(r))
            .cloned()
            .collect();
        let bare = rules
            .iter()
            .filter(|r| {
                guard::check_rule(r, &Settings::default())
                    .iter()
                    .any(|finding| {
                        matches!(
                            finding.id,
                            guard::GuardId::BarePublisher | guard::GuardId::RestrictedPublisher
                        )
                    })
            })
            .count();
        let all = allowed(&probes, &rules);
        let product = allowed(&probes, &pp);
        let covered = event_hash.keys().filter(|id| all.contains(*id)).count();
        let signed_files = |matched: &BTreeSet<String>| -> BTreeSet<Sha256Hex> {
            matched
                .iter()
                .filter_map(|id| event_hash.get(id))
                .filter(|hash| signed.contains(hash))
                .copied()
                .collect()
        };
        let extra: BTreeSet<_> = items
            .iter()
            .flat_map(|item| {
                let sim = item.simulation.as_ref().unwrap();
                assert!(sim.error.is_none() && item.change.is_none() && item.approvals.is_empty());
                &sim.outside
            })
            .collect();
        measurements.push(json!({
            "workload":"controlled hosted smoke", "preference":preference, "training_starts":training.len(),
            "paired_fileid":identities.len(), "captured_files":hashes.len(),
            "held_out_starts_with_fileid":event_hash.values().filter(|h| identities.contains_key(h)).count(),
            "files_with_trusted_publisher":trusted.len(),
            "training_starts_with_trusted_fileid":training.iter().filter(|e| trusted.contains(&e.sha256)).count(),
            "held_out_starts_with_trusted_fileid":event_hash.values().filter(|h| trusted.contains(h)).count(),
            "held_out_starts":event_hash.len(), "newly_allowed_starts":covered,
            "native_valid_signed_files":signed.len(), "covered_signed_files":signed_files(&all).len(),
            "publisher_product_signed_files":signed_files(&product).len(),
            "held_proposals":items.iter().filter(|i| i.status == Status::Held).count(),
            "proposals":items.len(), "rules":rules.len(), "bare_publisher_rules":bare,
            "collateral_controls":controls.len(), "matched_controls":all.intersection(&controls).collect::<Vec<_>>(),
            "outside_training_subjects":extra
        }));
    }
    measurements
}

async fn proposals(
    training: &[&Start],
    capture: &Capture,
    identities: &BTreeMap<Sha256Hex, IdentityContent>,
    preference: Preference,
) -> Vec<Item> {
    let tenant = TenantId(uuid(1));
    let host = device(1);
    let mut state = dev_state(tenant, Arc::default());
    let now = training.iter().map(|e| e.time).max().unwrap();
    state.clock = Arc::new(FixedClock(now));
    let mut uploaded = BTreeSet::new();
    let mut next = ids();
    let mut prev = None;
    for (seq, start) in training.iter().enumerate() {
        if uploaded.insert(start.sha256)
            && let Some(content) = identities.get(&start.sha256)
        {
            state.repo.put_identity(
                tenant,
                host,
                &IdentityUpload {
                    sha256: start.sha256,
                    content: content.clone(),
                    trigger: Trigger::FirstExecution,
                    observation: None,
                    refresh: false,
                },
                LibVersion::new("0.1.0").unwrap(),
                start.time,
            );
        }
        let mut fields = json!({
            "tenant_id":tenant, "seq":seq, "event_id":next(), "ts":start.time, "outcome":"audited",
            "description":"Observed controlled process start.",
            "file":{"path":capture.native[&start.image].path, "hashes":{"sha256":start.sha256}}
        });
        if let Some(digest) = prev {
            fields["prev_hash"] = json!(digest);
        }
        let e = event("exec.decision", 1, fields);
        prev = Some(Sha256Hex::from_bytes(
            Sha256::digest(e.to_canonical_json().unwrap()).into(),
        ));
        state.events.store(tenant, host, &e).unwrap();
    }
    let body = if preference == Preference::default() {
        json!({})
    } else {
        json!({"preference":preference})
    };
    let run = every_recommendation::post(&state.routes(), "run", body).await;
    serde_json::from_value(run["stored_items"].clone()).unwrap()
}

#[tokio::test]
#[ignore = "requires predeclared Windows launches; see docs/testing.md"]
async fn replay_hosted_capture() {
    let bytes = std::fs::read(std::env::var_os("PAL_RECOMMEND_CAPTURE").unwrap()).unwrap();
    let capture = serde_json::from_slice(&bytes).unwrap();
    for row in measure(&capture).await {
        println!(
            "recommendation-smoke {} {row}",
            Sha256Hex::from_bytes(Sha256::digest(&bytes).into())
        );
    }
}

#[tokio::test]
#[ignore = "opt-in hosted pilot calibration; see docs/testing.md"]
async fn synthetic_holdout_keeps_unpaired_files_and_counts_collateral() {
    use crate::apps::fixture::{Rec, sha};
    let plan: Plan = serde_json::from_slice(PLAN).unwrap();
    let mut capture = Capture {
        schema: "palisade.recommend.hosted-capture.v2".into(),
        plan_sha256: Sha256Hex::from_bytes(Sha256::digest(PLAN).into()),
        roots: [
            ("system32".into(), r"C:\Fixture\System32".into()),
            ("program_files".into(), r"C:\Fixture\Program Files".into()),
        ]
        .into(),
        native: BTreeMap::new(),
        events: Vec::new(),
        identities: Vec::new(),
    };
    for (index, image) in plan.images.iter().enumerate() {
        let hash = sha(u8::try_from(index + 1).unwrap());
        let product = match image.path.as_str() {
            "hostname.exe" | "whoami.exe" | "findstr.exe" => "Shared suite",
            name => name,
        };
        capture.native.insert(
            image.path.clone(),
            Native {
                path: format!(r"{}\{}", capture.roots[&image.root], image.path),
                sha256: hash,
                status: "Valid".into(),
                publisher: Some("Vendor".into()),
                tbs: None,
                catalog: false,
                product: Some(product.into()),
                version: Some("1.0.0.0".into()),
            },
        );
        // The OS label alone cannot qualify a publisher recommendation.
        if image.path != "where.exe" {
            let rec = Rec::pe(hash, "exe")
                .signed("Vendor", product)
                .product("Vendor", product, "1.0.0.0");
            let mut record = json!(rec.map());
            record["path"] = json!(capture.native[&image.path].path);
            capture.identities.push(record);
        }
    }
    for phase in ["training", "held_out"] {
        for image in &plan.images {
            let count = if phase == "training" {
                image.training
            } else {
                image.held_out
            };
            for _ in 0..count {
                let pid = u32::try_from(capture.events.len() + 1).unwrap();
                capture.events.push(Start {
                    image: image.path.clone(),
                    phase: phase.into(),
                    process_path: capture.native[&image.path].path.clone(),
                    pid,
                    time: Timestamp::from_unix_micros(ts().unix_micros() + i64::from(pid)).unwrap(),
                    sha256: capture.native[&image.path].sha256,
                });
            }
        }
    }
    let rows = measure(&capture).await;
    let default = &rows[0];
    let tolerant = &rows[1];
    for row in &rows {
        assert_eq!(row["training_starts"], 12);
        assert_eq!(row["held_out_starts"], 5);
        assert_eq!(row["captured_files"], 7);
        assert_eq!(row["paired_fileid"], 6);
        assert_eq!(row["held_out_starts_with_fileid"], 4);
        assert_eq!(row["training_starts_with_trusted_fileid"], 9);
        assert_eq!(row["held_out_starts_with_trusted_fileid"], 4);
        assert_eq!(row["native_valid_signed_files"], 5);
        assert_eq!(row["bare_publisher_rules"], 0);
        assert_eq!(row["collateral_controls"], 2);
        assert_eq!(row["held_proposals"], row["proposals"]);
    }
    assert_eq!(default["newly_allowed_starts"], 4, "{default}");
    assert_eq!(default["covered_signed_files"], 4);
    assert_eq!(default["publisher_product_signed_files"], 0);
    assert_eq!(default["matched_controls"], json!([]));
    assert_eq!(tolerant["newly_allowed_starts"], 5, "{tolerant}");
    assert_eq!(tolerant["covered_signed_files"], 5);
    assert_eq!(tolerant["publisher_product_signed_files"], 4);
    assert_eq!(tolerant["matched_controls"], json!(["findstr.exe"]));
}
