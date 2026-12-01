//! Replay native per-digest observations through durable assignment, scoped draft,
//! and local signed publication. Test fixtures alone supply enrolled capture input.

use super::*;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use palisade_policy::{
    bundle::{BundleLimits, BundleSets, PolicyBundle},
    trace::simulate::{SimOutcome, Simulator, read_snapshots},
};
use palisade_proto::{
    events::{TenantId, Uuid7},
    pki::FixedClock,
    policy_bundle::envelope::Envelope,
};
use palisade_server::{
    apps::FileKind,
    baseline::{Baseline, Entry, InventoryFile, digest},
    enrol::{
        EnrolStore,
        dev::{DEV_GROUP, DEV_TENANT, DevServer},
    },
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt as _;

const SIGNERS: &str = include_str!("../../../../testdata/os-corpus/trust-source-signers.json");

/// Inclusion depends only on the recorded OS ProductName and file class.
/// Unknown leaf subjects stay absent, including when CompanyName is present.
fn sample(corpus: &str, arch: &str, version: u32) -> (Baseline, Value) {
    let certificates: Value = serde_json::from_str(SIGNERS).unwrap();
    let mut baseline = baseline(0x700 + u128::from(version), version);
    baseline.entries.clear();
    baseline.partial = false;
    baseline.arch = Some(arch.into());
    let mut snapshots = vec![];
    for line in corpus.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        if row["product"] != certificates["os_product_name"] {
            continue;
        }
        let name = row["name"].as_str().unwrap().to_ascii_lowercase();
        let (kind, object_type) = match name.rsplit('.').next().unwrap() {
            "exe" => (FileKind::Exe, "executable"),
            "dll" => (FileKind::Dll, "library"),
            "sys" => (FileKind::Driver, "driver"),
            _ => continue,
        };
        let signer = (row["sig_status"] == "Valid"
            && certificates["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .any(|leaf| {
                    leaf["thumbprint"] == row["signer_thumb"] && leaf["tbs"] == row["signer_tbs"]
                }))
        .then(|| certificates["subject_cn"].as_str().unwrap());
        let mut file = InventoryFile::new(row["sha256"].as_str().unwrap().parse().unwrap());
        file.facts.kind = Some(kind);
        file.facts.publisher = signer.map(str::to_owned);
        file.facts.product_name = row["product"].as_str().map(str::to_owned);
        file.facts.file_version = row["file_ver"].as_str().map(str::to_owned);
        baseline.entries.push(Entry::from_file(&file));

        snapshots.push(json!({
            "event_id":row["sha256"], "object_type":object_type,
            "facts":{"values":{"hash.sha256":row["sha256"],"meta.product_name":row["product"]},
                "signers":signer.map(|cn| vec![json!({"publisher":cn, "status":"valid",
                    "catalog":row["sig_type"]=="Catalog"})])}
        }));
    }
    baseline.entries.sort();
    baseline.digest = digest(&baseline.entries);
    (
        baseline,
        json!({"facts_schema_version":"1.0.0", "snapshots": snapshots}),
    )
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: &Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn windows_corpus_assigned_draft_and_signed_publication() {
    let Some(f) = Fixture::new("trustsim").await else {
        return;
    };
    f.migrate().await;
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let group: Uuid7 = DEV_GROUP.parse().unwrap();
    seed(
        &f,
        id(1),
        DEV_TENANT.parse().unwrap(),
        DEV_GROUP.parse().unwrap(),
        "trustsim",
    )
    .await;
    let now = baseline(0x701, 1).created_at;
    let mut dev = DevServer::create_with_clock(
        &f.dir,
        &["localhost".parse().unwrap()],
        Default::default(),
        Arc::new(FixedClock(now)),
    )
    .unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();
    let app = dev.persistent_baseline_routes(db.clone());
    let issue = |scopes| {
        dev.unlock_tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes,
                    description: "trust preview".into(),
                    created_by: "operator".into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let reader = issue(vec![
        format!("baseline:group_read:{group}"),
        "policy:read".into(),
    ]);
    let writer = issue(vec![format!("baseline:group_write:{group}")]);
    let assignment = format!("/api/v1/groups/{group}/baseline");
    let path = format!("{assignment}/trust-source");
    let read = Some(reader.token.expose().as_str());
    let write = Some(writer.token.expose().as_str());
    let baseline_only = issue(vec![format!("baseline:group_read:{group}")]);
    for (auth, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (
            Some(baseline_only.token.expose().as_str()),
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            call(&app, Method::POST, &path, auth, &Value::Null).await.0,
            status
        );
    }
    let mut policy = json!({
        "schema_version":"1.0.0", "policy":{"id":id(70).to_string(), "name":"Test policy", "mode":"enforce",
          "revision":1, "rule_sets":[id(71).to_string()]},
        "rule_sets":[{"id":id(71).to_string(),"name":"Protected","kind":"blocklist","mandatory":true,"read_only":true,
           "rules":[{"id":id(72).to_string(),"name":"Deny control","object_types":["executable","library"],
           "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":["ff".repeat(32)]}},
           "action":{"type":"deny"}}]},
            {"id":id(73).to_string(), "name":"Inactive recommendations","kind":"allowlist",
             "metadata":{"tags":["palisade:recommended"]}}]
    });
    for (corpus, arch, version, total, signer, hash) in [
        (
            include_str!("../../../../testdata/os-corpus/windows-x64.jsonl"),
            "x64",
            1,
            331,
            245,
            86,
        ),
        (
            include_str!("../../../../testdata/os-corpus/windows-arm64.jsonl"),
            "arm64",
            2,
            340,
            265,
            75,
        ),
    ] {
        let (capture, snapshots) = sample(corpus, arch, version);
        dev.baselines.save(tenant, &capture).await.unwrap();
        let (status, isolated) = call(
            &dev.baseline_routes(),
            Method::POST,
            &format!("/dev/v1/baselines/{}/trust-source", capture.id),
            None,
            &json!({"target_arch":arch}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{isolated}");
        let assign = |mode| json!({"baseline_id":capture.id,"target_arch":arch,"mode":mode});
        assert_eq!(
            call(
                &app,
                Method::PUT,
                &assignment,
                write,
                &assign("reference_only")
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, Method::POST, &path, read, &snapshots).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(
                &app,
                Method::PUT,
                &assignment,
                write,
                &assign("trust_source")
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(&app, Method::POST, &path, write, &snapshots).await.0,
            StatusCode::FORBIDDEN
        );
        if version == 1 {
            assert_eq!(
                call(&app, Method::POST, &path, read, &snapshots).await.0,
                StatusCode::CONFLICT
            );
        }
        policy["policy"]["revision"] = json!(version * 2);
        let (base, base_hash) = dev
            .publish_input(&serde_json::to_vec(&policy).unwrap())
            .unwrap();
        let (status, review) = call(&app, Method::POST, &path, read, &snapshots).await;
        assert_eq!(status, StatusCode::OK, "{review}");
        assert_eq!(
            dev.store.published(tenant, group).unwrap().bundle_hash,
            base_hash
        );
        assert_eq!(review["baseline"]["id"], json!(capture.id));
        assert_eq!(review["draft"]["base_revision"], base);
        assert_eq!(review["signer_rule_count"], 1);
        assert_eq!(review["hash_remainder_count"], hash);
        assert_eq!(review["hash_rule_count"], 5);
        assert_eq!(
            review["draft_simulation"],
            json!({"evaluated":total,"outcomes":{"allowed":total},
           "would_block":0,"signer_rule_allows":signer,"hash_rule_allows":hash})
        );

        assert_eq!(
            isolated["isolated_rule_simulation"],
            review["draft_simulation"]
        );

        // Change only the digest on a signer-covered OS image. The same allow
        // rule still matches its publisher and product, but the mandatory deny wins.
        let mut control = snapshots["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["facts"]["signers"].is_array() && s["object_type"] != "driver")
            .unwrap()
            .clone();
        control["facts"]["values"]["hash.sha256"] = json!("ff".repeat(32));
        let controls = json!({"facts_schema_version":"1.0.0","snapshots":[control]});
        let (status, negative) = call(&app, Method::POST, &path, read, &controls).await;
        assert_eq!(status, StatusCode::OK, "{negative}");
        assert_eq!(negative["draft_simulation"]["would_block"], 1);
        let doc = &review["draft"]["document"];
        assert!(
            doc["policy"]["rule_sets"]
                .as_array()
                .unwrap()
                .iter()
                .all(|id_value| id_value != &json!(id(73).to_string()))
        );
        let original: palisade_policy::model::RuleSet =
            serde_json::from_value(policy["rule_sets"][0].clone()).unwrap();
        let protected: palisade_policy::model::RuleSet =
            serde_json::from_value(doc["rule_sets"][0].clone()).unwrap();
        assert_eq!(protected, original);
        let (status, receipt) =
            call(&dev.dev_routes(), Method::POST, "/dev/v1/policy", None, doc).await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        assert_eq!(receipt["policy_version"], base + 1);
        let published = dev.store.published(tenant, group).unwrap();
        let limits = BundleLimits::DEFAULT;
        let envelope = Envelope::decode(&published.envelope, &limits).unwrap();
        let bundle = PolicyBundle::decode(envelope.payload(), &limits).unwrap();
        let validated = bundle.validate().unwrap();
        let sets = BundleSets::new(&bundle);
        let simulator = Simulator::with_library(&validated, &sets).unwrap();
        let recorded = read_snapshots(&snapshots.to_string()).unwrap();
        let decisions = simulator.decide_all(&recorded.snapshots).unwrap();
        assert_eq!(decisions.len(), total);
        assert!(
            decisions
                .iter()
                .all(|d| SimOutcome::of(d.as_ref()) == SimOutcome::Allowed)
        );
        let control = read_snapshots(&controls.to_string()).unwrap();
        let deny = simulator
            .decide_all(&control.snapshots)
            .unwrap()
            .pop()
            .unwrap()
            .unwrap();
        assert_eq!(
            deny.matched_rule().unwrap().rule_id.to_string(),
            id(72).to_string()
        );
        assert_eq!(SimOutcome::of(Some(&deny)), SimOutcome::Blocked);
    }
    db.close().await;
}
