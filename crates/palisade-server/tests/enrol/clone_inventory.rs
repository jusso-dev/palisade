//! Registered image linkage and compressed inventory across the enrolled listeners.

use super::*;
use axum::{body::Body, extract::Request, middleware};
use palisade_proto::comms::{
    IMAGE_ORIGIN_HEADER, ImageOrigin, compression, grpc,
    inventory::{self, MAX_INVENTORY_BODY, PATH_TEMPLATE_INVENTORY},
};
use palisade_server::enrol::EnrolStore as _;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

fn batch_body(value: Value) -> Vec<u8> {
    let batch: inventory::InventoryBatch = serde_json::from_value(value).unwrap();
    batch.validate().unwrap();
    serde_json::to_vec(&batch).unwrap()
}

#[tokio::test]
async fn five_enrolled_clones_seed_over_https_and_upload_only_their_own_grpc_delta() {
    // Measure request bodies at the authenticated listener, before zstd/protobuf decoding.
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    let dir = temp_dir("clone-inventory");
    let env = start_with_agent_routes(&dir, None, move |routes| {
        routes.layer(middleware::from_fn(
            move |req: Request, next: middleware::Next| {
                let count = count.clone();
                async move {
                    if !matches!(
                        req.uri().path(),
                        PATH_TEMPLATE_INVENTORY | "/palisade.agent.v1.AgentService/UploadInventory"
                    ) {
                        return next.run(req).await;
                    }
                    let (parts, body) = req.into_parts();
                    let bytes = axum::body::to_bytes(body, MAX_INVENTORY_BODY + 32)
                        .await
                        .unwrap();
                    count.fetch_add(bytes.len(), Ordering::Relaxed);
                    next.run(Request::from_parts(parts, Body::from(bytes)))
                        .await
                }
            },
        ))
    })
    .await;
    let (mtls, template) = enrolled(&env, 1).await;
    let tenant = env.dev.store.device(template).unwrap().tenant;
    let mut rpc = grpc_client(&mtls, env.agent).await;
    let report: grpc::CheckInReport = serde_json::from_slice(&check_in_body()).unwrap();
    assert_eq!(
        rpc.check_in(report.clone())
            .await
            .unwrap()
            .metadata()
            .get("palisade-upload")
            .unwrap(),
        "zstd"
    );

    let mut reference = BTreeMap::new();
    for line in include_str!("../../../../testdata/os-corpus/windows-x64.jsonl").lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        // Corpus contains leaf names. Use distinct replay directories for duplicate names.
        let path = format!(
            r"C:\reference\{}\{}",
            reference.len(),
            row["name"].as_str().unwrap()
        );
        reference.insert(
            path,
            (
                row["sha256"].as_str().unwrap().parse().unwrap(),
                row["ci"]["auth_sha256"]
                    .as_str()
                    .map(|s| s.parse().unwrap()),
            ),
        );
    }
    let fingerprint = inventory::template_fingerprint(
        reference
            .iter()
            .map(|(p, &(h, a))| (p.as_str(), h, a, None, Some(true), Some(false))),
    );
    let at = now();
    let generation = u64::try_from(at.unix_micros()).unwrap();
    let entries: Vec<_> = reference
        .iter()
        .map(|(path, (hash, auth))| {
            json!({
                "op": "present", "path": path, "sha256": hash, "authenticode_sha256": auth,
                "fixed_volume": true, "user_writable": false, "observed_at": at,
            })
        })
        .collect();
    let full = batch_body(json!({
        "generation": generation, "seq": 1, "kind": {"type": "snapshot", "final_batch": true},
        "entries": entries,
    }));
    let packed = compression::encode(&full, MAX_INVENTORY_BODY).unwrap();
    let receipt = rpc
        .upload_inventory(grpc::UploadBatch {
            body: Some(grpc::upload_batch::Body::ZstdJson(packed)),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(receipt.complete && !receipt.resync_required);
    let reference_bytes = received.swap(0, Ordering::Relaxed);
    let mut children = BTreeMap::new();
    let changed = reference.keys().last().unwrap();
    for (i, path) in reference.keys().take(5).enumerate() {
        let (mtls, child) = enrolled(&env, u8::try_from(i + 2).unwrap()).await;
        let mut rpc = grpc_client(&mtls, env.agent).await;
        let mut check_in = tonic::Request::new(report.clone());
        check_in.metadata_mut().insert(
            IMAGE_ORIGIN_HEADER,
            ImageOrigin::Template(template).to_string().parse().unwrap(),
        );
        rpc.check_in(check_in).await.unwrap();
        assert_eq!(
            env.dev.store.device(child).unwrap().template_id,
            Some(template)
        );
        let offer = serde_json::to_vec(&inventory::TemplateInventory {
            generation: generation + 1,
            fingerprint,
        })
        .unwrap();
        assert_eq!(
            send(mtls, env.agent, &post(PATH_TEMPLATE_INVENTORY, &offer))
                .await
                .unwrap()
                .status,
            204
        );
        let new_hash = palisade_proto::comms::repo::content_sha256(child.0.as_bytes());
        let delta = batch_body(json!({
            "generation": generation + 1, "seq": 2, "kind": {"type": "delta"},
            "entries": [
                {"op": "removed", "path": path, "observed_at": at},
                {"op": "present", "path": changed, "sha256": new_hash,
                 "fixed_volume": true, "user_writable": false, "observed_at": at},
            ],
        }));
        let receipt = rpc
            .upload_inventory(grpc::UploadBatch {
                body: Some(grpc::upload_batch::Body::CanonicalJson(delta)),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            (receipt.acked_seq, receipt.complete, receipt.resync_required),
            (2, true, false)
        );
        let sent = received.swap(0, Ordering::Relaxed);
        eprintln!(
            "clone {i}: {sent} inventory body bytes, compressed gRPC reference {reference_bytes}"
        );
        assert!(sent > 0 && sent * 100 < reference_bytes);
        assert_ne!(child, template);
        assert!(children.insert(child, (path, new_hash)).is_none());
    }
    let hashes = |id| {
        env.dev
            .inventory
            .snapshot(tenant, id)
            .unwrap()
            .files
            .into_iter()
            .map(|f| (f.path, (f.sha256, f.authenticode_sha256)))
            .collect::<BTreeMap<_, _>>()
    };
    assert_eq!(hashes(template), reference);
    for (child, (removed, hash)) in children {
        let mut expected = reference.clone();
        expected.remove(removed).unwrap();
        expected.insert(changed.clone(), (hash, None));
        assert_eq!(hashes(child), expected);
    }
    drop(rpc);
    env.running.shutdown().await;
    drop(env.dev);
    std::fs::remove_dir_all(dir).unwrap();
}
