//! Production agent upload and operator query through their TLS listeners.

use super::*;
use palisade_proto::comms::{
    grpc::{UploadBatch, upload_batch},
    inventory::{BatchKind, InventoryReply, PATH_INVENTORY},
};
use palisade_server::{
    db::Database,
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use sqlx::types::Uuid;

async fn enroll(
    keys: &CeremonyFixture,
    admin: u16,
    operator: &str,
    group: Uuid7,
    nonce: u8,
) -> (HostId, Arc<ClientConfig>) {
    let tls = default_client(&keys.root_der, None);
    let req = http_req(
        "POST",
        "/api/v1/enrol/codes",
        Some(operator),
        Some(&serde_json::to_vec(&json!({"group": group})).unwrap()),
    );
    let code = send(tls.clone(), admin, &req).await.unwrap();
    assert_eq!(code.status, 201);
    let (key, der) = LeafKey::generate().unwrap();
    let payload = EnrolPayload {
        code: Text::new(code.json()["code"].as_str().unwrap()).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![nonce; 32]).unwrap(),
        created_at: SystemClock.now(),
        facts: device_facts(&format!("inventory-{nonce}"), None, None),
        escrowed_secret: None,
    };
    let body = serde_json::to_vec(&EnrolRequest::sign(&payload, &key).unwrap()).unwrap();
    let issued = send(tls, admin, &http_req("POST", PATH_ENROL, None, Some(&body)))
        .await
        .unwrap();
    assert_eq!(issued.status, 200);
    let device: EnrolResponse = serde_json::from_str(&issued.body).unwrap();
    let chain = device.chain.iter().map(|c| c.as_bytes().to_vec()).collect();
    (
        device.device_id,
        default_client(&keys.root_der, Some((chain, &der))),
    )
}

async fn upload(tls: &Arc<ClientConfig>, agent: u16, batch: &Value) -> InventoryReply {
    let body = serde_json::to_vec(batch).unwrap();
    let req = http_req("POST", PATH_INVENTORY, None, Some(&body));
    let reply = send(tls.clone(), agent, &req).await.unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    serde_json::from_str(&reply.body).unwrap()
}

async fn ranking(tls: &Arc<ClientConfig>, admin: u16, token: &str) -> Value {
    let req = http_req("GET", "/api/v1/analytics/inventory/top", Some(token), None);
    let reply = send(tls.clone(), admin, &req).await.unwrap();
    assert_eq!(reply.status, 200);
    reply.json()
}

#[tokio::test]
async fn production_inventory_survives_restart_and_isolates_devices_by_certificate() {
    let Some(f) = pg_fixture::Fixture::new("prod_inventory").await else {
        return;
    };
    f.migrate().await;
    let [admin, agent] = free_ports();
    let (keys, path) = write_ceremony_fixture(
        "inventory",
        SystemClock.now(),
        "asd-strict",
        "",
        admin,
        agent,
    );
    let foreign = TenantId(Uuid7::from_bytes(*pg_fixture::id(2).as_bytes()).unwrap());
    let foreign_group = Uuid7::from_bytes(*pg_fixture::id(3).as_bytes()).unwrap();
    for (tenant, group, name) in [
        (keys.tenant, keys.group, "local"),
        (foreign, foreign_group, "foreign"),
    ] {
        pg_fixture::seed(
            &f,
            pg_fixture::id(1),
            Uuid::from_bytes(*tenant.0.as_bytes()),
            Uuid::from_bytes(*group.as_bytes()),
            name,
        )
        .await;
    }
    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&path, Arc::new(SystemClock), Some(&db)).await;
    let (device, mtls) = enroll(&keys, admin, &keys.operator_token, keys.group, 1).await;
    let operator = stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant: foreign,
                env: "test".into(),
                scopes: vec!["enrol:write".into(), "inventory:tenant_read".into()],
                description: "Foreign inventory".into(),
                created_by: "test".into(),
                expires_at: None,
            },
            SystemClock.now(),
        )
        .unwrap();
    let (_, foreign_mtls) = enroll(&keys, admin, operator.token.expose(), foreign_group, 2).await;
    let tls = default_client(&keys.root_der, None);
    let top = async || ranking(&tls, admin, &keys.operator_token).await;
    let now = SystemClock.now();
    let present = |name: &str, hash: &str| json!({"op":"present", "path":name, "sha256":hash, "observed_at":now});
    let row = |hash: &str| json!({"sha256":hash, "devices_present":1});
    let (old, a, b) = ("11".repeat(32), "22".repeat(32), "33".repeat(32));
    let batch = |generation, seq, kind: BatchKind, entry: Value| json!({"generation":generation, "seq":seq, "kind":kind, "entries":[entry]});
    let finished = BatchKind::Snapshot { final_batch: true };
    let first = batch(1, 1, finished, present("old.exe", &old));
    assert!(upload(&mtls, agent, &first).await.complete);
    assert_eq!(top().await, json!([row(&old)]));
    let remove = json!({"op":"removed","path":"old.exe","observed_at":now});
    let other = upload(&foreign_mtls, agent, &batch(1, 2, BatchKind::Delta, remove)).await;
    assert!(other.resync_required);
    assert_eq!(other.acked_seq, 0);
    assert_eq!(
        ranking(&tls, admin, operator.token.expose()).await,
        json!([])
    );
    assert_eq!(top().await, json!([row(&old)]));

    let staging = batch(
        2,
        1,
        BatchKind::Snapshot { final_batch: false },
        present("a.exe", &a),
    );
    let staged = upload(&mtls, agent, &staging).await;
    assert_eq!((staged.generation, staged.acked_seq), (2, 1));
    assert_eq!(top().await, json!([row(&old)]));
    running.shutdown().await;
    drop(stack);
    db.close().await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, _, _) = start_with_db(&path, Arc::new(SystemClock), Some(&db)).await;
    assert_eq!(top().await, json!([row(&old)]));
    assert_eq!(upload(&mtls, agent, &staging).await, staged);
    let final_batch = batch(2, 2, finished, present("b.exe", &b));
    let mut rpc = common::grpc_client(&mtls, agent).await;
    let commit = rpc
        .upload_inventory(UploadBatch {
            body: Some(upload_batch::Body::CanonicalJson(
                serde_json::to_vec(&final_batch).unwrap(),
            )),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(commit.complete && !commit.resync_required);
    assert_eq!((commit.generation, commit.acked_seq), (2, 2));
    let retry = upload(&mtls, agent, &final_batch).await;
    assert!(retry.complete && !retry.resync_required);
    assert_eq!(retry.acked_seq, 2);
    assert_eq!(top().await, json!([row(&a), row(&b)]));

    let delta = batch(
        2,
        3,
        BatchKind::Delta,
        json!({"op":"removed","path":"A.EXE","observed_at":now}),
    );
    let ack = upload(&mtls, agent, &delta).await;
    assert_eq!(ack.acked_seq, 3);
    assert_eq!(upload(&mtls, agent, &delta).await, ack);
    assert_eq!(top().await, json!([row(&b)]));

    let revoke = http_req(
        "POST",
        &format!("/api/v1/devices/{}/revoke", device.0),
        Some(&keys.operator_token),
        None,
    );
    assert_eq!(send(tls.clone(), admin, &revoke).await.unwrap().status, 200);
    let denied = http_req(
        "POST",
        PATH_INVENTORY,
        None,
        Some(&serde_json::to_vec(&batch(3, 1, finished, present("new.exe", &a))).unwrap()),
    );
    assert_eq!(send(mtls, agent, &denied).await.unwrap().status, 403);
    assert_eq!(top().await, json!([]));
    drop(rpc);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
