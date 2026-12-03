//! Production HTTP listeners backed by disposable PostgreSQL and real certificates.
#[path = "authored_replay.rs"]
mod authored_replay;
#[path = "execution_fleet.rs"]
mod execution_fleet;
#[path = "file_metrics.rs"]
mod file_metrics;
#[path = "inventory_propagation.rs"]
mod inventory_propagation;
#[path = "prevalence.rs"]
mod prevalence;
#[path = "recommendation_draft.rs"]
mod recommendation_draft;
#[path = "rule_hygiene.rs"]
mod rule_hygiene;
#[path = "software_meter.rs"]
mod software_meter;

#[path = "live_readiness.rs"]
mod live_readiness;

use super::*;
use palisade_proto::events::Event;
use palisade_server::{
    db::{Database, TenantScope},
    enrol::PgEnrolStore,
    lookback::{ReadinessParams, postgres::DecisionWindow},
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use sqlx::{Executor as _, types::Uuid};
use tokio_stream::StreamExt;

fn uid(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}
fn id(n: u128) -> Uuid7 {
    Uuid7::from_bytes(*pg_fixture::id(n).as_bytes()).unwrap()
}

fn token(stack: &ProductionEnrol, tenant: TenantId, scope: String) -> String {
    actor_token(stack, tenant, scope, "test")
}

fn actor_token(stack: &ProductionEnrol, tenant: TenantId, scope: String, actor: &str) -> String {
    stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "test".into(),
                scopes: vec![scope],
                description: "test".into(),
                created_by: actor.into(),
                expires_at: None,
            },
            SystemClock.now(),
        )
        .unwrap()
        .token
        .expose()
        .clone()
}

pub(super) fn decision(
    tenant: TenantId,
    host: HostId,
    seq: u64,
    ts: i64,
    prev: Option<String>,
) -> Value {
    let mut v = json!({
        "schema_version":"1.4.0","event_id":id(u128::from(seq)+100),
        "event_type":"exec.decision","category":"execution","action":"execute","mode":"audit",
        "outcome":"audited","severity":3,"description":"Unknown executable.",
        "ts":Timestamp::from_unix_micros(ts).unwrap(), "clock_synced":true,"tenant_id":tenant,
        "host":{"id":host},"seq":seq,
        "file":{"path_normalised":"C:\\example.exe"}
    });
    if let Some(p) = prev {
        v["prev_hash"] = json!(p);
    }
    v
}

pub(super) fn upload(events: &[Value]) -> Vec<u8> {
    http_req(
        "POST",
        "/v1/events",
        None,
        Some(&serde_json::to_vec(&json!({"events":events})).unwrap()),
    )
}

async fn replay(
    keys: &CeremonyFixture,
    port: u16,
    group: Uuid7,
    until: i64,
    token: Option<&str>,
) -> HttpResponse {
    send(
        default_client(&keys.root_der, None),
        port,
        &http_req(
            "GET",
            &format!("/api/v1/groups/{group}/readiness/replay?until={until}"),
            token,
            None,
        ),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn production_event_window_survives_restart_and_isolates_membership() {
    let Some(f) = pg_fixture::Fixture::new("event_window").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let (keys, path) =
        write_ceremony_fixture("event-window", clock.now(), "asd-strict", "", admin, agent);
    let tenant = keys.tenant;
    let group = keys.group;
    let other = id(12);
    let foreign = TenantId(id(13));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "events").await;
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        uid(foreign.0),
        uid(id(14)),
        "foreign",
    )
    .await;
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Other')")
        .bind(uid(tenant.0))
        .bind(uid(other))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (device, tls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 42).await;
    for g in [group, other] {
        let policy = stack
            .authority
            .sign_quarantine_lockdown_policy(tenant, g, clock.now())
            .unwrap();
        PgEnrolStore::new(db.clone())
            .publish(tenant, g, &policy, clock.now())
            .await
            .unwrap();
    }
    let until = clock.now().unix_micros().div_euclid(1_000_000);
    let end = until * 1_000_000;
    let start = end - 14 * MICROS_PER_DAY;
    let grant = token(&stack, tenant, format!("readiness:group_read:{group}"));
    let empty = replay(&keys, admin, group, until, Some(&grant)).await;
    assert_eq!(empty.status, 200, "{}", empty.body);
    assert_eq!(
        empty.json()["decision_replay"]["devices_without_events"],
        json!([device])
    );
    assert_eq!(
        empty.json()["decision_replay"]["devices_insufficient_data"],
        1
    );
    assert_eq!(replay(&keys, admin, group, until, None).await.status, 401);
    assert_eq!(
        replay(&keys, admin, other, until, Some(&grant))
            .await
            .status,
        403
    );
    let foreign_token = token(&stack, foreign, "readiness:tenant_read".into());
    assert_eq!(
        replay(&keys, admin, group, until, Some(&foreign_token))
            .await
            .status,
        404
    );

    assert_eq!(
        empty.json()["current_inventory"],
        json!({"active_devices":1,"devices_with_completed_inventory":0})
    );
    // The shared inventory uploader commits the generation only after the final batch.
    for (seq, final_batch) in [(1, false), (2, true)] {
        let batch = json!({"generation":1, "seq":seq,
            "kind":palisade_proto::comms::inventory::BatchKind::Snapshot {final_batch},
            "entries":[{"op":"present","path":"sample.exe","sha256":"11".repeat(32),"observed_at":clock.now()}]});
        let req = http_req(
            "POST",
            "/v1/inventory",
            None,
            Some(&serde_json::to_vec(&batch).unwrap()),
        );
        assert_eq!(send(tls.clone(), agent, &req).await.unwrap().status, 200);
        let report = replay(&keys, admin, group, until, Some(&grant))
            .await
            .json();
        assert_eq!(
            report["current_inventory"]["devices_with_completed_inventory"],
            i64::from(final_batch)
        );
        assert_eq!(report["readiness_status"], "insufficient_data");
    }
    let mut batch = Vec::new();
    let mut previous = None;
    for (seq, ts) in (0..).zip([start - 1, start, end - 1, end]) {
        let v = decision(tenant, device, seq, ts, previous);
        let event = Event::from_json(&v.to_string()).unwrap();
        previous = Some(
            palisade_proto::policy_bundle::content_hash(
                event.to_canonical_json().unwrap().as_bytes(),
            )
            .to_string(),
        );
        batch.push(v);
    }
    let mut invalid = batch[3].clone();
    invalid["seq"] = json!(4);
    invalid["tenant_id"] = json!(foreign);
    batch.push(invalid);
    batch.push(decision(
        tenant,
        HostId(id(15)),
        5,
        end - 1,
        Some("ab".repeat(32)),
    ));
    let request = upload(&batch);
    let mut owner = f.owner_conn().await;
    owner
        .execute(
            "ALTER TABLE palisade.agent_event ADD CONSTRAINT reject_test_event CHECK (seq <> 2)",
        )
        .await
        .unwrap();
    assert_eq!(
        send(tls.clone(), agent, &request).await.unwrap().status,
        503
    );
    owner
        .execute("ALTER TABLE palisade.agent_event DROP CONSTRAINT reject_test_event")
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        send(tls.clone(), agent, &request),
        send(tls.clone(), agent, &request)
    );
    let mut counts = Vec::new();
    for r in [a.unwrap(), b.unwrap()] {
        assert_eq!(r.status, 200, "{}", r.body);
        let ack = r.json();
        assert_eq!(ack["acked_seq"], 5);
        assert_eq!(
            ack["rejected"],
            json!([{"seq":4,"reason":"wrong_device"},{"seq":5,"reason":"wrong_device"}])
        );
        counts.push((
            ack["stored"].as_u64().unwrap(),
            ack["duplicates"].as_u64().unwrap(),
        ));
    }
    counts.sort_unstable();
    assert_eq!(counts, [(0, 4), (4, 0)]);

    running.shutdown().await;
    drop(stack);
    db.close().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let grant = token(&stack, tenant, "readiness:tenant_read".into());
    use palisade_proto::comms::grpc::{UploadBatch, upload_batch};
    let mut rpc = common::grpc_client(&tls, agent).await;
    let retried = rpc
        .upload_events(UploadBatch {
            body: Some(upload_batch::Body::CanonicalJson(
                serde_json::to_vec(&json!({"events":batch})).unwrap(),
            )),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        (retried.acked_seq, retried.stored, retried.duplicates),
        (Some(5), 0, 4)
    );
    drop(rpc);
    let report = replay(&keys, admin, group, until, Some(&grant))
        .await
        .json();
    assert_eq!(report["decision_replay"]["totals"]["events"], 2);
    assert_eq!(
        report["decision_replay"]["devices"][0]["observation_days"],
        2
    );
    assert_eq!(
        report["decision_replay"]["devices"][0]["reasons"],
        json!(["insufficient_data"])
    );
    assert_eq!(report["readiness_status"], "insufficient_data");
    assert_eq!(
        report["decision_replay"]["devices"][0].get("unresolved_triage_items"),
        Some(&Value::Null)
    );
    assert_eq!(
        replay(&keys, admin, other, until, Some(&grant))
            .await
            .json()["decision_replay"]["totals"]["events"],
        0
    );

    let mut window = DecisionWindow::open(&db, tenant, group, until, ReadinessParams::default())
        .await
        .unwrap();
    assert_eq!(window.members(), &[device].into());
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .bind(uid(other))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut decisions = window.envelopes();
    for expected in &batch[1..=2] {
        let stored = decisions.try_next().await.unwrap().unwrap();
        let event = Event::from_json(&stored).unwrap();
        assert_eq!(
            Event::from_json(&expected.to_string())
                .unwrap()
                .to_canonical_json()
                .unwrap(),
            stored
        );
        let snapshot = palisade_proto::events::replay::snapshot(&event).unwrap();
        assert!(snapshot.facts.signers.is_none());
    }
    assert!(decisions.try_next().await.unwrap().is_none());
    drop(decisions);
    drop(window);
    assert_eq!(
        replay(&keys, admin, group, until, Some(&grant))
            .await
            .json()["decision_replay"]["totals"]["events"],
        0
    );
    let moved = replay(&keys, admin, other, until, Some(&grant))
        .await
        .json();
    assert_eq!(
        moved["decision_replay"]["devices_without_events"],
        json!([device])
    );
    let conflicted = upload(&[decision(tenant, device, 1, end - 1, Some("cc".repeat(32)))]);
    assert_eq!(
        send(tls.clone(), agent, &conflicted).await.unwrap().json()["duplicates"],
        1
    );
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let entries: Vec<(String, Vec<u8>)> = sqlx::query_as(
        "SELECT envelope,digest FROM palisade.agent_event WHERE tenant_id=$1 AND device_id=$2 ORDER BY seq"
    )
    .bind(uid(tenant.0))
    .bind(uid(device.0))
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let mut chain = Vec::new();
    for (envelope, digest) in entries {
        assert_eq!(
            digest,
            palisade_proto::policy_bundle::content_hash(envelope.as_bytes()).as_bytes()
        );
        chain.push(Event::from_json(&envelope).unwrap());
    }
    assert_eq!(chain.len(), 4);
    assert!(palisade_server::enrol::events::verify_device_chain(&chain, None).is_intact());
    tx.commit().await.unwrap();
    let new_decision = decision(tenant, device, 4, end - 1, previous);
    let mut heartbeat = decision(tenant, device, u64::MAX, end - 1, Some("ab".repeat(32)));
    heartbeat["event_type"] = json!("agent.started");
    heartbeat["category"] = json!("agent");
    heartbeat["action"] = json!("start");
    heartbeat["outcome"] = json!("info");
    heartbeat.as_object_mut().unwrap().remove("file");
    let ack = send(tls.clone(), agent, &upload(&[new_decision, heartbeat]))
        .await
        .unwrap()
        .json();
    assert_eq!(ack["stored"], 2);
    assert_eq!(ack["acked_seq"], u64::MAX);
    assert_eq!(
        replay(&keys, admin, other, until, Some(&grant))
            .await
            .json()["decision_replay"]["totals"]["events"],
        1
    );
    let revoke = http_req(
        "POST",
        &format!("/api/v1/devices/{}/revoke", device.0),
        Some(&keys.operator_token),
        None,
    );
    assert_eq!(
        send(default_client(&keys.root_der, None), admin, &revoke)
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(send(tls, agent, &request).await.unwrap().status, 403);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(foreign.0)))
        .await
        .unwrap();
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.agent_event")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(visible, 0);
    tx.commit().await.unwrap();
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
