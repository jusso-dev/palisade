//! Counter ingestion and hygiene reads through the production TLS listeners.
use super::*;
use palisade_policy::{
    bundle::{Body, Header, PolicyBundle, Target, TargetScope},
    model::{PolicyDocument, Timestamp as PolicyTime},
};
use palisade_proto::policy_bundle::content_hash;
use palisade_server::enrol::Published;

fn publication(
    stack: &ProductionEnrol,
    tenant: TenantId,
    group: Uuid7,
    version: u64,
    now: Timestamp,
) -> Published {
    let rule = |n| {
        json!({"id":id(n), "name":format!("Rule {n}"), "object_types":["executable"],
        "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":[format!("{n:064x}")]}},
        "action":{"type":"allow"}})
    };
    let doc: PolicyDocument = serde_json::from_value(json!({
        "schema_version":"1.0.0","policy":{"id":id(80),"revision":7,"name":"Pilot","mode":"enforce","rule_sets":[id(81)]},
        "rule_sets":[{"id":id(81),"name":"Pilot rules","kind":"allowlist","rules":[rule(82),rule(83)]}]
    })).unwrap();
    let bytes = PolicyBundle::new(
        Header::new(
            Target {
                tenant: tenant.0,
                scope: TargetScope::Group(group),
            },
            version,
            now.unix_micros(),
        ),
        Body::new(doc, vec![], Default::default()).unwrap(),
    )
    .to_bytes()
    .unwrap();
    Published {
        version,
        bundle_hash: content_hash(&bytes),
        envelope: stack.authority.sign_policy(&bytes).unwrap().into(),
    }
}

async fn read(
    keys: &CeremonyFixture,
    admin: u16,
    group: Uuid7,
    token: Option<&str>,
) -> HttpResponse {
    send(
        default_client(&keys.root_der, None),
        admin,
        &http_req(
            "GET",
            &format!("/api/v1/groups/{group}/analytics/hygiene"),
            token,
            None,
        ),
    )
    .await
    .unwrap()
}

async fn post(client: &Arc<ClientConfig>, agent: u16, report: &Value) {
    let req = http_req(
        "POST",
        "/v1/hits",
        None,
        Some(&serde_json::to_vec(report).unwrap()),
    );
    let result = send(client.clone(), agent, &req).await.unwrap();
    assert_eq!(result.status, 200, "{}", result.body);
}

fn row(report: &Value, n: u128) -> &Value {
    report["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule_id"] == json!(id(n)))
        .unwrap()
}

#[tokio::test]
async fn production_hygiene_requires_complete_group_counters_and_survives_restart() {
    let Some(f) = pg_fixture::Fixture::new("rule_hygiene").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, path) = write_ceremony_fixture("rule-hygiene", now, "asd-strict", "", admin, agent);
    let (tenant, group, sibling) = (keys.tenant, keys.group, id(42));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "hygiene").await;
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Sibling')")
        .bind(uid(tenant.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let foreign = token(&stack, TenantId(id(43)), "analytics:tenant_read".into());
    assert_eq!(read(&keys, admin, group, None).await.status, 401);
    assert_eq!(read(&keys, admin, group, Some(&reader)).await.status, 404);
    assert_eq!(read(&keys, admin, sibling, Some(&reader)).await.status, 403);
    let base = publication(&stack, tenant, group, 3, now);
    pg.publish(tenant, group, &base, now).await.unwrap();
    pg.publish(tenant, sibling, &base, now).await.unwrap();
    assert_eq!(read(&keys, admin, sibling, Some(&all)).await.status, 409);
    assert_eq!(read(&keys, admin, group, Some(&foreign)).await.status, 404);
    pg.publish(
        tenant,
        sibling,
        &publication(&stack, tenant, sibling, 4, now),
        now,
    )
    .await
    .unwrap();
    let (_, a) = enroll_test_device(&keys, admin, &keys.operator_token, group, 50).await;
    let (host_b, b) = enroll_test_device(&keys, admin, &keys.operator_token, group, 51).await;
    let (_, c) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 52).await;
    let get = async || read(&keys, admin, group, Some(&reader)).await.json();
    let missing = get().await;
    assert_eq!(missing["active_devices"], 2);
    assert_eq!(missing["unused"], 0);
    assert_eq!(row(&missing, 83)["activity"], "unknown");
    // Even corroborating reports cannot establish 90 days before enrollment.
    let enrolled = now.unix_micros().div_euclid(1_000_000);
    let pre_enrollment = json!({"policy_id":id(80),"revision":7,"at":PolicyTime(enrolled),
        "observed_since":PolicyTime(enrolled - 91 * 86400),"rules":[]});
    for client in [&a, &b] {
        post(client, agent, &pre_enrollment).await;
    }
    assert_eq!(row(&get().await, 83)["activity"], "unknown");
    clock.advance_days(91);
    let secs = clock.now().unix_micros().div_euclid(1_000_000);
    let counters = |at, rules: Value| {
        json!({"at":PolicyTime(at), "policy_id":id(80), "revision":7,
        "observed_since":PolicyTime(secs - 91*86400), "rules":rules})
    };
    let hit = |n| {
        json!({"rule_id":id(n),"hits_total":3,"hits_since_report":3,
        "last_matched_at":PolicyTime(secs-60),"distinct_objects":1,"sketch":"00".repeat(1024)})
    };
    let live_a = counters(secs, json!([hit(82)]));
    post(&a, agent, &live_a).await;
    post(&a, agent, &live_a).await;
    post(&c, agent, &counters(secs, json!([hit(83)]))).await;
    assert_eq!(row(&get().await, 83)["activity"], "unknown");
    let mut legacy = counters(secs - 10, json!([]));
    legacy.as_object_mut().unwrap().remove("observed_since");
    post(&b, agent, &legacy).await;
    assert_eq!(row(&get().await, 83)["activity"], "unknown");
    post(&b, agent, &counters(secs, json!([]))).await;

    running.shutdown().await;
    drop(stack);
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let complete = read(&keys, admin, group, Some(&reader)).await.json();
    assert_eq!(complete["policy_hash"], json!(base.bundle_hash));
    assert_eq!(complete["unused_days"], 90);
    assert_eq!(complete["unused"], 1);
    assert_eq!(row(&complete, 83)["activity"], "unused");
    assert_eq!(row(&complete, 82)["activity"], "matched");
    assert_eq!(row(&complete, 82)["usage"]["hits_90d"], 3);
    assert_eq!(row(&complete, 82)["usage"]["devices_hit"], 1);

    clock.advance_days(2);
    let stale = read(&keys, admin, group, Some(&reader)).await.json();
    assert_eq!(stale["unused"], 0);
    assert_eq!(row(&stale, 83)["activity"], "unknown");
    // Returning to a group must not resurrect evidence from the prior membership.
    let fresh = clock.now().unix_micros().div_euclid(1_000_000);
    for client in [&a, &b] {
        post(client, agent, &counters(fresh, json!([]))).await;
    }
    let get = async || read(&keys, admin, group, Some(&reader)).await.json();
    assert_eq!(row(&get().await, 83)["activity"], "unused");
    let move_to = async |target| {
        let mut tx = db
            .tenant_tx(&TenantScope::one(uid(tenant.0)))
            .await
            .unwrap();
        sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
            .bind(uid(tenant.0))
            .bind(uid(host_b.0))
            .bind(uid(target))
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    move_to(sibling).await;
    let mut queued_hit = hit(82);
    queued_hit["last_matched_at"] = json!(PolicyTime(now.unix_micros().div_euclid(1_000_000) - 1));
    post(&b, agent, &counters(fresh, json!([queued_hit]))).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let moved = read(&keys, admin, sibling, Some(&all)).await.json();
    assert_eq!(row(&moved, 82)["activity"], "unknown");
    assert_eq!(row(&moved, 82)["usage"]["hits_90d"], 0);
    move_to(group).await;
    assert_eq!(row(&get().await, 83)["activity"], "unknown");
    post(&b, agent, &counters(fresh, json!([]))).await;
    assert_eq!(row(&get().await, 83)["activity"], "unknown");
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
