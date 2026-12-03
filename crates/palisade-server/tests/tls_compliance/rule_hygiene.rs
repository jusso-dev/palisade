//! Counter ingestion and hygiene reads through the production TLS listeners.
#[path = "retirement.rs"]
mod retirement;

use super::*;
use palisade_policy::{
    bundle::{Body, Header, PolicyBundle, SourceRevisions, Target, TargetScope},
    model::{PolicyDocument, Timestamp as PolicyTime},
};
use palisade_proto::policy_bundle::content_hash;
use palisade_server::enrol::Published;

fn policy() -> PolicyDocument {
    let rule = |n| {
        json!({"id":id(n), "name":format!("Rule {n}"), "object_types":["executable"],
        "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":[format!("{n:064x}")]}},
        "action":{"type":"allow"}})
    };
    serde_json::from_value(json!({
        "schema_version":"1.0.0","policy":{"id":id(80),"revision":7,"name":"Pilot","mode":"enforce","rule_sets":[id(81)]},
        "rule_sets":[{"id":id(81),"name":"Pilot rules","kind":"allowlist","rules":[rule(82),rule(83)]}]
    })).unwrap()
}

fn publication(
    stack: &ProductionEnrol,
    tenant: TenantId,
    group: Uuid7,
    version: u64,
    now: Timestamp,
    doc: PolicyDocument,
) -> Published {
    let sources = SourceRevisions {
        policies: vec![(doc.policy.id, doc.policy.revision)],
        ..Default::default()
    };
    let bytes = PolicyBundle::new(
        Header::new(
            Target {
                tenant: tenant.0,
                scope: TargetScope::Group(group),
            },
            version,
            now.unix_micros(),
        ),
        Body::new(doc, vec![], sources).unwrap(),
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
    let base = publication(&stack, tenant, group, 3, now, policy());
    pg.publish(tenant, group, &base, now).await.unwrap();
    pg.publish(tenant, sibling, &base, now).await.unwrap();
    assert_eq!(read(&keys, admin, sibling, Some(&all)).await.status, 409);
    assert_eq!(read(&keys, admin, group, Some(&foreign)).await.status, 404);
    pg.publish(
        tenant,
        sibling,
        &publication(&stack, tenant, sibling, 4, now, policy()),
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

#[tokio::test]
async fn stale_requires_review_dates_from_the_exact_publication() {
    use palisade_policy::model::{Date, Mode};
    let Some(f) = pg_fixture::Fixture::new("review_dates").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let pg = PgEnrolStore::new(db.clone());
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, config) =
        write_ceremony_fixture("review-dates", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "hygiene").await;
    let (running, stack, _) = start_with_db(&config, clock.clone(), Some(&db)).await;
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let publisher = token(&stack, tenant, format!("policy:group_publish:{group}"));
    let editor = token(&stack, tenant, format!("policy:group_configure:{group}"));
    let api = async |method, resource, grant: &str, body: Value| {
        send(
            default_client(&keys.root_der, None),
            admin,
            &http_req(
                method,
                &format!("/api/v1/groups/{group}/{resource}"),
                Some(grant),
                Some(&serde_json::to_vec(&body).unwrap()),
            ),
        )
        .await
        .unwrap()
    };
    assert_eq!(
        api(
            "PUT",
            "policy/readiness-gate",
            &editor,
            json!({"require_readiness_for_enforce":false,"expected_revision":0,"reason":"Pilot"})
        )
        .await
        .status,
        200
    );
    let mut doc = policy();
    doc.policy.mode = Mode::Audit;
    let secs = now.unix_micros().div_euclid(1_000_000);
    doc.policy.mode_options.time_box = serde_json::from_value(json!({
        "mode":"learning", "from":PolicyTime(secs-60), "until":PolicyTime(secs+2*86400), "reason":"Pilot inventory"
    })).unwrap();
    let today = Date(now.unix_micros().div_euclid(MICROS_PER_DAY));
    doc.rule_sets[0].rules[0].metadata.review_by = Some(today);
    doc.rule_sets[0].rules[1].metadata.created_at = Some(PolicyTime(secs));
    let base = publication(&stack, tenant, group, 10, now, doc.clone());
    pg.publish(tenant, group, &base, now).await.unwrap();
    let report = async || read(&keys, admin, group, Some(&reader)).await.json();
    let unknown = report().await;
    assert_eq!(
        unknown["unassessed_flags"],
        json!(["stale", "risky_coverage"])
    );
    assert_eq!(row(&unknown, 82)["review_due"], Value::Null);

    doc.policy.mode = Mode::Enforce;
    doc.policy.revision += 1;
    let promote = async |draft: &PolicyDocument| {
        api(
            "POST",
            "policy/enforce",
            &publisher,
            json!({"base_hash":base.bundle_hash,"draft":draft,"reason":"Pilot"}),
        )
        .await
    };
    let mut wrong = doc.clone();
    wrong.policy.revision += 1;
    assert_eq!(promote(&wrong).await.status, 422);
    wrong = doc.clone();
    wrong.rule_sets[0].rules[0].metadata.review_by = Some(Date(today.0 - 10));
    assert_eq!(promote(&wrong).await.status, 422);
    assert_eq!(report().await, unknown);
    let result = promote(&doc).await;
    assert_eq!(result.status, 200, "{}", result.body);
    let published = pg.published(tenant, group).await.unwrap().unwrap();
    let current = report().await;
    assert_eq!(current["policy_hash"], json!(published.bundle_hash));
    assert_eq!(current["unassessed_flags"], json!(["risky_coverage"]));
    assert_eq!(row(&current, 82)["review_due"], json!(today));
    assert_eq!(row(&current, 82)["flags"], json!([]));
    assert_eq!(row(&current, 83)["review_due"], json!(Date(today.0 + 365)));
    pg.publish(tenant, group, &published, now).await.unwrap(); // exact retry
    clock.advance_days(1);
    running.shutdown().await;
    let (running, stack, _) = start_with_db(&config, clock.clone(), Some(&db)).await;
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let report = async || read(&keys, admin, group, Some(&reader)).await.json();
    let overdue = report().await;
    assert_eq!(row(&overdue, 82)["flags"], json!(["stale"]));
    assert_eq!(row(&overdue, 83)["flags"], json!([]));
    assert_eq!(
        pg.published(tenant, group).await.unwrap().unwrap(),
        published
    );

    let publisher = token(&stack, tenant, format!("policy:group_publish:{group}"));
    let ended = api(
        "POST",
        "policy/learning/end",
        &publisher,
        json!({
            "base_hash":published.bundle_hash, "reason":"Pilot complete"
        }),
    )
    .await;
    assert_eq!(ended.status, 200, "{}", ended.body);
    let restored = report().await;
    assert_eq!(restored["policy_hash"], ended.json()["bundle_hash"]);
    assert_eq!(restored["rules"], overdue["rules"]);
    doc.policy.revision += 1;
    // Reuse the restored policy revision and rule IDs in a different signed publication.
    doc.policy.mode_options.time_box = None;
    doc.policy.mode = Mode::Audit;
    doc.rule_sets[0].rules[1].metadata.created_at = None;
    let next = publication(&stack, tenant, group, 13, clock.now(), doc.clone());
    pg.publish(tenant, group, &next, clock.now()).await.unwrap();
    let unknown = report().await;
    assert_eq!(
        unknown["unassessed_flags"],
        json!(["stale", "risky_coverage"])
    );
    assert!(row(&unknown, 82)["review_due"].is_null());
    assert_eq!(row(&unknown, 82)["flags"], json!([]));
    doc.policy.mode = Mode::Enforce;
    doc.policy.revision += 1;
    let result = api(
        "POST",
        "policy/enforce",
        &publisher,
        json!({
            "base_hash":next.bundle_hash, "draft":doc, "reason":"New rollout"
        }),
    )
    .await;
    assert_eq!(result.status, 200, "{}", result.body);
    let mixed = report().await;
    assert_eq!(
        mixed["unassessed_flags"],
        json!(["stale", "risky_coverage"])
    );
    assert_eq!(row(&mixed, 82)["flags"], json!(["stale"]));
    assert!(row(&mixed, 83)["review_due"].is_null());
    assert_eq!(row(&mixed, 83)["flags"], json!([]));
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

fn advisory_catalogue(version: &str, affected: &str) -> palisade_server::catalogue::Catalogue {
    let mut source: Value = serde_json::from_str(include_str!(
        "../../../../docs/examples/catalogue/catalogue.json"
    ))
    .unwrap();
    source["version"] = json!(version);
    let editor = &mut source["entries"][0];
    editor["advisories"] = json!([{"cpe":editor["cpe"][0], "cve":"CVE-2025-1001",
        "cvss_tenths":91, "first":affected, "last":affected}]);
    serde_json::from_value(source).unwrap()
}

#[tokio::test]
async fn risky_coverage_uses_accepted_advisories_and_current_group_files() {
    use super::live_readiness::post_agent;
    use palisade_server::{
        apps::{ApplicationStore as _, PgApplications},
        catalogue::store::Store,
    };
    let Some(f) = pg_fixture::Fixture::new("hygiene_risk").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, path) = write_ceremony_fixture("hygiene-risk", now, "asd-strict", "", admin, agent);
    let (tenant, group, sibling) = (keys.tenant, keys.group, id(42));
    let foreign = TenantId(id(43));
    let foreign_group = id(44);
    for (owner, target, name) in [
        (tenant, group, "hygiene"),
        (foreign, foreign_group, "foreign"),
    ] {
        pg_fixture::seed(&f, pg_fixture::id(1), uid(owner.0), uid(target), name).await;
    }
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
    let base = publication(&stack, tenant, group, 3, now, policy());
    pg.publish(tenant, group, &base, now).await.unwrap();
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let (_, local) = enroll_test_device(&keys, admin, &keys.operator_token, group, 20).await;
    let (_, other) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 21).await;
    let foreign_admin = token(&stack, foreign, "enrol:write".into());
    let (_, abroad) = enroll_test_device(&keys, admin, &foreign_admin, foreign_group, 22).await;
    let (affected, fixed) = (format!("{:064x}", 82), format!("{:064x}", 83));
    let get = async || {
        let result = read(&keys, admin, group, Some(&reader)).await;
        assert_eq!(result.status, 200, "{}", result.body);
        result.json()
    };
    let risk = |values: &Value| {
        values
            .as_array()
            .unwrap()
            .contains(&json!("risky_coverage"))
    };
    let check = |report: &Value, first, second, unknown| {
        assert_eq!(risk(&row(report, 82)["flags"]), first, "{report}");
        assert_eq!(risk(&row(report, 83)["flags"]), second, "{report}");
        assert_eq!(risk(&report["unassessed_flags"]), unknown, "{report}");
    };
    let present = |hash: &str| json!({"op":"present","path":format!("{hash}.exe"),"sha256":hash,"observed_at":now});
    let inventory = |generation, seq, done, entries: Vec<Value>| {
        json!({"generation":generation,"seq":seq,
        "kind":{"type":"snapshot","final_batch":done},"entries":entries})
    };
    let identity = |hash: &str, version: &str, lib: &str| {
        json!({"identities":[{"sha256":hash,"trigger":"inventory",
        "content":{"schema":"fileid.v1","library_version":lib,"content_sha256":hash,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}},
        "signing_state":{"status":"computed","value":{"state":"trusted","signer":{"publisher_name":"Example Org"}}},
        "pe":{"status":"computed","value":{"version":{"product_name":"Example Editor","product_version":version}}}}}]})
    };
    let store = Store::postgres(db.clone());
    let update = async |owner, version: &str, product: &str, accept| {
        let mut snap = store.read(owner).await.unwrap();
        snap.state
            .stage(advisory_catalogue(version, product))
            .unwrap();
        if accept {
            snap.state.accept("reviewer").unwrap();
        }
        assert!(store.save(owner, snap).await.unwrap().is_some());
    };
    update(foreign, "1.0.0", "2", true).await;
    update(tenant, "1.0.0", "1", false).await;
    post_agent(
        &other,
        agent,
        "/v1/inventory",
        inventory(1, 1, true, vec![present(&affected)]),
    )
    .await;
    post_agent(
        &other,
        agent,
        "/v1/repo/identities",
        identity(&affected, "1", "1.0.0"),
    )
    .await;
    post_agent(
        &local,
        agent,
        "/v1/inventory",
        inventory(1, 1, true, vec![present(&fixed)]),
    )
    .await;
    post_agent(
        &abroad,
        agent,
        "/v1/repo/identities",
        identity(&fixed, "1", "1.0.0"),
    )
    .await;
    check(&get().await, false, false, true); // Pending tenant catalogue.
    let mut snap = store.read(tenant).await.unwrap();
    snap.state.accept("reviewer").unwrap();
    assert!(store.save(tenant, snap).await.unwrap().is_some());
    check(&get().await, false, false, true); // Only the foreign tenant knows this identity.
    post_agent(
        &local,
        agent,
        "/v1/repo/identities",
        identity(&fixed, "2", "1.0.0"),
    )
    .await;
    check(&get().await, false, false, false); // In-range file lives only in the sibling.
    post_agent(
        &local,
        agent,
        "/v1/inventory",
        inventory(2, 1, false, vec![present(&affected)]),
    )
    .await;
    check(&get().await, false, false, false); // Staging has not replaced generation 1.
    post_agent(
        &local,
        agent,
        "/v1/inventory",
        inventory(2, 2, true, vec![present(&fixed)]),
    )
    .await;
    update(tenant, "2.0.0", "2", false).await;
    check(&get().await, true, false, false); // Pending update cannot replace accepted risk.
    running.shutdown().await;
    drop(stack);

    let (running, stack, _) = start_with_db(&path, clock, Some(&db)).await;
    let reader = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let get = async || read(&keys, admin, group, Some(&reader)).await.json();
    let restored = get().await;
    assert_eq!(restored["policy_hash"], json!(base.bundle_hash));
    assert_eq!(
        restored["risky_coverage_source"],
        "catalogue_version_advisories"
    );
    check(&restored, true, false, false);
    let (_, new_member) = enroll_test_device(&keys, admin, &keys.operator_token, group, 23).await;
    check(&get().await, true, false, true); // Partial inventory preserves a confirmed hit.
    post_agent(
        &new_member,
        agent,
        "/v1/inventory",
        inventory(1, 1, true, vec![]),
    )
    .await;
    check(&get().await, true, false, false);
    assert!(
        PgApplications::new(db.clone())
            .list(tenant)
            .await
            .unwrap()
            .is_empty()
    );
    let mut doc = policy();
    doc.policy.revision += 1;
    // Keep each ID, but switch which file it allows in the new signed revision.
    let rules = &mut doc.rule_sets[0].rules;
    let (a, b) = rules.split_at_mut(1);
    std::mem::swap(&mut a[0].match_, &mut b[0].match_);
    let next = publication(&stack, tenant, group, 4, now, doc);
    pg.publish(tenant, group, &next, now).await.unwrap();
    let changed = get().await;
    assert_eq!(changed["revision"], 8);
    check(&changed, false, true, false);
    let mut snap = store.read(tenant).await.unwrap();
    snap.state.accept("reviewer").unwrap();
    assert!(store.save(tenant, snap).await.unwrap().is_some());
    check(&get().await, true, false, false);
    post_agent(
        &local,
        agent,
        "/v1/repo/identities",
        identity(&affected, "1-preview", "1.1.0"),
    )
    .await;
    check(&get().await, true, false, true); // Known hit survives the other file's unknown version.
    let delta = json!({"generation":2,"seq":3,"kind":{"type":"delta"},
        "entries":[{"op":"removed","path":format!("{fixed}.exe"),"observed_at":now}]});
    post_agent(&local, agent, "/v1/inventory", delta).await;
    check(&get().await, false, false, true); // A removed file's identity still exists in the repository.
    // A hash match is verified, but a parent-process condition needs execution evidence.
    post_agent(
        &local,
        agent,
        "/v1/repo/identities",
        identity(&affected, "2", "1.2.0"),
    )
    .await;
    let mut scoped = policy();
    scoped.policy.revision = 9;
    scoped.rule_sets[0].rules[1].match_ = serde_json::from_value(json!({"all":[
        {"criterion":{"field":"hash.sha256","operator":"equals","values":[affected]}},
        {"criterion":{"field":"parent.hash_sha256","operator":"equals","values":[fixed]}}
    ]}))
    .unwrap();
    pg.publish(
        tenant,
        group,
        &publication(&stack, tenant, group, 5, now, scoped),
        now,
    )
    .await
    .unwrap();
    check(&get().await, true, false, true);
    let mut snap = store.read(tenant).await.unwrap();
    snap.state.enabled = false;
    assert!(store.save(tenant, snap).await.unwrap().is_some());
    check(&get().await, false, false, true);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
