//! A bulk retirement is a review document against a verified base, never a publication.
use super::*;

#[tokio::test]
async fn retires_one_proven_selection_with_attribution_and_atomic_retries() {
    let Some(f) = pg_fixture::Fixture::new("retire").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, path) = write_ceremony_fixture("retire", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "retire").await;
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let mut source = policy();
    source.policy.metadata.ticket_ref = Some("CHG-1".into());
    let mut protected = source.rule_sets[0].clone();
    protected.read_only = true;
    protected.id.0 = id(84);
    protected.name = "Protected".into();
    protected.rules.truncate(1);
    protected.rules[0].id.0 = id(85);
    source.policy.rule_sets.push(protected.id);
    source.rule_sets.push(protected);
    let base = publication(&stack, tenant, group, 5, now, source.clone());
    pg.publish(tenant, group, &base, now).await.unwrap();
    let (_, device) = enroll_test_device(&keys, admin, &keys.operator_token, group, 50).await;
    let writer = actor_token(&stack, tenant, format!("policy:group_draft:{group}"), "Ada");
    let reader = token(&stack, tenant, format!("policy:group_read:{group}"));
    let foreign = token(&stack, TenantId(id(66)), "policy:tenant_draft".into());
    let other = token(&stack, tenant, format!("policy:group_draft:{}", id(67)));
    let change = id(77);
    let request = json!({"change_id":change, "base_hash":base.bundle_hash, "source":source,
        "rules":[id(82),id(83)], "reason":"Quarterly review"});
    let route = format!("/api/v1/groups/{group}/analytics/hygiene/retire");
    let client = default_client(&keys.root_der, None);
    let draft = async |token: Option<&str>, body: &Value| {
        send(
            client.clone(),
            admin,
            &http_req(
                "POST",
                &route,
                token,
                Some(&serde_json::to_vec(body).unwrap()),
            ),
        )
        .await
        .unwrap()
    };
    let review = async |id: Uuid7, token: &str| {
        send(
            client.clone(),
            admin,
            &http_req("GET", &format!("{route}/{id}"), Some(token), None),
        )
        .await
        .unwrap()
    };
    assert_eq!(draft(None, &request).await.status, 401);
    for token in [&reader, &other] {
        assert_eq!(draft(Some(token), &request).await.status, 403);
    }
    assert_eq!(draft(Some(&foreign), &request).await.status, 404);
    let write = async |req: &Value| draft(Some(&writer), req).await;
    assert_eq!(write(&request).await.status, 409);
    let mut spoofed = request.clone();
    spoofed["actor"] = json!("another operator");
    assert_eq!(write(&spoofed).await.status, 422);
    let start = now.unix_micros().div_euclid(1_000_000) + 1;
    clock.advance_days(91);
    let seconds = || clock.now().unix_micros().div_euclid(1_000_000);
    let mut counters = json!({"policy_id":id(80),"revision":7,"at":PolicyTime(seconds()-1),
        "observed_since":PolicyTime(start),"rules":[]});
    post(&device, agent, &counters).await;
    assert_eq!(write(&request).await.status, 409, "unbound legacy evidence");
    counters["at"] = json!(PolicyTime(seconds()));
    counters["bundle_hash"] = json!("ab".repeat(32));
    post(&device, agent, &counters).await;
    assert_eq!(
        write(&request).await.status,
        409,
        "different bundle at same revision"
    );

    clock.advance_days(90);
    counters["bundle_hash"] = json!(base.bundle_hash);
    counters["at"] = json!(PolicyTime(seconds() - 1));
    post(&device, agent, &counters).await;
    assert_eq!(write(&request).await.status, 409, "one second short");
    counters["at"] = json!(PolicyTime(seconds()));
    post(&device, agent, &counters).await;
    for (key, value, expected) in [
        ("rules", json!([id(82), id(85)]), 400),
        ("rules", json!([id(82), id(88)]), 409),
        ("base_hash", json!("cd".repeat(32)), 409),
    ] {
        let mut bad = request.clone();
        bad[key] = value;
        assert_eq!(write(&bad).await.status, expected);
    }
    let mut wrong = request.clone();
    wrong.as_object_mut().unwrap().remove("source");
    assert_eq!(
        write(&wrong).await.status,
        409,
        "envelope lacks authored metadata"
    );
    wrong = request.clone();
    wrong["source"]["policy"]["metadata"]["ticket_ref"] = json!("CHG-2");
    assert_eq!(write(&wrong).await.status, 409, "governance digest");
    wrong = request.clone();
    wrong["source"]["policy"]["revision"] = json!(8);
    assert_eq!(write(&wrong).await.status, 409);
    assert_eq!(review(change, &reader).await.status, 404);

    // A deferred failure fires at COMMIT, after both draft and audit have been written.
    let mut owner = f.owner_conn().await;
    owner
        .execute(
            "CREATE FUNCTION palisade.fail_retire() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'injected commit failure'; END $$",
        )
        .await
        .unwrap();
    owner
        .execute(
            "CREATE CONSTRAINT TRIGGER fail_retire AFTER INSERT ON palisade.group_retirement
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION palisade.fail_retire()",
        )
        .await
        .unwrap();
    let failed = write(&request).await;
    assert_eq!(failed.status, 503, "{}", failed.body);
    assert_eq!(review(change, &reader).await.status, 404);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    owner
        .execute("DROP TRIGGER fail_retire ON palisade.group_retirement")
        .await
        .unwrap();
    let (one, two) = tokio::join!(write(&request), write(&request));
    assert_eq!(one.status, 200, "{}", one.body);
    assert_eq!(two.status, 200, "{}", two.body);
    let saved = one.json();
    assert_eq!(two.json(), saved);
    assert_eq!(review(change, &reader).await.json(), saved);
    assert_eq!(saved["tenant_id"], json!(tenant));
    assert_eq!(saved["group_id"], json!(group));
    assert_eq!(saved["base_hash"], json!(base.bundle_hash));
    assert_eq!(saved["document"]["policy"]["revision"], 8);
    assert_eq!(
        saved["document"]["policy"]["metadata"]["ticket_ref"],
        "CHG-1"
    );
    assert_eq!(saved["change"]["actor"], "Ada");
    assert_eq!(saved["change"]["reason"], "Quarterly review");
    assert!(saved["token_id"].is_string());
    assert_eq!(saved["unused_days"], 90);
    assert_eq!(saved["change"]["changes"].as_array().unwrap().len(), 2);
    let doc: PolicyDocument = serde_json::from_value(saved["document"].clone()).unwrap();
    for rule in &doc.rule_sets[0].rules {
        assert!(!rule.enabled);
        assert_eq!(rule.metadata.last_reviewed_by.as_deref(), Some("Ada"));
    }
    assert_eq!(doc.rule_sets[1], source.rule_sets[1]);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    let mut different = request.clone();
    different["rules"] = json!([id(83)]);
    assert_eq!(write(&different).await.status, 409);

    // Stop the authenticated hit at COMMIT while it holds the shared evidence lock.
    // A new review must wait, then see the match and reject the whole selection.
    clock.advance_days(1);
    counters["at"] = json!(PolicyTime(seconds()));
    counters["rules"] = json!([{"rule_id":id(82), "hits_total":1, "hits_since_report":1,
        "last_matched_at":PolicyTime(seconds()), "distinct_objects":1, "sketch":"00".repeat(1024)}]);
    owner
        .execute(
            "CREATE FUNCTION palisade.pause_hit() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(76123); RETURN NEW; END $$",
        )
        .await
        .unwrap();
    owner
        .execute(
            "CREATE CONSTRAINT TRIGGER pause_hit AFTER INSERT ON palisade.rule_hit_report
            DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION palisade.pause_hit()",
        )
        .await
        .unwrap();
    owner
        .execute("SELECT pg_advisory_lock(76123)")
        .await
        .unwrap();
    let ingest = tokio::spawn(async move { post(&device, agent, &counters).await });
    let mut observer = f.superuser_db_conn().await;
    let mut waiters = async |expected: i64| {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_locks
                    WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database())
                    AND locktype='advisory' AND NOT granted",
                )
                .fetch_one(&mut observer)
                .await
                .unwrap();
                if count >= expected {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("expected requests waiting on the hit and evidence fences");
    };
    waiters(1).await;
    let mut fresh = request.clone();
    fresh["change_id"] = json!(id(78));
    let (result, ()) = tokio::join!(write(&fresh), async {
        waiters(2).await;
        owner
            .execute("SELECT pg_advisory_unlock(76123)")
            .await
            .unwrap();
        ingest.await.unwrap();
    });
    assert_eq!(result.status, 409);
    assert_eq!(review(id(78), &reader).await.status, 404);
    assert_eq!(write(&request).await.json(), saved);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    let foreign_reader = token(&stack, TenantId(id(66)), "policy:tenant_read".into());
    assert_eq!(review(change, &foreign_reader).await.status, 404);
    // Even a trusted, correctly hashed bundle stored under the wrong group is not a base.
    let wrong_group = publication(&stack, tenant, id(67), 6, clock.now(), source);
    pg.publish(tenant, group, &wrong_group, clock.now())
        .await
        .unwrap();
    fresh["base_hash"] = json!(wrong_group.bundle_hash);
    fresh["rules"] = json!([id(83)]);
    let rejected = write(&fresh).await;
    assert_eq!(rejected.status, 409);
    assert!(
        rejected.json()["detail"]
            .as_str()
            .unwrap()
            .contains("signed base")
    );
    assert_eq!(write(&request).await.json(), saved);
    drop(observer);
    running.shutdown().await;
    drop(stack);
    let (restarted, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let reader = token(&stack, tenant, format!("policy:group_read:{group}"));
    assert_eq!(review(change, &reader).await.json(), saved);
    restarted.shutdown().await;
    drop(owner);
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
