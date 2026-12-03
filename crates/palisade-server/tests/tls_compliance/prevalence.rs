//! Independent cohort ledger, submitted over enrolled mTLS and read over operator HTTPS.
use super::*;
use palisade_proto::comms::inventory::BatchKind;
use software_meter::{application, ingest, sequence, stamp, summary};

pub(super) fn identity(
    hash: &str,
    leaf: &str,
    product: &str,
    version: Option<&str>,
    trusted: bool,
) -> Value {
    json!({"sha256":hash, "trigger":"inventory", "content":{
        "schema":"fileid.v1", "library_version":"1.0.0", "content_sha256":hash,
        "signing_state":{"status":"computed","value":{"state":if trusted {"trusted"} else {"untrusted"},
            "signer":{"publisher_name":"Same display name","product_name":product,
                      "leaf":{"tbs_hash_sha256":leaf}, "pca":{"tbs_hash_sha256":"cc".repeat(32)}}}},
        "pe":{"status":"computed","value":{"version":{"file_version":version}}}
    }})
}

pub(super) async fn read(
    keys: &CeremonyFixture,
    admin: u16,
    group: Option<Uuid7>,
    grant: Option<&str>,
    target: &Value,
) -> HttpResponse {
    post(keys, admin, group, grant, "", target).await
}

async fn post(
    keys: &CeremonyFixture,
    admin: u16,
    group: Option<Uuid7>,
    grant: Option<&str>,
    suffix: &str,
    body: &Value,
) -> HttpResponse {
    let path = group.map_or_else(
        || "/api/v1/analytics/prevalence".to_owned(),
        |g| format!("/api/v1/groups/{g}/analytics/prevalence"),
    );
    send(
        default_client(&keys.root_der, None),
        admin,
        &http_req(
            "POST",
            &format!("{path}{suffix}"),
            grant,
            Some(&serde_json::to_vec(body).unwrap()),
        ),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn production_prevalence_scopes_distinct_hosts_users_and_versions() {
    let Some(f) = pg_fixture::Fixture::new("prevalence").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now().unix_micros().div_euclid(1_000_000) * 1_000_000;
    let clock = Arc::new(MutableClock::new(stamp(now)));
    let (keys, path) =
        write_ceremony_fixture("prevalence", clock.now(), "asd-strict", "", admin, agent);
    let (tenant, home, sibling, foreign, foreign_group) =
        (keys.tenant, keys.group, id(35), TenantId(id(36)), id(37));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(home), "home").await;
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        uid(foreign.0),
        uid(foreign_group),
        "foreign",
    )
    .await;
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
    let (a, tls) = enroll_test_device(&keys, admin, &keys.operator_token, home, 41).await;
    let (b, btls) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 42).await;
    let foreign_grant = token(&stack, foreign, "enrol:write".into());
    let (c, ctls) = enroll_test_device(&keys, admin, &foreign_grant, foreign_group, 43).await;
    let [one, two, three, unknown] = ["01", "02", "03", "04"].map(|s| s.repeat(32));
    let cert = "aa".repeat(32);
    let leaf = json!({"by":"publisher","certificate":"leaf","tbs_sha256":cert});
    let pca = json!({"by":"publisher","certificate":"pca","tbs_sha256":"cc".repeat(32)});
    let mut editor = pca.clone();
    editor["product"] = json!("Editor");
    let app = json!({"by":"application","id":id(74)});
    application(
        &db,
        tenant,
        id(74),
        &[one.clone(), two.clone(), three.clone(), unknown.clone()],
    )
    .await;
    let other_app = json!({"by":"application","id":id(75)});
    let extra = "05".repeat(32);
    application(&db, tenant, id(75), std::slice::from_ref(&extra)).await;
    let mut first_identity = identity(&one, &cert, "Editor", Some("1"), true);
    first_identity["content"]["pe"]["value"]["version"]["product_version_quad"] = json!("1.3");
    let identities = json!({"identities":[first_identity,
        identity(&two,&cert.to_uppercase(),"Editor",Some("1"),true),
        identity(&three,&"bb".repeat(32),"Viewer",Some("2"),true),
        identity(&unknown,&cert,"Editor",None,false)]});
    // Hashes can be enriched after their executions arrive.
    let event = |t, d, hash: &str, count, at| {
        let mut ev = summary(t, d, count, at, at);
        ev["file"]["hashes"] = json!({"sha256":hash});
        ev
    };
    let mut events = vec![
        event(tenant, a, &one, 3, now),
        event(tenant, a, &two, 2, now - 2 * MICROS_PER_DAY),
        event(tenant, a, &two, 3, now - 2 * MICROS_PER_DAY + 1),
        event(tenant, a, &unknown, 11, now),
    ];
    sequence(&mut events);
    ingest(&tls, agent, &events, 4).await;
    ingest(&tls, agent, &events, 0).await;
    let mut sibling_event = event(tenant, b, &three, 7, now - 8 * MICROS_PER_DAY);
    sibling_event["user"] = json!({"sid":"S-1-5-21-777"});
    ingest(&btls, agent, &[sibling_event], 1).await;
    ingest(&ctls, agent, &[event(foreign, c, &one, 97, now)], 1).await;
    let put = async |client: &Arc<ClientConfig>, body| {
        live_readiness::post_agent(client, agent, "/v1/repo/identities", body).await
    };
    assert_eq!(put(&tls, identities.clone()).await["stored"], 4);
    assert_eq!(put(&tls, identities).await["already_known"], 4);
    assert_eq!(
        put(
            &ctls,
            json!({"identities":[identity(&one,&cert,"Editor",Some("foreign"),true)]})
        )
        .await["stored"],
        1
    );
    let copy = |path: &str, hash: &str| json!({"op":"present","path":path,"sha256":hash,"observed_at":stamp(now)});
    let batch = |seq, kind: BatchKind, entries| json!({"generation":1,"seq":seq,"kind":kind,"entries":entries});
    let snapshot = |final_batch| BatchKind::Snapshot { final_batch };
    let upload = super::super::inventory::upload;
    let staged = batch(
        1,
        snapshot(false),
        json!([copy("one", &one), copy("alias", &one), copy("two", &two)]),
    );
    upload(&tls, agent, &staged).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let get = async |g, grant, target: &Value| read(&keys, admin, g, grant, target).await;
    assert_eq!(
        get(None, Some(&all), &leaf).await.json()["device_count_present"],
        0
    );
    let rank = async |g, grant, target: &Value| post(&keys, admin, g, grant, "/top", target).await;
    let applications = json!({"by":"application"});
    let leaves = json!({"by":"publisher","certificate":"leaf"});
    let pcas = json!({"by":"publisher","certificate":"pca"});
    let products = json!({"by":"publisher","certificate":"pca","group_by_product":true});
    let ranked =
        |target: &Value, devices: i64| json!({"target":target, "device_count_present":devices});
    for request in [&leaves, &applications] {
        assert_eq!(rank(None, Some(&all), request).await.json(), json!([]));
    }
    let complete = batch(2, snapshot(true), json!([copy("unknown", &unknown)]));
    upload(&tls, agent, &complete).await;
    upload(&tls, agent, &complete).await;
    upload(
        &btls,
        agent,
        &batch(
            1,
            snapshot(true),
            json!([copy("three", &three), copy("extra", &extra)]),
        ),
    )
    .await;
    upload(
        &ctls,
        agent,
        &batch(1, snapshot(true), json!([copy("foreign", &one)])),
    )
    .await;
    running.shutdown().await;
    drop(stack);
    db.close().await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let group = token(&stack, tenant, format!("analytics:group_read:{home}"));
    let away = token(&stack, foreign, "analytics:tenant_read".into());
    assert_eq!(rank(None, None, &leaves).await.status, 401);
    assert_eq!(rank(None, Some(&group), &leaves).await.status, 403);
    assert_eq!(
        rank(Some(sibling), Some(&group), &applications)
            .await
            .status,
        403
    );
    assert_eq!(
        rank(Some(home), Some(&away), &leaves).await.json(),
        json!([])
    );
    assert_eq!(
        rank(None, Some(&away), &applications).await.json(),
        json!([])
    );
    assert_eq!(
        rank(None, Some(&away), &leaves).await.json(),
        json!([ranked(&leaf, 1)])
    );
    let other_leaf = json!({"by":"publisher","certificate":"leaf","tbs_sha256":"bb".repeat(32)});
    let viewer = json!({"by":"publisher","certificate":"pca","tbs_sha256":"cc".repeat(32),"product":"Viewer"});
    assert_eq!(
        rank(None, Some(&all), &leaves).await.json(),
        json!([ranked(&leaf, 1), ranked(&other_leaf, 1)])
    );
    assert_eq!(
        rank(None, Some(&all), &pcas).await.json(),
        json!([ranked(&pca, 2)])
    );
    assert_eq!(
        rank(None, Some(&all), &products).await.json(),
        json!([ranked(&editor, 1), ranked(&viewer, 1)])
    );
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&app, 2), ranked(&other_app, 1)])
    );
    assert_eq!(
        rank(Some(home), Some(&group), &applications).await.json(),
        json!([ranked(&app, 1)])
    );
    let mut first_leaf = leaves.clone();
    first_leaf["limit"] = json!(1);
    assert_eq!(
        rank(None, Some(&all), &first_leaf).await.json(),
        json!([ranked(&leaf, 1)])
    );
    for limit in [0, 101] {
        first_leaf["limit"] = json!(limit);
        assert_eq!(rank(None, Some(&all), &first_leaf).await.status, 400);
    }
    assert_eq!(get(None, None, &app).await.status, 401);
    assert_eq!(get(None, Some(&group), &pca).await.status, 403);
    assert_eq!(get(Some(sibling), Some(&group), &pca).await.status, 403);
    assert_eq!(get(Some(home), Some(&away), &app).await.status, 404);
    assert_eq!(get(None, Some(&away), &app).await.status, 404);
    assert_eq!(
        get(None, Some(&away), &leaf).await.json()["execution_count_7d"],
        97
    );
    for target in [&leaf, &editor] {
        let r = get(None, Some(&all), target).await.json();
        assert_eq!(r["execution_count_7d"], 8);
        assert_eq!(r["user_count"], 1);
        assert_eq!(r["device_count_present"], 1);
        assert_eq!(r["device_count_executed_all"], 1);
        assert_eq!(r["distinct_files"], 2);
        assert_eq!(r["distinct_versions"], 1);
        assert_eq!(r["versions"], json!({"1":1}));
        assert_eq!(r["prevalence_pct"], 50.0);
    }
    let r = get(None, Some(&all), &pca).await.json();
    assert_eq!(r["distinct_files"], 3);
    assert_eq!(r["device_count_present"], 2);
    assert_eq!(r["device_count_executed_1d"], 1);
    assert_eq!(r["device_count_executed_7d"], 1);
    assert_eq!(r["device_count_executed_30d"], 2);
    assert_eq!(r["execution_count_30d"], 15);
    assert_eq!(r["user_count"], 2);
    assert_eq!(
        r["first_seen_device"],
        json!({a.0.to_string():stamp(now-2*MICROS_PER_DAY),b.0.to_string():stamp(now-8*MICROS_PER_DAY)})
    );
    assert_eq!(r["versions"], json!({"1":1,"2":1}));
    let r = get(Some(home), Some(&group), &app).await.json();
    assert_eq!(r["distinct_files"], 3);
    assert_eq!(r["distinct_versions"], 2);
    assert_eq!(r["versions"], json!({"1.3":1,"1":1}));
    assert_eq!(r["files_without_version"], 1);
    assert_eq!(r["devices_without_version"], 1);
    assert_eq!(r["device_count_present"], 1);
    assert_eq!(r["user_count"], 1);
    assert_eq!(r["execution_count_30d"], 19);
    assert_eq!(r["groups_present"], json!([home]));
    assert_eq!(r["first_seen_tenant"], Value::Null);
    assert_eq!(r["rare"], Value::Null);

    let remove = |path: &str| json!({"op":"removed","path":path,"observed_at":stamp(now)});
    upload(
        &tls,
        agent,
        &batch(
            3,
            BatchKind::Delta,
            json!([remove("one"), remove("alias"), remove("two")]),
        ),
    )
    .await;
    let r = get(Some(home), Some(&group), &app).await.json();
    assert_eq!(r["versions"], json!({}));
    assert_eq!(r["device_count_present"], 1);
    assert_eq!(r["devices_without_version"], 1);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(a.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(get(Some(home), Some(&group), &app).await.status, 404);
    assert_eq!(
        rank(Some(home), Some(&group), &applications).await.json(),
        json!([])
    );
    assert_eq!(
        rank(Some(sibling), Some(&all), &applications).await.json(),
        json!([ranked(&app, 2), ranked(&other_app, 1)])
    );
    // Only the untrusted hash remains on the moved device. Execution history
    // and its unverified publisher supply no current publisher vote.
    assert_eq!(
        rank(None, Some(&all), &leaves).await.json(),
        json!([ranked(&other_leaf, 1)])
    );
    let r = get(Some(sibling), Some(&all), &app).await.json();
    assert_eq!(r["execution_count_30d"], 7);
    assert_eq!(r["distinct_files"], 2);
    assert_eq!(r["device_count_present"], 2);
    assert_eq!(r["versions"], json!({"2":1}));
    assert_eq!(r["devices_without_version"], 1);
    let r = get(None, Some(&all), &app).await.json();
    assert_eq!(r["distinct_files"], 4);
    assert_eq!(r["execution_count_30d"], 26);
    assert_eq!(r["device_count_executed_30d"], 2);
    // The 7-day cutoff now divides file two's bucket. After raw retention,
    // its unknown partial count makes the entire publisher window unknown.
    clock.advance_days(5);
    assert_eq!(
        get(None, Some(&all), &leaf).await.json()["execution_count_7d"],
        6
    );
    let mut maintenance = f.superuser_db_conn().await;
    sqlx::query("DELETE FROM palisade.agent_event WHERE tenant_id=$1 AND device_id=$2 AND seq=1")
        .bind(uid(tenant.0))
        .bind(uid(a.0))
        .execute(&mut maintenance)
        .await
        .unwrap();
    ingest(&tls, agent, &events[1..2], 0).await;
    let r = get(None, Some(&all), &leaf).await.json();
    assert_eq!(r.get("execution_count_7d"), Some(&Value::Null));
    assert_eq!(r["execution_count_30d"], 8);
    upload(
        &tls,
        agent,
        &batch(4, BatchKind::Delta, json!([copy("two", &two)])),
    )
    .await;
    assert_eq!(
        rank(None, Some(&all), &leaves).await.json(),
        json!([ranked(&leaf, 1), ranked(&other_leaf, 1)])
    );
    // A later accepted identity replaces its previous certificate association.
    let mut replacement = identity(&two, &"dd".repeat(32), "", Some("3"), true);
    replacement["content"]["library_version"] = json!("1.1.0");
    assert_eq!(
        put(&tls, json!({"identities":[replacement]})).await["stored"],
        1
    );
    let r = get(None, Some(&all), &leaf).await.json();
    assert_eq!(r["distinct_files"], 1);
    assert_eq!(r["execution_count_7d"], 3);
    let refreshed = json!({"by":"publisher","certificate":"leaf","tbs_sha256":"dd".repeat(32)});
    assert_eq!(
        rank(Some(sibling), Some(&all), &leaves).await.json(),
        json!([ranked(&other_leaf, 1), ranked(&refreshed, 1)])
    );
    assert_eq!(
        rank(None, Some(&all), &products).await.json(),
        json!([ranked(&viewer, 1)])
    );

    // Move both hashes currently carried by A to the other application.
    // A loses one vote from the first and gains just one across those hashes.
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE palisade.application_member SET application_id=$2
        WHERE tenant_id=$1 AND sha256 IN (decode($3,'hex'),decode($4,'hex'))",
    )
    .bind(uid(tenant.0))
    .bind(uid(id(75)))
    .bind(&two)
    .bind(&unknown)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&other_app, 2), ranked(&app, 1)])
    );

    let mut staged = batch(1, snapshot(false), json!([copy("one", &one)]));
    staged["generation"] = json!(2);
    upload(&tls, agent, &staged).await;
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&other_app, 2), ranked(&app, 1)])
    );
    let mut done = batch(2, snapshot(true), json!([]));
    done["generation"] = json!(2);
    upload(&tls, agent, &done).await;
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&app, 2), ranked(&other_app, 1)])
    );
    // Reclassification starts while A's reactivation is uncommitted. Once it
    // gets the tenant lock, the new inventory vote must follow the edited app.
    let scope = TenantScope::one(uid(tenant.0));
    let mut tx = db.tenant_tx(&scope).await.unwrap();
    sqlx::query("UPDATE palisade.device SET revoked=true WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(a.0))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&app, 1), ranked(&other_app, 1)])
    );

    let mut tx = db.tenant_tx(&scope).await.unwrap();
    sqlx::query("UPDATE palisade.device SET revoked=false WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(a.0))
        .execute(tx.conn())
        .await
        .unwrap();
    let mut edit = db.tenant_tx(&scope).await.unwrap();
    let change = tokio::spawn(async move {
        sqlx::query("UPDATE palisade.application_member SET application_id=$2 WHERE tenant_id=$1 AND sha256=decode($3,'hex')")
            .bind(uid(tenant.0)).bind(uid(id(75))).bind(one).execute(edit.conn()).await.unwrap();
        edit.commit().await.unwrap();
    });
    pg_fixture::wait_for_waiter(tx.conn(), 1).await;
    tx.commit().await.unwrap();
    change.await.unwrap();
    assert_eq!(
        rank(None, Some(&all), &applications).await.json(),
        json!([ranked(&other_app, 2), ranked(&app, 1)])
    );
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
