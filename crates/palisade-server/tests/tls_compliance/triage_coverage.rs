//! Authenticated #79 group refresh and #71 observations on one signed Audit policy.
use super::*;

fn rule(n: u128, action: &str, field: &str, values: Value) -> Value {
    json!({"id":id(n),"name":format!("Fixture {n}"),"action":{"type":action},
        "object_types":["executable"],"match":{"criterion":{"field":field,
        "operator":"equals","values":values}}})
}

fn check_coverage(c: &Value, group: Uuid7, decided: u64, denied: u64, files: u64, pct: f64) {
    assert_eq!(c["group"], json!(group));
    assert_eq!(c["apps_detected"], 4);
    assert_eq!(c["apps_decided"], decided);
    assert_eq!(c["apps_unmanaged"], 4 - decided);
    assert_eq!(c["apps_denied"], denied);
    assert_eq!(c["coverage_pct"], pct);
    assert_eq!(c["files_detected"], 5);
    assert_eq!(c["files_decided"], files);
    assert_eq!(c["executions"], 0);
}

#[tokio::test]
async fn group_triage_coverage_reaches_four_decided_subjects_in_saved_readiness() {
    let Some(f) = pg_fixture::Fixture::new("triage_coverage").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let now = clock.now();
    let (keys, config) =
        write_ceremony_fixture("triage-coverage", now, "asd-strict", "", admin, agent);
    let (tenant, group, sibling) = (keys.tenant, keys.group, id(80));
    let (foreign, away) = (TenantId(id(81)), id(82));
    for (t, g, label) in [(tenant, group, "target"), (foreign, away, "away")] {
        pg_fixture::seed(&f, pg_fixture::id(1), uid(t.0), uid(g), label).await;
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
    let (running, stack, _) = start_with_db(&config, clock, Some(&db)).await;
    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 1).await;
    let (_, sib) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 2).await;
    let enrol = token(&stack, foreign, "enrol:write".into());
    let (_, other) = enroll_test_device(&keys, admin, &enrol, away, 3).await;

    // Independent fixture manifest: three install roots (Alpha has two files)
    // and one standalone file outside an install root.
    let paths = [
        r"C:\Program Files\Alpha\main.exe",
        r"C:\Program Files\Alpha\helper.exe",
        r"C:\Program Files\Beta\beta.exe",
        r"C:\Program Files\Gamma\gamma.exe",
        r"C:\Tools\delta.exe",
    ];
    let hashes = ["11", "22", "33", "44", "55"].map(|s| s.repeat(32));
    let policy = json!({"schema_version":"1.0.0","policy":{"id":group,"name":"Fixture","revision":1,
        "mode":"audit","rule_sets":[id(90),id(91)]},"rule_sets":[
        {"id":id(90),"name":"Allow","kind":"allowlist","rules":[
            rule(92,"allow","hash.sha256",json!([hashes[0],hashes[2]])),
            rule(93,"allow","path.full",json!([paths[1]]))]},
        {"id":id(91),"name":"Deny","kind":"blocklist","rules":[
            rule(94,"deny","hash.sha256",json!([hashes[3]])),
            rule(95,"deny","path.full",json!([paths[4]]))]}]});
    let base = signed_document(&stack, tenant, group, 1, now, &policy);
    PgEnrolStore::new(db.clone())
        .publish(tenant, group, &base, now)
        .await
        .unwrap();

    let writer = token(&stack, tenant, format!("inbox:group_write:{group}"));
    let reader = token(&stack, tenant, format!("inbox:group_read:{group}"));
    let tenant_reader = token(&stack, tenant, "inbox:tenant_read".into());
    let recorder = token(&stack, tenant, format!("readiness:group_write:{group}"));
    let foreign_writer = token(&stack, foreign, "inbox:tenant_write".into());
    let api = async |g, suffix: &str, grant: Option<&str>| {
        let req = http_req("POST", &format!("/api/v1/groups/{g}/{suffix}"), grant, None);
        send(default_client(&keys.root_der, None), admin, &req)
            .await
            .unwrap()
    };
    let list = async |g, query: &str, grant: Option<&str>| {
        let req = http_req(
            "GET",
            &format!("/api/v1/groups/{g}/inbox{query}"),
            grant,
            None,
        );
        send(default_client(&keys.root_der, None), admin, &req)
            .await
            .unwrap()
    };
    assert_eq!(list(group, "", None).await.status, 401);
    assert_eq!(list(group, "", Some(&writer)).await.status, 403);
    assert_eq!(list(sibling, "", Some(&reader)).await.status, 403);
    assert_eq!(list(away, "", Some(&tenant_reader)).await.status, 404);
    assert_eq!(
        list(sibling, "", Some(&tenant_reader)).await.json()["items"],
        json!([])
    );
    assert_eq!(
        list(group, "?unknown=true", Some(&reader)).await.status,
        400
    );
    let refresh = async || api(group, "inbox/refresh", Some(&writer)).await;
    let save = async || {
        let r = api(group, "readiness/reports", Some(&recorder)).await;
        assert_eq!(r.status, 201, "{}", r.body);
        r.json()
    };
    assert_eq!(api(group, "inbox/refresh", None).await.status, 401);
    assert_eq!(
        api(group, "inbox/refresh", Some(&recorder)).await.status,
        403
    );
    assert_eq!(
        api(sibling, "inbox/refresh", Some(&writer)).await.status,
        403
    );
    assert_eq!(
        api(group, "inbox/refresh", Some(&foreign_writer))
            .await
            .status,
        404
    );
    assert_eq!(
        api(group, "inbox/refresh?until=1", Some(&writer))
            .await
            .status,
        400
    );
    let forged = http_req(
        "POST",
        &format!("/api/v1/groups/{group}/inbox/refresh"),
        Some(&writer),
        Some(br#"{"coverage":{"coverage_pct":100}}"#),
    );
    assert_eq!(
        send(default_client(&keys.root_der, None), admin, &forged)
            .await
            .unwrap()
            .status,
        400
    );
    assert_eq!(refresh().await.status, 409);
    assert_eq!(
        save().await["report"]["missing_evidence"],
        json!(["completed_device_inventory"])
    );

    let present = |path: &str, hash: &str| json!({"op":"present","path":path,"sha256":hash,"observed_at":now});
    let snapshot = |entries: Vec<Value>| json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":entries});
    let identity = |hash: &str| {
        json!({"sha256":hash,"trigger":"inventory","content":{
        "schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
    };
    let sib_hash = "66".repeat(32);
    post_agent(
        &sib,
        agent,
        "/v1/inventory",
        snapshot(vec![present("sibling.exe", &sib_hash)]),
    )
    .await;
    post_agent(
        &sib,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&sib_hash)]}),
    )
    .await;
    post_agent(
        &other,
        agent,
        "/v1/inventory",
        snapshot(vec![present("foreign.exe", &hashes[4])]),
    )
    .await;
    post_agent(
        &other,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&hashes[4])]}),
    )
    .await;
    post_agent(
        &mtls,
        agent,
        "/v1/inventory",
        snapshot(
            paths
                .iter()
                .zip(&hashes)
                .map(|(p, h)| present(p, h))
                .collect(),
        ),
    )
    .await;
    post_agent(
        &mtls,
        agent,
        "/v1/repo/identities",
        json!({"identities":hashes[..4].iter().map(|h| identity(h)).collect::<Vec<_>>()}),
    )
    .await;
    let incomplete = save().await;
    assert_eq!(
        incomplete["report"]["missing_evidence"],
        json!(["file_identity"])
    );
    assert!(incomplete["report"]["inbox_coverage"].is_null());
    assert!(incomplete["report"]["unresolved_triage_by_device"].is_null());
    assert_eq!(refresh().await.status, 409);
    post_agent(
        &mtls,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&hashes[4])]}),
    )
    .await;

    // Both tenants stage the same benign Delta hash as a labelled deny indicator.
    // Only the foreign tenant accepts it before the first group refresh.
    let indicator = crate::common::fixture_indicator(&hashes[4]);
    let catalogues = palisade_server::catalogue::store::Store::postgres(db.clone());
    for t in [foreign, tenant] {
        let mut snapshot = catalogues.read(t).await.unwrap();
        snapshot.state.stage(indicator.clone()).unwrap();
        if t == foreign {
            snapshot.state.accept("fixture-curator").unwrap();
        }
        assert!(catalogues.save(t, snapshot).await.unwrap().is_some());
    }
    let first = refresh().await;
    assert_eq!(first.status, 200, "{}", first.body);
    let first = first.json();
    check_coverage(&first["coverage"], group, 2, 1, 3, 50.0);
    assert_eq!(first["opened"], 2);
    let inbox = PgInbox::new(db.clone());
    let group_rows = async || {
        let response = list(group, "", Some(&reader)).await;
        assert_eq!(response.status, 200, "{}", response.body);
        serde_json::from_value::<Vec<inbox::Item>>(response.json()["items"].clone()).unwrap()
    };
    // Only the standalone Delta file is shared with peers. The foreign copy
    // must never contribute, and sibling device identities stay out of this row.
    let delta: palisade_proto::events::Sha256Hex = hashes[4].parse().unwrap();
    let delta_item = async || {
        group_rows()
            .await
            .into_iter()
            .find(|i| i.files.contains(&delta))
            .unwrap()
    };
    let one = delta_item().await;
    let view = list(
        group,
        &format!("?view=file&status=open&hash={}", hashes[4]),
        Some(&reader),
    )
    .await;
    assert_eq!(view.status, 200);
    let view = view.json();
    assert_eq!(view["items"], json!([one]));
    assert_eq!(view["groups"][&hashes[4]], json!([one.id]));
    assert_eq!(
        list(sibling, "", Some(&tenant_reader)).await.json()["items"],
        json!([])
    );
    assert_eq!(one.signals.rarity.rare, Some(true));
    assert_eq!(one.signals.rarity.singleton, Some(true));
    let put =
        async |tls: &Arc<ClientConfig>, body| post_agent(tls, agent, "/v1/inventory", body).await;
    let replace = |seq, final_batch, entries: Vec<Value>| {
        json!({"generation":2,"seq":seq,
        "kind":{"type":"snapshot","final_batch":final_batch},"entries":entries})
    };
    put(
        &sib,
        replace(
            1,
            false,
            vec![present("delta", &hashes[4]), present("alias", &hashes[4])],
        ),
    )
    .await;
    assert_eq!(refresh().await.status, 200);
    assert_eq!(delta_item().await, one);
    let activate = replace(2, true, vec![]);
    put(&sib, activate.clone()).await;
    assert_eq!(refresh().await.status, 200);
    let two = delta_item().await;
    assert_eq!(two.signals.rarity.rare, Some(true));
    assert_eq!(two.signals.rarity.singleton, Some(false));
    assert_eq!(two.score + 5, one.score);
    put(&sib, activate).await;
    assert_eq!(refresh().await.status, 200);
    assert_eq!(delta_item().await, two);
    let (_, third) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 4).await;
    assert_eq!(refresh().await.status, 200);
    assert_eq!(delta_item().await.signals.rarity.rare, None);
    put(&third, snapshot(vec![present("delta", &hashes[4])])).await;
    assert_eq!(refresh().await.status, 200);
    let three = delta_item().await;
    assert_eq!(three.signals.rarity.rare, Some(false));
    assert_eq!(three.signals.rarity.singleton, Some(false));
    assert_eq!(three.score + 10, two.score);
    assert_eq!(three.dimensions.devices, one.dimensions.devices);
    assert_eq!(three.devices, 1);
    put(
        &third,
        json!({"generation":2,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":[]}),
    )
    .await;
    assert_eq!(refresh().await.status, 200);
    assert_eq!(delta_item().await.score, two.score);
    let before = group_rows().await;
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|row| !row.signals.malicious_file));
    let mut snapshot = catalogues.read(tenant).await.unwrap();
    snapshot.state.accept("fixture-curator").unwrap();
    assert!(catalogues.save(tenant, snapshot).await.unwrap().is_some());
    assert_eq!(refresh().await.json()["opened"], 0);
    let after = group_rows().await;
    let delta_row = before
        .iter()
        .find(|row| row.files.contains(&delta))
        .unwrap();
    assert_eq!(
        after
            .iter()
            .filter(|row| row.signals.malicious_file)
            .map(|row| row.id)
            .collect::<Vec<_>>(),
        [delta_row.id]
    );
    assert_eq!(after[0].id, delta_row.id);
    let partial = save().await;
    let counts = |n| json!({(device.0.to_string()):n});
    assert_eq!(partial["report"]["inbox_coverage"], first["coverage"]);
    assert_eq!(partial["report"]["unresolved_triage_by_device"], counts(2));

    // The agent now attests fixed-volume/non-writable locations for both outstanding files.
    let assessed: Vec<_> = [1, 4]
        .map(|i| {
            let mut entry = present(paths[i], &hashes[i]);
            entry["fixed_volume"] = true.into();
            entry["user_writable"] = false.into();
            entry
        })
        .into();
    post_agent(
        &mtls,
        agent,
        "/v1/inventory",
        json!({"generation":1,"seq":2,"kind":{"type":"delta"},"entries":assessed}),
    )
    .await;
    // Item revisions and audit entries must roll back together if storage fails.
    let mut owner = f.owner_conn().await;
    owner
        .execute("REVOKE INSERT ON palisade.inbox_audit FROM palisade_runtime")
        .await
        .unwrap();
    assert_eq!(refresh().await.status, 503);
    owner
        .execute("GRANT INSERT ON palisade.inbox_audit TO palisade_runtime")
        .await
        .unwrap();
    drop(owner);
    let final_refresh = refresh().await;
    assert_eq!(final_refresh.status, 200, "{}", final_refresh.body);
    let final_refresh = final_refresh.json();
    check_coverage(&final_refresh["coverage"], group, 4, 2, 5, 100.0);
    assert_eq!(final_refresh["resolved"], 2);
    assert_eq!(refresh().await.json()["resolved"], 0);
    assert_eq!(
        list(group, "?status=open", Some(&reader)).await.json()["items"],
        json!([])
    );
    let rows = group_rows().await;
    assert_eq!(rows.len(), 2);
    for row in rows {
        let history = inbox.history(tenant, row.id).await.unwrap();
        assert_eq!(history.len(), 2);
        let expected = match row.subject {
            inbox::Subject::Application { .. } => {
                json!({"type":"covered_by_rule","rules":[id(92),id(93)]})
            }
            inbox::Subject::File { .. } => json!({"type":"denied","rules":[id(95)]}),
            _ => panic!("unexpected triage subject"),
        };
        assert_eq!(json!(row.status), "resolved");
        assert_eq!(json!(row.resolution), expected);
        assert_eq!(json!(history[1].action)["resolution"], expected);
    }
    let complete = save().await;
    let report = &complete["report"];
    assert_eq!(report["inbox_coverage"], final_refresh["coverage"]);
    assert_eq!(report["inbox_coverage_source"], "live_group");
    assert_eq!(report["publication_base_hash"], json!(base.bundle_hash));
    assert_eq!(report["unresolved_triage_by_device"], counts(0));
    assert_eq!(report["readiness_status"], "insufficient_data");
    assert_eq!(report["devices_ready"], 0);
    assert_eq!(report["totals"]["events"], 0);
    assert_eq!(report["coverage"], 0.0);
    assert_eq!(report["devices_without_events"], json!([device.0]));
    assert_eq!(report["devices_insufficient_data"], 1);

    // An incomplete subsequent observation cannot resolve or erase durable triage.
    post_agent(
        &mtls,
        agent,
        "/v1/inventory",
        json!({"generation":1,"seq":3,"kind":{"type":"delta"},
        "entries":[present("new.exe",&"77".repeat(32))]}),
    )
    .await;
    assert_eq!(refresh().await.status, 409);
    let missing = save().await;
    assert_eq!(
        missing["report"]["missing_evidence"],
        json!(["file_identity"])
    );
    assert!(missing["report"]["inbox_coverage"].is_null());
    assert!(missing["report"]["unresolved_triage_by_device"].is_null());

    let reports = PgReports::new(db.clone());
    assert_ne!(partial["id"], complete["id"]);
    for original in [incomplete, partial, complete] {
        let id = serde_json::from_value(original["id"].clone()).unwrap();
        let stored = reports.get(tenant, id).await.unwrap().unwrap();
        assert_eq!(json!(stored), original);
        assert!(reports.get(foreign, id).await.unwrap().is_none());
    }
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
