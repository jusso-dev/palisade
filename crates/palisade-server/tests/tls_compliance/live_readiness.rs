//! Live group readiness through the production TLS listeners.
use super::*;
use palisade_server::{
    apps::Evidence,
    inbox::{
        self, Escalation, Triage,
        scan::{Inputs, Scope, scan},
        store::{InboxStore, PgInbox},
    },
    lookback::store::{PgReports, ReportStore},
};

async fn agent_request(
    tls: &Arc<ClientConfig>,
    port: u16,
    path: &str,
    body: &Value,
) -> HttpResponse {
    let request = http_req("POST", path, None, Some(&serde_json::to_vec(body).unwrap()));
    send(tls.clone(), port, &request).await.unwrap()
}

async fn post_agent(tls: &Arc<ClientConfig>, port: u16, path: &str, body: Value) -> Value {
    let reply = agent_request(tls, port, path, &body).await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    reply.json()
}

async fn observation(
    keys: &CeremonyFixture,
    port: u16,
    group: Uuid7,
    method: &str,
    grant: &str,
) -> HttpResponse {
    let resource = if method == "POST" {
        "reports"
    } else {
        "replay"
    };
    send(
        default_client(&keys.root_der, None),
        port,
        &http_req(
            method,
            &format!("/api/v1/groups/{group}/readiness/{resource}"),
            Some(grant),
            None,
        ),
    )
    .await
    .unwrap()
}

async fn ignore(db: &Database, tenant: TenantId, group: Uuid7, n: u128, event: &Event) {
    let mut evidence = Evidence::default();
    evidence.add_event(event);
    let scope = Scope {
        group: Some(group),
        devices: Some([event.host.id].into()),
    };
    let scan = scan(
        &evidence,
        &scope,
        &Inputs {
            applications: &[],
            current: None,
            catalogue: None,
            propagating: &[],
            lookback: None,
            weights: &Default::default(),
        },
        event.ts,
    );
    let mut opened = inbox::refresh(
        &[],
        &scan,
        &[],
        scope.group,
        &Escalation::default(),
        event.ts,
        &mut || id(n),
    );
    assert_eq!(opened.items.len(), 1);
    let action = inbox::act(
        &mut opened.items[0],
        Triage::Ignore {
            until: None,
            reopen_on_change: false,
        },
        "reviewer",
        Some("Expected pilot utility"),
        event.ts,
    )
    .unwrap();
    opened.entries.push(action);
    PgInbox::new(db.clone())
        .commit(tenant, opened.items, opened.entries)
        .await
        .unwrap();
}

#[tokio::test]
async fn saved_readiness_uses_scoped_live_inputs_and_durable_triage() {
    let Some(f) = pg_fixture::Fixture::new("live_ready").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let now = clock.now();
    let (keys, path) =
        write_ceremony_fixture("live-readiness", now, "asd-strict", "", admin, agent);
    let (tenant, group, other) = (keys.tenant, keys.group, id(81));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "ready").await;
    let (foreign, foreign_group) = (TenantId(id(85)), id(86));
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
        .bind(uid(other))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 9).await;
    let (_, sibling) = enroll_test_device(&keys, admin, &keys.operator_token, other, 10).await;
    let foreign_admin = token(&stack, foreign, "enrol:write".into());
    let (_, foreign_mtls) =
        enroll_test_device(&keys, admin, &foreign_admin, foreign_group, 11).await;
    let foreign_writer = token(&stack, foreign, "readiness:tenant_write".into());
    assert_eq!(
        observation(&keys, admin, group, "POST", &foreign_writer)
            .await
            .status,
        404
    );
    let base = stack
        .authority
        .sign_quarantine_lockdown_policy(tenant, group, now)
        .unwrap();
    PgEnrolStore::new(db.clone())
        .publish(tenant, group, &base, now)
        .await
        .unwrap();
    let writer = token(&stack, tenant, format!("readiness:group_write:{group}"));
    let reader = token(&stack, tenant, format!("readiness:group_read:{group}"));
    let read = async || {
        observation(&keys, admin, group, "GET", &reader)
            .await
            .json()
    };
    let save = async || {
        let r = observation(&keys, admin, group, "POST", &writer).await;
        assert_eq!(r.status, 201, "{}", r.body);
        r.json()
    };
    assert_eq!(
        observation(&keys, admin, other, "POST", &writer)
            .await
            .status,
        403
    );
    assert_eq!(
        observation(&keys, admin, group, "POST", &reader)
            .await
            .status,
        403
    );
    let injected = http_req(
        "POST",
        &format!("/api/v1/groups/{group}/readiness/reports"),
        Some(&writer),
        Some(br#"{"inbox_coverage":{"coverage_pct":100}}"#),
    );
    assert_eq!(
        send(default_client(&keys.root_der, None), admin, &injected)
            .await
            .unwrap()
            .status,
        400
    );
    assert_eq!(
        read().await["missing_evidence"],
        json!(["completed_device_inventory"])
    );
    let hash = "11".repeat(32);
    let present =
        |sha: &str| json!({"op":"present","path":"pilot.exe","sha256":sha,"observed_at":now});
    let inventory = |entries: Vec<Value>| json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":entries});
    let missing = "22".repeat(32);
    post_agent(
        &sibling,
        agent,
        "/v1/inventory",
        inventory(vec![present(&missing)]),
    )
    .await;
    post_agent(
        &mtls,
        agent,
        "/v1/inventory",
        inventory(vec![present(&hash)]),
    )
    .await;
    let identities = json!({"identities":[{"sha256":hash,"trigger":"inventory","content":{
        "schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}}]});
    post_agent(
        &foreign_mtls,
        agent,
        "/v1/repo/identities",
        identities.clone(),
    )
    .await;
    let unknown = save().await;
    assert_eq!(
        unknown["report"]["missing_evidence"],
        json!(["file_identity"])
    );
    assert!(unknown["report"]["inbox_coverage"].is_null());
    assert!(unknown["report"]["publication_members_hash"].is_null());
    assert!(unknown["report"]["unresolved_triage_by_device"].is_null());

    assert_eq!(
        post_agent(&mtls, agent, "/v1/repo/identities", identities.clone()).await["stored"],
        1
    );
    let observed = read().await;
    assert_eq!(
        observed["decision_replay"]["inbox_coverage"]["files_detected"],
        1
    );
    assert_eq!(
        observed["unresolved_triage_by_device"][device.0.to_string()],
        1
    );
    assert_eq!(observed["readiness_status"], "insufficient_data");

    let delta =
        |seq, entry| json!({"generation":1, "seq":seq, "kind":{"type":"delta"}, "entries":[entry]});
    post_agent(
        &mtls,
        agent,
        "/v1/inventory",
        delta(
            2,
            json!({"op":"removed","path":"pilot.exe","observed_at":now}),
        ),
    )
    .await;
    let empty = read().await;
    assert_eq!(
        empty["decision_replay"]["inbox_coverage"]["files_detected"],
        0
    );
    assert_eq!(
        empty["unresolved_triage_by_device"][device.0.to_string()],
        0
    );
    post_agent(&mtls, agent, "/v1/inventory", delta(3, present(&hash))).await;

    let mut previous = None;
    let mut batch = Vec::new();
    for seq in 0u64..7 {
        let day = 7 - i64::try_from(seq).unwrap();
        let mut v = decision(
            tenant,
            device,
            seq,
            now.unix_micros() - day * MICROS_PER_DAY,
            previous,
        );
        v["file"]["hashes"] = json!({"sha256":hash});
        let e = Event::from_json(&v.to_string()).unwrap();
        previous = Some(
            palisade_proto::policy_bundle::content_hash(e.to_canonical_json().unwrap().as_bytes())
                .to_string(),
        );
        batch.push(v);
    }
    // Forwarded discovery can share the client certificate but cannot supply an observation day.
    let mut forwarded = decision(
        tenant,
        device,
        7,
        now.unix_micros() - 8 * MICROS_PER_DAY,
        previous,
    );
    forwarded["labels"] = json!({palisade_proto::discovery::FORWARDED_SOURCE_LABEL_KEY:
        palisade_proto::discovery::FORWARDED_SOURCE_LABEL_VALUE});
    batch.push(forwarded);
    let first = Event::from_json(&batch[0].to_string()).unwrap();
    assert_eq!(
        send(mtls.clone(), agent, &upload(&batch))
            .await
            .unwrap()
            .json()["stored"],
        8
    );
    // A reviewed file with the same key in the sibling group must not remove the blocker.
    ignore(&db, tenant, other, 83, &first).await;
    let blocked = save().await;
    assert_eq!(blocked["report"]["inbox_coverage"]["executions"], 7);
    assert_eq!(blocked["report"]["devices"][0]["observation_days"], 7);
    assert_eq!(blocked["report"]["readiness_status"], "not_ready");
    assert_eq!(
        blocked["report"]["devices"][0]["reasons"],
        json!(["unresolved_triage_items"])
    );
    ignore(&db, tenant, group, 84, &first).await;
    // Loss of the durable review source is an error even if the inbox alone says zero.
    let mut owner = f.owner_conn().await;
    owner
        .execute("REVOKE SELECT ON palisade.recommendation_item FROM palisade_runtime")
        .await
        .unwrap();
    assert_eq!(
        observation(&keys, admin, group, "POST", &writer)
            .await
            .status,
        503
    );
    owner
        .execute("GRANT SELECT ON palisade.recommendation_item TO palisade_runtime")
        .await
        .unwrap();
    drop(owner);
    let ready = save().await;
    let report = &ready["report"];
    assert_eq!(report["readiness_status"], "ready");
    assert_eq!(
        report["unresolved_triage_by_device"][device.0.to_string()],
        0
    );
    assert_eq!(report["devices"][0]["unresolved_triage_items"], 0);
    assert_eq!(report["readiness_ack_required"], false);
    assert_eq!(report["publication_base_hash"], json!(base.bundle_hash));
    assert!(report["publication_members_hash"].is_string());
    assert_eq!(report["inbox_coverage_source"], "live_group");
    assert_eq!(report["inbox_coverage"]["group"], json!(group));
    let saved_id = ready["id"].as_str().unwrap().parse().unwrap();
    running.shutdown().await;
    drop(stack);

    let (running, stack, _) = start_with_db(&path, clock, Some(&db)).await;
    let writer = token(&stack, tenant, format!("readiness:group_write:{group}"));
    let restored = observation(&keys, admin, group, "POST", &writer).await;
    assert_eq!(restored.status, 201, "{}", restored.body);
    assert_eq!(&restored.json()["report"], report);
    let have = json!({"hashes":[hash],"lib_version":"1.0.0"});
    assert_eq!(
        post_agent(&mtls, agent, "/v1/repo/have", have).await["lacking"],
        json!([])
    );
    let duplicate = post_agent(&mtls, agent, "/v1/repo/identities", identities).await;
    assert_eq!(duplicate["already_known"], 1);
    assert_eq!(duplicate["stored"], 0);
    let saved = PgReports::new(db.clone())
        .get(tenant, saved_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(serde_json::to_value(saved).unwrap(), ready);
    assert_eq!(
        PgInbox::new(db.clone())
            .history(tenant, id(84))
            .await
            .unwrap()
            .len(),
        2
    );
    // Only the foreign tenant has an identity for the new local sighting.
    let foreign_only = json!({"identities":[{"sha256":missing,"trigger":"inventory",
        "content":{"schema":"fileid.v1","library_version":"1.0.0","content_sha256":missing,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}}]});
    assert_eq!(
        post_agent(&foreign_mtls, agent, "/v1/repo/identities", foreign_only).await["stored"],
        1
    );
    post_agent(&mtls, agent, "/v1/inventory", delta(4, present(&missing))).await;
    let incomplete = observation(&keys, admin, group, "POST", &writer)
        .await
        .json();
    assert_eq!(
        incomplete["report"]["missing_evidence"],
        json!(["file_identity"])
    );
    assert!(incomplete["report"]["inbox_coverage"].is_null());
    assert!(incomplete["report"]["devices"][0]["unresolved_triage_items"].is_null());
    assert_eq!(incomplete["report"]["devices_ready"], 0);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

#[tokio::test]
async fn identity_claims_refreshes_and_upload_receipts_survive_restart() {
    use palisade_proto::comms::repo::Command;
    let Some(f) = pg_fixture::Fixture::new("identity_repo").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let (keys, path) =
        write_ceremony_fixture("identity-repo", clock.now(), "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "identity").await;
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (host, first) = enroll_test_device(&keys, admin, &keys.operator_token, group, 14).await;
    let (_, peer) = enroll_test_device(&keys, admin, &keys.operator_token, group, 15).await;
    let hash = "33".repeat(32);
    let have = json!({"hashes":[hash,hash],"lib_version":"1.10.0"});
    let identity = |version, marker, refresh| {
        json!({"sha256":hash,"trigger":"inventory","refresh":refresh,
        "content":{"schema":"fileid.v1","content_sha256":hash,"library_version":version,"marker":marker},
        "observation":{"path":marker}})
    };
    let upload = |item| json!({"identities":[item]});
    let send_identity = async |client: &Arc<ClientConfig>, item: Value| {
        post_agent(client, agent, "/v1/repo/identities", upload(item)).await
    };
    assert_eq!(
        post_agent(&first, agent, "/v1/repo/have", have.clone()).await["lacking"],
        json!([hash])
    );
    assert_eq!(
        send_identity(&peer, identity("1.9.0", "older", false)).await["stored"],
        1
    );
    assert_eq!(
        agent_request(&peer, agent, "/v1/repo/have", &have)
            .await
            .status,
        503
    );
    let command = Command::RequestIdentity {
        id: id(195),
        sha256: hash.parse().unwrap(),
        recompute: true,
    };
    assert!(
        stack
            .service
            .queue_command(tenant, host, command.clone())
            .await
            .unwrap()
    );
    let check = post_agent(
        &first,
        agent,
        "/v1/checkin",
        serde_json::from_slice(&checkin_payload(None, None)).unwrap(),
    )
    .await;
    assert_eq!(check["commands"], json!([command]));
    running.shutdown().await;
    drop(stack);
    let (running, _, _) = start_with_db(&path, clock, Some(&db)).await;
    assert_eq!(
        agent_request(&peer, agent, "/v1/repo/have", &have)
            .await
            .status,
        503
    );
    assert_eq!(
        send_identity(&first, identity("1.10.0-rc", "first", false)).await["stored"],
        1
    );
    assert_eq!(
        post_agent(&peer, agent, "/v1/repo/have", have).await["lacking"],
        json!([])
    );
    assert_eq!(
        send_identity(&peer, identity("1.10.0", "foreign grant", true)).await["already_known"],
        1
    );
    // Roll back the replacement and grant retirement if the observation cannot be written.
    let mut owner = f.owner_conn().await;
    owner
        .execute("REVOKE INSERT ON palisade.file_observation FROM palisade_runtime")
        .await
        .unwrap();
    let refreshed = identity("1.10.0", "refreshed", true);
    assert_eq!(
        agent_request(
            &first,
            agent,
            "/v1/repo/identities",
            &upload(refreshed.clone())
        )
        .await
        .status,
        503
    );
    owner
        .execute("GRANT INSERT ON palisade.file_observation TO palisade_runtime")
        .await
        .unwrap();
    assert_eq!(send_identity(&first, refreshed).await["stored"], 1);
    assert_eq!(
        send_identity(&first, identity("1.10.0", "retry", true)).await["already_known"],
        1
    );
    assert_eq!(
        send_identity(&peer, identity("1.9.1", "downgrade", false)).await["already_known"],
        1
    );
    let mut mismatch = identity("2.0.0", "wrong", false);
    mismatch["sha256"] = json!("44".repeat(32));
    let rejected = send_identity(&peer, mismatch).await;
    assert_eq!(rejected["stored"], 0);
    assert_eq!(rejected["rejected"][0]["reason"], "hash_mismatch");
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let marker: String = sqlx::query_scalar(
        "SELECT content::json->>'marker' FROM palisade.file_identity WHERE tenant_id=$1",
    )
    .bind(uid(tenant.0))
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(marker, "refreshed");
    let observations: Vec<String> = sqlx::query_scalar("SELECT observation::json->>'path' AS path FROM palisade.file_observation WHERE tenant_id=$1 ORDER BY path")
        .bind(uid(tenant.0)).fetch_all(tx.conn()).await.unwrap();
    assert_eq!(observations, ["downgrade", "retry"]);
    tx.commit().await.unwrap();
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
