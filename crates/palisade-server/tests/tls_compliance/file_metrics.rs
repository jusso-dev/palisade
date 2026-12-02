//! File reports through both authenticated listeners, with an independent ledger.
use super::*;
use palisade_proto::comms::inventory::BatchKind;
use software_meter::{ingest, sequence, stamp, summary};

async fn report(
    keys: &CeremonyFixture,
    admin: u16,
    hash: &str,
    group: Option<Uuid7>,
    grant: Option<&str>,
) -> HttpResponse {
    let path = match group {
        Some(g) => format!("/api/v1/groups/{g}/analytics/files/{hash}"),
        None => format!("/api/v1/analytics/files/{hash}"),
    };
    send(
        default_client(&keys.root_der, None),
        admin,
        &http_req("GET", &path, grant, None),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn production_file_metrics_follow_commits_and_observation_time() {
    let Some(f) = pg_fixture::Fixture::new("file_metrics").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let now = clock.now().unix_micros();
    let (keys, path) =
        write_ceremony_fixture("file-metrics", clock.now(), "asd-strict", "", admin, agent);
    let (tenant, group, sibling) = (keys.tenant, keys.group, id(30));
    let foreign = TenantId(id(32));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "files").await;
    pg_fixture::seed(&f, pg_fixture::id(1), uid(foreign.0), uid(id(33)), "other").await;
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
    let (device, tls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 51).await;
    let (second, tls2) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 52).await;
    let hash = "ab".repeat(32);
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let grant = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let away = token(&stack, foreign, "analytics:tenant_read".into());
    let read = async |g, bearer| report(&keys, admin, &hash, g, bearer).await;
    assert_eq!(read(None, None).await.status, 401);
    assert_eq!(read(None, Some(&grant)).await.status, 403);
    assert_eq!(read(Some(sibling), Some(&grant)).await.status, 403);
    let entry =
        |name: &str, at| json!({"op":"present","path":name,"sha256":hash,"observed_at":stamp(at)});
    let batch = |seq, kind: BatchKind, entries: Value| json!({"generation":1,"seq":seq,"kind":kind,"entries":entries});
    let staged = batch(
        1,
        BatchKind::Snapshot { final_batch: false },
        json!([entry("a.exe", now - 100)]),
    );
    super::super::inventory::upload(&tls, agent, &staged).await;
    assert_eq!(read(None, Some(&all)).await.status, 404);
    let complete = batch(
        2,
        BatchKind::Snapshot { final_batch: true },
        json!([entry("b.exe", now - 1)]),
    );
    super::super::inventory::upload(&tls, agent, &complete).await;
    let copies = read(None, Some(&all)).await.json();
    assert_eq!(copies["device_count_present"], 1);
    assert_eq!(copies["groups_present"], json!([group]));
    assert_eq!(
        copies["first_seen_device"],
        json!({device.0.to_string():stamp(now-100)})
    );
    assert_eq!(copies["last_seen"], json!(stamp(now - 1)));
    assert_eq!(copies["execution_count_7d"], 0);
    assert_eq!(copies["prevalence_pct"], 50.0);
    // Second enrolled device has no completed inventory yet.
    assert_eq!(copies["singleton"], Value::Null);
    super::super::inventory::upload(
        &tls2,
        agent,
        &batch(1, BatchKind::Snapshot { final_batch: true }, json!([])),
    )
    .await;
    assert_eq!(read(None, Some(&all)).await.json()["singleton"], true);
    const D: i64 = MICROS_PER_DAY;
    let mut history = vec![
        summary(tenant, device, 2, now - 30 * D, now - 30 * D),
        summary(tenant, device, 3, now - 30 * D + 1, now - 30 * D + 1),
        summary(tenant, device, 5, now - 7 * D, now - 7 * D),
        summary(tenant, device, 7, now - 7 * D, now - 7 * D + 1),
        summary(tenant, device, 11, now - 2 * D, now - 2 * D),
        summary(tenant, device, 13, now, now),
    ];
    for (mode, outcome, dt) in [
        ("simulate", "allowed", 0),
        ("audit", "allowed", 1),
        ("enforce", "blocked", 0),
    ] {
        let mut e = decision(tenant, device, 0, now + dt, None);
        e["mode"] = json!(mode);
        e["outcome"] = json!(outcome);
        e["file"]["hashes"] = json!({"sha256":hash});
        history.push(e);
    }
    let mut forwarded = summary(tenant, device, 31, now, now);
    forwarded["labels"] = json!({"discovery.source":"forwarded"});
    history.push(forwarded);
    sequence(&mut history);
    ingest(&tls, agent, &history[3..], history.len() - 3).await;
    ingest(&tls, agent, &history[..3], 3).await;
    ingest(&tls, agent, &history, 0).await;
    let mut other = summary(tenant, second, 17, now - 8 * D, now - 8 * D);
    other["user"] = json!({"sid":"S-1-5-21-777"});
    ingest(&tls2, agent, &[other], 1).await;
    let repo = json!({"identities":[{"sha256":hash,"trigger":"inventory","content":{"schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash},
        "observation":{"first_seen":stamp(now-40*D)}}]});
    assert_eq!(
        live_readiness::post_agent(&tls, agent, "/v1/repo/identities", repo).await["stored"],
        1
    );
    let remove = batch(
        3,
        BatchKind::Delta,
        json!([
            {"op":"removed","path":"a.exe","observed_at":stamp(now)},{"op":"removed","path":"b.exe","observed_at":stamp(now)}
        ]),
    );
    super::super::inventory::upload(&tls, agent, &remove).await;
    assert_eq!(read(None, Some(&away)).await.status, 404);
    running.shutdown().await;
    drop(stack);
    db.close().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let grant = token(&stack, tenant, format!("analytics:group_read:{group}"));
    ingest(&tls, agent, &history, 0).await;
    let whole = read(None, Some(&all)).await.json();
    assert_eq!(whole["device_count_present"], 0);
    assert_eq!(whole["rare"], true);
    assert_eq!(whole["singleton"], false);
    assert_eq!(whole["approval_by_group"], json!({}));
    assert_eq!(whole["first_seen_tenant"], json!(stamp(now - 40 * D)));
    assert_eq!(whole["last_seen"], json!(stamp(now)));
    assert_eq!(whole["device_count_executed_1d"], 1);
    assert_eq!(whole["device_count_executed_7d"], 1);
    assert_eq!(whole["device_count_executed_30d"], 2);
    assert_eq!(whole["device_count_executed_all"], 2);
    assert_eq!(whole["user_count"], 2);
    assert_eq!(whole["execution_count_7d"], 31);
    assert_eq!(whole["execution_count_30d"], 56);
    let scoped = read(Some(group), Some(&grant)).await.json();
    assert_eq!(scoped["first_seen_tenant"], Value::Null);
    assert_eq!(
        scoped["first_seen_device"],
        json!({device.0.to_string():stamp(now-40*D)})
    );
    assert_eq!(scoped["execution_count_30d"], 39);
    assert_eq!(scoped["user_count"], 1);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(read(Some(group), Some(&grant)).await.status, 404);
    assert_eq!(
        read(Some(sibling), Some(&all)).await.json()["execution_count_30d"],
        17
    );
    // Simulate raw retention inside the cutoff day. Complete daily buckets and
    // all-time evidence survive. A split bucket with a missing row is unknown.
    let mut maintenance = f.superuser_db_conn().await;
    sqlx::query("DELETE FROM palisade.agent_event WHERE tenant_id=$1 AND device_id=$2 AND seq=2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .execute(&mut maintenance)
        .await
        .unwrap();
    ingest(&tls, agent, &history[2..3], 0).await;
    let clipped = read(None, Some(&all)).await.json();
    assert_eq!(clipped["execution_count_7d"], Value::Null);
    assert_eq!(clipped["execution_count_30d"], 56);
    clock.advance_days(31);
    let aged = read(None, Some(&all)).await.json();
    assert_eq!(aged["execution_count_30d"], 0);
    assert_eq!(aged["device_count_executed_all"], 2);
    assert_eq!(aged["prevalence_pct"], Value::Null);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

#[tokio::test]
async fn upgrading_file_metrics_preserves_only_dated_evidence() {
    let Some(f) = pg_fixture::Fixture::new("upgrade_files").await else {
        return;
    };
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let (keys, path) = write_ceremony_fixture("upgrade-files", now, "asd-strict", "", admin, agent);
    let mut owner = f.owner_conn().await;
    palisade_server::db::migrator()
        .run_to(38, &mut owner)
        .await
        .unwrap();
    let (tenant, group, host) = (keys.tenant, keys.group, HostId(id(141)));
    let (t, g, d) = (uid(tenant.0), uid(group), uid(host.0));
    pg_fixture::seed(&f, pg_fixture::id(1), t, g, "upgrade").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(t)).await.unwrap();
    sqlx::query("INSERT INTO palisade.device (tenant_id,id,group_id,key_sha256,cert_serial,key_protection,hostname,enrolled_at)
        VALUES ($1,$2,$3,sha256('legacy'),uuid_send($2),'software','legacy',now()-interval '1 day')")
        .bind(t).bind(d).bind(g).execute(tx.conn()).await.unwrap();
    let at = now.unix_micros() - MICROS_PER_DAY;
    let e = summary(tenant, host, 73, at - 3, at);
    sqlx::query("INSERT INTO palisade.agent_event (tenant_id,device_id,group_id,seq,event_micros,replayable,digest,envelope)
        VALUES ($1,$2,$3,0,$4,true,sha256('event'),$5)")
        .bind(t).bind(d).bind(g).bind(at-3).bind(e.to_string()).execute(tx.conn()).await.unwrap();
    sqlx::query("INSERT INTO palisade.device_inventory_state (tenant_id,device_id,active_generation,complete,updated_at) VALUES ($1,$2,1,true,now())")
        .bind(t).bind(d).execute(tx.conn()).await.unwrap();
    for (generation, byte, direct) in [(1, "cd", true), (1, "ef", false), (2, "12", true)] {
        sqlx::query("INSERT INTO palisade.device_inventory_file (tenant_id,device_id,generation,path_hash,path,sha256,observed_at,directly_reported)
            VALUES ($1,$2,$3,sha256(convert_to($4,'UTF8')),'copy',decode(repeat($4,32),'hex'),'epoch'::timestamptz+$5::bigint*interval '1 microsecond',$6)")
            .bind(t).bind(d).bind(i64::from(generation)).bind(byte).bind(at).bind(direct).execute(tx.conn()).await.unwrap();
    }
    let cert = "ab".repeat(32);
    for (byte, extra) in [("cd", "valid"), ("ef", "unrepresentable \0")] {
        let hash = byte.repeat(32);
        let content = json!({"schema":"fileid.v1","content_sha256":hash,"library_version":"1.0.0","extra":extra,
            "signing_state":{"status":"computed","value":{"state":"trusted","signer":{"leaf":{"tbs_hash_sha256":cert}}}}});
        sqlx::query("INSERT INTO palisade.file_identity (tenant_id,sha256,lib_version,content,first_stored_micros)
             VALUES ($1,decode($2,'hex'),'1.0.0',$3,$4)")
            .bind(t).bind(hash).bind(content.to_string()).bind(at).execute(tx.conn()).await.unwrap();
    }
    tx.commit().await.unwrap();
    f.migrate().await;
    let (running, stack, _) =
        start_with_db(&path, Arc::new(MutableClock::new(now)), Some(&db)).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let read = async |byte: &str| report(&keys, admin, &byte.repeat(32), None, Some(&all)).await;
    let target = json!({"by":"publisher","certificate":"leaf","tbs_sha256":cert});
    let migrated = super::prevalence::read(&keys, admin, None, Some(&all), &target)
        .await
        .json();
    assert_eq!(migrated["device_count_present"], 1);
    assert_eq!(migrated["files_without_version"], 1);
    assert_eq!(migrated.get("first_seen"), Some(&Value::Null));
    let runs = read("ab").await.json();
    assert_eq!(runs["execution_count_7d"], 73);
    assert_eq!(runs["first_seen_tenant"], json!(stamp(at - 3)));
    let direct = read("cd").await.json();
    assert_eq!(direct["device_count_present"], 1);
    assert_eq!(direct["first_seen_tenant"], Value::Null);
    assert_eq!(direct["last_seen"], json!(stamp(at)));
    let seed = read("ef").await.json();
    assert_eq!(seed["device_count_present"], 1);
    assert_eq!(seed["first_seen_device"], json!({}));
    assert_eq!(seed["last_seen"], Value::Null);
    assert_eq!(read("12").await.status, 404);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

#[tokio::test]
async fn file_approval_follows_verified_group_heads_and_current_copies() {
    use live_readiness::{post_agent, signed_document};
    let Some(f) = pg_fixture::Fixture::new("file_approval").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, config) =
        write_ceremony_fixture("file-approval", now, "asd-strict", "", admin, agent);
    let (tenant, home, sibling, foreign) = (keys.tenant, keys.group, id(65), TenantId(id(66)));
    let hash = "ab".repeat(32);
    let target = json!({"by":"file", "sha256":hash});
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(home), "home").await;
    pg_fixture::seed(&f, pg_fixture::id(1), uid(foreign.0), uid(id(67)), "away").await;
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
    sqlx::query(
        "INSERT INTO palisade.recommendation_item (id,tenant_id,key,status,item)
        VALUES ($1,$2,$3,'approved',$4)",
    )
    .bind(uid(id(68)))
    .bind(uid(tenant.0))
    .bind(format!("file:{hash}"))
    .bind(json!({"files":[hash],"group":home}))
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (running, stack, _) = start_with_db(&config, clock.clone(), Some(&db)).await;
    let (_, a) = enroll_test_device(&keys, admin, &keys.operator_token, home, 61).await;
    let (_, b) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 62).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let grant = token(&stack, tenant, format!("analytics:group_read:{home}"));
    let away = token(&stack, foreign, "analytics:tenant_read".into());
    let read = async |g, bearer: &str| report(&keys, admin, &hash, g, Some(bearer)).await;
    let approvals = async |g, bearer: &str| {
        let r = read(g, bearer).await;
        assert_eq!(r.status, 200, "{}", r.body);
        r.json().get("approval_by_group").unwrap().clone()
    };
    let entry = |path: &str| {
        json!({"op":"present","path":path,"sha256":hash,"observed_at":now,
                                      "fixed_volume":true,"user_writable":false})
    };
    let snap = |path: &str| json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":[entry(path)]});
    let put = super::super::inventory::upload;
    let safe = r"C:\Tools\app.exe";
    let blocked = r"C:\Quarantine\app.exe";
    let home_snap = snap(safe);
    put(&a, agent, &home_snap).await;
    put(&a, agent, &home_snap).await;
    put(&b, agent, &snap(blocked)).await;
    let foreign_enrol = token(&stack, foreign, "enrol:write".into());
    let (_, c) = enroll_test_device(&keys, admin, &foreign_enrol, id(67), 63).await;
    put(&c, agent, &home_snap).await;
    assert_eq!(read(None, &grant).await.status, 403);
    assert_eq!(read(Some(sibling), &grant).await.status, 403);
    assert_eq!(read(Some(home), &away).await.status, 404);
    let unknown = json!({home.to_string():null,sibling.to_string():null});
    assert_eq!(approvals(None, &all).await, unknown);

    let rule = |n, action: &str, field: &str, value: &str| {
        json!({"id":id(n),"name":"Fixture","action":{"type":action},"object_types":["executable"],
                                      "match":{"criterion":{"field":field,"operator":"equals","values":[value]}}})
    };
    let mut policy = json!({"schema_version":"1.0.0","policy":{"id":home,"name":"Pilot","revision":1,"mode":"audit","rule_sets":[id(70),id(71)]},
        "rule_sets":[{"id":id(70),"name":"Allow","kind":"allowlist","rules":[rule(72,"allow","hash.sha256",&hash)]},
                     {"id":id(71),"name":"Quarantine","kind":"blocklist","mandatory":true,"rules":[rule(73,"deny","path.full",blocked)]}]});
    let pg = PgEnrolStore::new(db.clone());
    let home_head = signed_document(&stack, tenant, home, 1, now, &policy);
    pg.publish(tenant, home, &home_head, now).await.unwrap();
    pg.publish(
        foreign,
        id(67),
        &signed_document(&stack, foreign, id(67), 1, now, &policy),
        now,
    )
    .await
    .unwrap();
    assert_eq!(approvals(None, &all).await, unknown);
    let mut identity = json!({"sha256":hash,"trigger":"inventory",
                                 "content":{"schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash}});
    let upload = async |record: &Value| {
        post_agent(
            &a,
            agent,
            "/v1/repo/identities",
            json!({"identities":[record]}),
        )
        .await
    };
    assert_eq!(upload(&identity).await["stored"], 1);
    assert_eq!(approvals(None, &all).await, unknown); // missing object type
    identity["content"]["library_version"] = json!("1.1.0");
    identity["content"]["kind"] =
        json!({"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}});
    assert_eq!(upload(&identity).await["stored"], 1);
    assert_eq!(upload(&identity).await["already_known"], 1);
    assert_eq!(
        approvals(None, &away).await,
        json!({id(67).to_string():null})
    );
    let allow = json!({"by":"allowed","rule":id(72)});
    let deny = json!({"by":"denied","rule":id(73)});
    assert_eq!(
        approvals(None, &all).await,
        json!({home.to_string():allow,sibling.to_string():null})
    );
    pg.publish(tenant, sibling, &home_head, now).await.unwrap(); // wrong signed target
    assert_eq!(
        approvals(None, &all).await,
        json!({home.to_string():allow,sibling.to_string():null})
    );

    // Identical paths and hashes, distinct signed group policies.
    policy["rule_sets"][1]["rules"][0] = rule(73, "deny", "hash.sha256", &hash);
    let sibling_head = signed_document(&stack, tenant, sibling, 2, now, &policy);
    pg.publish(tenant, sibling, &sibling_head, now)
        .await
        .unwrap();
    let same = json!({"generation":2,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":[entry(safe)]});
    put(&b, agent, &same).await;
    let split = json!({home.to_string():allow,sibling.to_string():deny});
    assert_eq!(approvals(None, &all).await, split);
    let scoped = super::prevalence::read(&keys, admin, Some(home), Some(&grant), &target).await;
    assert_eq!(
        scoped.json()["approval_by_group"],
        json!({home.to_string():allow})
    );

    // A second active alias changes the winning rule on this device.
    let alias = json!({"generation":1,"seq":2,"kind":{"type":"delta"},"entries":[entry(blocked)]});
    put(&a, agent, &alias).await;
    assert_eq!(
        approvals(None, &all).await,
        json!({home.to_string():null,sibling.to_string():deny})
    );
    let remove = json!({"generation":1,"seq":3,"kind":{"type":"delta"},"entries":[{"op":"removed","path":blocked,"observed_at":now}]});
    put(&a, agent, &remove).await;
    assert_eq!(approvals(None, &all).await, split);
    // A possible higher-precedence deny needs user facts inventory cannot supply.
    policy["rule_sets"][1]["rules"][0] = rule(73, "deny", "user.sid", "S-1-5-18");
    pg.publish(
        tenant,
        home,
        &signed_document(&stack, tenant, home, 2, now, &policy),
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        approvals(Some(home), &grant).await,
        json!({home.to_string():null})
    );
    // This allow needs both the actual host and a path with proven ACLs.
    policy["rule_sets"][1]["rules"] = json!([]);
    let criterion =
        |field, value| json!({"criterion":{"field":field,"operator":"equals","values":[value]}});
    policy["rule_sets"][0]["rules"][0]["match"] = json!({"all":[
        criterion("path.full",safe),criterion("device.hostname","test-device-61")]});
    pg.publish(
        tenant,
        home,
        &signed_document(&stack, tenant, home, 3, now, &policy),
        now,
    )
    .await
    .unwrap();
    assert_eq!(
        approvals(Some(home), &grant).await,
        json!({home.to_string():allow})
    );
    let mut incomplete = entry(safe);
    incomplete.as_object_mut().unwrap().remove("user_writable");
    let delta = json!({"generation":1,"seq":4,"kind":{"type":"delta"},"entries":[incomplete]});
    put(&a, agent, &delta).await;
    assert_eq!(
        approvals(Some(home), &grant).await,
        json!({home.to_string():null})
    );
    policy["rule_sets"][0]["rules"][0] = rule(72, "allow", "signer.publisher", "Example Ltd");
    pg.publish(
        tenant,
        home,
        &signed_document(&stack, tenant, home, 4, now, &policy),
        now,
    )
    .await
    .unwrap();
    let computed = |value| json!({"status":"computed","value":value});
    identity["content"]["library_version"] = json!("1.2.0");
    identity["content"]["signing_state"] =
        computed(json!({"state":"trusted","catalog":"not_listed",
        "signer":{"source":"embedded","publisher_name":"Example Ltd"}}));
    assert_eq!(upload(&identity).await["stored"], 1);
    assert_eq!(
        approvals(Some(home), &grant).await,
        json!({home.to_string():null})
    );
    identity["content"]["library_version"] = json!("1.3.0");
    identity["content"]["catalog_matches"] = computed(json!([]));
    identity["content"]["signatures"] = computed(
        json!([{"status":"valid","trusted":true,"validity_error":"ok",
        "digest_alg":"sha256","signer_digest_alg":"sha256","expired_now":false,
        "chain":{"certs":[{"subject_cn":"Example Ltd"}]}}]),
    );
    assert_eq!(upload(&identity).await["stored"], 1);
    assert_eq!(
        approvals(Some(home), &grant).await,
        json!({home.to_string():allow})
    );

    // An explicit hash mismatch is known; no explicit rule decides the file.
    policy["rule_sets"][0]["rules"][0] = rule(72, "allow", "hash.sha256", &"cd".repeat(32));
    pg.publish(
        tenant,
        home,
        &signed_document(&stack, tenant, home, 5, now, &policy),
        now,
    )
    .await
    .unwrap();
    let expected = json!({home.to_string():{"by":"unhandled"},sibling.to_string():deny});
    assert_eq!(approvals(None, &all).await, expected);
    running.shutdown().await;
    drop(stack);
    db.close().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let (running, stack, _) = start_with_db(&config, clock, Some(&db)).await;
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let after = super::prevalence::read(&keys, admin, None, Some(&all), &target).await;
    assert_eq!(after.json()["approval_by_group"], expected);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
