//! Direct inventory copies cross the threshold through production mTLS. The
//! signed group policy, operator grants and event journal are independent.
use super::*;
use live_readiness::{post_agent, signed_document};

#[tokio::test]
async fn committed_inventory_crosses_once_and_pending_identity_survives_restart() {
    let Some(f) = pg_fixture::Fixture::new("propagation").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let [admin, agent] = free_ports();
    let (keys, config) = write_ceremony_fixture("propagation", now, "asd-strict", "", admin, agent);
    let (tenant, group, sibling, foreign, away) =
        (keys.tenant, keys.group, id(75), TenantId(id(76)), id(77));
    for (t, g, label) in [(tenant, group, "target"), (foreign, away, "foreign")] {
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
    // Two enrolled reporters plus 49 active peers make ceil(2% of 51) = 2.
    let peers: Vec<_> = (1000..1049).map(|n| uid(id(n))).collect();
    sqlx::query("INSERT INTO palisade.device (tenant_id,id,group_id,key_sha256,cert_serial,key_protection,hostname,enrolled_at)
        SELECT $1,id,$2,decode(repeat('00',32),'hex'),uuid_send(id),'software','peer','epoch'::timestamptz+$4::bigint*interval '1 microsecond'
        FROM unnest($3::uuid[]) id").bind(uid(tenant.0)).bind(uid(group)).bind(peers).bind(now.unix_micros())
        .execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();
    let (running, stack, _) = start_with_db(&config, clock.clone(), Some(&db)).await;
    let (first, a) = enroll_test_device(&keys, admin, &keys.operator_token, group, 1).await;
    let (second, b) = enroll_test_device(&keys, admin, &keys.operator_token, group, 2).await;
    let (_, sib) = enroll_test_device(&keys, admin, &keys.operator_token, sibling, 3).await;
    let foreign_enrol = token(&stack, foreign, "enrol:write".into());
    let (_, other) = enroll_test_device(&keys, admin, &foreign_enrol, away, 4).await;
    let [spread, late, gone, stale, future, allowed, denied] =
        ["11", "22", "33", "44", "55", "66", "77"].map(|v| v.repeat(32));
    let rule = |n, action, hash: &str| {
        json!({"id":id(n),"name":"Fixture","action":{"type":action},"object_types":["executable"],
        "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":[hash]}}})
    };
    let policy = json!({"schema_version":"1.0.0","policy":{"id":group,"name":"Pilot","revision":1,"mode":"audit","rule_sets":[id(90),id(91)]},
        "rule_sets":[{"id":id(90),"name":"Allow","kind":"allowlist","rules":[rule(92,"allow",&allowed)]},
        {"id":id(91),"name":"Deny","kind":"blocklist","rules":[rule(93,"deny",&denied)]}]});
    let pg = PgEnrolStore::new(db.clone());
    let base = signed_document(&stack, tenant, group, 1, now, &policy);
    pg.publish(tenant, group, &base, now).await.unwrap();
    // A valid signature for the wrong group cannot authorize a sibling alert.
    pg.publish(tenant, sibling, &base, now).await.unwrap();
    pg.publish(
        foreign,
        away,
        &signed_document(&stack, foreign, away, 1, now, &policy),
        now,
    )
    .await
    .unwrap();
    let identity = |hash: &str| {
        json!({"sha256":hash,"trigger":"inventory","content":{"schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
        "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
    };
    let put = async |tls: &Arc<ClientConfig>, body: &Value| {
        crate::inventory::upload(tls, agent, body).await
    };
    let present = |path: &str, hash: &str, at| json!({"op":"present","path":path,"sha256":hash,"observed_at":at});
    let snap = |generation, seq, last, entries: Vec<Value>| json!({"generation":generation,"seq":seq,"kind":{"type":"snapshot","final_batch":last},"entries":entries});
    let delta = |seq, entries: Vec<Value>| json!({"generation":1,"seq":seq,"kind":{"type":"delta"},"entries":entries});
    let read = async |grant: Option<&str>, scope: Option<Uuid7>| {
        let mut path = "/api/v1/analytics/inventory/propagation/alerts".to_owned();
        if let Some(g) = scope {
            path.push_str(&format!("?group={g}"));
        }
        send(
            default_client(&keys.root_der, None),
            admin,
            &http_req("GET", &path, grant, None),
        )
        .await
        .unwrap()
    };
    let group_token = token(&stack, tenant, format!("inventory:group_read:{group}"));
    let foreign_token = token(&stack, foreign, "inventory:tenant_read".into());
    let alerts = async || {
        let r = read(Some(&keys.operator_token), Some(group)).await;
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()
    };
    assert_eq!(read(None, None).await.status, 401);
    assert_eq!(read(Some(&group_token), None).await.status, 403);
    assert_eq!(read(Some(&group_token), Some(sibling)).await.status, 403);
    post_agent(&a,agent,"/v1/repo/identities",json!({"identities":[identity(&spread),identity(&stale),identity(&future),identity(&allowed),identity(&denied)]})).await;
    post_agent(
        &other,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&spread)]}),
    )
    .await;
    let old = Timestamp::from_unix_micros(now.unix_micros() - MICROS_PER_DAY - 1).unwrap();
    let ahead = Timestamp::from_unix_micros(now.unix_micros() + MICROS_PER_DAY).unwrap();
    let earlier = Timestamp::from_unix_micros(now.unix_micros() - 1000000).unwrap();
    let rows = |at| {
        [&spread, &late, &gone, &stale, &future, &allowed, &denied]
            .into_iter()
            .enumerate()
            .map(|(n, h)| present(&format!("{n}.exe"), h, at))
            .collect::<Vec<_>>()
    };
    let mut first_rows = rows(earlier);
    first_rows[3] = present("3.exe", &stale, old);
    first_rows[4] = present("4.exe", &future, ahead);
    assert!(put(&a, &snap(1, 1, true, first_rows)).await.complete);
    for client in [&sib, &other] {
        assert!(
            put(
                client,
                &snap(1, 1, true, vec![present("copy.exe", &spread, now)])
            )
            .await
            .complete
        );
    }
    assert_eq!(alerts().await, json!([]));
    assert_eq!(
        read(Some(&keys.operator_token), Some(sibling)).await.json(),
        json!([])
    );
    assert_eq!(
        read(Some(&foreign_token), None)
            .await
            .json()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        read(Some(&foreign_token), Some(group)).await.json(),
        json!([])
    );

    // Exercise the separate journal with an unrelated digest. The crossing
    // itself has no execution event on either enrolled reporter.
    let mut event = decision(tenant, second, 0, now.unix_micros(), None);
    event["file"]["hashes"] = json!({"sha256":"aa".repeat(32)});
    let req = super::upload(&[event]);
    for expected in [1, 0] {
        let ack = send(b.clone(), agent, &req).await.unwrap();
        assert_eq!(ack.status, 200);
        assert_eq!(ack.json()["stored"], expected, "{}", ack.body);
    }
    assert_eq!(alerts().await, json!([]));
    let staging = snap(1, 1, false, rows(now));
    assert!(!put(&b, &staging).await.complete);
    assert!(!put(&b, &staging).await.complete);
    assert_eq!(alerts().await, json!([]));
    let finish = snap(1, 2, true, vec![]);
    let (one, two) = tokio::join!(put(&b, &finish), put(&b, &finish));
    assert!(one.complete && two == one);
    let found = read(Some(&group_token), Some(group)).await.json();
    let found = found.as_array().unwrap();
    assert_eq!(found.len(), 2);
    for (hash, blocked) in [(&spread, false), (&denied, true)] {
        let alert = found.iter().find(|r| r["sha256"] == **hash).unwrap();
        assert_eq!(alert["type"], "PropagatingFile");
        assert_eq!(alert["source"], "current_inventory");
        assert_eq!(alert["group"], json!(group));
        assert_eq!(alert["blocked"], blocked);
        assert_eq!(alert["timeline"], json!([[earlier, first], [now, second]]));
    }
    // More than the 128-path drift fast path. Alias additions, repeated stale
    // sightings, and an atomic alias move cannot make a device newly present.
    let mut bulk: Vec<_> = (0..140)
        .map(|n| present(&format!("alias-{n}"), &spread, now))
        .collect();
    bulk.push(present("3.exe", &stale, now));
    bulk.push(json!({"op":"removed","path":"2.exe","observed_at":now}));
    let bulk = delta(2, bulk);
    assert_eq!(put(&a, &bulk).await.acked_seq, 2);
    assert_eq!(put(&a, &bulk).await.acked_seq, 2);
    assert_eq!(alerts().await.as_array().unwrap().len(), 2);
    running.shutdown().await;
    drop(stack);
    let (running, _, _) = start_with_db(&config, clock, Some(&db)).await;
    assert_eq!(put(&b, &finish).await.acked_seq, 2);
    let identities = json!({"identities":[identity(&late),identity(&gone)]});
    assert_eq!(
        post_agent(&a, agent, "/v1/repo/identities", identities.clone()).await["stored"],
        2
    );
    assert_eq!(
        post_agent(&a, agent, "/v1/repo/identities", identities).await["already_known"],
        2
    );
    let found = alerts().await;
    assert_eq!(found.as_array().unwrap().len(), 3);
    assert_eq!(found[0]["sha256"], late);
    assert_eq!(
        found[0]["timeline"],
        json!([[earlier, first], [now, second]])
    );
    // A template seed contributes to the inventory ranking but cannot cross.
    // The clone must subsequently confirm a path over its own certificate.
    let digest = "88".repeat(32);
    let single = snap(2, 1, true, vec![present("template.exe", &digest, earlier)]);
    assert!(put(&b, &single).await.complete);
    post_agent(
        &b,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&digest)]}),
    )
    .await;
    let (child, clone) = enroll_test_device(&keys, admin, &keys.operator_token, group, 5).await;
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE palisade.device SET vdi_clone=true,template_id=$3 WHERE tenant_id=$1 AND id=$2",
    )
    .bind(uid(tenant.0))
    .bind(uid(child.0))
    .bind(uid(second.0))
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let fingerprint = palisade_proto::comms::inventory::template_fingerprint(std::iter::once((
        "template.exe",
        digest.parse().unwrap(),
        None,
        None,
        None,
        None,
    )));
    let req = http_req(
        "POST",
        "/v1/inventory/template",
        None,
        Some(&serde_json::to_vec(&json!({"generation":1,"fingerprint":fingerprint})).unwrap()),
    );
    assert_eq!(send(clone.clone(), agent, &req).await.unwrap().status, 204);
    assert_eq!(alerts().await, found);
    let mut aliases: Vec<_> = (0..140)
        .map(|n| present(&format!("alias-{n}"), &format!("{n:064x}"), now))
        .collect();
    aliases.push(present("template.exe", &digest, now));
    let confirm = delta(2, aliases);
    // A failed alert append rolls back the whole batch and its sequence cursor.
    let mut owner = f.owner_conn().await;
    owner
        .execute("REVOKE INSERT ON palisade.propagation_alert FROM palisade_runtime")
        .await
        .unwrap();
    let req = http_req(
        "POST",
        "/v1/inventory",
        None,
        Some(&serde_json::to_vec(&confirm).unwrap()),
    );
    assert_eq!(send(clone.clone(), agent, &req).await.unwrap().status, 500);
    assert_eq!(alerts().await, found);
    owner
        .execute("GRANT INSERT ON palisade.propagation_alert TO palisade_runtime")
        .await
        .unwrap();
    assert_eq!(put(&clone, &confirm).await.acked_seq, 2);
    assert_eq!(put(&clone, &confirm).await.acked_seq, 2);
    assert!(
        put(
            &clone,
            &snap(2, 1, true, vec![present("renamed.exe", &digest, now)])
        )
        .await
        .complete
    );
    let rows = alerts().await;
    assert_eq!(rows.as_array().unwrap().len(), 4);
    assert_eq!(rows[0]["sha256"], digest);
    assert_eq!(
        rows[0]["timeline"],
        json!([[earlier, second], [now, child]])
    );
    // Independent devices racing on the same digest must see one crossing.
    let raced = "99".repeat(32);
    post_agent(
        &a,
        agent,
        "/v1/repo/identities",
        json!({"identities":[identity(&raced)]}),
    )
    .await;
    let left = delta(3, vec![present("race.exe", &raced, earlier)]);
    let right = snap(3, 1, true, vec![present("race.exe", &raced, now)]);
    let (left, right) = tokio::join!(put(&a, &left), put(&b, &right));
    assert_eq!(left.acked_seq, 3);
    assert!(right.complete);
    let rows = alerts().await;
    assert_eq!(rows.as_array().unwrap().len(), 5);
    assert_eq!(rows[0]["sha256"], raced);
    assert_eq!(
        rows[0]["timeline"],
        json!([[earlier, first], [now, second]])
    );
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

/// The first inventory of the first device is stored in one transaction, so
/// the planner knows nothing about its rows. Looking each file up in the
/// primary key then reads all of them every time: 29,000 files took so long
/// that the upload timed out, and started over.
#[tokio::test]
async fn a_first_inventory_looks_each_file_up_by_its_digest() {
    const FILES: u64 = 3000;
    let Some(f) = pg_fixture::Fixture::new("first_inventory").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let now = SystemClock.now();
    let [admin, agent] = free_ports();
    let (keys, config) = write_ceremony_fixture("first-inv", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "target").await;
    let (running, stack, _) =
        start_with_db(&config, Arc::new(MutableClock::new(now)), Some(&db)).await;
    // A rule by folder leaves every file open until its paths are read.
    let policy = json!({"schema_version":"1.0.0","policy":{"id":group,"name":"Pilot","revision":1,"mode":"audit","rule_sets":[id(90)]},
        "rule_sets":[{"id":id(90),"name":"Allow","kind":"allowlist","rules":[{"id":id(92),"name":"Tools","action":{"type":"allow"},
        "object_types":["executable"],"match":{"criterion":{"field":"path.directory","operator":"starts_with","values":["C:\\tools\\"]}}}]}]});
    PgEnrolStore::new(db.clone())
        .publish(
            tenant,
            group,
            &signed_document(&stack, tenant, group, 1, now, &policy),
            now,
        )
        .await
        .unwrap();
    let (_, tls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 1).await;
    let identities: Vec<_> = (0..FILES)
        .map(|n| {
            let hash = format!("{n:064x}");
            json!({"sha256":hash,"trigger":"inventory","content":{"schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
                "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
        })
        .collect();
    for part in identities.chunks(100) {
        let body = json!({"identities":part});
        let stored = post_agent(&tls, agent, "/v1/repo/identities", body).await;
        assert_eq!(stored["stored"], 100);
    }
    for seq in 0..FILES / 1000 {
        let entries: Vec<_> = (seq * 1000..(seq + 1) * 1000)
            .map(|n| {
                let folder = if n % 3 == 0 { "tools" } else { "files" };
                json!({"op":"present","path":format!("C:\\{folder}\\{n}.exe"),"sha256":format!("{n:064x}"),"observed_at":now,
                    "fixed_volume":true,"user_writable":false})
            })
            .collect();
        let last = (seq + 1) * 1000 == FILES;
        let batch = json!({"generation":1,"seq":seq + 1,"kind":{"type":"snapshot","final_batch":last},"entries":entries});
        crate::inventory::upload(&tls, agent, &batch).await;
    }
    // A session reports what it used some time after its transaction: at once,
    // or up to ten seconds later if it reported just before.
    let mut su = f.superuser_db_conn().await;
    let mut lookups = 0;
    for _ in 0..200 {
        lookups = sqlx::query_scalar::<_, i64>(
            "SELECT pg_stat_get_numscans('palisade.propagation_digest'::regclass)",
        )
        .fetch_one(&mut su)
        .await
        .unwrap();
        if lookups >= i64::try_from(FILES).unwrap() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(lookups >= i64::try_from(FILES).unwrap(), "{lookups}");

    // One copy is enough to count as spreading in a group this small, so every
    // file whose identity is known was judged when the inventory completed.
    let reported: Vec<String> = sqlx::query_scalar(
        "SELECT alert->>'sha256' FROM palisade.propagation_alert WHERE alert->>'blocked'='false'",
    )
    .fetch_all(&mut su)
    .await
    .unwrap();
    let mut reported: Vec<_> = reported
        .iter()
        .map(|h| u64::from_str_radix(&h[48..], 16).unwrap())
        .collect();
    reported.sort_unstable();
    let outside: Vec<_> = (0..FILES).filter(|n| n % 3 != 0).collect();
    assert_eq!(reported, outside);
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.propagation_pending")
        .fetch_one(&mut su)
        .await
        .unwrap();
    assert_eq!(pending, 0);
    // Each step reads the files a few times. Reading them all for each batch
    // of files would be many times more.
    let read: i64 = sqlx::query_scalar(
        "SELECT sum(pg_stat_get_tuples_returned(oid))::bigint FROM (
            SELECT unnest(ARRAY[indexrelid,indrelid]) AS oid FROM pg_index
            WHERE indrelid IN ('palisade.device_inventory_file'::regclass,'palisade.propagation_presence'::regclass)
            GROUP BY 1) counted",
    )
    .fetch_one(&mut su)
    .await
    .unwrap();
    assert!(read < i64::try_from(FILES * 20).unwrap(), "{read}");
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
