//! Small deltas, evidence changes and missed cursors through the production scheduler.
use super::*;
use palisade_proto::{comms::repo::IdentityContent, events::Event};
use palisade_server::{
    apps::Evidence,
    baseline::{
        capture_implicit,
        drift::{Options, compare_checked},
        full_device_inventory,
    },
    enrol::{DeviceInventoryStore, PgDeviceInventory},
};

// Optional PostgreSQL instrumentation. Compare counters around the scheduled
// run, excluding the independent full read that follows every assertion.
async fn reads(conn: &mut sqlx::PgConnection) -> (i64, i64, i64) {
    sqlx::query_as(
        "SELECT coalesce(sum(calls) FILTER (WHERE query LIKE '%ORDER BY path ASC%'),0)::bigint,
                coalesce(sum(rows) FILTER (WHERE query LIKE '%path_hash=ANY%'),0)::bigint,
                coalesce(sum(calls) FILTER (WHERE query LIKE '%baseline_entry%'),0)::bigint
         FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname=current_database())
           AND (query LIKE 'SELECT path, sha256,%' OR query LIKE 'SELECT removed_at IS NOT NULL AS removed,%'
                OR query LIKE 'SELECT entry FROM palisade.baseline_entry%')"
    ).fetch_one(conn).await.unwrap()
}

#[tokio::test]
async fn production_scheduled_drift_matches_full_after_durable_deltas() {
    let Some(f) = pg_fixture::Fixture::new("drift_delta").await else {
        return;
    };
    f.migrate().await;
    let mut probe = f.superuser_db_conn().await;
    let stats: bool = sqlx::query_scalar("SELECT 'pg_stat_statements' = ANY(string_to_array(current_setting('shared_preload_libraries'), ','))")
        .fetch_one(&mut probe).await.unwrap();
    if stats {
        sqlx::query("CREATE EXTENSION IF NOT EXISTS pg_stat_statements")
            .execute(&mut probe)
            .await
            .unwrap();
    }
    let timing: bool = sqlx::query_scalar("SELECT current_setting('track_commit_timestamp')::bool")
        .fetch_one(&mut probe)
        .await
        .unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let [admin, agent] = free_ports();
    let (keys, path) = write_ceremony_fixture("drift-delta", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |v: Uuid7| Uuid::from_bytes(*v.as_bytes());
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "delta").await;
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str(&format!("\ndrift_scheduler_tenants=[\"{}\"]\n", tenant.0));
    std::fs::write(&path, config).unwrap();
    let (node, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 1).await;
    let upload = async |generation, seq, kind, entries: Vec<Value>| {
        inventory::upload(
            &mtls,
            agent,
            &json!({"generation":generation,"seq":seq,"kind":kind,"entries":entries}),
        )
        .await
    };
    let hash = |n: u32| format!("{n:064x}");
    let present = |n, h| json!({"op":"present","path":format!("C:\\Windows\\{n:04}.exe"),"sha256":hash(h),"observed_at":now});
    let remove =
        |n| json!({"op":"removed","path":format!("c:\\WINDOWS\\{n:04}.EXE"),"observed_at":now});
    let snapshot = BatchKind::Snapshot { final_batch: true };
    let delta = BatchKind::Delta;
    upload(1, 1, snapshot, (1..=512).map(|n| present(n, n)).collect()).await;
    let store = PgDeviceInventory::new(db.clone());
    let full = async |facts: &Evidence, content: Option<&IdentityContent>| {
        let snap = store
            .device_inventory(tenant, device)
            .await
            .unwrap()
            .unwrap();
        full_device_inventory(
            device,
            Some("test-device-1".into()),
            Some(group),
            &snap,
            facts,
            &|h| content.filter(|c| c.sha256() == Some(*h)).cloned(),
        )
    };
    let mut facts = Evidence::default();
    let mut template = full(&facts, None).await;
    template.arch = Some("x64".into());
    let baseline = capture_implicit(
        Uuid7::from_bytes(*pg_fixture::id(41).as_bytes()).unwrap(),
        &template,
        now,
        "test",
        &Filter::default(),
    )
    .unwrap();
    let tls = default_client(&keys.root_der, None);
    let token = issue(
        &stack,
        tenant,
        vec![
            "baseline:tenant_write".into(),
            "baseline:tenant_read".into(),
        ],
    );
    let pin = format!("/api/v1/groups/{group}/baseline");
    let assign = async |b: &Baseline| {
        PgBaselines::new(db.clone()).save(tenant, b).await.unwrap();
        let body = serde_json::to_vec(
            &json!({"baseline_id":b.id,"target_arch":"x64","schedule":{"every_hours":24}}),
        )
        .unwrap();
        let reply = send(
            tls.clone(),
            admin,
            &http_req("PUT", &pin, Some(token.token.expose()), Some(&body)),
        )
        .await
        .unwrap();
        assert_eq!(reply.status, 204, "{}", reply.body);
    };
    assign(&baseline).await;
    let req = http_req(
        "GET",
        &format!("{pin}/scheduled/latest"),
        Some(token.token.expose()),
        None,
    );
    let mut previous = Value::Null;
    let mut check = async |label: &str,
                           b: &Baseline,
                           facts: &Evidence,
                           identity: Option<&IdentityContent>,
                           expected: (i64, i64, i64)| {
        let before = if stats {
            Some(reads(&mut probe).await)
        } else {
            None
        };
        clock.advance_days(1);
        tick().await;
        let run = wait_for_run(&tls, admin, &req, &previous).await;
        previous = run["id"].clone();
        assert_eq!(run["devices"].as_array().unwrap().len(), 1, "{label}");
        if let Some((full, rows, captures)) = before {
            let after = reads(&mut probe).await;
            let diff = (after.0 - full, after.1 - rows, after.2 - captures);
            assert_eq!(
                diff, expected,
                "{label}: full inventories, touched rows, full captures"
            );
        }
        if timing {
            // recorded_at defaults to the report transaction start. Measure to
            // its actual commit, including reads, comparison, result and audit.
            let ms: f64 = sqlx::query_scalar("SELECT extract(epoch FROM (pg_xact_commit_timestamp(xmin) - recorded_at))::float8 * 1000 FROM palisade.group_baseline_audit WHERE run_id=$1")
                .bind(previous.as_str().unwrap().parse::<Uuid>().unwrap()).fetch_one(&mut probe).await.unwrap();
            eprintln!("{label}: report transaction {ms:.2} ms");
        }
        let expected =
            compare_checked(b, &full(facts, identity).await, &Options::default()).unwrap();
        assert_eq!(run["devices"], json!([expected]), "{label}");
        expected
    };
    check("cold", &baseline, &facts, None, (1, 0, 1)).await;
    upload(
        2,
        1,
        BatchKind::Snapshot { final_batch: false },
        vec![present(900, 900)],
    )
    .await;
    assert_eq!(upload(1, 3, delta, vec![remove(5)]).await.acked_seq, 1);
    let edits = vec![remove(1), present(2, 42), present(2, 513), present(700, 1)];
    assert_eq!(upload(1, 2, delta, edits).await.acked_seq, 2);
    assert_eq!(upload(1, 2, delta, vec![remove(42)]).await.acked_seq, 2);
    let moved = check("delta", &baseline, &facts, None, (0, 3, 0)).await;
    assert_eq!((moved.changed, moved.moved), (1, 1));
    check("unchanged", &baseline, &facts, None, (0, 0, 0)).await;
    upload(1, 3, delta, vec![present(2, 514)]).await;
    upload(1, 4, delta, vec![remove(3)]).await;
    check("missed sequence", &baseline, &facts, None, (1, 0, 0)).await;
    upload(1, 5, delta, (4..=132).map(|n| present(n, n)).collect()).await;
    check("oversize delta", &baseline, &facts, None, (1, 0, 0)).await;

    let mut raw = events::decision(tenant, device, 0, now.unix_micros(), None);
    raw["file"]["hashes"] = json!({"sha256":hash(514)});
    let reply = send(
        mtls.clone(),
        agent,
        &events::upload(std::slice::from_ref(&raw)),
    )
    .await
    .unwrap();
    assert_eq!(reply.status, 200);
    assert_eq!(reply.json()["stored"], 1, "{}", reply.body);
    facts.add_event(&Event::from_json(&raw.to_string()).unwrap());
    let with_event = check("execution evidence", &baseline, &facts, None, (1, 0, 0)).await;
    assert!(with_event.findings.iter().any(|f| f.executed));
    let mut identity = None;
    for (version, size) in [("1.0.0", 123), ("2.0.0", 456)] {
        let content = json!({"schema":"fileid.v1","content_sha256":hash(514),"library_version":version,
            "hashes":{"status":"computed","value":{"size":size}}});
        let body = serde_json::to_vec(
            &json!({"identities":[{"sha256":hash(514),"trigger":"inventory","content":content}]}),
        )
        .unwrap();
        let reply = send(
            mtls.clone(),
            agent,
            &http_req("POST", "/v1/repo/identities", None, Some(&body)),
        )
        .await
        .unwrap();
        assert_eq!(reply.json()["stored"], 1);
        let content = IdentityContent::from_record(content).unwrap();
        let enriched = check(
            "identity revision",
            &baseline,
            &facts,
            Some(&content),
            (1, 0, 0),
        )
        .await;
        assert!(
            enriched
                .findings
                .iter()
                .any(|f| f.current.as_ref().and_then(|e| e.size) == Some(size))
        );
        identity = Some(content);
    }
    upload(1, 6, delta, vec![present(701, 514)]).await;
    check(
        "delta with evidence",
        &baseline,
        &facts,
        identity.as_ref(),
        (0, 1, 0),
    )
    .await;

    // An older writer can advance active_seq while leaving the hint untouched.
    upload(1, 7, delta, vec![remove(701)]).await;
    let scope = TenantScope::one(uid(tenant.0));
    let mut legacy = db.tenant_tx(&scope).await.unwrap();
    sqlx::query("UPDATE palisade.device_inventory_state SET drift_seq=6 WHERE tenant_id=$1 AND device_id=$2")
        .bind(uid(tenant.0)).bind(uid(device.0)).execute(legacy.conn()).await.unwrap();
    legacy.commit().await.unwrap();
    check(
        "older writer",
        &baseline,
        &facts,
        identity.as_ref(),
        (1, 0, 0),
    )
    .await;
    upload(2, 2, snapshot, vec![]).await;
    check("replacement", &baseline, &facts, None, (1, 0, 0)).await;
    let mut replacement = baseline.clone();
    replacement.id = Uuid7::from_bytes(*pg_fixture::id(42).as_bytes()).unwrap();
    replacement.version += 1;
    replacement.entries.clear();
    replacement.digest = digest(&[]);
    assign(&replacement).await;
    check("reassignment", &replacement, &facts, None, (1, 0, 1)).await;
    // A cached member leaves the group between runs.
    let mut membership = db.tenant_tx(&scope).await.unwrap();
    let other = pg_fixture::id(80);
    sqlx::query("INSERT INTO palisade.computer_group (id, tenant_id, name) VALUES ($1,$2,'other')")
        .bind(other)
        .bind(uid(tenant.0))
        .execute(membership.conn())
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .bind(other)
        .execute(membership.conn())
        .await
        .unwrap();
    membership.commit().await.unwrap();
    clock.advance_days(1);
    tick().await;
    assert_eq!(
        wait_for_run(&tls, admin, &req, &previous).await["devices"],
        json!([])
    );
    node.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
