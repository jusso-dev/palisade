//! Two production workers share a database, a logical clock and a group schedule.
#[path = "incremental_drift.rs"]
mod incremental;

use super::*;
use palisade_proto::comms::inventory::BatchKind;
use palisade_server::{
    baseline::{
        Baseline, BaselineSource, Filter, digest,
        store::{BaselineStore, PgBaselines},
    },
    db::{Database, TenantScope},
    token::{CreateTokenRequest, IssuedAdminToken, TokenStore},
};
use serde_json::{Value, json};
use sqlx::{Connection as _, types::Uuid};

pub(super) fn issue(
    stack: &ProductionEnrol,
    tenant: TenantId,
    scopes: Vec<String>,
) -> IssuedAdminToken {
    stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "test".into(),
                scopes,
                description: "baseline test".into(),
                created_by: "operator".into(),
                expires_at: None,
            },
            SystemClock.now(),
        )
        .unwrap()
}

// Advance only the Tokio interval. PostgreSQL and the TLS listener use real I/O.
async fn tick() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
}

async fn wait_for_run(
    tls: &Arc<ClientConfig>,
    admin: u16,
    request: &[u8],
    previous: &Value,
) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let reply = send(tls.clone(), admin, request).await.unwrap();
            assert!([404, 200].contains(&reply.status), "{}", reply.body);
            let run = reply.json();
            if reply.status == 200 && run["id"] != *previous {
                return run;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("scheduled result")
}

#[tokio::test]
async fn production_scheduled_drift_uses_one_committed_group_snapshot_per_due_run() {
    let Some(f) = pg_fixture::Fixture::new("prod_drift").await else {
        return;
    };
    f.migrate().await;
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let [admin, agent, admin2, agent2] = free_ports();
    let (keys, path) = write_ceremony_fixture("drift", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    let sql_id = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    let uid = |n| Uuid7::from_bytes(*pg_fixture::id(n).as_bytes()).unwrap();
    let foreign = TenantId(uid(80));
    let foreign_group = uid(81);
    for (t, g, name) in [(tenant, group, "local"), (foreign, foreign_group, "other")] {
        pg_fixture::seed(&f, pg_fixture::id(1), sql_id(t.0), sql_id(g), name).await;
    }
    let db = Database::connect_runtime(&f.settings).unwrap();
    let baseline = Baseline {
        id: uid(41),
        name: "Template".into(),
        version: 1,
        description: None,
        source: BaselineSource::TemplateImage,
        source_ref: "image".into(),
        os: None,
        os_build: None,
        arch: Some("x64".into()),
        tags: vec![],
        created_at: now,
        created_by: "imaging".into(),
        digest: digest(&[]),
        confidence: 100,
        partial: false,
        filter: Filter::default(),
        entries: vec![],
    };
    PgBaselines::new(db.clone())
        .save(tenant, &baseline)
        .await
        .unwrap();
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let tls = default_client(&keys.root_der, None);
    let writer = issue(
        &stack,
        tenant,
        vec![format!("baseline:group_write:{group}")],
    );
    let reader = issue(&stack, tenant, vec![format!("baseline:group_read:{group}")]);
    let outsider = issue(
        &stack,
        foreign,
        vec![
            "baseline:tenant_read".into(),
            "baseline:tenant_write".into(),
        ],
    );
    let pin = format!("/api/v1/groups/{group}/baseline");
    let latest = format!("{pin}/scheduled/latest");
    let body = serde_json::to_vec(&json!({"baseline_id":baseline.id,"target_arch":"x64",
        "schedule":{"every_hours":24},"thresholds":{"total":{"drift":0}}}))
    .unwrap();
    let wrong_group = issue(
        &stack,
        tenant,
        vec![format!("baseline:group_write:{foreign_group}")],
    );
    let assign = |token| http_req("PUT", &pin, token, Some(&body));
    for (token, status) in [
        (None, 401),
        (Some(wrong_group.token.expose().as_str()), 403),
        (Some(reader.token.expose().as_str()), 403),
        (Some(outsider.token.expose().as_str()), 404),
    ] {
        assert_eq!(
            send(tls.clone(), admin, &assign(token))
                .await
                .unwrap()
                .status,
            status
        );
    }
    let put = assign(Some(writer.token.expose()));
    assert_eq!(send(tls.clone(), admin, &put).await.unwrap().status, 204);
    let read = http_req("GET", &pin, Some(reader.token.expose()), None);
    let definition =
        send(tls.clone(), admin, &read).await.unwrap().json()["scheduled_report"].clone();
    assert_eq!(definition["created_by"], "operator");
    assert_eq!(definition["reference"]["id"], json!(baseline.id));
    assert_eq!(send(tls.clone(), admin, &put).await.unwrap().status, 204);
    assert_eq!(
        send(tls.clone(), admin, &read).await.unwrap().json()["scheduled_report"],
        definition
    );

    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 1).await;
    let (partial, _) = enroll_test_device(&keys, admin, &keys.operator_token, group, 2).await;
    let foreign_enrol = issue(&stack, foreign, vec!["enrol:write".into()]);
    let (_, foreign_mtls) =
        enroll_test_device(&keys, admin, foreign_enrol.token.expose(), foreign_group, 3).await;
    let batch = |generation, seq, final_batch, hash: &str| {
        json!({"generation":generation,"seq":seq,
        "kind":BatchKind::Snapshot{final_batch},"entries":[{"op":"present","path":format!("C:\\Windows\\{hash}.exe"),"sha256":hash.repeat(32),"observed_at":now}]})
    };
    inventory::upload(&mtls, agent, &batch(1, 1, true, "11")).await;
    inventory::upload(&mtls, agent, &batch(2, 1, false, "22")).await;
    inventory::upload(&foreign_mtls, agent, &batch(1, 1, true, "44")).await;
    running.shutdown().await;
    drop(stack);
    db.close().await;

    // Both nodes discover the same pin on their startup tick.
    let config = format!(
        "{}\ndrift_scheduler_tenants=[\"{}\"]\n",
        std::fs::read_to_string(&path).unwrap(),
        tenant.0
    );
    std::fs::write(&path, &config).unwrap();
    let second = keys.dir.join("second.toml");
    let mut second_config = config;
    for (from, to) in [(admin, admin2), (agent, agent2)] {
        second_config = second_config
            .replace(&format!("port = {from}\n"), &format!("port = {to}\n"))
            .replace(
                &format!("https://localhost:{from}\""),
                &format!("https://localhost:{to}\""),
            );
    }
    std::fs::write(&second, second_config).unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();
    let db2 = Database::connect_runtime(&f.settings).unwrap();
    let ((node, stack, _), (node2, _, _)) = tokio::join!(
        start_with_db(&path, clock.clone(), Some(&db)),
        start_with_db(&second, clock.clone(), Some(&db2))
    );
    let reader = issue(&stack, tenant, vec![format!("baseline:group_read:{group}")]);
    let outsider = issue(&stack, foreign, vec!["baseline:tenant_read".into()]);
    let req = http_req("GET", &latest, Some(reader.token.expose()), None);
    let first = wait_for_run(&tls, admin, &req, &Value::Null).await;
    assert_eq!(first["report"], definition["id"]);
    assert_eq!(first["devices"].as_array().unwrap().len(), 2);
    assert_eq!(first["devices"][0]["device"], json!(device));
    assert_eq!(
        first["devices"][0]["findings"][0]["current"]["sha256"],
        "11".repeat(32)
    );
    assert_eq!(first["devices"][1]["device"], json!(partial));
    assert_eq!(first["devices"][1]["missing_unknown"], true);
    assert_eq!(first["partial"], true);
    assert_eq!(first["alerts"][0]["value"], 1);
    let export = async |view: &str, token: Option<&str>| {
        let request = http_req("GET", &format!("{latest}?view={view}"), token, None);
        send(tls.clone(), admin, &request).await.unwrap()
    };
    let read_token = Some(reader.token.expose().as_str());
    assert_eq!(export("device", read_token).await.json(), first);
    assert_eq!(export("xls", read_token).await.status, 400);
    let wrong_scope = issue(
        &stack,
        tenant,
        vec![format!("baseline:group_read:{foreign_group}")],
    );
    for (view, mime) in [
        ("csv", "text/csv; charset=utf-8"),
        ("pdf", "application/pdf"),
    ] {
        let reply = export(view, read_token).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("content-type").as_deref(), Some(mime));
        assert_eq!(
            reply.header("content-disposition").unwrap(),
            format!("attachment; filename=\"baseline-drift.{view}\"")
        );
        assert_eq!(
            reply.header("cache-control").as_deref(),
            Some("private, no-store")
        );
        if view == "csv" {
            assert!(reply.body.starts_with("device,device_name,change,"));
            assert_eq!(reply.body.lines().count(), 2);
            assert!(reply.body.contains(&device.0.to_string()));
            assert!(reply.body.contains(&"11".repeat(32)));
        } else {
            assert!(reply.body.starts_with("%PDF-"));
            assert!(reply.body.trim_end().ends_with("%%EOF"));
        }
        assert_eq!(export(view, None).await.status, 401);
        assert_eq!(
            export(view, Some(wrong_scope.token.expose())).await.status,
            403
        );
        assert_eq!(
            export(view, Some(outsider.token.expose())).await.status,
            404
        );
    }
    assert_eq!(
        send(
            tls.clone(),
            admin,
            &http_req("GET", &latest, Some(outsider.token.expose()), None)
        )
        .await
        .unwrap()
        .status,
        404
    );
    tick().await;
    inventory::upload(&mtls, agent, &batch(2, 2, true, "33")).await;
    assert_eq!(send(tls.clone(), admin, &req).await.unwrap().json(), first);

    // Stop both nodes while one is waiting to audit the second run. Its run
    // insert and cursor update precede this lock and must roll back together.
    let mut owner = f.owner_conn().await;
    let mut barrier = owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE palisade.group_baseline_audit IN SHARE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    clock.advance_days(1);
    tick().await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_locks WHERE relation='palisade.group_baseline_audit'::regclass
                 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                 AND NOT granted AND mode='RowExclusiveLock'"
            ).fetch_one(&mut *barrier).await.unwrap();
            if waiting > 0 { assert_eq!(waiting,1); break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("one worker reached its final audit insert");
    assert_eq!(send(tls.clone(), admin, &req).await.unwrap().json(), first);
    tokio::join!(node.shutdown(), node2.shutdown());
    barrier.rollback().await.unwrap();
    db2.close().await;
    db.close().await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let (node, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let reader = issue(&stack, tenant, vec!["baseline:tenant_read".into()]);
    let req = http_req("GET", &latest, Some(reader.token.expose()), None);
    let next = wait_for_run(&tls, admin, &req, &first["id"]).await;
    assert_eq!(next["report"], first["report"]);
    assert_eq!(next["totals"]["drift"], 2);
    let mut hashes: Vec<_> = next["devices"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["current"]["sha256"].as_str().unwrap())
        .collect();
    hashes.sort_unstable();
    assert_eq!(hashes, ["22".repeat(32), "33".repeat(32)]);
    node.shutdown().await;
    db.close().await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let (node, stack, _) = start_with_db(&path, clock, Some(&db)).await;
    let reader = issue(&stack, tenant, vec!["baseline:tenant_read".into()]);
    assert_eq!(
        send(
            tls.clone(),
            admin,
            &http_req("GET", &latest, Some(reader.token.expose()), None)
        )
        .await
        .unwrap()
        .json(),
        next
    );
    let mut tx = db
        .tenant_tx(&TenantScope::one(sql_id(tenant.0)))
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.drift_run")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(count, 2);
    let audit: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT action,actor,token_id FROM palisade.group_baseline_audit ORDER BY id",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let assignment_audit = (
        "assign".into(),
        "operator".into(),
        Some(writer.summary.id.clone()),
    );
    let run_audit = ("run".into(), "scheduler".into(), None);
    assert_eq!(
        audit,
        [
            assignment_audit.clone(),
            assignment_audit,
            run_audit.clone(),
            run_audit
        ]
    );
    tx.commit().await.unwrap();
    let writer = issue(
        &stack,
        tenant,
        vec![format!("baseline:group_write:{group}")],
    );
    let replace = async |payload: Value| {
        let body = serde_json::to_vec(&payload).unwrap();
        send(
            tls.clone(),
            admin,
            &http_req("PUT", &pin, Some(writer.token.expose()), Some(&body)),
        )
        .await
        .unwrap()
        .status
    };
    let req = http_req("GET", &latest, Some(reader.token.expose()), None);
    assert_eq!(
        replace(
            json!({"baseline_id":baseline.id,"target_arch":"x64","schedule":{"every_hours":0}})
        )
        .await,
        422
    );
    assert_eq!(send(tls.clone(), admin, &req).await.unwrap().json(), next);
    assert_eq!(
        replace(json!({"baseline_id":baseline.id,"target_arch":"x64"})).await,
        204
    );
    assert_eq!(send(tls.clone(), admin, &req).await.unwrap().status, 404);
    node.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
