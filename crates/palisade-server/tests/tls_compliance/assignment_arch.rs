//! Group assignments use the CPU architecture supplied at signed enrolment.
use super::*;
use palisade_server::{
    baseline::{
        Filter, Inventory, InventoryFile, capture_implicit,
        store::{BaselineStore, PgBaselines},
    },
    db::{Database, TenantScope},
};
use serde_json::{Value, json};
use sqlx::types::Uuid;

#[tokio::test]
async fn assignment_checks_arch_of_active_enrolled_group_members() {
    let Some(f) = pg_fixture::Fixture::new("assign_arch").await else {
        return;
    };
    f.migrate().await;
    let now = SystemClock.now();
    let [admin, agent] = free_ports();
    let (keys, path) = write_ceremony_fixture("assign-arch", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |n| Uuid7::from_bytes(*pg_fixture::id(n).as_bytes()).unwrap();
    let sql_id = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    let (other, foreign, sibling) = (TenantId(uid(80)), uid(81), uid(82));
    for (t, g, name) in [(tenant, group, "local"), (other, foreign, "foreign")] {
        pg_fixture::seed(&f, pg_fixture::id(1), sql_id(t.0), sql_id(g), name).await;
    }
    let db = Database::connect_runtime(&f.settings).unwrap();
    let scope = TenantScope::one(sql_id(tenant.0));
    let mut tx = db.tenant_tx(&scope).await.unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'sibling')")
        .bind(sql_id(tenant.0))
        .bind(sql_id(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (node, stack, _) = start_with_db(&path, Arc::new(MutableClock::new(now)), Some(&db)).await;
    let foreign_token = scheduled_drift::issue(&stack, other, vec!["enrol:write".into()]);
    enroll_with_arch(
        &keys,
        admin,
        foreign_token.token.expose(),
        foreign,
        1,
        Some("arm64"),
    )
    .await;
    enroll_with_arch(
        &keys,
        admin,
        &keys.operator_token,
        sibling,
        2,
        Some("arm64"),
    )
    .await;
    enroll_with_arch(&keys, admin, &keys.operator_token, group, 3, None).await;
    let (member, _) =
        enroll_with_arch(&keys, admin, &keys.operator_token, group, 4, Some("AMD64")).await;
    let mut file = InventoryFile::new("11".repeat(32).parse().unwrap());
    file.path = Some(r"C:\Windows\sample.exe".into());
    let capture = capture_implicit(
        uid(41),
        &Inventory {
            device: member,
            name: None,
            group: Some(group),
            arch: Some("x86_64".into()),
            files: vec![file],
            partial: false,
        },
        now,
        "operator",
        &Filter::default(),
    )
    .unwrap();
    PgBaselines::new(db.clone())
        .save(tenant, &capture)
        .await
        .unwrap();
    let token = scheduled_drift::issue(
        &stack,
        tenant,
        vec![
            "baseline:tenant_read".into(),
            "baseline:tenant_write".into(),
        ],
    );
    let tls = default_client(&keys.root_der, None);
    let put = async |g, options: Value| {
        let mut body = options;
        body["baseline_id"] = json!(capture.id);
        body["target_arch"] = json!("x64");
        send(
            tls.clone(),
            admin,
            &http_req(
                "PUT",
                &format!("/api/v1/groups/{g}/baseline"),
                Some(token.token.expose()),
                Some(body.to_string().as_bytes()),
            ),
        )
        .await
        .unwrap()
    };
    let read = http_req(
        "GET",
        &format!("/api/v1/groups/{group}/baseline"),
        Some(token.token.expose()),
        None,
    );
    let trust = json!({"mode":"trust_source"});
    let schedule = json!({"schedule":{"every_hours":24}});
    assert_eq!(put(group, trust.clone()).await.status, 204);
    assert_eq!(put(group, schedule).await.status, 204);
    let previous = send(tls.clone(), admin, &read).await.unwrap().json();
    assert!(previous["scheduled_report"]["id"].is_string());

    for mode in [json!({}), trust.clone()] {
        assert_eq!(
            put(sibling, mode).await.status,
            422,
            "declared x64, enrolled arm64"
        );
    }
    let (arm, _) = enroll_with_arch(
        &keys,
        admin,
        &keys.operator_token,
        group,
        5,
        Some("aarch64"),
    )
    .await;
    for mode in [json!({}), trust.clone()] {
        assert_eq!(
            put(group, mode).await.status,
            422,
            "mixed x64 and arm64 group"
        );
        assert_eq!(
            send(tls.clone(), admin, &read).await.unwrap().json(),
            previous
        );
    }
    let mut tx = db.tenant_tx(&scope).await.unwrap();
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM palisade.group_baseline_audit WHERE tenant_id=$1 AND group_id=$2",
    )
    .bind(sql_id(tenant.0))
    .bind(sql_id(group))
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(audits, 2);
    sqlx::query("UPDATE palisade.device SET revoked=true WHERE tenant_id=$1 AND id=$2")
        .bind(sql_id(tenant.0))
        .bind(sql_id(arm.0))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(put(group, trust).await.status, 204);
    node.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
