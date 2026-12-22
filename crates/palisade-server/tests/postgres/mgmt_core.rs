use palisade_proto::events::Uuid7;
use palisade_server::db::{Database, TenantScope};
use palisade_server::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod,
    NewAuditRecord, pg_append_audit, pg_verify_tenant_chain,
};
use palisade_server::mgmt::pg_create_break_glass_admin;

use super::*;

fn uuid7_from(u: Uuid) -> Uuid7 {
    let mut b = *u.as_bytes();
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    Uuid7::from_bytes(b).unwrap()
}

#[tokio::test]
async fn m3_management_core_rls_and_append_only_audit_chain() {
    let Some(f) = Fixture::new("m3_mgmt").await else {
        return;
    };
    f.migrate().await;

    let root = id(1);
    let tenant_a_v7 = uuid7_from(id(0xa));
    let tenant_b_v7 = uuid7_from(id(0xb));
    let tenant_a = Uuid::from_bytes(*tenant_a_v7.as_bytes());
    let tenant_b = Uuid::from_bytes(*tenant_b_v7.as_bytes());
    seed(&f, root, tenant_a, id(0xa1), "mgmt-a").await;
    seed(&f, root, tenant_b, id(0xb1), "mgmt-b").await;

    let database = Database::connect_runtime(&f.settings).unwrap();

    // 1. Create break-glass Super Admin in tenant A via Postgres helper (writes critical audit seq 1).
    let (user_id, audit1) = pg_create_break_glass_admin(
        &database,
        tenant_a_v7,
        "breakglass",
        "bg@example.test",
        "Break Glass",
        "strong-palisade-bootstrap-pass",
        1_700_000_000,
    )
    .await
    .unwrap();
    assert_eq!(audit1.seq, 1);

    // 2. Append a second audit entry in tenant A.
    let mut tx = database
        .tenant_tx(&TenantScope::one(tenant_a))
        .await
        .unwrap();
    let audit2 = pg_append_audit(
        &mut tx,
        NewAuditRecord {
            tenant_id: tenant_a_v7,
            on_behalf_of_tenant: None,
            actor_id: user_id.to_string(),
            actor_kind: ActorKind::User,
            actor_display: "Break Glass".to_owned(),
            auth_method: AuthMethod::Password,
            session_id: None,
            source_ip: "127.0.0.1".to_owned(),
            user_agent: "test".to_owned(),
            channel: AuditChannel::Api,
            action: "policy.publish".to_owned(),
            category: AuditCategory::Policy,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "policy".to_owned(),
            target_id: "pol-1".to_owned(),
            target_display: "Default".to_owned(),
            before: None,
            after: Some(serde_json::json!({ "rev": 1 })),
            reason: Some("test".to_owned()),
            ticket_ref: None,
            request_id: "req-2".to_owned(),
            correlation_id: None,
        },
        uuid7_from(id(0xc2)),
        "2026-12-01T00:01:00Z".to_owned(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(audit2.seq, 2);
    assert_eq!(audit2.prev_hash, audit1.entry_hash);

    // 3. Verify hash chain passes.
    let ok = pg_verify_tenant_chain(&database, tenant_a_v7)
        .await
        .unwrap();
    assert!(ok.valid, "{ok:?}");
    assert_eq!(ok.checked_count, 2);

    // 4. Tenant B sees zero rows from tenant A's user_account or admin_audit (RLS).
    let mut tx_b = database
        .tenant_tx(&TenantScope::one(tenant_b))
        .await
        .unwrap();
    let b_users: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.user_account")
        .fetch_one(tx_b.conn())
        .await
        .unwrap();
    let b_audit: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.admin_audit")
        .fetch_one(tx_b.conn())
        .await
        .unwrap();
    assert_eq!((b_users, b_audit), (0, 0));
    tx_b.rollback().await.unwrap();

    // 5. Runtime role cannot UPDATE or DELETE palisade.admin_audit.
    let mut tx_mut = database
        .tenant_tx(&TenantScope::one(tenant_a))
        .await
        .unwrap();
    let upd_err = sqlx::query("UPDATE palisade.admin_audit SET action = 'tampered' WHERE seq = 1")
        .execute(tx_mut.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&upd_err, "42501");
    tx_mut.rollback().await.unwrap();

    let mut tx_del = database
        .tenant_tx(&TenantScope::one(tenant_a))
        .await
        .unwrap();
    let del_err = sqlx::query("DELETE FROM palisade.admin_audit WHERE seq = 1")
        .execute(tx_del.conn())
        .await
        .unwrap_err();
    assert_sqlstate(&del_err, "42501");
    tx_del.rollback().await.unwrap();

    // 6. Trigger blocks even superuser UPDATE unless disabled; disabling & tampering is detected by verifier!
    let mut su = f.superuser_db_conn().await;
    let su_err = su
        .execute("UPDATE palisade.admin_audit SET action = 'tampered' WHERE seq = 1")
        .await
        .unwrap_err();
    assert_sqlstate(&su_err, "42501");

    su.execute("ALTER TABLE palisade.admin_audit DISABLE TRIGGER admin_audit_block_mutate")
        .await
        .unwrap();
    su.execute("UPDATE palisade.admin_audit SET action = 'tampered' WHERE seq = 1")
        .await
        .unwrap();
    su.execute("ALTER TABLE palisade.admin_audit ENABLE TRIGGER admin_audit_block_mutate")
        .await
        .unwrap();
    su.close().await.unwrap();

    let broken = pg_verify_tenant_chain(&database, tenant_a_v7)
        .await
        .unwrap();
    assert!(!broken.valid);
    assert_eq!(broken.first_broken_seq, Some(1));

    database.close().await;
}

/// The `audit_verify` job checks the stored chain, not just what this process
/// has appended since it started.
#[tokio::test]
async fn audit_verify_job_reads_the_stored_chain() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use palisade_proto::events::TenantId;
    use palisade_server::mgmt::{MgmtState, routes};
    use palisade_server::token::{CreateTokenRequest, MemoryTokenStore};
    use tower::ServiceExt as _;

    let Some(f) = Fixture::new("m3_audit_job").await else {
        return;
    };
    f.migrate().await;
    let tenant = uuid7_from(id(0xa));
    seed(
        &f,
        id(1),
        Uuid::from_bytes(*tenant.as_bytes()),
        id(0xa1),
        "mgmt-a",
    )
    .await;
    let database = Database::connect_runtime(&f.settings).unwrap();
    // Written by the CLI, before the server starts.
    pg_create_break_glass_admin(
        &database,
        tenant,
        "breakglass",
        "bg@example.test",
        "Break Glass",
        "strong-palisade-bootstrap-pass",
        1_700_000_000,
    )
    .await
    .unwrap();

    let mut state = MgmtState::production(
        std::sync::Arc::new(MemoryTokenStore::default()),
        Some(database),
        None,
    );
    state
        .attach_persistence(std::sync::Arc::new(
            palisade_proto::secrets::envelope::SoftwareKekProvider::generate(
                palisade_proto::secrets::envelope::KekId::new("test-1").unwrap(),
            )
            .unwrap(),
        ))
        .await
        .unwrap();
    let token = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(tenant),
                env: "test".to_owned(),
                scopes: vec!["*".to_owned()],
                description: "test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    let auth = format!("Bearer {}", token.token.expose());
    let app = routes::router(state.clone());
    let call = |method: &str, path: String, body: &'static str| {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, &auth)
            .body(Body::from(body))
            .unwrap();
        let app = app.clone();
        async move {
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
                .await
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            (status, v)
        }
    };
    let (st, body) = call(
        "POST",
        "/api/v1/groups".to_owned(),
        r#"{"name":"After restart"}"#,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, job) = call(
        "POST",
        "/api/v1/jobs".to_owned(),
        r#"{"job_type":"audit_verify"}"#,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job}");
    let path = format!("/api/v1/jobs/{}", job["id"].as_str().unwrap());
    let mut done = serde_json::Value::Null;
    for _ in 0..100 {
        done = call("GET", path.clone(), "").await.1;
        if done["status"] != "queued" && done["status"] != "running" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(done["status"], "succeeded", "{done}");
    assert_eq!(done["result"]["valid"], true, "{done}");
    assert_eq!(done["result"]["checked_count"], 2, "{done}");
}
