//! Explicit per-group opt-out on the production admin listener.
use super::*;

// Wait until an authenticated request is blocked behind this transaction
// (directly or through the settings writer). Avoid timing a lock race with sleeps.
async fn wait_for_waiter(conn: &mut sqlx::PgConnection, depth: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar(
                "WITH RECURSIVE waiters(pid, depth) AS (
                    SELECT pg_backend_pid(), 0
                    UNION ALL SELECT a.pid, w.depth + 1
                    FROM waiters w JOIN pg_locks a ON w.pid = ANY(pg_blocking_pids(a.pid))
                    WHERE NOT a.granted AND w.depth < $1
                 ) SELECT EXISTS (SELECT 1 FROM waiters WHERE depth=$1)",
            )
            .bind(depth)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
            if waiting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected request to wait for the group transaction");
}

#[tokio::test]
async fn optional_group_readiness_is_scoped_audited_and_serialized() {
    let Some(f) = pg_fixture::Fixture::new("optional_gate").await else {
        return;
    };
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let (keys, path) = write_ceremony_fixture("optional-gate", now, "asd-strict", "", admin, agent);
    let (tenant, group, sibling) = (keys.tenant, keys.group, id(81));
    let mut owner = f.owner_conn().await;
    palisade_server::db::migrator()
        .run_to(31, &mut owner)
        .await
        .unwrap();
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "pilot").await;
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let pg = PgEnrolStore::new(db.clone());
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,parent_id,name) VALUES ($1,$2,$3,'Child')")
        .bind(uid(tenant.0)).bind(uid(sibling)).bind(uid(group)).execute(tx.conn()).await.unwrap();
    tx.commit().await.unwrap();

    // Direct changes to the flag cannot commit without matching settings history.
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    tx.conn()
        .execute("SET CONSTRAINTS ALL IMMEDIATE")
        .await
        .unwrap();
    let error = sqlx::query("UPDATE palisade.computer_group SET require_readiness_for_enforce=false, readiness_gate_revision=1 WHERE id=$1")
        .bind(uid(group)).execute(tx.conn()).await.unwrap_err();
    assert_eq!(
        error.as_database_error().unwrap().code().as_deref(),
        Some("23503")
    );
    tx.rollback().await.unwrap();

    let (running, stack, _) =
        start_with_db(&path, Arc::new(MutableClock::new(now)), Some(&db)).await;
    let editor = token(&stack, tenant, format!("policy:group_configure:{group}"));
    let tenant_editor = token(&stack, tenant, "policy:tenant_configure".into());
    let publisher = token(&stack, tenant, format!("policy:group_publish:{group}"));
    let tenant_publisher = token(&stack, tenant, "policy:tenant_publish".into());
    let foreign = token(&stack, TenantId(id(85)), "policy:tenant_configure".into());
    let anonymous_editor = stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "test".into(),
                scopes: vec![format!("policy:group_configure:{group}")],
                description: "missing principal".into(),
                created_by: " ".into(),
                expires_at: None,
            },
            now,
        )
        .unwrap();
    let evidence_writer = token(&stack, tenant, format!("readiness:group_write:{group}"));
    let tls = default_client(&keys.root_der, None);
    let api = async |method: &str,
                     id: Uuid7,
                     resource: &str,
                     grant: Option<&str>,
                     body: Option<&Value>| {
        let path = format!("/api/v1/groups/{id}/{resource}");
        let bytes = body.map(|b| serde_json::to_vec(b).unwrap());
        send(
            tls.clone(),
            admin,
            &http_req(method, &path, grant, bytes.as_deref()),
        )
        .await
        .unwrap()
    };
    let settings = "policy/readiness-gate";
    let publish = "policy/enforce";
    let state = |required: bool, revision: i64| json!({"require_readiness_for_enforce":required,"revision":revision});
    let change = |required: bool, revision: i64| {
        json!({"require_readiness_for_enforce":required,
        "expected_revision":revision,"reason":"Pilot change","ticket":"CHG-69"})
    };
    let off = change(false, 0);
    for g in [group, sibling] {
        assert_eq!(
            api("GET", g, settings, Some(&tenant_editor), None)
                .await
                .json(),
            state(true, 0)
        );
    }
    for (g, credential, status) in [
        (group, None, 401),
        (group, Some(anonymous_editor.token.expose().as_str()), 409),
        (group, Some(publisher.as_str()), 403),
        (group, Some(evidence_writer.as_str()), 403),
        (group, Some(foreign.as_str()), 404),
        (sibling, Some(editor.as_str()), 403),
    ] {
        assert_eq!(
            api("PUT", g, settings, credential, Some(&off)).await.status,
            status
        );
    }
    for (key, value, status) in [
        ("reason", json!(" "), 400),
        ("actor", json!("forged"), 422),
        ("ticket", json!(" "), 400),
        ("expected_revision", json!(9), 409),
    ] {
        let mut bad = off.clone();
        bad[key] = value;
        assert_eq!(
            api("PUT", group, settings, Some(&editor), Some(&bad))
                .await
                .status,
            status
        );
    }
    // A failed audit insert rolls back the configuration. No signed base is
    // needed to configure a group before its first publication.
    owner
        .execute("REVOKE INSERT ON palisade.group_readiness_change FROM palisade_runtime")
        .await
        .unwrap();
    assert_eq!(
        api("PUT", group, settings, Some(&editor), Some(&off))
            .await
            .status,
        503
    );
    assert_eq!(
        api("GET", group, settings, Some(&editor), None)
            .await
            .json(),
        state(true, 0)
    );
    owner
        .execute("GRANT INSERT ON palisade.group_readiness_change TO palisade_runtime")
        .await
        .unwrap();
    assert_eq!(
        api("PUT", group, settings, Some(&editor), Some(&off))
            .await
            .json(),
        state(false, 1)
    );
    assert_eq!(
        api("PUT", group, settings, Some(&editor), Some(&off))
            .await
            .status,
        409
    );
    assert_eq!(
        api("GET", sibling, settings, Some(&tenant_editor), None)
            .await
            .json(),
        state(true, 0)
    );

    let (child_base, child_draft) = audit_base(&stack, tenant, sibling, 1, now);
    pg.publish(tenant, sibling, &child_base, now).await.unwrap();
    let child_body = json!({"base_hash":child_base.bundle_hash,"draft":child_draft});
    assert_eq!(
        api(
            "POST",
            sibling,
            publish,
            Some(&tenant_publisher),
            Some(&child_body)
        )
        .await
        .status,
        409
    );
    // Signed for a different group, then damaged signature, then a good base.
    pg.publish(tenant, group, &child_base, now).await.unwrap();
    let promote = async |grant: &str, body: &Value| {
        api("POST", group, publish, Some(grant), Some(body)).await
    };
    assert_eq!(promote(&publisher, &child_body).await.status, 409);
    let (mut damaged, draft) = audit_base(&stack, tenant, group, 2, now);
    *Arc::make_mut(&mut damaged.envelope).last_mut().unwrap() ^= 1;
    pg.publish(tenant, group, &damaged, now).await.unwrap();
    assert_eq!(
        promote(
            &publisher,
            &json!({"base_hash":damaged.bundle_hash,"draft":draft})
        )
        .await
        .status,
        409
    );
    let (base, draft) = audit_base(&stack, tenant, group, 3, now);
    pg.publish(tenant, group, &base, now).await.unwrap();
    let body = json!({"base_hash":base.bundle_hash,"draft":draft,"reason":"Pilot rollout"});
    assert_eq!(promote(&editor, &body).await.status, 403);
    for (key, value, status) in [
        ("base_hash", json!("ee".repeat(32)), 409),
        ("report_id", json!(id(99)), 409),
        ("readiness_ack", json!(true), 409),
        ("require_readiness_for_enforce", json!(false), 422),
    ] {
        let mut bad = body.clone();
        bad[key] = value;
        assert_eq!(promote(&publisher, &bad).await.status, status);
    }
    let mut edited = body.clone();
    edited["draft"]["policy"]["name"] = json!("other");
    assert_eq!(promote(&publisher, &edited).await.status, 422);
    let general = api(
        "POST",
        group,
        "readiness/reports",
        Some(&evidence_writer),
        None,
    )
    .await;
    assert_eq!(general.status, 201);
    assert_eq!(general.json()["report"]["params"]["period_days"], 14);

    // Hold the settings audit write mid-transaction. The queued publisher must
    // see the committed re-enable, even though the gate was off at request start.
    owner.execute("BEGIN").await.unwrap();
    owner
        .execute("LOCK TABLE palisade.group_readiness_change IN SHARE MODE")
        .await
        .unwrap();
    let on = change(true, 1);
    let setting = api("PUT", group, settings, Some(&tenant_editor), Some(&on));
    let pending_publish = async {
        wait_for_waiter(&mut owner, 1).await;
        let release = async {
            wait_for_waiter(&mut owner, 2).await;
            owner.execute("COMMIT").await.unwrap();
        };
        let (result, ()) = tokio::join!(promote(&publisher, &body), release);
        result
    };
    let (configured, denied) = tokio::join!(setting, pending_publish);
    assert_eq!(configured.json(), state(true, 2));
    assert_eq!(denied.status, 409);
    assert_eq!(
        api(
            "PUT",
            group,
            settings,
            Some(&editor),
            Some(&change(false, 2))
        )
        .await
        .json(),
        state(false, 3)
    );
    owner
        .execute("REVOKE INSERT ON palisade.group_enforcement FROM palisade_runtime")
        .await
        .unwrap();
    assert_eq!(promote(&publisher, &body).await.status, 503);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    owner
        .execute("GRANT INSERT ON palisade.group_enforcement TO palisade_runtime")
        .await
        .unwrap();
    let (a, b) = tokio::join!(promote(&publisher, &body), promote(&publisher, &body));
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(b.json(), a.json());
    let receipt = a.json();
    assert_eq!(receipt["require_readiness_for_enforce"], false);
    assert_eq!(receipt["readiness_gate_revision"], 3);
    assert!(receipt["readiness_gate"].is_null());
    assert!(receipt["report_id"].is_null());
    assert_eq!(receipt["readiness_acked"], false);
    assert_eq!(receipt["actor"], "test");
    assert_eq!(receipt["version"], 4);
    let published = pg.published(tenant, group).await.unwrap().unwrap();
    assert_eq!(json!(published.bundle_hash), receipt["bundle_hash"]);
    assert_eq!(published.version, 4);
    assert_eq!(
        api(
            "PUT",
            group,
            settings,
            Some(&tenant_editor),
            Some(&change(true, 3))
        )
        .await
        .json(),
        state(true, 4)
    );
    assert_eq!(promote(&publisher, &body).await.json(), receipt);
    assert_eq!(promote(&tenant_publisher, &body).await.status, 409);
    let mut different = body.clone();
    different["reason"] = json!("Changed intent");
    assert_eq!(promote(&publisher, &different).await.status, 409);
    let history_path = "policy/mode-history";
    let reader = token(&stack, tenant, format!("policy:group_read:{group}"));
    let tenant_reader = token(&stack, tenant, "policy:tenant_read".into());
    let foreign_reader = token(&stack, TenantId(id(85)), "policy:tenant_read".into());
    for (target, grant, status) in [
        (group, None, 401),
        (group, Some(publisher.as_str()), 403),
        (group, Some(editor.as_str()), 403),
        (sibling, Some(reader.as_str()), 403),
        (group, Some(foreign_reader.as_str()), 404),
        (id(99), Some(tenant_reader.as_str()), 404),
    ] {
        assert_eq!(
            api("GET", target, history_path, grant, None).await.status,
            status
        );
    }
    for grant in [&reader, &tenant_reader] {
        let page = api("GET", group, history_path, Some(grant), None).await;
        assert_eq!(page.status, 200);
        assert_eq!(
            page.json(),
            json!({"group_id":group,"transitions":[
                {"action":"enforce","version":4,"receipt":receipt}
            ]})
        );
    }
    let empty = api("GET", sibling, history_path, Some(&tenant_reader), None).await;
    assert_eq!(empty.status, 200);
    assert_eq!(empty.json(), json!({"group_id":sibling,"transitions":[]}));
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let history: Vec<(i64, bool, bool, String, String, String, String)> = sqlx::query_as(
        "SELECT revision, old_required, new_required, actor, token_id, reason, ticket
         FROM palisade.group_readiness_change WHERE group_id=$1 ORDER BY revision",
    )
    .bind(uid(group))
    .fetch_all(tx.conn())
    .await
    .unwrap();
    assert_eq!(history.len(), 4);
    for (i, (rev, old, new, actor, token_id, reason, ticket)) in history.into_iter().enumerate() {
        assert_eq!(rev, i64::try_from(i).unwrap() + 1);
        assert_eq!((old, new), (i % 2 == 0, i % 2 != 0));
        assert_eq!(actor, "test");
        let grant = if old { &editor } else { &tenant_editor };
        let caller = stack
            .tokens
            .verify_authorization_header(&format!("Bearer {grant}"), None, now)
            .unwrap();
        assert_eq!(token_id, caller.id);
        assert_eq!(reason, "Pilot change");
        assert_eq!(ticket, "CHG-69");
    }
    tx.commit().await.unwrap();
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
