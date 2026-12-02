//! Signed Learning closure through production listeners, including foreground agent adoption.
use super::*;
use palisade_policy::bundle::SourceRevisions;
use palisade_server::db::TenantScope;

async fn reported(
    keys: &CeremonyFixture,
    admin: u16,
    observer: &str,
    host: &mut console_mode_report::Agent,
    version: u64,
) -> Value {
    tokio::time::timeout(Duration::from_secs(75), async {
        loop {
            assert!(
                host.0.try_wait().unwrap().is_none(),
                "foreground host exited"
            );
            let r = send(
                default_client(&keys.root_der, None),
                admin,
                &http_req("GET", "/api/v1/devices", Some(observer), None),
            )
            .await
            .unwrap();
            assert_eq!(r.status, 200);
            if let Some(row) = r.json()["devices"].as_array().unwrap().first() {
                let health = &row["last_reported_mode"];
                if health["class_defaults"]["policy_version"] == version {
                    return health.clone();
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("missing enrolled device receipt for the signed version")
}

async fn mode_event(db: &Database, tenant: TenantId, group: Uuid7, version: i64) -> Value {
    tokio::time::timeout(Duration::from_secs(100), async {
        loop {
            let mut tx = db
                .tenant_tx(&TenantScope::one(Uuid::from_bytes(*tenant.0.as_bytes())))
                .await
                .unwrap();
            let change: Option<Value> = sqlx::query_scalar(
                "SELECT envelope::jsonb->'mode_change' FROM palisade.agent_event
                 WHERE group_id=$1 AND envelope::jsonb->>'event_type'='policy.mode_changed'
                   AND envelope::jsonb->'policy'->'version'=to_jsonb($2::bigint)",
            )
            .bind(Uuid::from_bytes(*group.as_bytes()))
            .bind(version)
            .fetch_optional(tx.conn())
            .await
            .unwrap();
            tx.commit().await.unwrap();
            if let Some(change) = change {
                return change;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("mode change did not reach authenticated event ingest")
}

#[tokio::test]
async fn scoped_learning_end_is_atomic_and_exact_retries_return_the_receipt() {
    if let Some(f) = pg_fixture::Fixture::new("learning_end").await {
        exercise(&f, None).await;
    }
}

#[tokio::test]
#[ignore = "requires a built foreground agent and a disposable PostgreSQL cluster"]
async fn foreground_agent_adopts_group_learning_end_before_deadline() {
    let binary = std::env::var_os("PALISADE_TEST_AGENT").expect("set PALISADE_TEST_AGENT");
    let f = pg_fixture::Fixture::new("agent_end").await.unwrap();
    exercise(&f, Some(&binary)).await;
}

/// An enrolled device still running its previous group's bundle uploads a
/// version-only learning item after reassignment into the closing group.
async fn upload_from_previous_group(
    keys: &CeremonyFixture,
    [admin, agent]: [u16; 2],
    db: &Database,
    source_group: Uuid7,
    source: &Published,
) {
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Source')")
        .bind(uid(tenant.0))
        .bind(uid(source_group))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    PgEnrolStore::new(db.clone())
        .publish(tenant, source_group, source, SystemClock.now())
        .await
        .unwrap();
    let (device, mtls) =
        enroll_test_device(keys, admin, &keys.operator_token, source_group, 42).await;
    let fetched = crate::common::grpc_client(&mtls, agent)
        .await
        .get_policy(palisade_proto::comms::grpc::PolicyRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(fetched.envelope.as_slice(), source.envelope.as_ref());
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .bind(uid(group))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Observe under the cached source policy after reassignment, then
    // upload before fetching the destination policy. Even the observation
    // time falls inside the destination membership and signed window.
    let seen = SystemClock.now();
    let candidate = json!({
        "schema_version":"1.5.0","event_id":source_group,"event_type":"learning.item",
        "category":"policy","action":"learn","outcome":"info","mode":"learning","severity":2,
        "description":"A file was learned during a learning window.","ts":seen,"clock_synced":true,
        "tenant_id":tenant,"host":{"id":device},"seq":0,
        "file":{"object_type":"executable","path_normalised":r"C:\Program Files\Example\app.exe",
            "hashes":{"sha256":"ab".repeat(32)},"device_type":"fixed","user_writable_location":false},
        "learning":{"status":"learned","learn_as":"path_publisher_or_hash","location":"protected",
            "count":1,"first_seen":seen,"window_revision":source.version}
    });
    let ack = send(mtls, agent, &crate::events::upload(&[candidate]))
        .await
        .unwrap();
    assert_eq!(ack.status, 200);
    assert_eq!(ack.json()["stored"], 1, "{}", ack.body);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let (stored_group, envelope): (Uuid, Value) = sqlx::query_as(
        "SELECT group_id, envelope::jsonb FROM palisade.agent_event
         WHERE tenant_id=$1 AND device_id=$2 AND seq=0",
    )
    .bind(uid(tenant.0))
    .bind(uid(device.0))
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(stored_group, uid(group));
    assert_eq!(envelope["learning"]["window_revision"], source.version);
    assert!(envelope.get("policy").is_none());
    tx.commit().await.unwrap();
}

async fn exercise(f: &pg_fixture::Fixture, binary: Option<&std::ffi::OsStr>) {
    f.migrate().await;
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(console_mode_report::ServerTime::default());
    let (keys, path) = write_ceremony_fixture(
        "learning-end",
        now,
        "asd-strict",
        "checkin_interval_s = 10",
        admin,
        agent,
    );
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    pg_fixture::seed(f, pg_fixture::id(1), uid(tenant.0), uid(group), "pilot").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let pg = PgEnrolStore::new(db.clone());
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let issue = |scope: String, tenant| {
        stack
            .tokens
            .issue(
                CreateTokenRequest {
                    tenant,
                    env: "test".into(),
                    scopes: vec![scope],
                    description: "window closure".into(),
                    created_by: "pilot operator".into(),
                    expires_at: None,
                },
                now,
            )
            .unwrap()
    };
    let reader = issue("health:tenant_read".into(), tenant);
    let other = Uuid7::from_bytes(*pg_fixture::id(42).as_bytes()).unwrap();
    let writer = issue(format!("policy:group_publish:{group}"), tenant);
    let second = issue("policy:tenant_publish".into(), tenant);
    let sibling = issue(format!("policy:group_publish:{other}"), tenant);
    let foreign = issue("policy:tenant_publish".into(), TenantId(other));

    let end = format!("/api/v1/groups/{group}/policy/learning/end");
    let tls = default_client(&keys.root_der, None);
    let post = async |token: Option<&str>, body: &Value| {
        send(
            tls.clone(),
            admin,
            &http_req(
                "POST",
                &end,
                token,
                Some(&serde_json::to_vec(body).unwrap()),
            ),
        )
        .await
        .unwrap()
    };
    let sec = now.unix_micros().div_euclid(1_000_000);
    let at = |s| palisade_policy::model::Timestamp(s);
    let window = json!({"mode":"learning","from":at(sec-60),"until":at(sec+7200),"reason":"Pilot inventory"});
    let make_base = |target, version, window: &Value| {
        let doc: PolicyDocument = serde_json::from_value(json!({"schema_version":"1.0.0",
            "policy":{"id":group,"revision":30,"name":"Pilot","mode":"enforce","metadata":{"tags":["pilot"]},
                "mode_options":{"time_box":window,"learning":{"auto_promote":"on_window_end"},
                    "mode_by_type":{"script.powershell":"audit"}}}})).unwrap();
        let sources = SourceRevisions {
            policies: vec![(doc.policy.id, doc.policy.revision)],
            ..Default::default()
        };
        let bundle = PolicyBundle::new(
            Header::new(
                Target {
                    tenant: tenant.0,
                    scope: TargetScope::Group(target),
                },
                version,
                now.unix_micros(),
            ),
            Body::new(doc, vec![], sources).unwrap(),
        )
        .to_bytes()
        .unwrap();
        Published {
            version,
            bundle_hash: content_hash(&bundle),
            envelope: stack.authority.sign_policy(&bundle).unwrap().into(),
        }
    };
    let writer_token = Some(writer.token.expose().as_str());
    let body_for = |published: &Published| json!({"base_hash":published.bundle_hash,"reason":"Pilot observation complete","ticket":"CHG-69"});
    let wrong_target = make_base(other, 1, &window);
    let mut damaged = make_base(group, 2, &window);
    *Arc::make_mut(&mut damaged.envelope).last_mut().unwrap() ^= 1;
    let mut audit = window.clone();
    audit["mode"] = json!("audit");
    for bad in [wrong_target, damaged, make_base(group, 3, &audit)] {
        pg.publish(tenant, group, &bad, now).await.unwrap();
        assert_eq!(post(writer_token, &body_for(&bad)).await.status, 409);
        assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), bad);
    }
    let base = make_base(group, 4, &window);
    pg.publish(tenant, group, &base, now).await.unwrap();
    let body = body_for(&base);
    // Both actions are mounted on the native Postgres store. An ordinary
    // promotion still has to present a live, stored readiness observation.
    let promotion = json!({"base_hash":base.bundle_hash,"report_id":group,
        "draft":{"schema_version":"1.0.0","policy":{"id":group,"revision":31,"name":"Pilot","mode":"enforce"}}});
    let refused = send(
        tls.clone(),
        admin,
        &http_req(
            "POST",
            &format!("/api/v1/groups/{group}/policy/enforce"),
            writer_token,
            Some(&serde_json::to_vec(&promotion).unwrap()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(refused.status, 409);
    assert!(refused.body.contains("current readiness evidence"));
    for (token, status) in [
        (None, 401),
        (Some(reader.token.expose().as_str()), 403),
        (Some(sibling.token.expose().as_str()), 403),
        (Some(foreign.token.expose().as_str()), 404),
    ] {
        assert_eq!(post(token, &body).await.status, status);
    }
    for (field, value, status) in [
        ("base_hash", json!("ff".repeat(32)), 409),
        ("reason", json!(" "), 400),
        ("draft", json!({}), 422),
        ("new_mode", json!("disabled"), 422),
    ] {
        let mut altered = body.clone();
        altered[field] = value;
        assert_eq!(post(writer_token, &altered).await.status, status);
    }
    for offset in [-63, 7200] {
        clock
            .0
            .store(offset * 1_000_000, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(post(writer_token, &body).await.status, 409);
    }
    clock.0.store(0, std::sync::atomic::Ordering::Relaxed);
    let mut owner = f.owner_conn().await;
    sqlx::query(
        "ALTER TABLE palisade.group_learning_end ADD CONSTRAINT fail_receipt CHECK (false)",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    assert_eq!(post(writer_token, &body).await.status, 503);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    sqlx::query("ALTER TABLE palisade.group_learning_end DROP CONSTRAINT fail_receipt")
        .execute(&mut owner)
        .await
        .unwrap();

    let observer = stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant,
                scopes: vec!["devices:read".into(), "health:tenant_read".into()],
                env: "test".into(),
                description: "installed mode".into(),
                created_by: "observer".into(),
                expires_at: None,
            },
            now,
        )
        .unwrap();
    let mut host = if let Some(binary) = binary {
        let mut host = console_mode_report::start_agent(binary, &keys, &stack, admin).await;

        let r = reported(&keys, admin, observer.token.expose(), &mut host, 4).await;
        assert_eq!(r["mode"], "learning");
        assert!(r["until"].is_string());
        assert_eq!(r["class_defaults"]["bundle_hash"], json!(base.bundle_hash));
        assert_eq!(mode_event(&db, tenant, group, 4).await["new"], "learning");
        Some(host)
    } else {
        let source = make_base(other, base.version, &window);
        assert_ne!(source.bundle_hash, base.bundle_hash);
        upload_from_previous_group(&keys, [admin, agent], &db, other, &source).await;
        None
    };

    let (first, retry) = tokio::join!(post(writer_token, &body), post(writer_token, &body));
    assert_eq!((first.status, retry.status), (200, 200), "{}", first.body);
    let receipt = first.json();
    assert_eq!(retry.json(), receipt);
    assert_eq!(receipt["base_version"], 4);
    assert_eq!(receipt["base_revision"], 30);
    assert_eq!(receipt["version"], 5);
    assert_eq!(receipt["revision"], 31);
    assert_eq!(receipt["window"], window);
    assert_eq!(receipt["old_mode"], "learning");
    assert_eq!(receipt["new_mode"], "enforce");
    assert_eq!(receipt["reason"], body["reason"]);
    assert_eq!(receipt["ticket"], body["ticket"]);
    assert_eq!(receipt["actor"], "pilot operator");
    assert_eq!(receipt["token_id"], json!(writer.summary.id));
    assert_eq!(post(Some(second.token.expose()), &body).await.status, 409);
    let mut changed = body.clone();
    changed["reason"] = json!("Different intent");
    assert_eq!(post(writer_token, &changed).await.status, 409);
    let restored = pg.published(tenant, group).await.unwrap().unwrap();
    assert_eq!(receipt["bundle_hash"], json!(restored.bundle_hash));
    assert_eq!(post(writer_token, &body_for(&restored)).await.status, 409);
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let rows: Vec<Value> = sqlx::query_scalar("SELECT receipt FROM palisade.group_learning_end")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(rows, vec![receipt.clone()]);
    if binary.is_none() {
        // The only candidate came from a different signed window.
        let (items, drafts): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM palisade.recommendation_item),
                    (SELECT count(*) FROM palisade.recommendation_change)",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap();
        assert_eq!((items, drafts), (0, 0));
    }
    let mutable: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('palisade.group_learning_end','UPDATE,DELETE,TRUNCATE')",
    )
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert!(!mutable);
    tx.commit().await.unwrap();
    if let Some(host) = &mut host {
        let r = reported(&keys, admin, observer.token.expose(), host, 5).await;
        assert_eq!(r["mode"], "enforce");
        assert!(r["until"].is_null());
        assert_eq!(r["class_defaults"]["bundle_hash"], receipt["bundle_hash"]);
        assert!(
            r["class_defaults"]["modes"]
                .as_array()
                .unwrap()
                .contains(&json!({"object_type":"script.powershell","mode":"audit"}))
        );
        let change = mode_event(&db, tenant, group, 5).await;
        assert_eq!(change["cause"], "policy_changed");
        assert_eq!(change["old"], "learning");
        assert_eq!(change["new"], "enforce");
        assert_eq!(change["learning_ended"], true);
    }
    drop(host);
    let newer = make_base(group, 6, &window);
    pg.publish(tenant, group, &newer, now).await.unwrap();
    assert_eq!(post(writer_token, &body).await.json(), receipt);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), newer);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
