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

struct Journal {
    tenant: TenantId,
    device: HostId,
    mtls: Arc<ClientConfig>,
    port: u16,
    seq: u64,
    prev: Option<String>,
}

impl Journal {
    fn learned(&self, file: u8, base: &Published, seen: Timestamp) -> Value {
        json!({
            "schema_version":"1.5.0", "event_id":pg_fixture::id(500 + u128::from(self.seq)).to_string(),
            "event_type":"learning.item","category":"policy","action":"learn","outcome":"info",
            "mode":"learning","severity":2,"description":"Observed a file.","ts":seen,"clock_synced":true,
            "tenant_id":self.tenant,"host":{"id":self.device},"seq":self.seq,
            "file":{"object_type":"executable","path_normalised":format!(r"C:\Program Files\Example\{file}.exe"),
                "hashes":{"sha256":format!("{file:02x}").repeat(32)},"device_type":"fixed","user_writable_location":false},
            "learning":{"status":"learned","learn_as":"path_publisher_or_hash","location":"protected",
                "count":1,"first_seen":seen,"window_revision":base.version},
            "policy":{"hash":base.bundle_hash,"version":base.version}
        })
    }

    fn triggered(&self, file: u8, base: &Published, at: Timestamp, seen: Timestamp) -> Value {
        let mut event = self.learned(file, base, seen);
        event["schema_version"] = json!("1.10.0");
        event["learning"]["trigger"] = json!({"at":at, "index":0});
        event
    }

    async fn inventory_identities(&self, files: &[u8]) {
        let at = SystemClock.now();
        let entries: Vec<_> = files.iter().map(|file| json!({"op":"present",
            "path":format!(r"C:\Program Files\Example\{file}.exe"), "sha256":format!("{file:02x}").repeat(32),
            "observed_at":at})).collect();
        let identities: Vec<_> = files
            .iter()
            .map(|file| {
                let hash = format!("{file:02x}").repeat(32);
                json!({"sha256":hash, "trigger":"inventory","content":{"schema":"fileid.v1",
                "library_version":"1.0.0","content_sha256":hash,
                "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
            })
            .collect();
        for (path, body) in [
            (
                "/v1/inventory",
                json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":entries}),
            ),
            ("/v1/repo/identities", json!({"identities":identities})),
        ] {
            let reply = send(
                self.mtls.clone(),
                self.port,
                &http_req(
                    "POST",
                    path,
                    None,
                    Some(&serde_json::to_vec(&body).unwrap()),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.status, 200, "{}", reply.body);
        }
    }

    async fn decision(&mut self, file: u8, seen: Timestamp) {
        let mut decision =
            crate::events::decision(self.tenant, self.device, self.seq, seen.unix_micros(), None);
        decision["file"]["hashes"] = json!({"sha256":format!("{file:02x}").repeat(32)});
        self.upload(decision).await;
    }

    async fn upload(&mut self, mut event: Value) -> Value {
        if let Some(hash) = &self.prev {
            event["prev_hash"] = json!(hash);
        }
        let typed = palisade_proto::events::Event::from_json(&event.to_string()).unwrap();
        self.prev = Some(content_hash(typed.to_canonical_json().unwrap().as_bytes()).to_string());
        let ack = send(
            self.mtls.clone(),
            self.port,
            &crate::events::upload(std::slice::from_ref(&event)),
        )
        .await
        .unwrap();
        assert_eq!(ack.status, 200, "{}", ack.body);
        assert_eq!(ack.json()["stored"], 1, "{}", ack.body);
        self.seq += 1;
        event
    }
}

/// Upload before and after reassignment, including a cached equally numbered bundle.
async fn upload_candidates(
    keys: &CeremonyFixture,
    [admin, agent]: [u16; 2],
    db: &Database,
    source_group: Uuid7,
    source: &Published,
    base: &Published,
) -> Journal {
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
    let mut journal = Journal {
        tenant,
        device,
        mtls,
        port: agent,
        seq: 0,
        prev: None,
    };
    let before_move = SystemClock.now();
    journal.upload(journal.learned(1, base, before_move)).await;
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

    let seen = SystemClock.now();
    journal.upload(journal.learned(2, source, seen)).await;
    let mut legacy = journal.learned(3, base, seen);
    legacy.as_object_mut().unwrap().remove("policy");
    journal.upload(legacy).await;
    let mut stale = journal.learned(4, base, seen);
    stale["learning"]["first_seen"] = json!(before_move);
    journal.upload(stale).await;
    let mut held = journal.learned(5, base, seen);
    held["learning"]["status"] = json!("not_learned");
    held["learning"]["reason"] = json!("denied_location");
    held["learning"].as_object_mut().unwrap().remove("learn_as");
    journal.upload(held).await;
    let mut wrong_version = journal.learned(6, base, seen);
    wrong_version["learning"]["window_revision"] = json!(base.version - 1);
    journal.upload(wrong_version).await;
    journal.upload(journal.learned(7, base, seen)).await; // signed blocklist
    let mut user_denied = journal.learned(13, base, seen);
    user_denied["user"] = json!({"sid":"S-1-5-18"});
    journal.upload(user_denied).await;
    let mut denied = journal.learned(8, base, seen);
    denied["file"]["path_normalised"] = json!(r"C:\Users\Alice\Downloads\setup.exe");
    journal.upload(denied).await;
    let late = Timestamp::from_unix_micros(seen.unix_micros() + 3_600_000_000).unwrap();
    journal.upload(journal.learned(9, base, late)).await;
    journal.upload(journal.learned(10, base, seen)).await;
    journal.upload(journal.learned(11, base, seen)).await;
    journal.decision(10, seen).await;
    journal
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
        let schedule = if version == 6 {
            "never"
        } else {
            "on_window_end"
        };
        let mut doc = window_document(group, window, schedule);
        if version == 8 {
            doc["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
            if binary.is_some() {
                let image = r"%SYSTEM32%\whoami.exe";
                doc["policy"]["mode_options"]["learning"]["triggers"] =
                    json!([{"process_start":image}]);
                doc["policy"]["mode_options"]["learning"]["paths"] = json!([image]);
            }
        }
        signed_fixture(&stack, tenant, target, version, now, doc)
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
    let mut journal = if binary.is_none() {
        let source = make_base(other, base.version, &window);
        assert_ne!(source.bundle_hash, base.bundle_hash);
        Some(upload_candidates(&keys, [admin, agent], &db, other, &source, &base).await)
    } else {
        None
    };
    if journal.is_some() {
        let mut evidence = db
            .tenant_tx(&TenantScope::one(uid(tenant.0)))
            .await
            .unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended($1::uuid::text, 7501))")
            .bind(uid(tenant.0))
            .execute(evidence.conn())
            .await
            .unwrap();
        assert_eq!(post(writer_token, &body).await.status, 409);
        assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
        evidence.commit().await.unwrap();
    }
    let mut owner = f.owner_conn().await;
    sqlx::query("SELECT set_config('palisade.tenant_ids', ARRAY[$1::uuid]::text, false)")
        .bind(uid(tenant.0))
        .execute(&mut owner)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE palisade.group_learning_end ADD CONSTRAINT fail_receipt CHECK (false)",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let failed = post(writer_token, &body).await;
    assert_eq!(failed.status, 503, "{}", failed.body);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), base);
    let (items, audits): (i64,i64) = sqlx::query_as("SELECT (SELECT count(*) FROM palisade.recommendation_item),(SELECT count(*) FROM palisade.recommendation_audit)")
        .fetch_one(&mut owner).await.unwrap();
    assert_eq!((items, audits), (0, 0));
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
    let rules = |p: &Published| {
        let limits = palisade_policy::bundle::BundleLimits::DEFAULT;
        let envelope =
            palisade_proto::policy_bundle::envelope::Envelope::decode(&p.envelope, &limits)
                .unwrap();
        PolicyBundle::decode(envelope.payload(), &limits)
            .unwrap()
            .body
            .document()
            .rule_sets
            .clone()
    };
    assert_eq!(rules(&base), rules(&restored));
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
        let saved: Vec<(Value, i64)> = sqlx::query_as(
            "SELECT i.item,count(a.id) FROM palisade.recommendation_item i JOIN palisade.recommendation_audit a
             ON a.item_id=i.id GROUP BY i.id ORDER BY i.key",
        ).fetch_all(tx.conn()).await.unwrap();
        assert_eq!(saved.len(), 2);
        let ids = receipt["review_items"].as_array().unwrap();
        assert_eq!(ids.len(), 2);
        for ((item, audits), hash) in saved.iter().zip(["0a", "0b"]) {
            assert!(ids.contains(&item["id"]));
            assert_eq!(item["files"], json!([hash.repeat(32)]));
            assert_eq!(item["identity"], "hash");
            assert_eq!(item["status"], "held");
            assert_eq!(item["destination"]["group"], json!(group));
            assert_eq!(*audits, 1);
            assert_eq!(item["simulation"]["events"], 1);
            assert!(
                item["guardrails"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|f| f["id"] == "simulation_unavailable")
            );
            let review_path = format!(
                "/api/v1/groups/{group}/recommendations/{}/rules/{}",
                item["id"].as_str().unwrap(),
                item["rules"][0]["id"].as_str().unwrap()
            );
            let reader = issue(format!("recommend:group_read:{group}"), tenant);
            let read = send(
                tls.clone(),
                admin,
                &http_req("GET", &review_path, Some(reader.token.expose()), None),
            )
            .await
            .unwrap();
            assert_eq!(read.status, 200);
            assert_eq!(read.json()["rule"], item["rules"][0]);
        }
        let drafts: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.recommendation_change")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(drafts, 0);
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
    let newer = make_base(group, 6, &window);
    pg.publish(tenant, group, &newer, now).await.unwrap();
    assert_eq!(post(writer_token, &body).await.json(), receipt);
    assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), newer);
    if let Some(journal) = &mut journal {
        use palisade_server::recommend::review::{
            self, Action, DismissScope, Status,
            store::{PgReview, ReviewStore, Step},
        };
        let reviews = PgReview::new(db.clone());
        let mut items = reviews.all_items(tenant).await.unwrap();
        let mut entries = Vec::new();
        for item in &mut items {
            let action = if item.files[0].to_string() == "0a".repeat(32) {
                Action::Hold
            } else {
                Action::Dismiss {
                    scope: DismissScope::Files,
                }
            };
            entries.push(
                review::act(
                    item,
                    action,
                    "operator",
                    Some("await decision"),
                    SystemClock.now(),
                )
                .unwrap(),
            );
        }
        let decision = Step {
            items,
            entries,
            ..Default::default()
        };
        let prior = reviews.all_items(tenant).await.unwrap();
        journal
            .upload(journal.learned(12, &newer, SystemClock.now()))
            .await;
        let never = post(writer_token, &body_for(&newer)).await;
        assert_eq!(never.status, 200);
        assert_eq!(never.json()["review_items"], json!([]));
        assert_eq!(reviews.all_items(tenant).await.unwrap(), prior);
        let next = make_base(group, 8, &window);
        pg.publish(tenant, group, &next, SystemClock.now())
            .await
            .unwrap();
        journal.inventory_identities(&[10, 11, 14]).await;
        let mut profile = palisade_server::recommend::GroupProfile::default();
        profile.guardrails.min_devices = 1;
        profile.guardrails.min_days_observed = 0;
        reviews
            .save_group_profile(tenant, group, profile)
            .await
            .unwrap();
        journal.decision(14, SystemClock.now()).await;
        let opening = SystemClock.now();
        journal.upload(journal.learned(15, &next, opening)).await;
        for file in [10, 11, 14] {
            journal
                .upload(journal.triggered(file, &next, opening, SystemClock.now()))
                .await;
        }
        // Stop the reviewer after the item updates and before their audit commits.
        // Closure reads the prior revisions, then waits on the reviewer's row lock.
        use sqlx::Connection as _;
        let mut barrier = owner.begin().await.unwrap();
        sqlx::query("LOCK TABLE palisade.recommendation_audit IN SHARE MODE")
            .execute(&mut *barrier)
            .await
            .unwrap();
        let pending = async {
            pg_fixture::wait_for_waiter(&mut barrier, 1).await;
            let release = async {
                pg_fixture::wait_for_waiter(&mut barrier, 2).await;
                barrier.commit().await.unwrap();
            };
            let body = body_for(&next);
            let (reply, ()) = tokio::join!(post(writer_token, &body), release);
            reply
        };
        let (reviewed, stale) = tokio::join!(reviews.commit(tenant, decision), pending);
        reviewed.unwrap();
        assert_eq!(stale.status, 409, "{}", stale.body);
        assert_eq!(pg.published(tenant, group).await.unwrap().unwrap(), next);
        let prior = reviews.all_items(tenant).await.unwrap();
        let closed = post(writer_token, &body_for(&next)).await;
        assert_eq!(closed.status, 200);
        let persisted = reviews.all_items(tenant).await.unwrap();
        assert_eq!(persisted.len(), 3);
        let ids = closed.json()["review_items"].as_array().unwrap().clone();
        assert_eq!(ids.len(), 2);
        for item in persisted {
            if item.files[0].to_string() == "0e".repeat(32) {
                assert!(ids.contains(&json!(item.id)));
                assert_eq!(item.status, Status::Held, "{:?}", item.guardrails);
                assert!(item.guardrails.iter().any(|f| f.id
                    == palisade_server::recommend::guard::GuardId::LowEvidence
                    && f.message.contains("singleton in tenant inventory")));
                assert_eq!(item.revision, 1);
                continue;
            }
            let before = prior.iter().find(|i| i.id == item.id).unwrap();
            if before.status == Status::Dismissed {
                assert_eq!(&item, before);
            } else {
                assert!(ids.contains(&json!(item.id)));
                assert_eq!(item.reviewer_hold, Some(true));
                assert_eq!(item.status, Status::Held);
                assert_eq!(item.revision, before.revision + 1);
            }
        }
        let mut mixed = window_document(group, &window, "on_window_end");
        mixed["policy"]["mode_options"]["initial_learning_hours"] = json!(1);
        mixed["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
        let mixed = signed_fixture(&stack, tenant, group, 10, now, mixed);
        pg.publish(tenant, group, &mixed, SystemClock.now())
            .await
            .unwrap();
        let seen = SystemClock.now();
        journal
            .upload(journal.triggered(15, &mixed, seen, seen))
            .await;
        let closed = post(writer_token, &body_for(&mixed)).await;
        assert_eq!(closed.status, 200);
        assert_eq!(closed.json()["review_items"], json!([]));
    }
    if let Some(host) = &mut host {
        // Leave the last signed window installed through its real deadline.
        // The stock foreground agent must produce the same proof as the wire fixtures.
        let end = clock.now().unix_micros().div_euclid(1_000_000) + 60;
        let window = json!({"mode":"learning","from":at(end-1800),"until":at(end),"reason":"Pilot inventory"});
        let expiring = make_base(group, 8, &window);
        pg.publish(tenant, group, &expiring, clock.now())
            .await
            .unwrap();
        let health = reported(&keys, admin, observer.token.expose(), host, 8).await;
        assert_eq!(health["mode"], "learning");
        // Only Windows supplies live kernel process events. Exercise a harmless
        // system executable and require its exact digest to reach review.
        let native_hash = if cfg!(windows) {
            let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32")
                .join("whoami.exe");
            let hash = content_hash(&std::fs::read(&exe).unwrap());
            assert!(
                std::process::Command::new(exe)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
            Some(hash)
        } else {
            None
        };
        tokio::time::timeout(Duration::from_secs(150), async {
            loop {
                let proof: Option<i64> = sqlx::query_scalar(
                    "SELECT e.event_micros FROM palisade.device_learning_expiry p
                     JOIN palisade.agent_event e USING (tenant_id,device_id,seq)
                     WHERE p.tenant_id=$1 AND p.group_id=$2 AND p.bundle_hash=$3",
                )
                .bind(uid(tenant.0))
                .bind(uid(group))
                .bind(expiring.bundle_hash.as_bytes().as_slice())
                .fetch_optional(&mut owner)
                .await
                .unwrap();
                if let Some(observed) = proof {
                    assert!(observed >= end * 1_000_000);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .expect("stock agent expiry did not reach review intake");
        if let Some(hash) = native_hash {
            use palisade_server::recommend::review::store::{PgReview, ReviewStore};
            let reviews = PgReview::new(db.clone());
            tokio::time::timeout(Duration::from_secs(100), async {
                loop {
                    if reviews
                        .all_items(tenant)
                        .await
                        .unwrap()
                        .iter()
                        .any(|i| i.destination.group == Some(group) && i.files.contains(&hash))
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            })
            .await
            .expect("stock process-start trigger did not qualify its executable for review");
        }
        assert_eq!(pg.published(tenant, group).await.unwrap(), Some(expiring));
    }
    drop(host);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

fn window_document(group: Uuid7, window: &Value, schedule: &str) -> Value {
    let set = pg_fixture::id(100).to_string();
    json!({"schema_version":"1.0.0",
            "policy":{"id":group,"revision":30,"name":"Pilot","mode":"enforce","metadata":{"tags":["pilot"]},
                "rule_sets":[set], "mode_options":{"time_box":window,"learning":{"auto_promote":schedule,"generation_style":"hashes_only"},
                    "mode_by_type":{"script.powershell":"audit"}}},
            "rule_sets":[{"id":set, "kind":"blocklist", "mandatory":true,"name":"Blocked files",
                "rules":[{"id":pg_fixture::id(101).to_string(),"name":"Denied digest","object_types":["executable"],
                    "match":{"criterion":{"field":"hash.sha256","operator":"equals","values":["07".repeat(32)]}},
                    "action":{"type":"deny"}},{"id":pg_fixture::id(102).to_string(),"name":"Denied user","object_types":["executable"],
                    "match":{"all":[{"criterion":{"field":"hash.sha256","operator":"equals","values":["0d".repeat(32)]}},
                                    {"criterion":{"field":"user.sid","operator":"equals","values":["S-1-5-18"]}}]},
                    "action":{"type":"deny"}}]}]})
}

fn signed_fixture(
    stack: &ProductionEnrol,
    tenant: TenantId,
    target: Uuid7,
    version: u64,
    now: Timestamp,
    doc: Value,
) -> Published {
    let doc: PolicyDocument = serde_json::from_value(doc).unwrap();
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
}

#[path = "learning_expiry.rs"]
mod learning_expiry;

#[path = "learning_daily.rs"]
mod learning_daily;
