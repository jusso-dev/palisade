//! Exercise the production operator route against the devices' actual ingestion endpoints.
use super::*;
use palisade_server::recommend::review::{
    Item,
    store::{PgReview, ReviewStore, Step},
};

#[tokio::test]
async fn authored_replay_binds_the_stored_revision_to_live_group_evidence() {
    let Some(f) = pg_fixture::Fixture::new("authored_replay").await else {
        return;
    };
    f.migrate().await;
    let mut owner = f.owner_conn().await;
    owner
        .execute(sqlx::AssertSqlSafe(format!(
            "ALTER DATABASE {} SET default_transaction_isolation='repeatable read'",
            f.database
        )))
        .await
        .unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let now = clock.now();
    let (keys, config) =
        write_ceremony_fixture("authored-replay", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    let sibling = id(92);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "replay").await;
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'sibling')")
        .bind(uid(tenant.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (running, stack, _) = start_with_db(&config, clock.clone(), Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let store = PgReview::new(db.clone());
    let hash = "11".repeat(32);
    let ordinary_hash = "22".repeat(32);
    let hash_match =
        |h: &str| json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[h]}});
    let anchor = hash_match(&hash);
    let item_id = id(82);
    let rule = id(83);
    let item: Item = serde_json::from_value(json!({
        "id":item_id, "key":format!("file:{hash}"),"cluster":format!("file:{hash}"),"files":[hash],
        "identity":"hash","rules":[{"id":rule,"name":"pilot","action":{"type":"allow"},
        "object_types":["executable"],"match":anchor}], "explanation":"pilot review","guardrails":[],
        "destination":{"group":group,"global":false,"devices":0},"status":"held","reviewer_hold":true,
        "approvals":[],"created_at":now
    })).unwrap();
    let mut twin = item.clone();
    twin.id = id(87);
    twin.key = "same-file-other-review".into();
    let mut single = item.clone();
    single.id = id(84);
    single.key = "single-review".into();
    single.status = palisade_server::recommend::review::Status::Proposed;
    single.reviewer_hold = Some(false);
    let ordinary_id = id(88);
    let mut ordinary = single.clone();
    ordinary.id = ordinary_id;
    ordinary.cluster = format!("file:{ordinary_hash}");
    ordinary.key = ordinary.cluster.clone();
    ordinary.files = vec![ordinary_hash.parse().unwrap()];
    ordinary.rules[0].match_ = serde_json::from_value(hash_match(&ordinary_hash)).unwrap();
    let mut multiple = single.clone();
    multiple.id = id(85);
    multiple.key = "sibling-review".into();
    let mut sibling_rule = multiple.rules[0].clone();
    sibling_rule.id = serde_json::from_value(json!(id(86))).unwrap();
    multiple.rules.push(sibling_rule);
    store
        .commit(
            tenant,
            Step {
                items: vec![item, single, multiple, twin, ordinary],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let auth = token(&stack, tenant, format!("recommend:group_write:{group}"));
    let reader = token(&stack, tenant, format!("recommend:group_read:{group}"));
    let foreign = token(&stack, TenantId(id(90)), "recommend:read".into());
    let sibling_reader = token(&stack, tenant, format!("recommend:group_read:{sibling}"));
    let reviewer = actor_token(
        &stack,
        tenant,
        format!("recommend:group_write:{group}"),
        "Ann",
    );
    let bob = actor_token(&stack, tenant, "recommend:write".into(), "Bob");
    let duplicate = actor_token(&stack, tenant, "recommend:write".into(), " ann ");
    let sibling_writer = actor_token(
        &stack,
        tenant,
        format!("recommend:group_write:{sibling}"),
        "Away",
    );
    let foreign_writer = actor_token(&stack, TenantId(id(90)), "recommend:write".into(), "Away");
    let tls = default_client(&keys.root_der, None);
    let path = format!("/api/v1/groups/{group}/recommendations/{item_id}/rules/{rule}");
    let api = async |method: &str, path: &str, grant: &str, body: Option<Value>| {
        let body = body.map(|v| serde_json::to_vec(&v).unwrap());
        send(
            tls.clone(),
            admin,
            &http_req(method, path, Some(grant), body.as_deref()),
        )
        .await
        .unwrap()
    };
    let approve_at = async |p: &str, grant: &str, display: &Value| {
        let receipt = json!({"revision":display["revision"], "evaluation_hash":display["evaluation_hash"], "reason":"reviewed replay"});
        api("POST", &format!("{p}/approve"), grant, Some(receipt)).await
    };
    let edit_at = async |p: &str, revision: u64, proposed: &Value| {
        api(
            "POST",
            p,
            &auth,
            Some(json!({"base_revision":revision,"match":proposed})),
        )
        .await
    };
    let read_at = async |p: &str, revision: u64| {
        let response = api(
            "GET",
            &format!("{p}/replay?revision={revision}"),
            &reader,
            None,
        )
        .await;
        assert_eq!(response.status, 200, "{}", response.body);
        response.json()
    };
    let approve = async |grant: &str, replay: &Value| approve_at(&path, grant, replay).await;
    let bulk_path = |g| format!("/api/v1/groups/{g}/recommendations/bulk/approve");
    let bulk = async |g, grant: &str, items: &Value| {
        api("POST", &bulk_path(g), grant, Some(json!({"items":items}))).await
    };
    let approval_entry = |id, display: &Value| {
        json!({"id":id,"rule":rule,"approval":{
            "revision":display["revision"], "evaluation_hash":display["evaluation_hash"], "reason":"reviewed replay"
        }})
    };
    let edit = async |revision: u64, proposed: &Value| edit_at(&path, revision, proposed).await;
    let read = async |revision: u64| read_at(&path, revision).await;
    let parent = "aa".repeat(32);
    let narrowed = json!({"all":[anchor,{"criterion":{"field":"parent.hash_sha256","operator":"equals","values":[parent]}}]});
    let rep = edit(1, &narrowed).await;
    assert_eq!(rep.status, 200, "{}", rep.body);
    let route = format!("{path}/replay?revision=2");
    assert_eq!(api("GET", &route, &sibling_reader, None).await.status, 403);
    assert_eq!(api("GET", &route, &foreign, None).await.status, 404);
    assert_eq!(
        api("GET", &route, &reader, Some(json!({"events":[]})))
            .await
            .status,
        400
    );
    assert_eq!(read(2).await["status"], "blocked");
    let base = super::super::device_modes::signed_policy(&stack, tenant, group, 1, now);
    pg.publish(tenant, group, &base, now).await.unwrap();

    // All rows enter via certificate-authenticated production endpoints. Sibling,
    // simulated and forwarded events must never count towards either threshold.
    let mut local = Vec::new();
    let mut sibling_agent = None;
    let mut blocked = Value::Null;
    for (ordinal, g) in [(0, sibling), (1, group), (2, group)] {
        let (device, mtls) =
            enroll_test_device(&keys, admin, &keys.operator_token, g, 20 + ordinal).await;
        let files = [(&hash, "pilot.exe"), (&ordinary_hash, "ordinary.exe")];
        let entries =
            files.map(|(h, path)| json!({"op":"present","path":path,"sha256":h,"observed_at":now}));
        let inventory = json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},"entries":entries});
        live_readiness::post_agent(&mtls, agent, "/v1/inventory", inventory).await;
        let identities = files.map(|(h, _)| {
            json!({"sha256":h,"trigger":"inventory","content":{
            "schema":"fileid.v1","library_version":"1.0.0","content_sha256":h,
            "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}})
        });
        let identity = json!({"identities":identities});
        live_readiness::post_agent(&mtls, agent, "/v1/repo/identities", identity).await;
        let mut batch = Vec::new();
        let mut prev = None;
        for (index, (h, days_ago)) in [
            (&hash, 8),
            (&ordinary_hash, 8),
            (&hash, 6),
            (&ordinary_hash, 6),
            (&hash, 4),
            (&hash, 2),
        ]
        .into_iter()
        .enumerate()
        {
            let seq = u64::try_from(index).unwrap();
            let mut e = decision(
                tenant,
                device,
                seq,
                now.unix_micros() - days_ago * MICROS_PER_DAY,
                prev,
            );
            e["event_id"] = json!(id(1000 + u128::from(ordinal) * 10 + u128::from(seq)));
            e["file"]["hashes"] = json!({"sha256":h});
            e["process"] = json!({"parent":{"image_path":r"C:\Program Files\Pilot\updater.exe","hashes":{"sha256":parent}}});
            if seq == 4 {
                e["mode"] = json!("simulate");
            }
            if seq == 5 {
                e["labels"] = json!({palisade_proto::discovery::FORWARDED_SOURCE_LABEL_KEY:palisade_proto::discovery::FORWARDED_SOURCE_LABEL_VALUE});
            }
            prev = Some(
                palisade_proto::policy_bundle::content_hash(
                    Event::from_json(&e.to_string())
                        .unwrap()
                        .to_canonical_json()
                        .unwrap()
                        .as_bytes(),
                )
                .to_string(),
            );
            batch.push(e);
        }
        assert_eq!(
            send(mtls.clone(), agent, &upload(&batch))
                .await
                .unwrap()
                .json()["stored"],
            6
        );
        if g == group {
            local.push((device, mtls, prev));
        } else {
            sibling_agent = Some(mtls);
        }
        if ordinal < 2 {
            blocked = read(2).await;
            assert_eq!(blocked["status"], "blocked", "{blocked}");
        }
    }
    assert!(
        blocked["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "observation_threshold")
    );
    assert!(
        blocked["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "simulation_unavailable" && g["severity"] == "block")
    );
    assert_eq!(approve(&reviewer, &blocked).await.status, 409);
    let positive = read(2).await;
    assert_eq!(positive["status"], "manual_review", "{positive}");
    assert_eq!(positive["simulation"]["newly_allowed"], 4);
    assert_eq!(positive["simulation"]["events"], 8);
    assert_eq!(positive["evidence"]["devices"], 2);
    assert_eq!(positive["match"], narrowed);
    assert_eq!(positive["policy_hash"], json!(base.bundle_hash));
    assert!(positive["proposal_hash"].is_string());
    assert!(positive["evidence_hash"].is_string());
    assert_ne!(positive["evidence_hash"], blocked["evidence_hash"]);
    assert_eq!(read(2).await, positive);
    // Change only the sibling inventory. Group executions and rule coverage stay fixed.
    let sibling_agent = sibling_agent.unwrap();
    let sibling_inventory = async |batch| {
        live_readiness::post_agent(&sibling_agent, agent, "/v1/inventory", batch).await
    };
    let entry =
        |h: &str, path: &str| json!({"op":"present","sha256":h,"path":path,"observed_at":now});
    sibling_inventory(
        json!({"generation":2,"seq":1,"kind":{"type":"snapshot","final_batch":false},
        "entries":[entry(&ordinary_hash,"ordinary.exe")]}),
    )
    .await;
    assert_eq!(read(2).await, positive);
    let complete =
        json!({"generation":2,"seq":2,"kind":{"type":"snapshot","final_batch":true},"entries":[]});
    sibling_inventory(complete.clone()).await;
    let rare = read(2).await;
    assert_eq!(rare["missing_evidence"], json!([]));
    assert_eq!(rare["evidence"], positive["evidence"]);
    assert_ne!(rare["evidence_hash"], positive["evidence_hash"]);
    assert!(rare["guardrails"].as_array().unwrap().iter().any(|f| {
        f["id"] == "low_evidence"
            && f["severity"] == "hold"
            && f["message"]
                .as_str()
                .unwrap()
                .contains("rare in tenant inventory")
    }));
    assert_eq!(approve(&reviewer, &positive).await.status, 409);
    sibling_inventory(complete).await;
    assert_eq!(read(2).await, rare);

    // Capture creation is a fixture input. Assignment and removal use the
    // production operator route, and replay reads the pinned immutable digest.
    {
        use palisade_server::baseline::{
            Filter, Inventory, InventoryFile, capture_implicit,
            store::{BaselineStore, PgBaselines},
        };
        let capture = capture_implicit(
            id(830),
            &Inventory {
                device: local[0].0,
                name: None,
                group: Some(group),
                arch: Some("x64".into()),
                files: vec![InventoryFile::new(hash.parse().unwrap())],
                partial: false,
            },
            now,
            "fixture",
            &Filter::default(),
        )
        .unwrap();
        PgBaselines::new(db.clone())
            .save(tenant, &capture)
            .await
            .unwrap();
        let baseline_writer = token(&stack, tenant, "baseline:tenant_write".into());
        let pin = async |g| {
            api(
                "PUT",
                &format!("/api/v1/groups/{g}/baseline"),
                &baseline_writer,
                Some(json!({"baseline_id":capture.id,"target_arch":"x64","mode":"reference_only"})),
            )
            .await
        };
        assert_eq!(pin(sibling).await.status, 204);
        assert_eq!(read(2).await, rare);
        assert_eq!(pin(group).await.status, 204);
        let known = read(2).await;
        assert!(known["guardrails"].as_array().unwrap().iter().any(|f| {
            f["id"] == "low_evidence"
                && f["severity"] == "warn"
                && f["message"]
                    .as_str()
                    .unwrap()
                    .contains("reference baseline")
        }));
        assert_eq!(approve(&reviewer, &rare).await.status, 409);
        let mut change = db
            .tenant_tx(&TenantScope::one(uid(tenant.0)))
            .await
            .unwrap();
        sqlx::query("UPDATE palisade.group_baseline SET mode='trust_source' WHERE tenant_id=$1 AND group_id=$2")
            .bind(uid(tenant.0)).bind(uid(group)).execute(change.conn()).await.unwrap();
        stale_after_writer(change, approve(&reviewer, &known), || {}).await;
        assert_eq!(read(2).await, rare);
        assert_eq!(
            api(
                "DELETE",
                &format!("/api/v1/groups/{group}/baseline"),
                &baseline_writer,
                None
            )
            .await
            .status,
            204
        );
        assert_eq!(approve(&reviewer, &known).await.status, 409);
        assert_eq!(read(2).await, rare);
    }

    // The group's prior decisions still witness this hash after every inventory
    // copy disappears. Zero is rare but cannot be a singleton.
    let remove = json!({"generation":1,"seq":2,"kind":{"type":"delta"},
        "entries":[{"op":"removed","path":"pilot.exe","observed_at":now}]});
    for (index, (_, agent_tls, _)) in local.iter().enumerate() {
        live_readiness::post_agent(agent_tls, agent, "/v1/inventory", remove.clone()).await;
        let replay = read(2).await;
        let reason = replay["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == "low_evidence")
            .unwrap()["message"]
            .as_str()
            .unwrap();
        assert!(
            reason.contains(if index == 0 {
                "singleton in tenant inventory"
            } else {
                "rare in tenant inventory"
            }),
            "{reason}"
        );
        assert_eq!(replay["evidence"]["devices"], 2);
    }
    let restore = json!({"generation":1,"seq":3,"kind":{"type":"delta"},
        "entries":[entry(&hash,"pilot.exe")]});
    for (_, agent_tls, _) in &local {
        live_readiness::post_agent(agent_tls, agent, "/v1/inventory", restore.clone()).await;
    }
    sibling_inventory(json!({"generation":2,"seq":3,"kind":{"type":"delta"},
        "entries":[entry(&hash,"pilot.exe")]}))
    .await;
    assert_eq!(read(2).await, positive);
    // Only attributed executions of each enabled rule can cover its alternatives.
    let resource = |item| format!("/api/v1/groups/{group}/recommendations/{item}/rules/{rule}");
    let twin = resource(id(87));
    assert_eq!(edit_at(&twin, 1, &narrowed).await.status, 200);
    let twin_replay = read_at(&twin, 2).await;
    assert_eq!(twin_replay["status"], positive["status"]);
    assert_eq!(twin_replay["proposal_hash"], positive["proposal_hash"]);
    assert_ne!(twin_replay["evaluation_hash"], positive["evaluation_hash"]);
    assert_eq!(approve_at(&twin, &reviewer, &positive).await.status, 409);
    let copied = json!([approval_entry(id(87), &positive)]);
    assert_eq!(
        bulk(group, &reviewer, &copied).await.json()["results"][0]["status"],
        409
    );
    assert_eq!(
        store.item(tenant, id(87)).await.unwrap().unwrap().revision,
        2
    );
    let single = resource(id(84));
    let multiple = resource(id(85));
    let mut extra_parent = narrowed.clone();
    extra_parent["all"][1]["criterion"]["values"] = json!([parent, "ff".repeat(32)]);
    for (item, path, proposed, gap) in [
        (id(84), &single, &extra_parent, "unobserved_authored_hash"),
        (id(85), &multiple, &narrowed, "authored_match_execution"),
    ] {
        assert_eq!(edit_at(path, 1, proposed).await.status, 200);
        let replay = read_at(path, 2).await;
        assert!(
            replay["missing_evidence"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == gap),
            "{replay}"
        );
        assert_eq!(approve_at(path, &bob, &replay).await.status, 409);
        let denied = bulk(group, &bob, &json!([approval_entry(item, &replay)])).await;
        assert_eq!(denied.json()["results"][0]["status"], 409);
    }
    assert_eq!(edit_at(&single, 2, &narrowed).await.status, 200);
    let clean = read_at(&single, 3).await;
    let accepted = approve_at(&single, &bob, &clean).await;
    assert_eq!(accepted.status, 200, "{}", accepted.body);
    assert_eq!(accepted.json()["status"], "approved");

    // Reopen review and race a valid signoff against another real edit.
    let alternate = json!({"all":[narrowed,anchor]});
    assert_eq!(edit_at(&single, 4, &alternate).await.status, 200);
    let current = read_at(&single, 5).await;
    let (signoff, change) = tokio::join!(
        approve_at(&single, &bob, &current),
        edit_at(&single, 5, &narrowed)
    );
    assert!(matches!(
        (signoff.status, change.status),
        (409, 200) | (200, 409)
    ));
    let stored = store.item(tenant, id(84)).await.unwrap().unwrap();
    assert_eq!(stored.revision, 6);
    assert_eq!(stored.approvals.len(), usize::from(signoff.status == 200));

    // Both positive facts exist. They cannot witness a branch that also excludes the observed parent.
    let parent_hash = narrowed["all"][1].clone();
    let parent_name = json!({"criterion":{"field":"parent.file_name","operator":"equals","values":["updater.exe"]}});
    let crossed =
        json!({"all":[anchor,{"any":[parent_hash,{"all":[parent_name,{"not":parent_hash}]}]}]});
    assert_eq!(edit_at(&single, 6, &crossed).await.status, 200);
    let crossed = read_at(&single, 7).await;
    assert!(
        crossed["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "unobserved_authored_alternative"),
        "{crossed}"
    );
    assert_eq!(approve_at(&single, &bob, &crossed).await.status, 409);

    let next = super::super::device_modes::signed_policy(&stack, tenant, group, 2, now);
    pg.publish(tenant, group, &next, now).await.unwrap();
    let updated = read(2).await;
    assert_eq!(updated["policy_hash"], json!(next.bundle_hash));
    assert_eq!(updated["evidence_hash"], positive["evidence_hash"]);
    assert_ne!(updated["evaluation_hash"], positive["evaluation_hash"]);

    let mut before = store.item(tenant, item_id).await.unwrap().unwrap();
    assert_eq!(before.revision, 2);
    assert!(before.approvals.is_empty());
    use palisade_server::recommend::review::{self, Action};
    assert!(review::auto_approve(&mut before, now).is_err());
    assert!(review::act(&mut before, Action::Approve, "second reviewer", None, now).is_err());
    let history = store.history(tenant, item_id).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].actor, "test");

    for (grant, code) in [
        (&reader, 403),
        (&sibling_writer, 403),
        (&foreign_writer, 404),
        (&auth, 403),
    ] {
        assert_eq!(approve(grant, &updated).await.status, code);
    }
    assert_eq!(approve(&reviewer, &positive).await.status, 409); // replaced publication
    assert_eq!(approve("invalid", &updated).await.status, 401);
    let reserved = actor_token(&stack, tenant, "recommend:write".into(), "auto");
    assert_eq!(approve(&reserved, &updated).await.status, 403);
    let injected =
        json!({"revision":2, "evaluation_hash":updated["evaluation_hash"], "actor":"Bob"});
    assert_eq!(
        api(
            "POST",
            &format!("{path}/approve"),
            &reviewer,
            Some(injected)
        )
        .await
        .status,
        422
    );

    owner.execute("ALTER TABLE palisade.recommendation_audit ADD CONSTRAINT test_approval_audit CHECK (actor <> 'Ann')").await.unwrap();
    assert_eq!(approve(&reviewer, &updated).await.status, 503);
    assert_eq!(
        store.item(tenant, item_id).await.unwrap().unwrap().revision,
        2
    );
    assert_eq!(store.history(tenant, item_id).await.unwrap(), history);
    owner
        .execute("ALTER TABLE palisade.recommendation_audit DROP CONSTRAINT test_approval_audit")
        .await
        .unwrap();

    let mut identity = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let original: String = sqlx::query_scalar(
        "SELECT content FROM palisade.file_identity WHERE tenant_id=$1 AND sha256=decode($2,'hex')",
    )
    .bind(uid(tenant.0))
    .bind(&hash)
    .fetch_one(identity.conn())
    .await
    .unwrap();
    sqlx::query(r#"UPDATE palisade.file_identity SET content=jsonb_set(content::jsonb,'{kind,value,pe_sub_kind}','"dll"')::text WHERE tenant_id=$1 AND sha256=decode($2,'hex')"#)
        .bind(uid(tenant.0)).bind(&hash).execute(identity.conn()).await.unwrap();
    stale_after_writer(identity, approve(&reviewer, &updated), || {}).await;
    let mismatch = read(2).await;
    assert!(
        mismatch["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "execution_file_type")
    );
    assert_eq!(approve(&reviewer, &mismatch).await.status, 409);
    let mut identity = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.file_identity SET content=$2 WHERE tenant_id=$1 AND sha256=decode($3,'hex')")
        .bind(uid(tenant.0))
        .bind(original)
        .bind(&hash)
        .execute(identity.conn())
        .await
        .unwrap();
    identity.commit().await.unwrap();

    // A membership writer already in flight must win before replay starts.
    let mut membership = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$1 WHERE id=$2")
        .bind(uid(sibling))
        .bind(uid(local[0].0.0))
        .execute(membership.conn())
        .await
        .unwrap();
    stale_after_writer(membership, approve(&reviewer, &updated), || {}).await;
    let reduced = read(2).await;
    assert_eq!(reduced["status"], "blocked");
    assert_eq!(approve(&reviewer, &reduced).await.status, 409);
    let mut membership = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$1 WHERE id=$2")
        .bind(uid(group))
        .bind(uid(local[0].0.0))
        .execute(membership.conn())
        .await
        .unwrap();
    membership.commit().await.unwrap();

    // Time can invalidate already-loaded evidence while the item CAS waits.
    // The oldest execution leaves the 14-day window in six days.
    let mut row = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("SELECT id FROM palisade.recommendation_item WHERE id=$1 FOR UPDATE")
        .bind(uid(item_id))
        .fetch_one(row.conn())
        .await
        .unwrap();
    stale_after_writer(row, approve(&reviewer, &updated), || clock.advance_days(7)).await;
    clock.advance_days(-7);
    assert_eq!(
        store.item(tenant, item_id).await.unwrap().unwrap().revision,
        2
    );
    assert_eq!(store.history(tenant, item_id).await.unwrap(), history);

    // Different wall time, identical substantive replay. Two concurrent retries
    // yield exactly one immutable signoff at revision 2.
    clock.advance_days(1);
    let (a, b) = tokio::join!(approve(&reviewer, &updated), approve(&reviewer, &updated));
    let (first, retry) = if a.status == 200 { (a, b) } else { (b, a) };
    assert_eq!(first.status, 200, "{}", first.body);
    assert_eq!(retry.status, 409);
    assert_eq!(first.json()["status"], "held");
    let first_receipt = first.json()["audit"].clone();
    assert_eq!(
        first_receipt["authored_approval"]["evaluation_hash"],
        updated["evaluation_hash"]
    );
    let same = read(3).await;
    assert_eq!(same["current_approvals"][0]["actor"], "Ann");
    assert_eq!(approve(&duplicate, &same).await.status, 409);
    let mut generic = store.item(tenant, item_id).await.unwrap().unwrap();
    assert!(review::act(&mut generic, Action::Approve, "Bob", None, now).is_err());
    assert!(review::auto_approve(&mut generic, now).is_err());

    let mut profile = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.tenant SET settings=settings || jsonb_build_object('recommend_groups',jsonb_build_object($2::text,$3::jsonb)) WHERE id=$1")
        .bind(uid(tenant.0)).bind(group.to_string())
        .bind(json!({"guardrails":{"min_days_observed":1}})).execute(profile.conn()).await.unwrap();
    profile.commit().await.unwrap();
    assert_eq!(approve(&bob, &same).await.status, 409);
    let changed = read(3).await;
    assert_eq!(changed["current_approvals"], json!([]));
    let replacement = approve(&bob, &changed).await;
    assert_eq!(replacement.status, 200, "{}", replacement.body);
    assert_eq!(replacement.json()["status"], "held");
    let second = read(4).await;
    assert_eq!(second["current_approvals"][0]["actor"], "Bob");
    let accepted = bulk(group, &reviewer, &json!([approval_entry(item_id, &second)])).await;
    assert_eq!(accepted.status, 200, "{}", accepted.body);
    assert_eq!(accepted.json()["results"][0]["review_status"], "approved");
    assert_eq!(approve(&reviewer, &second).await.status, 409);
    let approved = store.item(tenant, item_id).await.unwrap().unwrap();
    assert_eq!(approved.revision, 5);
    assert_eq!(approved.approvals.len(), 2);
    assert!(approved.change.is_none());
    assert_eq!(
        approved.rules[0].match_,
        serde_json::from_value(narrowed.clone()).unwrap()
    );
    assert_eq!(
        pg.published(tenant, group)
            .await
            .unwrap()
            .unwrap()
            .bundle_hash,
        next.bundle_hash
    );
    let audit = store.history(tenant, item_id).await.unwrap();
    assert_eq!(audit.len(), 4);
    assert_eq!(json!(audit[1]), first_receipt);

    assert_eq!(edit(5, &anchor).await.status, 200);
    assert_eq!(edit(6, &narrowed).await.status, 200);
    // A previously valid receipt and a newly reviewed G018 result both fail.
    let catalogues = palisade_server::catalogue::store::Store::postgres(db.clone());
    let pre_indicator = read(7).await;
    assert_eq!(pre_indicator["status"], "manual_review");
    let mut snapshot = catalogues.read(tenant).await.unwrap();
    let original_catalogue = snapshot.state.clone();
    snapshot
        .state
        .stage(crate::common::fixture_indicator(&hash))
        .unwrap();
    snapshot.state.accept("fixture-curator").unwrap();
    assert!(catalogues.save(tenant, snapshot).await.unwrap().is_some());
    let flagged = read(7).await;
    assert_eq!(flagged["status"], "blocked", "{flagged}");
    assert!(
        flagged["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "known_malicious" && g["severity"] == "block")
    );
    let history = store.history(tenant, item_id).await.unwrap();
    for receipt in [&pre_indicator, &flagged] {
        assert_eq!(approve(&reviewer, receipt).await.status, 409);
    }
    let ordinary = resource(ordinary_id);
    let proposed = json!({"all":[hash_match(&ordinary_hash),narrowed["all"][1]]});
    assert_eq!(edit_at(&ordinary, 1, &proposed).await.status, 200);
    let ready = read_at(&ordinary, 2).await;
    let items = json!([
        approval_entry(item_id, &flagged),
        approval_entry(ordinary_id, &ready)
    ]);
    for (grant, code) in [("invalid", 401), (&reader, 403), (&sibling_writer, 403)] {
        assert_eq!(bulk(group, grant, &items).await.status, code);
    }
    assert_eq!(bulk(group, &reviewer, &json!([])).await.status, 400);
    let oversized = json!(vec![
        items[1].clone();
        palisade_server::inbox::routes::MAX_BULK + 1
    ]);
    assert_eq!(bulk(group, &reviewer, &oversized).await.status, 400);
    for (g, grant, code) in [
        (group, &foreign_writer, 404),
        (sibling, &sibling_writer, 404),
        (group, &auth, 403),
    ] {
        let denied = bulk(g, grant, &items).await;
        assert_eq!(denied.status, 200);
        let denied = denied.json();
        assert_eq!(denied["results"][0]["status"], code);
        assert_eq!(denied["results"][1]["status"], code);
    }
    let mut override_attempt = items.clone();
    override_attempt[0]["approval"]["confirm"] = json!(true);
    assert_eq!(bulk(group, &reviewer, &override_attempt).await.status, 422);
    let stale = bulk(
        group,
        &reviewer,
        &json!([approval_entry(item_id, &pre_indicator)]),
    )
    .await;
    assert_eq!(stale.json()["results"][0]["status"], 409);

    let mixed = bulk(group, &reviewer, &items).await;
    assert_eq!(mixed.status, 200, "{}", mixed.body);
    let body = mixed.json();
    let results = body["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["id"], json!(item_id));
    assert_eq!(results[0]["status"], 409);
    assert!(results[0]["error"].as_str().unwrap().contains("G018"));
    assert_eq!(results[1]["id"], json!(ordinary_id));
    assert_eq!(results[1]["status"], 200, "{}", mixed.body);
    assert_eq!(results[1]["review_status"], "approved");
    assert_eq!(results[1]["revision"], 3);
    let ordinary_audits = store.history(tenant, ordinary_id).await.unwrap();
    assert_eq!(ordinary_audits.len(), 2);
    assert_eq!(json!(ordinary_audits[1]), results[1]["audit"]);
    assert_eq!(results[1]["audit"]["actor"], "Ann");
    assert_eq!(
        results[1]["audit"]["authored_approval"]["evaluation_hash"],
        ready["evaluation_hash"]
    );
    let retry = bulk(group, &reviewer, &items).await;
    assert_eq!(retry.json()["results"][0]["status"], 409);
    assert_eq!(retry.json()["results"][1]["status"], 409);
    assert_eq!(
        store.history(tenant, ordinary_id).await.unwrap(),
        ordinary_audits
    );
    let held = store.item(tenant, item_id).await.unwrap().unwrap();
    assert_eq!(held.status, review::Status::Held);
    assert_eq!(held.revision, 7);
    assert!(held.approvals.is_empty());
    assert_eq!(store.history(tenant, item_id).await.unwrap(), history);
    let mut snapshot = catalogues.read(tenant).await.unwrap();
    snapshot.state = original_catalogue;
    assert!(catalogues.save(tenant, snapshot).await.unwrap().is_some());
    let pending = read(7).await;
    assert_eq!(pending["current_approvals"], json!([]));
    // Same bytes in the proposal. New authenticated ancestor observations change G003.
    let (host, mtls, prev) = &local[0];
    let mut sparse = decision(tenant, *host, 6, now.unix_micros(), prev.clone());
    sparse["event_id"] = json!(id(4999));
    sparse["file"]["hashes"] = json!({"sha256":hash});
    sparse["process"] = json!({"parent":{"hashes":{"sha256":parent}}});
    let next_link = palisade_proto::policy_bundle::content_hash(
        Event::from_json(&sparse.to_string())
            .unwrap()
            .to_canonical_json()
            .unwrap()
            .as_bytes(),
    )
    .to_string();
    assert_eq!(
        send(mtls.clone(), agent, &upload(&[sparse]))
            .await
            .unwrap()
            .json()["stored"],
        1
    );
    let insufficient = read(7).await;
    assert_eq!(insufficient["status"], "blocked");
    assert!(
        insufficient["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "ancestor_image_path")
    );
    assert_eq!(approve(&reviewer, &pending).await.status, 409);
    assert_eq!(approve(&reviewer, &insufficient).await.status, 409);
    let mut e = decision(tenant, *host, 7, now.unix_micros(), Some(next_link));
    e["event_id"] = json!(id(5000));
    e["file"]["hashes"] = json!({"sha256":hash});
    e["process"] =
        json!({"parent":{"image_path":r"C:\Windows\System32\cmd.exe","hashes":{"sha256":parent}}});
    assert_eq!(
        send(mtls.clone(), agent, &upload(&[e]))
            .await
            .unwrap()
            .json()["stored"],
        1
    );
    let held = read(7).await;
    assert_eq!(held["status"], "blocked", "{held}");
    assert!(
        held["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "shell_or_interpreter_parent" && g["severity"] == "block")
    );
    assert_eq!(held["proposal_hash"], positive["proposal_hash"]);
    assert_ne!(held["evidence_hash"], positive["evidence_hash"]);

    // Racing GET may observe the old snapshot or conflict. It cannot certify the new edit.
    let different =
        json!({"criterion":{"field":"hash.sha256","operator":"equals","values":["99".repeat(32)]}});
    assert_eq!(approve(&reviewer, &held).await.status, 409);
    let route = format!("{path}/replay?revision=7");
    let (old, edited) = tokio::join!(api("GET", &route, &reader, None), edit(7, &different));
    assert_eq!(edited.status, 200);
    if old.status == 200 {
        assert_eq!(old.json(), held);
    } else {
        assert_eq!(old.status, 409);
    }
    assert_eq!(api("GET", &route, &reader, None).await.status, 409);
    let fresh = api("GET", &format!("{path}/replay?revision=8"), &reader, None)
        .await
        .json();
    assert_eq!(fresh["status"], "blocked", "{fresh}");
    assert_ne!(fresh["proposal_hash"], held["proposal_hash"]);
    assert_eq!(fresh["simulation"]["newly_allowed"], 0);
    let expanded = json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[hash,"99".repeat(32)]}});
    assert_eq!(edit(8, &expanded).await.status, 200);
    let partial = api("GET", &format!("{path}/replay?revision=9"), &reader, None)
        .await
        .json();
    assert_eq!(partial["status"], "blocked");
    assert!(partial["simulation"]["newly_allowed"].as_u64().unwrap() > 0);
    assert!(
        partial["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "unobserved_authored_hash")
    );
    assert_eq!(approve(&reviewer, &partial).await.status, 409);
    assert_eq!(approve(&reviewer, &held).await.status, 409);
    let wrong = stack
        .authority
        .sign_quarantine_lockdown_policy(tenant, sibling, now)
        .unwrap();
    pg.publish(tenant, group, &wrong, now).await.unwrap();
    assert_eq!(
        api("GET", &format!("{path}/replay?revision=9"), &reader, None)
            .await
            .status,
        409
    );
    assert_eq!(approve(&reviewer, &partial).await.status, 409);
    assert_eq!(store.history(tenant, item_id).await.unwrap()[0], history[0]);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}

async fn stale_after_writer(
    mut writer: palisade_server::db::TenantTx,
    pending: impl Future<Output = HttpResponse>,
    while_blocked: impl FnOnce(),
) {
    tokio::pin!(pending);
    let waiting = async {
        loop {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM pg_locks l WHERE NOT l.granted
                 AND pg_backend_pid()=ANY(pg_blocking_pids(l.pid)))",
            )
            .fetch_one(writer.conn())
            .await
            .unwrap();
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        early = &mut pending => panic!("approval raced past uncommitted input write: {}",early.status),
        observed = tokio::time::timeout(std::time::Duration::from_secs(5),waiting) => observed.unwrap(),
    }
    while_blocked();
    writer.commit().await.unwrap();
    assert_eq!(pending.await.status, 409);
}
