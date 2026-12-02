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
    let (running, stack, _) = start_with_db(&config, clock, Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let store = PgReview::new(db.clone());
    let hash = "11".repeat(32);
    let anchor = json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[hash]}});
    let item_id = id(82);
    let rule = id(83);
    let item: Item = serde_json::from_value(json!({
        "id":item_id, "key":format!("file:{hash}"),"cluster":format!("file:{hash}"),"files":[hash],
        "identity":"hash","rules":[{"id":rule,"name":"pilot","action":{"type":"allow"},
        "object_types":["executable"],"match":anchor}], "explanation":"pilot review","guardrails":[],
        "destination":{"group":group,"global":false,"devices":0},"status":"proposed",
        "approvals":[],"created_at":now
    })).unwrap();
    store
        .commit(
            tenant,
            Step {
                items: vec![item],
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let auth = token(&stack, tenant, format!("recommend:group_write:{group}"));
    let reader = token(&stack, tenant, format!("recommend:group_read:{group}"));
    let foreign = token(&stack, TenantId(id(90)), "recommend:read".into());
    let sibling_reader = token(&stack, tenant, format!("recommend:group_read:{sibling}"));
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
    let parent = "aa".repeat(32);
    let narrowed = json!({"all":[anchor,{"criterion":{"field":"parent.hash_sha256","operator":"equals","values":[parent]}}]});
    let edit = async |revision: u64, new_match: &Value| {
        api(
            "POST",
            &path,
            &auth,
            Some(json!({"match":new_match,"base_revision":revision})),
        )
        .await
    };
    let rep = edit(1, &narrowed).await;
    assert_eq!(rep.status, 200, "{}", rep.body);
    let route = format!("{path}/replay?revision=2");
    let read = async || {
        let rep = api("GET", &route, &reader, None).await;
        assert_eq!(rep.status, 200, "{}", rep.body);
        rep.json()
    };
    assert_eq!(api("GET", &route, &sibling_reader, None).await.status, 403);
    assert_eq!(api("GET", &route, &foreign, None).await.status, 404);
    assert_eq!(
        api("GET", &route, &reader, Some(json!({"events":[]})))
            .await
            .status,
        400
    );
    assert_eq!(read().await["status"], "blocked");
    let base = super::super::device_modes::signed_policy(&stack, tenant, group, 1, now);
    pg.publish(tenant, group, &base, now).await.unwrap();

    // All rows enter via certificate-authenticated production endpoints. Sibling,
    // simulated and forwarded events must never count towards either threshold.
    let mut local = Vec::new();
    let mut blocked = Value::Null;
    for (ordinal, g) in [(0, sibling), (1, group), (2, group)] {
        let (device, mtls) =
            enroll_test_device(&keys, admin, &keys.operator_token, g, 20 + ordinal).await;
        let inventory = json!({"generation":1,"seq":1,"kind":{"type":"snapshot","final_batch":true},
            "entries":[{"op":"present","path":"pilot.exe","sha256":hash,"observed_at":now}]});
        live_readiness::post_agent(&mtls, agent, "/v1/inventory", inventory).await;
        let identity = json!({"identities":[{"sha256":hash,"trigger":"inventory","content":{
            "schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
            "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}}}}]});
        live_readiness::post_agent(&mtls, agent, "/v1/repo/identities", identity).await;
        let mut batch = Vec::new();
        let mut prev = None;
        for seq in 0..4 {
            let mut e = decision(
                tenant,
                device,
                seq,
                now.unix_micros() - (8 - 2 * i64::try_from(seq).unwrap()) * MICROS_PER_DAY,
                prev,
            );
            e["event_id"] = json!(id(1000 + u128::from(ordinal) * 10 + u128::from(seq)));
            e["file"]["hashes"] = json!({"sha256":hash});
            e["process"] = json!({"parent":{"image_path":r"C:\Program Files\Pilot\updater.exe","hashes":{"sha256":parent}}});
            if seq == 2 {
                e["mode"] = json!("simulate");
            }
            if seq == 3 {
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
            4
        );
        if g == group {
            local.push((device, mtls, prev));
        }
        if ordinal < 2 {
            blocked = read().await;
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
    let positive = read().await;
    assert_eq!(positive["status"], "manual_review", "{positive}");
    assert_eq!(positive["simulation"]["newly_allowed"], 4);
    assert_eq!(positive["simulation"]["events"], 4);
    assert_eq!(positive["evidence"]["devices"], 2);
    assert_eq!(positive["match"], narrowed);
    assert_eq!(positive["policy_hash"], json!(base.bundle_hash));
    assert!(positive["proposal_hash"].is_string());
    assert!(positive["evidence_hash"].is_string());
    assert_ne!(positive["evidence_hash"], blocked["evidence_hash"]);
    assert_eq!(read().await, positive);
    let next = super::super::device_modes::signed_policy(&stack, tenant, group, 2, now);
    pg.publish(tenant, group, &next, now).await.unwrap();
    let updated = read().await;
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

    // Same bytes in the proposal. New authenticated ancestor observations change G003.
    let (host, mtls, prev) = &local[0];
    let mut sparse = decision(tenant, *host, 4, now.unix_micros(), prev.clone());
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
    let insufficient = read().await;
    assert_eq!(insufficient["status"], "blocked");
    assert!(
        insufficient["missing_evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m == "ancestor_image_path")
    );
    let mut e = decision(tenant, *host, 5, now.unix_micros(), Some(next_link));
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
    let held = read().await;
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
    let (old, edited) = tokio::join!(api("GET", &route, &reader, None), edit(2, &different));
    assert_eq!(edited.status, 200);
    if old.status == 200 {
        assert_eq!(old.json(), held);
    } else {
        assert_eq!(old.status, 409);
    }
    assert_eq!(api("GET", &route, &reader, None).await.status, 409);
    let fresh = api("GET", &format!("{path}/replay?revision=3"), &reader, None)
        .await
        .json();
    assert_eq!(fresh["status"], "blocked", "{fresh}");
    assert_ne!(fresh["proposal_hash"], held["proposal_hash"]);
    assert_eq!(fresh["simulation"]["newly_allowed"], 0);
    let expanded = json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[hash,"99".repeat(32)]}});
    assert_eq!(edit(3, &expanded).await.status, 200);
    let partial = api("GET", &format!("{path}/replay?revision=4"), &reader, None)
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
    let wrong = stack
        .authority
        .sign_quarantine_lockdown_policy(tenant, sibling, now)
        .unwrap();
    pg.publish(tenant, group, &wrong, now).await.unwrap();
    assert_eq!(
        api("GET", &format!("{path}/replay?revision=4"), &reader, None)
            .await
            .status,
        409
    );
    assert_eq!(store.history(tenant, item_id).await.unwrap()[0], history[0]);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
