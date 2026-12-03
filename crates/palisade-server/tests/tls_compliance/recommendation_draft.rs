//! Fifty independently labelled synthetic applications, one production review draft.
use super::*;
use palisade_server::{
    apps::{self, Evidence, FileFacts, PgApplications},
    catalogue::{Catalogue, store::Store},
    inbox::{
        self,
        store::{GroupFilter, InboxStore, PgInbox},
    },
    recommend::review::{
        self,
        store::{PgReview, ReviewStore, Step},
    },
};
use std::collections::BTreeSet;

const COUNT: usize = 50;

#[tokio::test]
async fn recommendation_draft_from_fifty_approved_applications() {
    let Some(f) = pg_fixture::Fixture::new("draft50").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, config) = write_ceremony_fixture("draft50", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "draft50").await;
    let (running, stack, _) = start_with_db(&config, clock, Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let store = PgReview::new(db.clone());
    let source = json!({"schema_version":"1.0.0","policy":{"id":group,"name":"Reviewed base",
        "mode":"audit","revision":1,"metadata":{"ticket_ref":"BASE-79"}}});
    let base = live_readiness::signed_document(&stack, tenant, group, 1, now, &source);
    pg.publish(tenant, group, &base, now).await.unwrap();
    let admin_client = default_client(&keys.root_der, None);
    let call = async |method: &str, path: &str, token: Option<&str>, body: Option<Value>| {
        let bytes = body.map(|v| serde_json::to_vec(&v).unwrap());
        send(
            admin_client.clone(),
            admin,
            &http_req(method, path, token, bytes.as_deref()),
        )
        .await
        .unwrap()
    };
    let author = actor_token(
        &stack,
        tenant,
        format!("recommend:group_write:{group}"),
        "Author",
    );
    let reviewer = actor_token(
        &stack,
        tenant,
        format!("recommend:group_write:{group}"),
        "Reviewer",
    );
    let writer = actor_token(
        &stack,
        tenant,
        format!("policy:group_draft:{group}"),
        "Draft editor",
    );
    let reader = token(&stack, tenant, format!("policy:group_read:{group}"));
    let prefix = format!("/api/v1/groups/{group}");
    let route = format!("{prefix}/recommendations/drafts");

    let mut evidence = Evidence::default();
    let mut inventory = Vec::new();
    let mut identities = Vec::new();
    let mut entries = Vec::new();
    let hashes: Vec<_> = (1..=COUNT).map(|n| format!("{n:064x}")).collect();
    for (n, hash) in hashes.iter().enumerate() {
        let name = format!("Fixture {n}");
        let path = format!(r"C:\Program Files\{name}\main.exe");
        inventory.push(json!({"op":"present","path":path,"sha256":hash,"observed_at":now}));
        let content = json!({"schema":"fileid.v1","library_version":"1.0.0","content_sha256":hash,
            "kind":{"status":"computed","value":{"content_kind":"pe","pe_sub_kind":"exe"}},
            "pe":{"status":"computed","value":{"version":{"product_name":name,"file_version":"1.0"}}},
            "signing_state":{"status":"computed","value":{"state":"trusted","signer":{"publisher_name":"Fixture Vendor","product_name":name}}}});
        evidence.files.insert(
            hash.parse().unwrap(),
            FileFacts::from_map(content.as_object().unwrap()),
        );
        identities.push(json!({"sha256":hash,"trigger":"inventory","content":content}));
        entries.push(json!({"id":format!("org.fixture.app{n}"),"name":name,"vendor":"Fixture Vendor",
            "category":"productivity","identification":{"signers":[{"publisher":"Fixture Vendor"}],"products":[name]},
            "recommended_rules":["publisher_product"],"risk":{},"business_value":{"score":10,"rationale":"Fixture"},
            "last_reviewed":"2026-11-01"}));
    }
    let mut app_id = 2000;
    let apps = apps::regroup(
        &PgApplications::new(db.clone()),
        tenant,
        &evidence,
        &mut || {
            app_id += 1;
            id(app_id)
        },
    )
    .await
    .unwrap()
    .applications;
    assert_eq!(apps.len(), COUNT);
    let catalogues = Store::postgres(db.clone());
    let mut catalogue = catalogues.read(tenant).await.unwrap();
    catalogue.state.stage(Catalogue::from_json(&json!({"format":"palisade.catalogue.v1","version":"1.0.0","date":"2026-11-01","entries":entries}).to_string()).unwrap()).unwrap();
    catalogue.state.accept("Fixture curator").unwrap();
    assert!(catalogues.save(tenant, catalogue).await.unwrap().is_some());
    for ordinal in 0..3u8 {
        let (host, mtls) =
            enroll_test_device(&keys, admin, &keys.operator_token, group, ordinal + 1).await;
        live_readiness::post_agent(
            &mtls,
            agent,
            "/v1/inventory",
            json!({"generation":1,"seq":1,
            "kind":{"type":"snapshot","final_batch":true},"entries":inventory}),
        )
        .await;
        live_readiness::post_agent(
            &mtls,
            agent,
            "/v1/repo/identities",
            json!({"identities":identities}),
        )
        .await;
        let mut prev = None;
        let mut seq = 0;
        for days in [8, 5] {
            let mut events = Vec::new();
            for (n, hash) in hashes.iter().enumerate() {
                let mut event = decision(
                    tenant,
                    host,
                    seq,
                    now.unix_micros() - days * 86_400_000_000,
                    prev.take(),
                );
                event["event_id"] = json!(id(10000 + u128::from(ordinal) * 1000 + u128::from(seq)));
                event["file"]["hashes"] = json!({"sha256":hash});
                event["file"]["path_normalised"] = inventory[n]["path"].clone();
                prev = Some(
                    palisade_proto::policy_bundle::content_hash(
                        Event::from_json(&event.to_string())
                            .unwrap()
                            .to_canonical_json()
                            .unwrap()
                            .as_bytes(),
                    )
                    .to_string(),
                );
                events.push(event);
                seq += 1;
            }
            let uploaded = send(mtls.clone(), agent, &upload(&events)).await.unwrap();
            assert_eq!(uploaded.json()["stored"], COUNT as u64, "{}", uploaded.body);
        }
    }

    let refresh = call(
        "POST",
        &format!("{prefix}/inbox/refresh"),
        Some(&token(&stack, tenant, format!("inbox:group_write:{group}"))),
        None,
    )
    .await;
    assert_eq!(refresh.status, 200, "{}", refresh.body);
    let inbox = PgInbox::new(db.clone())
        .items(tenant, GroupFilter::Is(Some(group)))
        .await
        .unwrap();
    let rated: BTreeSet<_> = inbox
        .iter()
        .map(|row| {
            let inbox::Subject::Application { id, .. } = row.subject else {
                panic!("expected a grouped application");
            };
            assert_eq!(row.signals.rarity.rare, Some(false));
            assert!(row.signals.publisher_product && !row.signals.malicious_file);
            assert!(
                row.catalogue
                    .as_ref()
                    .and_then(|c| c.combined)
                    .is_some_and(|r| r <= inbox::score::LOW_RISK_COMBINED)
            );
            assert_eq!(row.files.len(), 1);
            (id, row.files[0])
        })
        .collect();
    assert_eq!(rated.len(), COUNT);
    assert_eq!(
        rated,
        apps.iter()
            .map(|app| (app.id, app.members[0].sha256))
            .collect()
    );

    // Seed the proposal intake. Every edit, replay and signoff below uses the operator listener.
    let mut intake = Vec::new();
    let mut proposals = Vec::new();
    for (n, app) in apps.iter().enumerate() {
        assert_eq!(app.members.len(), 1);
        let hash = app.members[0].sha256;
        let item = id(3000 + n as u128);
        let rule = id(4000 + n as u128);
        let exact =
            json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[hash]}});
        let original = json!({"criterion":{"field":"hash.sha256","operator":"equals","values":[hash,"ff".repeat(32)]}});
        intake.push(serde_json::from_value(json!({"id":item,"key":format!("app:{}",app.id),"cluster":format!("app:{}",app.id),
            "files":[hash],"identity":"hash","rules":[{"id":rule,"name":app.name,"action":{"type":"allow"},
            "object_types":["executable"],"match":original}],"explanation":"Synthetic test application",
            "guardrails":[],"destination":{"group":group,"global":false,"devices":3},"status":"proposed",
            "reviewer_hold":false,"approvals":[],"created_at":now})).unwrap());
        proposals.push((item, rule, exact));
    }
    store
        .commit(
            tenant,
            Step {
                items: intake,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let mut approvals = Vec::new();
    for (item, rule, exact) in &proposals {
        let path = format!("{prefix}/recommendations/{item}/rules/{rule}");
        let edit = call(
            "POST",
            &path,
            Some(&author),
            Some(json!({"base_revision":1,"match":exact})),
        )
        .await;
        assert_eq!(edit.status, 200, "{}", edit.body);
        let replay = call(
            "GET",
            &format!("{path}/replay?revision=2"),
            Some(&reviewer),
            None,
        )
        .await
        .json();
        assert_eq!(replay["status"], "manual_review", "{replay}");
        assert_eq!(replay["evidence"]["devices"], 3);
        assert_eq!(replay["simulation"]["newly_allowed"], 6);
        approvals.push(json!({"id":item,"rule":rule,"approval":{"revision":2,"evaluation_hash":replay["evaluation_hash"]}}));
    }
    let approved = call(
        "POST",
        &format!("{prefix}/recommendations/bulk/approve"),
        Some(&reviewer),
        Some(json!({"items":approvals})),
    )
    .await;
    assert_eq!(approved.status, 200, "{}", approved.body);
    let approved = approved.json();
    let results = approved["results"].as_array().unwrap();
    assert_eq!(results.len(), COUNT);
    let selection: Vec<_> = results
        .iter()
        .map(|r| {
            assert_eq!(r["review_status"], "approved", "{r}");
            json!({"id":r["id"],"rule":r["rule"],"revision":r["revision"]})
        })
        .collect();
    assert_eq!(
        store
            .items(tenant, &[review::Status::Approved])
            .await
            .unwrap()
            .len(),
        COUNT
    );
    let request = json!({"items":selection,"base_hash":base.bundle_hash,"source":source});
    let draft = async |grant: Option<&str>, body: &Value| {
        call("POST", &route, grant, Some(body.clone())).await
    };
    assert_eq!(draft(None, &request).await.status, 401);
    for grant in [
        &reviewer,
        &reader,
        &token(&stack, tenant, format!("policy:group_draft:{}", id(99))),
    ] {
        assert_eq!(draft(Some(grant), &request).await.status, 403);
    }
    let foreign = token(&stack, TenantId(id(99)), "policy:tenant_draft".into());
    assert_eq!(draft(Some(&foreign), &request).await.status, 404);
    for (field, value, status) in [
        ("source", Value::Null, 409),
        ("base_hash", json!("ee".repeat(32)), 409),
        ("items", json!([selection[0], selection[0]]), 400),
        (
            "items",
            json!([selection[0],{"id":selection[1]["id"],"rule":selection[1]["rule"],"revision":2}]),
            409,
        ),
    ] {
        let mut bad = request.clone();
        bad[field] = value;
        assert_eq!(draft(Some(&writer), &bad).await.status, status, "{field}");
    }
    let mut profile = palisade_server::recommend::profile::GroupProfile::default();
    profile.guardrails.min_devices = 4;
    store
        .save_group_profile(tenant, group, profile)
        .await
        .unwrap();
    assert_eq!(draft(Some(&writer), &request).await.status, 409);
    assert_eq!(
        store
            .items(tenant, &[review::Status::Approved])
            .await
            .unwrap()
            .len(),
        COUNT
    );
    store
        .save_group_profile(tenant, group, Default::default())
        .await
        .unwrap();
    let mut owner = f.owner_conn().await;
    owner
        .execute("REVOKE INSERT ON palisade.recommendation_audit FROM palisade_runtime")
        .await
        .unwrap();
    let mut subset = request.clone();
    subset["items"] = json!([selection[0], selection[1]]);
    assert_eq!(draft(Some(&writer), &subset).await.status, 503);
    owner
        .execute("GRANT INSERT ON palisade.recommendation_audit TO palisade_runtime")
        .await
        .unwrap();
    assert_eq!(
        store
            .items(tenant, &[review::Status::Approved])
            .await
            .unwrap()
            .len(),
        COUNT
    );
    drop(owner);
    let mut reordered = request.clone();
    reordered["items"].as_array_mut().unwrap().reverse();
    let (first, retry) = tokio::join!(
        draft(Some(&writer), &request),
        draft(Some(&writer), &reordered)
    );
    assert_eq!(first.status, 200, "{}", first.body);
    assert_eq!(retry.status, 200, "{}", retry.body);
    let record = first.json();
    assert_eq!(record, retry.json());
    assert_eq!(record["base_hash"], json!(base.bundle_hash));
    assert_eq!(record["actor"], "Draft editor");
    assert_eq!(draft(Some(&writer), &subset).await.status, 409);
    assert_eq!(record["approved_revisions"], json!(selection));
    let change = serde_json::from_value::<Uuid7>(record["id"].clone()).unwrap();
    let review_path = format!("{route}/{change}");
    assert_eq!(
        call("GET", &review_path, Some(&reader), None).await.json(),
        record
    );
    let away = token(&stack, TenantId(id(99)), "policy:tenant_read".into());
    assert_eq!(
        call("GET", &review_path, Some(&away), None).await.status,
        404
    );
    let doc = &record["change"]["document"];
    assert_eq!(doc["policy"]["metadata"]["ticket_ref"], "BASE-79");
    assert_eq!(doc["policy"]["revision"], 2);
    let rules = doc["rule_sets"][0]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), COUNT);
    for (item, rule, exact) in &proposals {
        let applied = rules.iter().find(|r| r["id"] == json!(rule)).unwrap();
        assert_eq!(applied["match"], *exact);
        assert_eq!(applied["metadata"]["approved_by"], "Reviewer");
        let history = store.history(tenant, *item).await.unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].actor, "Author");
        assert_eq!(history[1].actor, "Reviewer");
        assert_eq!(history[2].actor, "Draft editor");
        assert_eq!(history[2].action, review::Action::Apply { change });
    }
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(DISTINCT item->>'cluster') FROM palisade.recommendation_item
                 WHERE status='applied' AND change_id=$1),
                (SELECT count(*) FROM palisade.recommendation_change),
                (SELECT count(*) FROM palisade.recommendation_audit WHERE entry->'action'->>'type'='apply'),
                (SELECT count(*) FROM palisade.agent_event)",
    )
    .bind(uid(change))
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(counts, (50, 1, 50, 300));
    tx.commit().await.unwrap();
    let published = pg.published(tenant, group).await.unwrap().unwrap();
    assert_eq!(published.bundle_hash, base.bundle_hash);
    assert_eq!(published.version, 1);
    let (applied, changes, audits, decisions) = counts;
    eprintln!(
        "synthetic applications={applied} catalogue_low_risk={} decisions={decisions} approved_revisions={} durable_changes={changes} apply_audits={audits} draft_rules={} publication_version={}",
        rated.len(),
        selection.len(),
        rules.len(),
        published.version
    );
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
