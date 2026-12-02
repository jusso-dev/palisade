//! Mounted Daily scheduler, authenticated journal, and durable review decisions.
use super::*;
use palisade_server::recommend::review::{
    self, Action, DismissScope, Status,
    store::{PgReview, ReviewStore, Step},
};
use sqlx::Connection as _;

async fn wait_for_pass(db: &Database, tenant: TenantId, group: Uuid7, at: Timestamp) {
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let mut tx = db
                .tenant_tx(&TenantScope::one(Uuid::from_bytes(*tenant.0.as_bytes())))
                .await
                .unwrap();
            let last: Option<i64> = sqlx::query_scalar(
                "SELECT last_run_micros FROM palisade.group_learning_daily WHERE group_id=$1",
            )
            .bind(Uuid::from_bytes(*group.as_bytes()))
            .fetch_optional(tx.conn())
            .await
            .unwrap();
            tx.commit().await.unwrap();
            if last == Some(at.unix_micros()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("Daily pass committed");
}

async fn tick() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn daily_learning_workers_review_late_observations_once() {
    let Some(f) = pg_fixture::Fixture::new("daily_learning").await else {
        return;
    };
    f.migrate().await;
    let [admin, agent, admin2, agent2] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(MutableClock::new(now));
    let (keys, path) =
        write_ceremony_fixture("daily-learning", now, "asd-strict", "", admin, agent);
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "pilot").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let reviews = PgReview::new(db.clone());
    let pg = PgEnrolStore::new(db.clone());
    let (node, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 37).await;
    let mut j = Journal {
        device,
        tenant,
        mtls,
        port: agent,
        seq: 0,
        prev: None,
    };
    let sec = now.unix_micros().div_euclid(1_000_000);
    let window = json!({"mode":"learning","from":palisade_policy::model::Timestamp(sec-60),
        "until":palisade_policy::model::Timestamp(sec+7200),"reason":"Pilot inventory"});
    let sign = |v, doc| signed_fixture(&stack, tenant, group, v, now, doc);
    let never = sign(1, window_document(group, &window, "never"));
    let on_end = sign(2, window_document(group, &window, "on_window_end"));
    let daily = sign(3, window_document(group, &window, "daily"));
    let mut conditional = window_document(group, &window, "daily");
    conditional["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
    let conditional = sign(5, conditional);
    for p in [&never, &on_end, &daily] {
        pg.publish(tenant, group, p, now).await.unwrap();
    }
    let seen = SystemClock.now();
    *clock.0.lock().unwrap() = seen;
    for (file, publication) in [
        (1, &never),
        (2, &on_end),
        (7, &daily),
        (8, &daily),
        (10, &daily),
        (11, &daily),
    ] {
        j.upload(j.learned(file, publication, seen)).await;
    }
    let mut mismatch = j.learned(4, &daily, seen);
    mismatch["policy"]["version"] = json!(2);
    j.upload(mismatch).await;
    let mut hashless = j.learned(5, &daily, seen);
    hashless["policy"].as_object_mut().unwrap().remove("hash");
    j.upload(hashless).await;
    let mut stale = j.learned(6, &daily, seen);
    stale["learning"]["first_seen"] =
        json!(Timestamp::from_unix_micros(now.unix_micros() - 1).unwrap());
    j.upload(stale).await;
    let deadline = Timestamp::from_unix_micros((sec + 7200) * 1_000_000).unwrap();
    j.upload(j.learned(9, &daily, deadline)).await;

    let sibling = Uuid7::from_bytes(*pg_fixture::id(987).as_bytes()).unwrap();
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Sibling')")
        .bind(uid(tenant.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut sibling_doc = window_document(group, &window, "daily");
    sibling_doc["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
    let other = signed_fixture(&stack, tenant, sibling, 3, now, sibling_doc);
    pg.publish(tenant, sibling, &other, seen).await.unwrap();
    j.upload(j.triggered(16, &other, seen, seen)).await;
    let (device, mtls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 38).await;
    let mut moved = Journal {
        device,
        mtls,
        tenant,
        port: agent,
        seq: 0,
        prev: None,
    };
    let before_move = SystemClock.now();
    moved.upload(moved.learned(17, &daily, before_move)).await;
    for destination in [sibling, group] {
        let mut tx = db
            .tenant_tx(&TenantScope::one(uid(tenant.0)))
            .await
            .unwrap();
        sqlx::query("UPDATE palisade.device SET group_id=$1 WHERE tenant_id=$2 AND id=$3")
            .bind(uid(destination))
            .bind(uid(tenant.0))
            .bind(uid(device.0))
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    moved.upload(moved.learned(18, &daily, before_move)).await;

    let closed_at = SystemClock.now();
    *clock.0.lock().unwrap() = closed_at;
    let writer =
        crate::scheduled_drift::issue(&stack, tenant, vec!["policy:tenant_publish".into()]);
    let end = send(
        default_client(&keys.root_der, None),
        admin,
        &http_req(
            "POST",
            &format!("/api/v1/groups/{group}/policy/learning/end"),
            Some(writer.token.expose()),
            Some(
                &serde_json::to_vec(
                    &json!({"base_hash":daily.bundle_hash,"reason":"pilot finished"}),
                )
                .unwrap(),
            ),
        ),
    )
    .await
    .unwrap();
    assert_eq!(end.status, 200, "{}", end.body);
    assert_eq!(end.json()["review_items"], json!([]));
    j.upload(j.learned(19, &daily, closed_at)).await;
    pg.publish(tenant, group, &conditional, closed_at)
        .await
        .unwrap();
    let opening = closed_at;
    j.upload(j.learned(3, &conditional, closed_at)).await;
    j.upload(j.triggered(27, &conditional, closed_at, closed_at))
        .await;
    moved
        .upload(moved.learned(28, &conditional, closed_at))
        .await;

    // Two different openings on the same member and digest are ambiguous,
    // including when the conflicting item itself was held by the recorder.
    let later_opening = Timestamp::from_unix_micros(closed_at.unix_micros() + 1).unwrap();
    *clock.0.lock().unwrap() = later_opening;
    moved
        .upload(moved.triggered(29, &conditional, closed_at, closed_at))
        .await;
    let mut conflict = moved.triggered(30, &conditional, later_opening, later_opening);
    conflict["learning"]["status"] = json!("not_learned");
    conflict["learning"]["reason"] = json!("unknown_location");
    conflict["learning"]
        .as_object_mut()
        .unwrap()
        .remove("learn_as");
    moved.upload(conflict).await;
    // Let the first pass see both items, independent of their upload order.
    let closed_at = later_opening;
    let mut before_publication = j.triggered(31, &conditional, seen, closed_at);
    before_publication["learning"]["first_seen"] = json!(closed_at);
    j.upload(before_publication).await;

    // Initial learning and a later time box are two disjoint signed intervals.
    // The journal supplies neither a baseline-wait receipt nor a grant in the gap.
    let later_window = json!({"mode":"learning","from":palisade_policy::model::Timestamp(sec+10_800),
        "until":palisade_policy::model::Timestamp(sec+18_000),"reason":"Second pilot"});
    let mut initial = window_document(group, &later_window, "daily");
    initial["policy"]["mode_options"]["initial_learning_hours"] = json!(1);
    let initial = sign(6, initial);
    pg.publish(tenant, group, &initial, closed_at)
        .await
        .unwrap();
    j.upload(j.learned(21, &initial, closed_at)).await;
    let later = Timestamp::from_unix_micros((sec + 14_400) * 1_000_000).unwrap();
    // A claimed future observation never becomes eligible by aging in the journal.
    j.upload(j.learned(26, &initial, later)).await;

    // Current destination denies 08, historical Learning policy denied 07.
    // A head whose base mode is Learning also admits its own observations.
    let mut doc = window_document(group, &window, "daily");
    doc["policy"]["mode"] = json!("learning");
    doc["policy"]["mode_options"]
        .as_object_mut()
        .unwrap()
        .remove("time_box");
    doc["rule_sets"][0]["rules"][0]["match"]["criterion"]["values"] = json!(["08".repeat(32)]);
    let mut timed = doc["rule_sets"][0]["rules"][0].clone();
    timed["id"] = json!(pg_fixture::id(103).to_string());
    timed["match"] = json!({"all":[
        {"criterion":{"field":"hash.sha256","operator":"equals","values":["14".repeat(32)]}},
        {"criterion":{"field":"user.sid","operator":"equals","values":["S-1-5-18"]}}
    ]});
    timed["activates_at"] = json!(palisade_policy::model::Timestamp(sec + 3600));
    doc["rule_sets"][0]["rules"]
        .as_array_mut()
        .unwrap()
        .push(timed);
    let head = sign(7, doc);
    pg.publish(tenant, group, &head, closed_at).await.unwrap();
    j.inventory_identities(&[14, 25]).await;
    moved.inventory_identities(&[14]).await;
    j.decision(14, closed_at).await;
    j.upload(j.learned(14, &head, closed_at)).await;
    let mut profile = palisade_server::recommend::GroupProfile::default();
    profile.guardrails.min_devices = 1;
    profile.guardrails.min_days_observed = 0;
    reviews
        .save_group_profile(tenant, group, profile)
        .await
        .unwrap();
    assert!(reviews.all_items(tenant).await.unwrap().is_empty());
    node.shutdown().await;

    let cfg = format!(
        "{}\nlearning_scheduler_tenants=[\"{}\"]\n",
        std::fs::read_to_string(&path).unwrap(),
        tenant.0
    );
    std::fs::write(&path, &cfg).unwrap();
    let second = keys.dir.join("second.toml");
    let mut cfg2 = cfg;
    for (from, to) in [(admin, admin2), (agent, agent2)] {
        cfg2 = cfg2
            .replace(&format!("port = {from}\n"), &format!("port = {to}\n"))
            .replace(
                &format!("https://localhost:{from}\""),
                &format!("https://localhost:{to}\""),
            );
    }
    std::fs::write(&second, cfg2).unwrap();
    let db2 = Database::connect_runtime(&f.settings).unwrap();
    let ((node, _, _), (node2, _, _)) = tokio::join!(
        start_with_db(&path, clock.clone(), Some(&db)),
        start_with_db(&second, clock.clone(), Some(&db2))
    );
    wait_for_pass(&db, tenant, group, closed_at).await;
    let mut items = reviews.all_items(tenant).await.unwrap();
    let files = |items: &[review::Item]| {
        let mut files: Vec<_> = items.iter().map(|i| i.files[0].as_bytes()[0]).collect();
        files.sort_unstable();
        files
    };
    assert_eq!(files(&items), [10, 11, 14, 21, 27]);
    let mut entries = vec![];
    for item in &mut items {
        assert_eq!(item.destination.group, Some(group));
        assert_eq!(item.status, Status::Held, "{:?}", item.guardrails);
        if item.files[0].as_bytes()[0] == 14 {
            assert!(item.guardrails.iter().any(|f| f.id
                == palisade_server::recommend::guard::GuardId::LowEvidence
                && f.message.contains("rare in tenant inventory")));
        }
        assert_eq!(reviews.history(tenant, item.id).await.unwrap().len(), 1);
        let action = if item.files[0].as_bytes()[0] == 10 {
            Action::Dismiss {
                scope: DismissScope::Files,
            }
        } else {
            Action::Hold
        };
        entries.push(review::act(item, action, "reviewer", Some("verify evidence"), seen).unwrap());
    }
    reviews
        .commit(
            tenant,
            Step {
                items,
                entries,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let held = reviews.all_items(tenant).await.unwrap();
    *clock.0.lock().unwrap() = later;
    j.upload(j.learned(22, &initial, deadline)).await;
    let mut crossed = j.learned(23, &initial, later);
    crossed["learning"]["first_seen"] = json!(closed_at);
    j.upload(crossed).await;
    j.upload(j.learned(24, &initial, later)).await;
    let same_file = j.learned(25, &head, closed_at);
    let same_file_on_peer = moved.learned(25, &head, closed_at);
    tokio::join!(j.upload(same_file), moved.upload(same_file_on_peer));
    // At the next pass file 20 (0x14) has a current deny that was inactive at observation.
    let mut timed_deny = j.learned(20, &daily, seen);
    timed_deny["user"] = json!({"sid":"S-1-5-18"});
    j.upload(timed_deny).await;
    let late = j
        .upload(j.triggered(12, &conditional, opening, closed_at))
        .await;
    let retry = send(j.mtls.clone(), agent, &crate::events::upload(&[late]))
        .await
        .unwrap();
    assert_eq!(retry.json()["duplicates"], 1);
    j.upload(j.learned(10, &daily, seen)).await;
    // Restart just short of the rolling deadline. A calendar-day change alone
    // must not release the delayed input.
    tokio::join!(node.shutdown(), node2.shutdown());
    let day = Timestamp::from_unix_micros(closed_at.unix_micros() + MICROS_PER_DAY).unwrap();
    *clock.0.lock().unwrap() = Timestamp::from_unix_micros(day.unix_micros() - 1).unwrap();
    let (node, _, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    assert_eq!(reviews.all_items(tenant).await.unwrap(), held);
    // Interrupt a worker after it has claimed the group and reached its audit
    // write. Shutdown cancels the transaction; startup retries the same day.
    let mut owner = f.owner_conn().await;
    let mut barrier = owner.begin().await.unwrap();
    sqlx::query("LOCK TABLE palisade.recommendation_audit IN SHARE MODE")
        .execute(&mut *barrier)
        .await
        .unwrap();
    *clock.0.lock().unwrap() = day;
    tick().await;
    pg_fixture::wait_for_waiter(&mut barrier, 1).await;
    assert_eq!(reviews.all_items(tenant).await.unwrap(), held);
    node.shutdown().await;
    barrier.rollback().await.unwrap();
    wait_for_pass(&db, tenant, group, closed_at).await;
    let (node, _, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    wait_for_pass(&db, tenant, group, day).await;
    let items = reviews.all_items(tenant).await.unwrap();
    assert_eq!(files(&items), [10, 11, 12, 14, 21, 24, 25, 27]);
    for item in &items {
        assert_eq!(
            reviews
                .history(tenant, item.id)
                .await
                .unwrap()
                .iter()
                .filter(|e| e.action == Action::Proposed)
                .count(),
            1
        );
        match item.files[0].as_bytes()[0] {
            10 => assert_eq!(item.status, Status::Dismissed),
            11 | 14 | 21 => {
                assert_eq!(item.reviewer_hold, Some(true));
                assert_eq!(item.status, Status::Held);
            }
            _ => (),
        }
    }
    let held_rule = |items: &[review::Item]| {
        items
            .iter()
            .find(|i| i.files[0].as_bytes()[0] == 14)
            .unwrap()
            .clone()
    };
    assert_eq!(held_rule(&items), held_rule(&held));
    let foreign = TenantId(Uuid7::from_bytes(*pg_fixture::id(999).as_bytes()).unwrap());
    assert!(reviews.all_items(foreign).await.unwrap().is_empty());
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(foreign.0)))
        .await
        .unwrap();
    let cursors: i64 = sqlx::query_scalar("SELECT count(*) FROM palisade.group_learning_daily")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(cursors, 0);
    tx.commit().await.unwrap();
    assert_eq!(pg.published(tenant, group).await.unwrap(), Some(head));
    node.shutdown().await;
    db2.close().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
