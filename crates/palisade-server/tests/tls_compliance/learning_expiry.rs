//! Authenticated offline expiry and late evidence across a replacement publication.
use super::*;
use palisade_server::recommend::review::{
    self, Action, DismissScope, Status,
    store::{PgReview, ReviewStore, Step},
};

impl Journal {
    fn expired(&self, base: &Published, at: Timestamp) -> Value {
        json!({
            "schema_version":"1.6.0","event_id":pg_fixture::id(500 + u128::from(self.seq)).to_string(),
            "event_type":"policy.mode_changed","category":"policy","action":"change_mode","outcome":"info",
            "severity":2,"description":"A time-boxed enforcement mode ended.","ts":at,"clock_synced":true,
            "tenant_id":self.tenant,"host":{"id":self.device},"seq":self.seq,
            "mode_change":{"cause":"time_box_ended","old":"learning","new":"enforce",
                "reason":"Pilot inventory","learning_ended":true},
            "policy":{"hash":base.bundle_hash,"version":base.version}
        })
    }
}

#[tokio::test]
async fn learning_expiry_pairs_each_member_and_accepts_late_batches_once() {
    let Some(f) = pg_fixture::Fixture::new("learning_expiry").await else {
        return;
    };
    f.migrate().await;
    let [admin, port] = free_ports();
    let now = SystemClock.now();
    let clock = Arc::new(console_mode_report::ServerTime::default());
    let (keys, path) =
        write_ceremony_fixture("learning-expiry", now, "asd-strict", "", admin, port);
    let (tenant, group) = (keys.tenant, keys.group);
    let uid = |id: Uuid7| Uuid::from_bytes(*id.as_bytes());
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "pilot").await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let pg = PgEnrolStore::new(db.clone());
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let deadline = now.unix_micros().div_euclid(1_000_000) + 1800;
    let at = Timestamp::from_unix_micros(deadline * 1_000_000).unwrap();
    let window = json!({"mode":"learning","from":palisade_policy::model::Timestamp(deadline-3600),
        "until":palisade_policy::model::Timestamp(deadline),"reason":"Pilot inventory"});
    let doc = window_document(group, &window, "on_window_end");
    let sign = |v, doc| signed_fixture(&stack, tenant, group, v, now, doc);
    let mut defaults = doc.clone();
    defaults["policy"]["mode_options"]["learning"]
        .as_object_mut()
        .unwrap()
        .remove("auto_promote");
    let never = sign(1, defaults);
    let mut initial = doc.clone();
    initial["policy"]["mode_options"]["initial_learning_hours"] = json!(1);
    initial["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
    let ambiguous = sign(2, initial);
    let mut conditional = doc.clone();
    conditional["policy"]["mode_options"]["learning"]["triggers"] = json!(["install_detected"]);
    let triggered = sign(3, conditional.clone());
    conditional["policy"]["mode_options"]["learning"]["post_trigger_secs"] = json!(300);
    let base = sign(4, conditional);
    for p in [&never, &ambiguous, &triggered, &base] {
        pg.publish(tenant, group, p, now).await.unwrap();
    }

    let enroll = async |nonce| {
        let (device, mtls) =
            enroll_test_device(&keys, admin, &keys.operator_token, group, nonce).await;
        Journal {
            device,
            tenant,
            mtls,
            port,
            seq: 0,
            prev: None,
        }
    };
    let mut first = enroll(32).await;
    let mut second = enroll(33).await;
    let seen = clock.now();
    for (journal, file) in [(&mut first, 10), (&mut second, 11)] {
        journal
            .upload(journal.triggered(file, &base, seen, seen))
            .await;
    }
    for file in [7, 8] {
        first.upload(first.triggered(file, &base, seen, seen)).await;
    }
    let mut late = first.learned(9, &base, at);
    late["learning"]["first_seen"] = json!(seen);
    first.upload(late).await;
    let mut legacy = first.learned(5, &base, seen);
    legacy["policy"].as_object_mut().unwrap().remove("hash");
    first.upload(legacy).await;
    let mut stale = first.learned(6, &base, seen);
    stale["learning"]["first_seen"] = json!(now);
    first.upload(stale).await;

    // A newer policy forbids a second file. Both the original and current
    // denies must survive a late reconnect.
    let mut next = doc;
    next["rule_sets"][0]["rules"][0]["match"]["criterion"]["values"] = json!(["08".repeat(32)]);
    let head = sign(5, next);
    pg.publish(tenant, group, &head, seen).await.unwrap();
    let reviews = PgReview::new(db.clone());
    first.upload(first.expired(&base, at)).await; // future at receipt
    clock
        .0
        .store(1_801_000_000, std::sync::atomic::Ordering::Relaxed);
    // An expiry proves the mode transition independently of any conditional item.
    // Legacy observations from the conditional publication still lack their own opening.
    first
        .upload(first.triggered(23, &ambiguous, seen, seen))
        .await;
    for rejected in [&never, &ambiguous, &triggered] {
        first.upload(first.learned(1, rejected, seen)).await;
        first.upload(first.expired(rejected, at)).await;
    }
    let deadline =
        Timestamp::from_unix_micros((seen.unix_micros().div_euclid(1_000_000) + 300) * 1_000_000)
            .unwrap();
    first
        .upload(first.triggered(20, &base, seen, deadline))
        .await;
    first.upload(first.learned(21, &base, seen)).await;
    let mut wrong = first.triggered(22, &base, seen, seen);
    wrong["learning"]["trigger"]["index"] = json!(1);
    first.upload(wrong).await;
    let mut legacy = first.expired(&base, at);
    legacy["policy"].as_object_mut().unwrap().remove("hash");
    first.upload(legacy).await;
    let mut mismatch = first.expired(&base, at);
    mismatch["mode_change"]["reason"] = json!("Initial learning");
    first.upload(mismatch).await;
    let mut wrong_version = first.expired(&base, at);
    wrong_version["policy"]["version"] = json!(5);
    first.upload(wrong_version).await;
    assert!(reviews.all_items(tenant).await.unwrap().is_empty());

    let mut owner = f.owner_conn().await;
    sqlx::query("SELECT set_config('palisade.tenant_ids', ARRAY[$1::uuid]::text, false)")
        .bind(uid(tenant.0))
        .execute(&mut owner)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE palisade.recommendation_audit ADD CONSTRAINT expiry_test_failure CHECK(false)",
    )
    .execute(&mut owner)
    .await
    .unwrap();
    let mut marker = first.expired(&base, at);
    marker["prev_hash"] = json!(first.prev);
    let failed = send(first.mtls.clone(), port, &crate::events::upload(&[marker]))
        .await
        .unwrap();
    assert_eq!(failed.status, 503, "{}", failed.body);
    let proofs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM palisade.device_learning_expiry WHERE bundle_hash=$1",
    )
    .bind(base.bundle_hash.as_bytes().as_slice())
    .fetch_one(&mut owner)
    .await
    .unwrap();
    assert_eq!(proofs, 0);
    sqlx::query("ALTER TABLE palisade.recommendation_audit DROP CONSTRAINT expiry_test_failure")
        .execute(&mut owner)
        .await
        .unwrap();

    let marker = first.upload(first.expired(&base, at)).await;
    let one = reviews.all_items(tenant).await.unwrap();
    assert_eq!(one.len(), 1, "{one:?}");
    assert_eq!(one[0].files[0].to_string(), "0a".repeat(32));
    assert_eq!(one[0].status, Status::Held);
    let retry = send(first.mtls.clone(), port, &crate::events::upload(&[marker]))
        .await
        .unwrap();
    assert_eq!(retry.json()["duplicates"], 1);
    assert_eq!(reviews.all_items(tenant).await.unwrap(), one);
    second.upload(second.expired(&base, at)).await;
    let mut items = reviews.all_items(tenant).await.unwrap();
    let mut entries = Vec::new();
    for item in &mut items {
        let action = if item.files[0].to_string() == "0a".repeat(32) {
            Action::Dismiss {
                scope: DismissScope::Files,
            }
        } else {
            Action::Hold
        };
        entries.push(
            review::act(
                item,
                action,
                "reviewer",
                Some("pending verification"),
                clock.now(),
            )
            .unwrap(),
        );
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
    let item = second.upload(second.triggered(12, &base, seen, seen)).await;
    let all = reviews.all_items(tenant).await.unwrap();
    let mut files: Vec<_> = all.iter().map(|i| i.files[0].to_string()).collect();
    files.sort();
    assert_eq!(files, ["0a".repeat(32), "0b".repeat(32), "0c".repeat(32)]);
    assert!(
        all.iter()
            .any(|i| i.files[0].to_string() == "0a".repeat(32) && i.status == Status::Dismissed)
    );
    assert!(all.iter().any(|i| i.files[0].to_string() == "0b".repeat(32)
        && i.status == Status::Held
        && i.reviewer_hold == Some(true)));
    let retry = send(second.mtls.clone(), port, &crate::events::upload(&[item]))
        .await
        .unwrap();
    assert_eq!(retry.json()["duplicates"], 1);
    assert_eq!(reviews.all_items(tenant).await.unwrap(), all);
    let moved = pg_fixture::id(987);
    sqlx::query(
        "INSERT INTO palisade.computer_group (tenant_id,id,name) VALUES ($1,$2,'Transfer')",
    )
    .bind(uid(tenant.0))
    .bind(moved)
    .execute(&mut owner)
    .await
    .unwrap();
    for destination in [moved, uid(group)] {
        sqlx::query("UPDATE palisade.device SET group_id=$1 WHERE tenant_id=$2 AND id=$3")
            .bind(destination)
            .bind(uid(tenant.0))
            .bind(uid(first.device.0))
            .execute(&mut owner)
            .await
            .unwrap();
    }
    first.upload(first.triggered(14, &base, seen, seen)).await;
    assert_eq!(reviews.all_items(tenant).await.unwrap(), all);
    assert_eq!(pg.published(tenant, group).await.unwrap(), Some(head));
    let mut foreign = db
        .tenant_tx(&TenantScope::one(pg_fixture::id(888)))
        .await
        .unwrap();
    let (archives, proofs, writable): (i64,i64,bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM palisade.group_policy_archive),
                (SELECT count(*) FROM palisade.device_learning_expiry),
                has_table_privilege('palisade.group_policy_archive','INSERT,UPDATE,DELETE,TRUNCATE')",
    )
    .fetch_one(foreign.conn())
    .await
    .unwrap();
    assert_eq!((archives, proofs, writable), (0, 0, false));
    foreign.commit().await.unwrap();
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
