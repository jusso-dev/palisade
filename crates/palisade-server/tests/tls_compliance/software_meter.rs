//! Enrolled Summary uploads and a durable, authenticated group meter.
use super::*;

const SID: &str = "S-1-5-21-1001";

fn stamp(micros: i64) -> Timestamp {
    Timestamp::from_unix_micros(micros).unwrap()
}

fn summary(tenant: TenantId, host: HostId, count: u64, first: i64, last: i64) -> Value {
    let mut ev = decision(tenant, host, 0, first, None);
    ev["outcome"] = json!("allowed");
    ev["file"]["hashes"] = json!({"sha256":"ab".repeat(32)});
    ev["user"] = json!({"sid":SID});
    ev["aggregate"] = json!({"kind":"summary","window_secs":300,"count":count,
        "first_seen":stamp(first), "last_seen":stamp(last)});
    ev
}

fn sequence(events: &mut [Value]) {
    let mut prev = None;
    for (seq, event) in events.iter_mut().enumerate() {
        event["seq"] = json!(seq);
        event["event_id"] = json!(id(100 + seq as u128));
        if let Some(prev) = prev {
            event["prev_hash"] = json!(prev);
        }
        let event = Event::from_json(&event.to_string()).unwrap();
        event.validate().unwrap();
        prev = Some(palisade_proto::policy_bundle::content_hash(
            event.to_canonical_json().unwrap().as_bytes(),
        ));
    }
}

async fn ingest(tls: &Arc<ClientConfig>, agent: u16, events: &[Value], stored: usize) {
    let response = send(tls.clone(), agent, &upload(events)).await.unwrap();
    assert_eq!(response.status, 200, "{}", response.body);
    let ack: palisade_proto::comms::ingest::EventAck =
        serde_json::from_str(&response.body).unwrap();
    assert_eq!(ack.stored as usize, stored);
    assert_eq!(ack.duplicates as usize, events.len() - stored);
    assert!(ack.rejected.is_empty());
}

async fn read(
    keys: &CeremonyFixture,
    admin: u16,
    group: Uuid7,
    grant: Option<&str>,
    from: i64,
    until: i64,
) -> HttpResponse {
    let body = json!({"target":{"by":"hash","sha256":"ab".repeat(32)}, "from":stamp(from), "until":stamp(until)});
    send(
        default_client(&keys.root_der, None),
        admin,
        &http_req(
            "POST",
            &format!("/api/v1/groups/{group}/analytics/meter"),
            grant,
            Some(&serde_json::to_vec(&body).unwrap()),
        ),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn production_group_meter_reads_enrolled_summaries_after_restart() {
    let Some(f) = pg_fixture::Fixture::new("software_meter").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let [admin, agent] = free_ports();
    let clock = Arc::new(MutableClock::new(SystemClock.now()));
    let (keys, path) = write_ceremony_fixture("meter", clock.now(), "asd-strict", "", admin, agent);
    let (tenant, group, sibling, foreign, away) =
        (keys.tenant, keys.group, id(35), TenantId(id(36)), id(37));
    pg_fixture::seed(&f, pg_fixture::id(1), uid(tenant.0), uid(group), "meter").await;
    pg_fixture::seed(&f, pg_fixture::id(1), uid(foreign.0), uid(away), "foreign").await;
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

    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let (device, tls) = enroll_test_device(&keys, admin, &keys.operator_token, group, 40).await;
    let (other_device, other_tls) =
        enroll_test_device(&keys, admin, &keys.operator_token, sibling, 41).await;
    let foreign_enrol = token(&stack, foreign, "enrol:write".into());
    let (away_device, away_tls) = enroll_test_device(&keys, admin, &foreign_enrol, away, 42).await;
    let day = (clock.now().unix_micros().div_euclid(MICROS_PER_DAY) - 1) * MICROS_PER_DAY;

    // Independent launch ledger (microseconds relative to midnight), including
    // simultaneous launches. The agent checkpoints below describe the same run.
    let launches = [-4, -3, -2, 0, 1, 2, 2, 3];
    let mut events = vec![
        summary(tenant, device, 3, day - 4, day - 2),
        summary(tenant, device, 4, day, day + 2),
        summary(tenant, device, 1, day + 3, day + 3),
    ];
    let mut simulated = summary(tenant, device, 11, day, day);
    simulated["mode"] = json!("simulate");
    let mut other_file = summary(tenant, device, 13, day, day);
    other_file["file"]["hashes"] = json!({"sha256":"cd".repeat(32)});
    events.extend([simulated, other_file]);
    let decisions = events.len();
    // A completed process can span both ends of the requested window.
    for (kind, action, at) in [
        ("process.created", "create_process", day - 10),
        ("process.exited", "exit_process", day + 10),
    ] {
        let mut event = decision(tenant, device, 0, at, None);
        event["schema_version"] = json!("1.9.0");
        event["event_type"] = json!(kind);
        event["action"] = json!(action);
        event["outcome"] = json!("info");
        event["process"] = json!({"pid":7, "process_key":format!("7-{}",day-10)});
        if kind == "process.created" {
            event["user"] = json!({"sid":SID});
            event["file"]["hashes"] = json!({"sha256":"ab".repeat(32)});
        }
        events.push(event);
    }
    sequence(&mut events);
    ingest(&tls, agent, &events[..decisions], decisions).await;
    ingest(&tls, agent, &events[..decisions], 0).await;
    ingest(
        &other_tls,
        agent,
        &[summary(tenant, other_device, 17, day, day)],
        1,
    )
    .await;
    ingest(
        &away_tls,
        agent,
        &[summary(foreign, away_device, 29, day, day)],
        1,
    )
    .await;
    let grant = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let unknown = read(&keys, admin, group, Some(&grant), day - 5, day + 4).await;
    assert_eq!(unknown.status, 200, "{}", unknown.body);
    assert_eq!(unknown.json()["concurrency_coverage"], "unknown");
    assert_eq!(unknown.json()["peak_concurrent_users"], Value::Null);
    ingest(&tls, agent, &events[decisions..], 2).await;
    running.shutdown().await;
    drop(stack);

    let (running, stack, _) = start_with_db(&path, clock, Some(&db)).await;
    ingest(&tls, agent, &events, 0).await;
    let grant = token(&stack, tenant, format!("analytics:group_read:{group}"));
    let all = token(&stack, tenant, "analytics:tenant_read".into());
    let away_grant = token(&stack, foreign, "analytics:tenant_read".into());
    let get =
        async |g, bearer, from, until| read(&keys, admin, g, bearer, day + from, day + until).await;
    assert_eq!(get(group, None, -5, 4).await.status, 401);
    assert_eq!(get(sibling, Some(&grant), -5, 4).await.status, 403);
    assert_eq!(get(group, Some(&away_grant), -5, 4).await.status, 404);
    assert_eq!(get(group, Some(&grant), 4, -5).await.status, 400);
    let response = get(group, Some(&grant), -5, 4).await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(!response.body.contains(SID));
    let report = response.json();
    assert_eq!(report["executions"], launches.len());
    assert_eq!(
        report["by_device"],
        json!({device.0.to_string():launches.len()})
    );
    assert_eq!(
        report["by_group"],
        json!({group.to_string():launches.len()})
    );
    let earlier = launches.iter().filter(|t| **t < 0).count();
    assert_eq!(
        report["by_day"],
        json!({
            ((day-MICROS_PER_DAY)/1_000_000).to_string():earlier,
            (day/1_000_000).to_string():launches.len()-earlier
        })
    );
    assert_eq!(report["unique_users"], 1);
    assert_eq!(report["peak_daily_users"], 1);
    assert_eq!(report["peak_concurrent_users"], 1);
    assert_eq!(report["concurrency_coverage"], "observed_lower_bound");
    let users = report["by_user"].as_object().unwrap();
    let user = users.keys().next().unwrap();
    assert!(user.starts_with("sha256:"));
    assert_eq!(users[user], launches.len());
    assert_eq!(
        get(group, Some(&all), -5, 0).await.json()["executions"],
        earlier
    );
    let after = get(group, Some(&grant), 0, 4).await.json();
    assert_eq!(after["executions"], launches.len() - earlier);
    assert_eq!(after["boundary_occurrences"], 0);
    let clipped = get(group, Some(&grant), 1, 3).await.json();
    assert_eq!(clipped["boundary_occurrences"], 4);
    assert_eq!(clipped["executions"], 4);
    let sibling_report = get(sibling, Some(&all), -5, 4).await.json();
    assert_eq!(sibling_report["by_user"], json!({user:17}));
    let away_report = get(away, Some(&away_grant), -5, 4).await.json();
    assert_eq!(away_report["executions"], 29);
    assert!(away_report["by_user"].get(user).is_none());

    // Moving the device must not carry its past launches into the sibling group.
    let mut tx = db
        .tenant_tx(&TenantScope::one(uid(tenant.0)))
        .await
        .unwrap();
    sqlx::query("UPDATE palisade.device SET group_id=$3 WHERE tenant_id=$1 AND id=$2")
        .bind(uid(tenant.0))
        .bind(uid(device.0))
        .bind(uid(sibling))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        get(group, Some(&grant), -5, 4).await.json()["executions"],
        0
    );
    assert_eq!(
        get(sibling, Some(&all), -5, 4).await.json()["executions"],
        17
    );
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
