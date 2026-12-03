use super::*;
use crate::apps::fixture::{at, device, event, sha};
use palisade_proto::events::EventMode;

fn lifetime(host: u32, pid: u32, user: u32, first: i64, last: i64) -> [Event; 2] {
    let process = json!({"pid":pid, "process_key":format!("{pid}-{}", at(first).unix_micros())});
    let lifecycle = |kind, time| {
        event(
            kind,
            host,
            json!({
                "schema_version":"1.9.0", "ts":at(time), "tenant_id":TenantId(uuid(1)),
                "process":process, "outcome":"info",
            }),
        )
    };
    let mut start = lifecycle("process.created", first);
    start.file = Some(
        serde_json::from_value(json!({
            "hashes":{"sha256":sha(1)}, "path_normalised":"C:\\Tools\\app.exe"
        }))
        .unwrap(),
    );
    start.user = Some(serde_json::from_value(json!({"sid":format!("S-1-5-21-{user}")})).unwrap());
    [start, lifecycle("process.exited", last)]
}

#[tokio::test]
async fn meter_counts_overlapping_process_owners_within_target_group_tenant_and_window() {
    let tenant = TenantId(uuid(1));
    let home = uuid(2);
    let state = DevAnalytics {
        tenant,
        group: home,
        store: Arc::default(),
        inventory: Arc::default(),
        events: Arc::default(),
        repo: Arc::default(),
        applications: Arc::default(),
        catalogues: Arc::default(),
        hits: Arc::default(),
        clock: Arc::new(FixedClock(at(100))),
    };
    for id in 1..=3 {
        enrol(
            &state.store,
            tenant,
            if id == 3 { uuid(3) } else { home },
            device(id),
        );
    }
    let identity = crate::apps::fixture::Rec::pe(sha(1), "exe").signed("Vendor", "Tool");
    let upload = palisade_proto::comms::repo::IdentityUpload {
        sha256: sha(1),
        content: identity.content(),
        trigger: palisade_proto::comms::repo::Trigger::Inventory,
        observation: None,
        refresh: false,
    };
    state.repo.put_identity(
        tenant,
        device(1),
        &upload,
        palisade_proto::comms::repo::LibVersion::new("1.0.0").unwrap(),
        at(0),
    );
    let files = crate::apps::fixture::Ev::default()
        .file(&identity, r"C:\Tools\app.exe", &[1])
        .build();
    let apps = crate::apps::group(&files, &[], &mut crate::apps::fixture::ids()).applications;
    state.applications.save(tenant, &apps, &[]).await.unwrap();
    let app_id = apps[0].id;
    let mut seq = 0;
    let mut store = |mut event: Event| {
        seq += 1;
        event.seq = seq;
        event.event_id = crate::apps::fixture::uuid(u32::try_from(seq).unwrap());
        event.prev_hash = Some(sha(0));
        assert_eq!(event.validate(), Ok(()));
        state
            .events
            .store(event.tenant_id, event.host.id, &event)
            .unwrap();
        // Same upload delivered again through the idempotent event store.
        state
            .events
            .store(event.tenant_id, event.host.id, &event)
            .unwrap();
    };

    for (host, pid, sid, first, last) in [
        (1, 10, 1, 0, 18),
        (2, 10, 1, 5, 25),
        (1, 11, 2, 18, 30),
        (1, 11, 3, 30, 40), // PID reuse; distinct SID begins exactly at the previous exit.
        (3, 10, 4, 0, 40),  // Other group.
    ] {
        let [start, exit] = lifetime(host, pid, sid, first, last);
        // Out-of-order delivery and identical observations under new envelope IDs.
        for record in [exit.clone(), start.clone(), exit, start] {
            store(record);
        }
    }
    let [mut elsewhere, exit] = lifetime(1, 50, 5, 5, 35);
    elsewhere.file.as_mut().unwrap().path_normalised =
        Some(r"C:\Tools-old\app.exe".parse().unwrap());
    store(elsewhere);
    store(exit);

    let [start, mut foreign_exit] = lifetime(1, 30, 6, 0, 40);
    foreign_exit.tenant_id = TenantId(uuid(9));
    store(start);
    store(foreign_exit);

    for mut foreign in lifetime(1, 90, 9, 0, 40) {
        foreign.tenant_id = TenantId(uuid(9));
        store(foreign);
    }

    let [start, mut wrong_host] = lifetime(1, 31, 7, 0, 40);
    wrong_host.host.id = device(2);
    store(start);
    store(wrong_host);

    for broken in 0..8 {
        let [mut start, mut exit] = lifetime(1, 40 + broken, 10 + broken, 0, 40);
        match broken {
            0 => exit.process.as_mut().unwrap().process_key = None,
            1 => exit.clock_synced = false,
            2 => start.mode = Some(EventMode::Simulate),
            3 => start.user = None,
            4 => exit.ts = start.ts,
            5 => {
                let mut conflict = exit.clone();
                conflict.ts = at(41);
                store(conflict);
            }
            6 => exit.ts = at(101), // Future relative to the server clock.
            _ => start.file.as_mut().unwrap().hashes.sha256 = Some(sha(2)),
        }
        store(start);
        store(exit);
    }
    // An execution on a different hash has a user and start, but no recorded exit.
    store(event(
        "exec.decision",
        1,
        json!({
            "tenant_id":tenant, "ts":at(12), "user":{"sid":"S-1-5-21-99"},
            "file":{"hashes":{"sha256":sha(3)}},
        }),
    ));

    let router = state.routes();
    let hash = json!({"by":"hash", "sha256":sha(1)});
    let name = json!({"by":"file_name","name":"APP.EXE","directory":"c:\\tools"});
    let uri = "/dev/v1/analytics/meter";
    for (target, group, from, until, peak) in [
        (hash.clone(), Some(home), 18, 25, Some(3)), // Alice, Bob and Tools-old.
        (hash.clone(), None, 18, 25, Some(4)),
        (
            json!({"by":"product","publisher":"Vendor","product":"Tool"}),
            Some(home),
            18,
            25,
            Some(3),
        ),
        (
            json!({"by":"application","id":app_id}),
            Some(home),
            18,
            25,
            Some(3),
        ),
        (hash.clone(), Some(home), 0, 5, Some(1)),
        (hash.clone(), Some(home), 25, 40, Some(2)),
        (hash.clone(), Some(home), 35, 40, Some(1)),
        (hash.clone(), Some(home), 40, 50, None),
        (hash.clone(), Some(home), 21, 21, None),
        // Both hashes share this file name. Tools-old falls outside the directory.
        (name, Some(home), 18, 25, Some(3)),
        (
            json!({"by":"hash","sha256":sha(3)}),
            Some(home),
            0,
            40,
            None,
        ),
    ] {
        let (status, report) = json_request(&router, "POST", uri,
            json!({"target":target, "group":group, "from":at(from),"until":at(until), "pseudonymise_users":true})).await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            report.get("peak_concurrent_users"),
            Some(&json!(peak)),
            "{report}"
        );
        assert_eq!(
            report["concurrency_coverage"],
            if peak.is_some() {
                "observed_lower_bound"
            } else {
                "unknown"
            }
        );
        assert!(!report.to_string().contains("S-1-5-21-"));
        if target["sha256"] == json!(sha(3)) {
            assert_eq!(report["peak_daily_users"], 1);
            assert_eq!(report["executions"], 1);
        } else {
            assert_eq!(
                report["executions"], 0,
                "lifecycle records are not additional execution decisions"
            );
        }
    }
    for (from, until, expected) in [
        (18, 25, "0,0,0,3,observed_lower_bound"),
        (40, 50, "0,0,0,,unknown"),
    ] {
        let (status, csv) = json_request(
            &router,
            "POST",
            &format!("{uri}?format=summary_csv"),
            json!({"target":hash, "group":home, "from":at(from), "until":at(until)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(csv.as_str().unwrap().lines().nth(1), Some(expected));
    }
}
