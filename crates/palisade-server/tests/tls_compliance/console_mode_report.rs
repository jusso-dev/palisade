//! Run the portable foreground host against the production listeners and Postgres.
//! Build palisade-agent, set PALISADE_TEST_AGENT to its absolute path and run
//! this ignored test with PALISADE_TEST_DATABASE_ADMIN_URL pointing at a test cluster.
use super::*;
use std::process::{Child, Command, Stdio};

pub(super) struct Agent(pub(super) Child);

#[derive(Default)]
pub(super) struct ServerTime(pub(super) std::sync::atomic::AtomicI64);

impl Clock for ServerTime {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(
            SystemClock.now().unix_micros() + self.0.load(std::sync::atomic::Ordering::Relaxed),
        )
        .unwrap()
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) async fn start_agent(
    binary: &std::ffi::OsStr,
    keys: &CeremonyFixture,
    stack: &ProductionEnrol,
    admin: u16,
) -> Agent {
    let tls = default_client(&keys.root_der, None);
    let code = send(
        tls.clone(),
        admin,
        &http_req(
            "POST",
            "/api/v1/enrol/codes",
            Some(&keys.operator_token),
            Some(&serde_json::to_vec(&json!({"group":keys.group})).unwrap()),
        ),
    )
    .await
    .unwrap();
    assert_eq!(code.status, 201);
    let log_path = keys.dir.join("agent.log");
    let log = std::fs::File::create(&log_path).unwrap();
    Agent(
        Command::new(binary)
            .arg("--console")
            .env("PALISADE_SERVER", format!("https://localhost:{admin}"))
            .env(
                "PALISADE_CA_PIN",
                format!("sha256/{}", stack.authority.root_key().spki_sha256()),
            )
            .env("PALISADE_REGCODE", code.json()["code"].as_str().unwrap())
            .env("PALISADE_DATA_DIR", keys.dir.join("device"))
            .env("ProgramData", &keys.dir)
            .env("NO_PROXY", "localhost")
            .env_remove("PALISADE_PROXY")
            .stderr(Stdio::from(log.try_clone().unwrap()))
            .stdout(Stdio::from(log))
            .spawn()
            .unwrap(),
    )
}

#[tokio::test]
#[ignore = "requires a built foreground agent and a disposable PostgreSQL cluster"]
async fn foreground_agent_reports_installed_classes_to_both_operator_endpoints() {
    let binary = std::env::var_os("PALISADE_TEST_AGENT").expect("set PALISADE_TEST_AGENT");
    let f = pg_fixture::Fixture::new("class_report").await.unwrap();
    f.migrate().await;
    let [admin, agent] = free_ports();
    let now = SystemClock.now();
    let (keys, path) = write_ceremony_fixture(
        "console-class-report",
        now,
        "asd-strict",
        "checkin_interval_s = 10",
        admin,
        agent,
    );
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        Uuid::from_bytes(*keys.tenant.0.as_bytes()),
        Uuid::from_bytes(*keys.group.as_bytes()),
        "mode",
    )
    .await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let clock = Arc::new(ServerTime::default());
    let (running, stack, _) = start_with_db(&path, clock.clone(), Some(&db)).await;
    let pg = PgEnrolStore::new(db.clone());
    let publication = signed_policy(&stack, keys.tenant, keys.group, 1, now);
    pg.publish(keys.tenant, keys.group, &publication, now)
        .await
        .unwrap();
    let reader = stack
        .tokens
        .issue(
            CreateTokenRequest {
                tenant: keys.tenant,
                scopes: vec![
                    "devices:read".into(),
                    "policy:read".into(),
                    format!("health:group_read:{}", keys.group),
                ],
                env: "test".into(),
                description: "class reports".into(),
                created_by: "test".into(),
                expires_at: None,
            },
            now,
        )
        .unwrap()
        .token;
    let tls = default_client(&keys.root_der, None);
    let read = async |path: &str| {
        let r = send(
            tls.clone(),
            admin,
            &http_req("GET", path, Some(reader.expose()), None),
        )
        .await
        .unwrap();
        assert_eq!(r.status, 200);
        r.json()
    };
    let log_path = keys.dir.join("agent.log");
    let mut host = start_agent(&binary, &keys, &stack, admin).await;
    let row = tokio::time::timeout(Duration::from_secs(75), async {
        loop {
            assert!(
                host.0.try_wait().unwrap().is_none(),
                "foreground host exited"
            );
            let list = read("/api/v1/devices").await;
            if let Some(row) = list["devices"].as_array().unwrap().first()
                && row["last_reported_mode"]["class_defaults"].is_object()
            {
                break row.clone();
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("foreground agent did not report installed class defaults");
    let defaults = &row["last_reported_mode"]["class_defaults"];
    assert_eq!(defaults["policy_version"], 1);
    assert_eq!(defaults["bundle_hash"], json!(publication.bundle_hash));
    let modes: std::collections::BTreeMap<_, _> = defaults["modes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["object_type"].as_str().unwrap(),
                e["mode"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(modes.len(), palisade_core::ObjectType::ALL.len());
    assert_eq!(modes["script.powershell"], "audit");
    assert_eq!(modes["executable"], "learning");
    assert_eq!(row["desired_policy_mode"]["base_mode"], "enforce");
    assert!(row["last_reported_mode"]["until"].is_string());
    assert_eq!(modes["library"], "monitor"); // dll_control: off
    assert_eq!(
        row["desired_policy_mode"]["mode_by_type"],
        json!({"script.powershell":"audit"})
    );
    let health_path = format!(
        "/api/v1/devices/{}/health",
        row["device_id"].as_str().unwrap()
    );
    let health = read(&health_path).await;
    assert_eq!(health["mode"]["class_defaults"], *defaults);
    assert_eq!(health["mode_stale"], false);

    // A signed publication addressed to another group reaches the device but fails
    // activation. Wait for a subsequent receipt following the agent's rejection.
    // Move trusted server time past the signed initial-learning window. The old
    // receipt expires immediately. The next authenticated reply anchors agent time.
    clock
        .0
        .store(MICROS_PER_DAY, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(read(&health_path).await["mode_stale"], true);
    let other = Uuid7::from_bytes(*pg_fixture::id(8).as_bytes()).unwrap();
    let wrong = signed_policy(&stack, keys.tenant, other, 2, now);
    pg.publish(keys.tenant, keys.group, &wrong, SystemClock.now())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(75), async {
        while !std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("a policy bundle from the server was not activated")
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let before = read(&health_path).await["received_at"].clone();
        loop {
            let health = read(&health_path).await;
            if health["received_at"] != before && health["mode"]["mode"] == "enforce" {
                let current = &health["mode"]["class_defaults"];
                assert_eq!(current["policy_version"], 1);
                assert_eq!(current["bundle_hash"], defaults["bundle_hash"]);
                assert!(
                    current["modes"]
                        .as_array()
                        .unwrap()
                        .contains(&json!({"object_type":"executable","mode":"enforce"}))
                );
                assert!(
                    current["modes"]
                        .as_array()
                        .unwrap()
                        .contains(&json!({"object_type":"script.powershell","mode":"audit"}))
                );
                assert_eq!(health["mode_stale"], false);
                let list = read("/api/v1/devices").await;
                assert_eq!(
                    list["devices"][0]["last_reported_mode"]["class_defaults"],
                    *current
                );
                assert!(list["devices"][0]["desired_policy_mode"].is_null());
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("missing check-in after rejected publication");
    drop(host);
    running.shutdown().await;
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
