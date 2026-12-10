//! Restart actual serve processes with the same production configuration and enrolled certificate.
use super::*;
use palisade_proto::pki::unlock::recovery::PATH_RECOVERY_GRANT;
use palisade_proto::update::Arch;
use palisade_server::{
    db::{Database, TenantScope},
    update::{CreateRollout, MemoryUpdateStore, RingSchedule},
};
use serde_json::{Value, json};
use sqlx::types::Uuid;
use std::process::{Child, Command, Stdio};

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn start(path: &Path, agent: u16) -> Process {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.with_extension("log"))
        .unwrap();
    let mut server = Process(
        Command::new(env!("CARGO_BIN_EXE_palisade-server"))
            .arg("serve")
            .arg("--config")
            .arg(path)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    for _ in 0..300 {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "serve exited during startup"
        );
        if TcpStream::connect(addr(agent)).await.is_ok() {
            return server;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "serve did not bind agent listener; server log:\n{}",
        std::fs::read_to_string(path.with_extension("log")).unwrap_or_default()
    )
}

#[tokio::test]
async fn enrolled_recovery_retry_survives_process_restart_and_revocation() {
    let Some(f) = pg_fixture::Fixture::new("recovery").await else {
        return;
    };
    f.migrate().await;
    let now = SystemClock.now();
    let source = f.dir.join("updates.toml");
    let decisions = f.dir.join("rollouts.sqlite3");
    let pointer = update_source::write_source(&f.dir, now);
    let [admin, agent] = free_ports();
    let (keys, _) = ceremony_with_update_root(
        "recovery",
        now,
        "asd-strict",
        "",
        admin,
        agent,
        Some(pointer),
    );
    let mut kek = zeroize::Zeroizing::new([0u8; 32]);
    palisade_server::tls::fill_random(kek.as_mut()).unwrap();
    let encoded =
        zeroize::Zeroizing::new(kek.iter().map(|b| format!("{b:02x}")).collect::<String>());
    write_secret(&keys.dir.join("escrow-kek.key"), encoded.as_bytes());
    let tenant = Uuid::from_bytes(*keys.tenant.0.as_bytes());
    pg_fixture::seed(
        &f,
        pg_fixture::id(1),
        tenant,
        Uuid::from_bytes(*keys.group.as_bytes()),
        "recovery",
    )
    .await;
    let pg_config = std::fs::read_to_string(&f.config_path).unwrap();
    let config = std::fs::read_to_string(keys.dir.join("server.toml")).unwrap();
    let path = f.dir.join("server.toml");
    std::fs::write(
        &path,
        format!(
            "{config}\nupdate_source_file = {source:?}\nrollout_state_file = {decisions:?}\n{}",
            pg_config.strip_prefix(pg_fixture::SERVER_PART).unwrap()
        ),
    )
    .unwrap();

    let tokens_file = keys.dir.join("operator-tokens.json");
    let mut tokens: Value = serde_json::from_slice(&std::fs::read(&tokens_file).unwrap()).unwrap();
    for permission in [
        "agent.unlock.issue",
        "agent.unlock.revoke",
        "agent.unlock.audit",
    ] {
        tokens[0]["scopes"]
            .as_array_mut()
            .unwrap()
            .push(json!(permission));
    }
    write_secret(&tokens_file, &serde_json::to_vec(&tokens).unwrap());
    let rollout = Uuid7::from_bytes(*pg_fixture::id(88).as_bytes()).unwrap();
    MemoryUpdateStore::open_verified(&decisions, &source, pointer, now)
        .unwrap()
        .create_rollout(
            CreateRollout {
                id: rollout,
                tenant: keys.tenant,
                target_version: "0.2.0".parse().unwrap(),
                arch: Arch::X86_64,
                schedule: RingSchedule {
                    canary_percent: 100,
                    early_percent: 100,
                    broad_percent: 100,
                },
                throttle: Default::default(),
                health_gate: Default::default(),
                group_rings: Default::default(),
            },
            now,
        )
        .unwrap();
    let server = start(&path, agent).await;
    let (device, mtls) =
        enroll_test_device(&keys, admin, &keys.operator_token, keys.group, 61).await;
    let admin_tls = default_client(&keys.root_der, None);
    let mut report: CheckIn = serde_json::from_slice(&checkin_payload(None, None)).unwrap();
    report.arch = Some(Arch::X86_64);
    let checkin = |report: &CheckIn| {
        http_req(
            "POST",
            PATH_CHECKIN,
            None,
            Some(&serde_json::to_vec(report).unwrap()),
        )
    };
    let offer = send(mtls.clone(), agent, &checkin(&report)).await.unwrap();
    assert_eq!(offer.json()["update_offer"]["rollout"], json!(rollout));
    let issue = http_req("POST", &format!("/api/v1/devices/{}/recovery-approvals",device.0), Some(&keys.operator_token),
        Some(&serde_json::to_vec(&json!({"rollout":rollout,"arch":"x86_64","source_version":"0.2.0","destination_version":"0.1.0","reason":"restore prior installer"})).unwrap()));
    let issued = send(admin_tls.clone(), admin, &issue).await.unwrap();
    assert_eq!(issued.status, 201);
    let issued = issued.json();
    let original = issued["token"].as_str().unwrap();
    let request = http_req(
        "POST",
        PATH_RECOVERY_GRANT,
        None,
        Some(&serde_json::to_vec(&issued["record"]["recovery"]).unwrap()),
    );
    let id = issued["record"]["id"].as_str().unwrap();
    let fetch = async || send(mtls.clone(), agent, &request).await.unwrap();
    assert!(fetch().await.body == original);

    let db = Database::connect_runtime(&f.settings).unwrap();
    let mut tx = db.tenant_tx(&TenantScope::one(tenant)).await.unwrap();
    let (sealed, metadata, audit): (Vec<u8>, String, String) = sqlx::query_as(
        "SELECT r.sealed_grant, r.metadata::text, a.entry::text FROM palisade.recovery_approval r
         JOIN palisade.recovery_approval_audit a USING (tenant_id) WHERE r.id=$1",
    )
    .bind(id.parse::<Uuid>().unwrap())
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert!(
        sealed.starts_with(b"PLEF")
            && !sealed
                .windows(original.len())
                .any(|w| w == original.as_bytes())
    );
    assert!(!metadata.contains(original) && !audit.contains(original));
    tx.commit().await.unwrap();

    drop(server);
    let server = start(&path, agent).await;
    for _ in 0..2 {
        let retry = fetch().await;
        assert_eq!(retry.status, 200);
        assert!(retry.body == original);
        assert_eq!(retry.header("cache-control").as_deref(), Some("no-store"));
    }
    let revoke = http_req(
        "DELETE",
        &format!("/api/v1/unlock-tokens/{id}"),
        Some(&keys.operator_token),
        None,
    );
    assert_eq!(
        send(admin_tls.clone(), admin, &revoke)
            .await
            .unwrap()
            .status,
        200
    );
    drop(server);
    let server = start(&path, agent).await;
    assert_eq!(fetch().await.status, 204);
    let pending: CheckInResponse = serde_json::from_str(
        &send(mtls.clone(), agent, &checkin(&report))
            .await
            .unwrap()
            .body,
    )
    .unwrap();
    assert_eq!(pending.revoked_unlock_nonces.len(), 1);
    report.confirmed_unlock_revocations = pending.revoked_unlock_nonces;
    let confirmed: CheckInResponse = serde_json::from_str(
        &send(mtls.clone(), agent, &checkin(&report))
            .await
            .unwrap()
            .body,
    )
    .unwrap();
    assert!(confirmed.revoked_unlock_nonces.is_empty());
    let usage = send(
        admin_tls,
        admin,
        &http_req(
            "GET",
            "/api/v1/unlock-usage",
            Some(&keys.operator_token),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(usage.json()["revoked"], 1);
    let audit = usage.json()["audit_log"].as_array().unwrap().clone();
    let actions: Vec<_> = audit
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            "daily_secret_enrolled",
            "token_issued",
            "token_revoked",
            "token_revocation_confirmed"
        ]
    );
    // A new, separately authorised grant can be redeemed only once.
    let issued_again = send(default_client(&keys.root_der, None), admin, &issue)
        .await
        .unwrap();
    assert_eq!(issued_again.status, 201);
    let next = issued_again.json();
    assert!(fetch().await.body == next["token"].as_str().unwrap());
    let cfg = config::load(&path, &[]).unwrap().config;
    let stack = ProductionEnrol::load(
        cfg.enrol.as_ref().unwrap(),
        Arc::new(SystemClock),
        Some(&db),
    )
    .unwrap();
    let unlock = stack.unlock.as_ref().unwrap();
    let next_id: Uuid7 = next["record"]["id"].as_str().unwrap().parse().unwrap();
    let record = unlock
        .list_tokens(keys.tenant, Some(device))
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.id == next_id)
        .unwrap();
    let (first, retry) = tokio::join!(
        unlock.record_token_used(keys.tenant, device, &record.nonce),
        unlock.record_token_used(keys.tenant, device, &record.nonce)
    );
    assert_ne!(first.unwrap().is_some(), retry.unwrap().is_some());
    drop(stack);
    drop(server);
    let server = start(&path, agent).await;
    assert_eq!(fetch().await.status, 204);
    drop(server);
    assert!(
        !std::fs::read_to_string(path.with_extension("log"))
            .unwrap()
            .contains(original)
    );
    db.close().await;
    std::fs::remove_dir_all(keys.dir).unwrap();
}
