//! Portable qualification with the real enrolled client and development server.
//! Build palisade-server and its vm_update_source example beside the test binary first.
use super::*;
use crate::policy_cache::BoundedSink;
use crate::update::{Installer, PublisherPin, RollbackCache};
use palisade_proto::update::{AgentVersion, Arch, UpdateManifest, UpdateState};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const PREVIOUS: &[u8] =
    include_bytes!("../../../../palisade-fileid/tests/fixtures/installer/product-dse.msi");

struct TrialDir(PathBuf);
impl Drop for TrialDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ServerProcess(Child);
impl Drop for ServerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct NoHandoff;
impl Installer for NoHandoff {
    fn install(&mut self, _: &UpdateManifest) -> Result<(), String> {
        panic!("rejected candidate reached installer");
    }
    fn roll_back(&mut self) -> Result<(), String> {
        panic!("rejected candidate triggered rollback");
    }
}

async fn admin_json(client: &Client, path: &str, post: Option<Value>) -> Value {
    let body = post.as_ref().map(|v| serde_json::to_vec(v).unwrap());
    let reply = client
        .request(
            if post.is_some() { "POST" } else { "GET" },
            path,
            body.as_deref(),
            65536,
        )
        .await
        .unwrap();
    assert_eq!(reply.status, if post.is_some() { 201 } else { 200 });
    serde_json::from_slice(&reply.body).unwrap()
}

#[tokio::test]
#[ignore = "requires cargo build -p palisade-server --bin palisade-server --example vm_update_source"]
async fn enrolled_candidate_verification_failure_reaches_operator() {
    for changed_download in [false, true] {
        qualify(changed_download).await;
    }
}

fn stage(
    dir: &Path,
    binaries: &Path,
    running: AgentVersion,
    target: AgentVersion,
    changed_download: bool,
) {
    let suffix = match Arch::current().unwrap() {
        Arch::X86_64 => "x64",
        Arch::Aarch64 => "arm64",
    };
    let previous = dir.join(format!("Palisade-{running}-{suffix}.msi"));
    let candidate = dir.join(format!("Palisade-{target}-{suffix}.msi"));
    let mut bytes =
        include_bytes!("../../../../palisade-fileid/tests/fixtures/installer/product-sha256.msi")
            .to_vec();
    if !changed_download {
        // The release manifest will cover these exact bytes. Only Authenticode can reject them.
        let marker = b"synthetic cabinet";
        let i = bytes
            .windows(marker.len())
            .position(|v| v == marker)
            .unwrap();
        bytes[i] ^= 1;
    }
    fs::write(&previous, PREVIOUS).unwrap();
    fs::write(&candidate, bytes).unwrap();
    let source = dir.join("source");
    assert!(
        Command::new(binaries.join("examples/vm_update_source"))
            .args([&previous, &candidate, &source])
            .status()
            .unwrap()
            .success()
    );
    let mut policy: Value = serde_json::from_str(include_str!(
        "../../../../palisade-policy/tests/fixtures/valid/minimal.json"
    ))
    .unwrap();
    policy["policy"]["settings"] = json!({"update":{"mode":"auto"}});
    let policy_file = dir.join("policy.json");
    fs::write(&policy_file, policy.to_string()).unwrap();
}

async fn start_server(dir: &Path, binaries: &Path) -> (ServerProcess, Client, EnrolConfig) {
    let port = || std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let ports = [port(), port()];
    let [admin, agent] = ports.map(|p| p.local_addr().unwrap().port());
    let log = dir.join("server.log");
    let mut server = ServerProcess(
        Command::new(binaries.join("palisade-server"))
            .arg("dev-server")
            .arg(dir.join("server"))
            .args([
                "--admin-port",
                &admin.to_string(),
                "--agent-port",
                &agent.to_string(),
            ])
            .arg("--policy")
            .arg(dir.join("policy.json"))
            .arg("--update-source")
            .arg(dir.join("source/updates.toml"))
            .stdout(Stdio::piped())
            .stderr(fs::File::create(log).unwrap())
            .spawn()
            .unwrap(),
    );
    let mut code = None;
    let mut pin = None;
    for line in BufReader::new(server.0.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        if let Some(value) = line.trim().strip_prefix("code:") {
            code = Some(value.trim().to_owned());
        }
        if let Some(value) = line.trim().strip_prefix("CA pin:") {
            pin = Some(enrol::parse_pin(value.trim()).unwrap());
        }
        if line.trim().starts_with("events:") {
            break;
        }
    }
    let pin = pin.expect("development server must publish its CA pin");
    let endpoint = Endpoint::parse(&format!("https://localhost:{admin}")).unwrap();
    let operator = Client::new(
        endpoint.clone(),
        tls::client_config(vec![pin], None).unwrap(),
        None,
    );
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", agent))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let enrol = EnrolConfig {
        server: endpoint,
        ca_pin: pin,
        code: code.unwrap(),
        proxy: None,
        no_proxy: vec![],
        crypto_profile: Default::default(),
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    (server, operator, enrol)
}

async fn qualify(changed_download: bool) {
    let dir = data_dir(if changed_download {
        "digest-refusal"
    } else {
        "signature-refusal"
    });
    fs::create_dir(&dir).unwrap();
    let scratch = TrialDir(dir);
    let dir = &scratch.0;
    let binaries = std::env::current_exe().unwrap();
    let binaries = binaries
        .ancestors()
        .find(|p| p.join("palisade-server").is_file())
        .expect("build palisade-server and vm_update_source first");
    let arch = Arch::current().unwrap();
    let running = AgentVersion::running(env!("CARGO_PKG_VERSION")).unwrap();
    let target = AgentVersion {
        patch: running.patch + 1,
        ..running
    };
    stage(dir, binaries, running, target, changed_download);
    let (server, operator, enrol) = start_server(dir, binaries).await;
    let create_rollout = async || {
        admin_json(
            &operator,
            "/dev/v1/updates/rollouts",
            Some(json!({
                "target_version":target, "arch":arch,
                "schedule":{"canary_percent":100,"early_percent":100,"broad_percent":100}
            })),
        )
        .await
    };
    let rollout = create_rollout().await;
    let data = dir.join("device");
    let config = CommsConfig {
        data_dir: data.clone(),
        enrol: Some(enrol),
        ..Default::default()
    };
    let machine = Machine(Arc::new(MemoryProtector::new().unwrap()));
    let comms = subsystem::CommsSubsystem::new(
        config,
        Box::new(move || Ok(Box::new(machine.clone()))),
        Arc::new(crate::platform::SystemClock),
        "refusal-host".into(),
    )
    .with_enrolling_cache(Arc::new(PolicyCache::unenrolled(
        Default::default(),
        Arc::new(BoundedSink::default()),
    )));
    let open = async || {
        let mut ctx = comms.start().await.unwrap();
        ctx.update = Some(
            ctx.update
                .take()
                .unwrap()
                .with_publisher_pin(PublisherPin::by_cn("Palisade Test Installer Signer"))
                .with_installer(Box::new(NoHandoff)),
        );
        ctx
    };
    let mut ctx = open().await;
    let device = ctx.device_id.unwrap().0;
    let tenant = ctx.tenant_id.unwrap().0;
    let cache = RollbackCache::new(&data);
    let staged = cache.staging_dir().join(format!("palisade-{target}.msi"));
    if changed_download {
        // Resume a partial download with a changed first byte; the server serves the intact remainder.
        fs::create_dir_all(cache.staging_dir()).unwrap();
        fs::write(&staged, [0]).unwrap();
    }
    assert!(matches!(
        ctx.round(now()).await,
        Round::Ok {
            policy_updated: true,
            ..
        }
    ));
    let state = ctx.update.as_ref().unwrap().history().load().unwrap();
    let report = state.pending_report.unwrap();
    let reason = report.reason.as_ref().unwrap().as_str();
    let expected = if changed_download {
        "downloaded package failed digest verification"
    } else {
        "update MSI Authenticode signature invalid"
    };
    assert_eq!(report.state, UpdateState::Failed, "{reason}");
    assert_eq!(report.version, target);
    assert!(reason.starts_with(expected), "{reason}");
    assert_eq!(state.entries.len(), 1);
    let entry = state.entries.back().unwrap();
    assert_eq!(entry.state, report.state);
    assert_eq!(entry.reason.as_deref(), Some(reason));
    assert_eq!(
        entry.rollout,
        Some(serde_json::from_value(rollout["id"].clone()).unwrap())
    );
    assert_eq!(entry.from_version, running);
    assert_eq!(entry.to_version, target);
    assert!(!staged.exists());
    assert_eq!(fs::read(cache.previous_msi_path()).unwrap(), PREVIOUS);
    let history_path = format!("/dev/v1/updates/devices/{device}/history");
    assert_eq!(
        admin_json(&operator, &history_path, None).await["history"],
        json!([])
    );
    // A second rollout of the same version must not inherit the first refusal on replay.
    let competing = create_rollout().await;

    // Reopen from disk and deliver the pending report. Replay the identical report
    // from the original client, which still has not observed an acknowledgement.
    let mut reconnect = open().await;
    for ctx in [&mut reconnect, &mut ctx] {
        assert_eq!(ctx.device_id.unwrap().0, device);
        assert_eq!(
            ctx.update.as_ref().unwrap().pending_report().as_ref(),
            Some(&report)
        );
        assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
        assert!(ctx.update.as_ref().unwrap().pending_report().is_none());
    }
    let history = admin_json(&operator, &history_path, None).await;
    let rows = history["history"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["state"], "failed");
    assert_eq!(rows[0]["reason"], reason);
    assert_eq!(rows[0]["version"], json!(target));
    let summary = async |id: &Value| {
        admin_json(
            &operator,
            &format!("/dev/v1/updates/rollouts/{}", id.as_str().unwrap()),
            None,
        )
        .await
    };
    assert_eq!(summary(&rollout["id"]).await["failed"], 1);
    assert_eq!(summary(&competing["id"]).await["failed"], 0);
    let events: Vec<_> = fs::read_to_string(dir.join("server.log"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap()["fields"].clone())
        .filter(|fields| fields["event"] == "agent.update_report")
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["device"], device.to_string());
    assert_eq!(events[0]["state"], "Failed");
    assert_eq!(events[0]["version"], json!(target));
    assert_eq!(events[0]["reason"], reason);
    assert_eq!(events[0]["tenant"], tenant.to_string());
    assert_eq!(events[0]["rollout"], rollout["id"]);
    // Now an acknowledged device may take the competing rollout. Even an identical
    // digest failure must be reported for this independent attempt.
    if changed_download {
        fs::write(&staged, [0]).unwrap();
    }
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    let second = ctx
        .update
        .as_ref()
        .unwrap()
        .pending_report()
        .expect("new rollout needs its own report");
    assert_eq!(second.state, UpdateState::Failed);
    assert!(second.reason.unwrap().as_str().starts_with(expected));
    assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
    assert!(ctx.update.as_ref().unwrap().pending_report().is_none());
    assert_eq!(summary(&competing["id"]).await["failed"], 1);

    let history = admin_json(&operator, &history_path, None).await;
    assert_eq!(history["history"].as_array().unwrap().len(), 2);
    drop(server);
    let (_restarted, operator, _) = start_server(dir, binaries).await;
    assert_eq!(admin_json(&operator, &history_path, None).await, history);
}
