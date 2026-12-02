use super::*;
use std::{fs, path::Path, process::Command, time::Duration};

const CHILD: &str = "PALISADE_TEST_LOGLEVEL_PHASE";
const TEST: &str = "ipc::tests::loglevel::offline_loglevel_expires_and_restart_uses_config";
const CODE: &str = "synthetic-unverified-code";

fn request(data_dir: &Path, tier: AccessTier, code: &str, duration_secs: u32) -> Reply {
    let caller = CallerIdentity {
        tier,
        signed_caller: true,
        predates_listener: true,
    };
    let request = Request::LogLevel {
        level: "debug".into(),
        subsystem: "comms".into(),
        duration_secs,
        auth_code: code.into(),
    };
    let audit = Arc::new(Mutex::new(Vec::new()));
    let mut handlers = hooks(report, audit.clone());
    handlers.authorize_mutation =
        Box::new(|req, id, code| mutation::authorize(req, id, code, None, |_| None));
    handlers.admin_action = Box::new(|req| handle_admin_action(req, Some(data_dir)));
    let reply = dispatch(&request, caller, handlers);
    let records = audit.lock().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].verb, "loglevel");
    assert_eq!(records[0].outcome as i32, reply.outcome);
    assert!(!reply.payload_json.contains(CODE));
    reply
}

fn emit(phase: &str) {
    tracing::debug!(target: "palisade_agent::comms", "debug probe {phase}");
    tracing::debug!(target: "palisade_agent::inventory", "unscoped probe {phase}");
    tracing::info!(target: "palisade_agent::comms", "info probe {phase}");
}

#[test]
fn offline_loglevel_expires_and_restart_uses_config() {
    // The service installs a process-global subscriber. Boot each instance
    // separately against the same offline config and capture its real output.
    if let Ok(phase) = std::env::var(CHILD) {
        let dir = std::env::current_dir().unwrap();
        assert_eq!(
            request(&dir, AccessTier::System, "", 1),
            empty(Outcome::Unavailable)
        );
        let args =
            crate::cli::parse(["--console", "--config", "agent.toml"].map(Into::into)).unwrap();
        assert!(crate::host::prepare(&args).unwrap().config.offline);
        if phase == "restart" {
            emit("restart");
            return;
        }
        assert_eq!(
            request(&dir, AccessTier::Admin, CODE, 1),
            empty(Outcome::Denied)
        );
        emit("denied");
        let reply = request(&dir, AccessTier::System, "", 1);
        assert_eq!(reply.outcome, Outcome::Ok as i32);
        let payload: serde_json::Value = serde_json::from_str(&reply.payload_json).unwrap();
        assert_eq!(payload["status"], "applied");
        emit("active");
        std::thread::sleep(Duration::from_secs(1));
        emit("expired");
        // Exit with a live lease so restart cannot pass merely by waiting.
        assert_eq!(
            request(&dir, AccessTier::System, "", 3600).outcome,
            Outcome::Ok as i32
        );
        emit("renewed");
        return;
    }

    let dir = std::env::temp_dir().join(format!("palisade-loglevel-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let dir = crate::pipeline::testing::TrialDir(dir);
    fs::create_dir_all(dir.0.join("Palisade/logs")).unwrap();
    fs::write(
        dir.0.join("agent.toml"),
        "offline = true\n[log]\nlevel = \"info\"\n",
    )
    .unwrap();
    for phase in ["request", "restart"] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .current_dir(&dir.0)
            .env("ProgramData", &dir.0)
            .env(CHILD, phase)
            .output()
            .unwrap();
        let logs = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{logs}");
        assert!(!logs.contains(CODE));
        assert!(!logs.contains("unscoped probe"));
        if phase == "restart" {
            assert!(logs.contains("info probe restart"));
            assert!(!logs.contains("debug probe restart"));
        } else {
            assert!(!logs.contains("debug probe denied"));
            assert!(logs.contains("debug probe active"));
            assert!(!logs.contains("debug probe expired"));
            assert!(logs.contains("info probe expired"));
            assert!(logs.contains("debug probe renewed"));
        }
    }
}
