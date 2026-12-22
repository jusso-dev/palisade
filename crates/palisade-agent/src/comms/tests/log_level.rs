//! The signed `set_log_level` command (#62, #67).

use super::*;
use palisade_proto::comms::commands::{
    COMMAND_FORMAT_VERSION, CommandAction, CommandEnvelope, CommandPayload,
};

const CHILD: &str = "PALISADE_TEST_SERVER_LOGLEVEL";
const TEST: &str =
    "comms::tests::log_level::a_signed_log_level_with_a_duration_reverts_when_it_ends";

/// The log filter is process-wide, so the agent side runs in a child.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_log_level_with_a_duration_reverts_when_it_ends() {
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let logs = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{logs}");
        assert!(logs.contains("debug probe during"));
        assert!(!logs.contains("debug probe after"));
        return;
    }
    crate::host::init_logging(crate::config::LogLevel::Info, None);
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("server-log-level");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        bootstrap: None,
        proxy: None,
        no_proxy: Vec::new(),
        crypto_profile: tls::CryptoProfile::Default,
        trust_mode: tls::TrustMode::Pinned,
        require_hardware_key: false,
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("log-level-agent").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let at =
        |secs: i64| Timestamp::from_unix_micros(now().unix_micros() + secs * 1_000_000).unwrap();
    let command = CommandPayload {
        version: COMMAND_FORMAT_VERSION,
        command_id: uuid("019a0000-0000-7000-8000-000000000601"),
        tenant_id: identity.tenant,
        device_id: identity.device,
        nonce: Base64::new(vec![6; 16]).unwrap(),
        issued_at: at(-60),
        expires_at: at(600),
        action: CommandAction::SetLogLevel {
            level: palisade_proto::events::Text::new("debug").unwrap(),
            duration_s: Some(1),
        },
    };
    let signed = CommandEnvelope::sign(
        &command,
        &env.server.pki.signer,
        &[env.server.pki.policy_kid],
    )
    .unwrap();
    env.server
        .state
        .lock()
        .unwrap()
        .signed_commands
        .push(signed);
    assert_eq!(ctx.sync_commands(now()).await.len(), 1);
    tracing::debug!(target: "palisade_agent::comms", "debug probe during");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    tracing::debug!(target: "palisade_agent::comms", "debug probe after");
    let _ = std::fs::remove_dir_all(&dir);
}
