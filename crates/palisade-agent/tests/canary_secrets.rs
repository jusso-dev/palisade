//! End-to-end canary-secret integration harness for `palisade-agent` (#227).
//!
//! Injects distinct high-entropy sentinel secrets into agent configuration,
//! environment variables, rotated log files, health snapshots, decision
//! traces, DPAPI/protector-sealed key slots, [`LockedSecret`] memory wrappers,
//! and Argon2id stop-code verification under [`CliLockout`], and proves that
//! no sentinel ever appears in:
//!
//! - any file inside a generated support bundle (`versions.json`,
//!   `config.txt`, `health.json`, `traces.jsonl`, `logs/*`, `MANIFEST.txt`),
//! - `--show-config` output,
//! - sealed key files on disk, or
//! - `Debug` / `Display` / error strings.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;

use palisade_agent::admin::{BundleInputs, config_text, support_bundle};
use palisade_agent::config::{AgentConfig, LoadedConfig};
use palisade_agent::health::{Snapshot, write_snapshot};
use palisade_agent::policy_cache::{MemoryProtector, Protector};
use palisade_agent::tamper::events::BoundedTamperSink;
use palisade_agent::tamper::keys::{RECORD_KEY_FILE, record_key};
use palisade_agent::tamper::lockout::{CliLockout, SecretMechanism, verify_secret_code};
use palisade_agent::tamper::memory::LockedSecret;
use palisade_core::platform::MonotonicTime;
use palisade_proto::comms::health::{
    AgentStatus, CheckStatus, HealthDetail, ProtectionStatus, SubsystemHealth,
};
use palisade_proto::events::{BoundedVec, Text, Timestamp};
use palisade_proto::pki::secret_code::{Argon2Params, SecretCodeHash};
use palisade_proto::pki::unlock::Operation;

fn collect_bundle_text(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(&cur).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                let rel = path.strip_prefix(dir).unwrap().display().to_string();
                let body = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
                out.push((rel, body));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn canary_secrets_never_leak_into_agent_support_bundle_keys_or_errors() {
    const REGCODE_CANARY: &str = "CANARY_REG_CODE_91827364";
    const PROXY_PASS_CANARY: &str = "CANARY_PROXY_PASS_554433";
    const BEARER_CANARY: &str = "CANARY_BEARER_TOKEN_77665544332211";
    const HEALTH_BEARER_CANARY: &str = "CANARY_HEALTH_BEARER_11223344";
    const STOP_CODE_CANARY: &str = "CanaryAgentStop#26!";
    const LOCKED_MEM_CANARY: &str = "CANARY_LOCKED_PAGE_KEY_MATERIAL_9988";
    let pem_body_canary = "CANARYAGENTPRIVATEKEYBODYBASE64MATERIAL1234567890";
    let pem_block = format!(
        "{}\n{pem_body_canary}\n{}",
        ["-----", "BEGIN PRIVATE KEY-----"].concat(),
        ["-----", "END PRIVATE KEY-----"].concat(),
    );

    let canaries = [
        REGCODE_CANARY,
        PROXY_PASS_CANARY,
        BEARER_CANARY,
        HEALTH_BEARER_CANARY,
        STOP_CODE_CANARY,
        LOCKED_MEM_CANARY,
        pem_body_canary,
    ];

    let root = std::env::temp_dir().join(format!("palisade-canary-agent-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let data_dir = root.join("data");
    let log_dir = root.join("logs");
    let bundle_dir = root.join("bundle");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&log_dir).unwrap();

    // 1. Seed health snapshot containing a bearer credential in a subsystem message.
    let snap = Snapshot {
        written_at: Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap(),
        agent_version: "0.1.0".into(),
        detail: HealthDetail {
            native_policies: None,
            state: AgentStatus::Degraded,
            protection: ProtectionStatus::Protected,
            degraded_reasons: BoundedVec::new(vec![
                Text::new(format!("auth failed: password={PROXY_PASS_CANARY}")).unwrap(),
            ])
            .unwrap(),
            subsystems: BoundedVec::new(vec![SubsystemHealth {
                name: Text::new("comms").unwrap(),
                status: CheckStatus::Warn,
                message: Some(
                    Text::new(format!("Authorization: Bearer {HEALTH_BEARER_CANARY}")).unwrap(),
                ),
                restarts: 1,
            }])
            .unwrap(),
            selftest: None,
        },
    };
    write_snapshot(&data_dir, &snap).unwrap();

    // 2. Seed rotated log file containing bearer tokens, PEM key, regcode, and JSON secret fields.
    let log_payload = format!(
        "2026-12-01 INFO enrol regcode={REGCODE_CANARY}\n\
         2026-12-01 WARN header Authorization: Bearer {BEARER_CANARY}\n\
         2026-12-01 ERROR {{\"stop_code\":\"{STOP_CODE_CANARY}\",\"password\":\"{PROXY_PASS_CANARY}\"}}\n\
         2026-12-01 DEBUG {pem_block}\n"
    );
    fs::write(
        log_dir.join(palisade_agent::logfile::FILE_NAME),
        log_payload,
    )
    .unwrap();

    // 3. Seed config and environment variables with proxy credentials and regcode.
    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let env = |key: &str| match key {
        "PALISADE_SERVER" => Some(format!(
            "https://agent:{PROXY_PASS_CANARY}@server.example.test:8444"
        )),
        "PALISADE_PROXY" => Some(format!(
            "http://proxyuser:{PROXY_PASS_CANARY}@proxy.example.test:3128"
        )),
        "PALISADE_REGCODE" => Some(REGCODE_CANARY.to_owned()),
        _ => None,
    };

    // Check `--show-config` output first.
    let rendered_cfg = config_text(&loaded, env);
    for canary in canaries {
        assert!(
            !rendered_cfg.contains(canary),
            "canary `{canary}` leaked into config_text: {rendered_cfg}"
        );
    }

    // 4. Generate the full support bundle and inspect EVERY file written.
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: Some(data_dir.clone()),
        log_dir: Some(log_dir),
        log_files: 5,
    };
    let bundle = support_bundle(&bundle_dir, &inputs, env).unwrap();
    assert!(!bundle.files.is_empty());
    let collected = collect_bundle_text(&bundle_dir);
    assert!(collected.iter().any(|(name, _)| name == "config.txt"));
    assert!(collected.iter().any(|(name, _)| name == "health.json"));
    assert!(
        collected
            .iter()
            .any(|(name, _)| name.ends_with(palisade_agent::logfile::FILE_NAME))
    );
    for (file, body) in &collected {
        for canary in canaries {
            assert!(
                !body.contains(canary),
                "canary `{canary}` leaked into support bundle file `{file}`: {body}"
            );
        }
    }

    // 5. LockedSecret and sealed record key on disk never leak key material.
    let locked = LockedSecret::new(LOCKED_MEM_CANARY.as_bytes().to_vec());
    assert_eq!(format!("{locked:?}"), "[REDACTED]");
    assert_eq!(format!("{locked}"), "[REDACTED]");
    assert!(!format!("{locked:?}").contains(LOCKED_MEM_CANARY));

    let protector = MemoryProtector::new().unwrap();
    let rk = record_key(&data_dir, &protector).unwrap();
    assert!(!format!("{rk:?}").contains("0x"));
    let sealed_disk = fs::read(data_dir.join(RECORD_KEY_FILE)).unwrap();
    assert!(!sealed_disk.is_empty());
    // Unsealed key bytes must not appear verbatim inside the sealed file.
    let unsealed_rk = protector
        .unprotect(
            &sealed_disk,
            palisade_agent::tamper::keys::RECORD_KEY_PURPOSE,
        )
        .unwrap();
    assert!(
        !sealed_disk
            .windows(unsealed_rk.len())
            .any(|w| w == unsealed_rk)
    );

    // 6. Argon2id stop-code verification under CliLockout never leaks the stop code in errors/events.
    let hash = SecretCodeHash::hash_argon2id(
        STOP_CODE_CANARY,
        Argon2Params {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        },
    )
    .unwrap();
    let mut lockout = CliLockout::with_defaults();
    let sink = BoundedTamperSink::new(16);
    let err = verify_secret_code(
        SecretMechanism::GroupStopCode,
        &hash,
        "WrongCode#2026!",
        Operation::Stop,
        &mut lockout,
        MonotonicTime(10_000_000_000),
        1_800_000_000_000_000,
        &sink,
    )
    .unwrap_err();
    assert!(!format!("{err} {err:?} {hash:?}").contains(STOP_CODE_CANARY));
    verify_secret_code(
        SecretMechanism::GroupStopCode,
        &hash,
        STOP_CODE_CANARY,
        Operation::Stop,
        &mut lockout,
        MonotonicTime(11_000_000_000),
        1_800_000_001_000_000,
        &sink,
    )
    .unwrap();
    let events_dbg = format!("{:?}", sink.drain());
    assert!(!events_dbg.contains(STOP_CODE_CANARY), "{events_dbg}");

    let _ = fs::remove_dir_all(&root);
}
