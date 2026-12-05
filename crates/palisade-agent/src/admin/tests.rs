#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use palisade_proto::comms::health::{
    AgentStatus, CheckStatus, HealthDetail, ProtectionStatus, SubsystemHealth,
};
use palisade_proto::events::{BoundedVec, Text, Timestamp};

use super::*;
use crate::config::AgentConfig;
use crate::health::{Snapshot, write_snapshot};

const NOW: i64 = 1_800_000_000_000_000;

fn snapshot(status: CheckStatus, protection: ProtectionStatus, age_s: i64) -> Snapshot {
    Snapshot {
        written_at: Timestamp::from_unix_micros(NOW - age_s * 1_000_000).unwrap(),
        agent_version: "0.1.0".into(),
        detail: HealthDetail {
            native_policies: None,
            state: AgentStatus::Running,
            protection,
            degraded_reasons: BoundedVec::default(),
            subsystems: BoundedVec::new(vec![SubsystemHealth {
                name: Text::new("comms").unwrap(),
                status,
                message: (status != CheckStatus::Ok).then(|| Text::new("server down").unwrap()),
                restarts: 1,
            }])
            .unwrap(),
            selftest: None,
        },
    }
}

#[test]
fn status_text_and_exit_codes() {
    let (text, code) = status_text(None, NOW);
    assert!(text.contains("unknown"));
    assert_eq!(code, EXIT_UNKNOWN);

    let ok = snapshot(CheckStatus::Ok, ProtectionStatus::Protected, 10);
    let (text, code) = status_text(Some(&ok), NOW);
    assert_eq!(code, EXIT_HEALTHY, "{text}");
    assert!(text.contains("protection: Protected"));
    assert!(text.contains("comms"));

    let warn = snapshot(CheckStatus::Warn, ProtectionStatus::Protected, 10);
    let (text, code) = status_text(Some(&warn), NOW);
    assert_eq!(code, EXIT_DEGRADED);
    assert!(text.contains("server down"));

    let fail = snapshot(CheckStatus::Fail, ProtectionStatus::Protected, 10);
    assert_eq!(status_text(Some(&fail), NOW).1, EXIT_UNHEALTHY);
    let unprotected = snapshot(CheckStatus::Ok, ProtectionStatus::Unprotected, 10);
    assert_eq!(status_text(Some(&unprotected), NOW).1, EXIT_UNHEALTHY);

    // Too old, or from the future: the agent may not be running.
    let old = snapshot(CheckStatus::Ok, ProtectionStatus::Protected, 600);
    let (text, code) = status_text(Some(&old), NOW);
    assert_eq!(code, EXIT_UNKNOWN);
    assert!(text.contains("may not be running"));
    let future = snapshot(CheckStatus::Ok, ProtectionStatus::Protected, -600);
    assert_eq!(status_text(Some(&future), NOW).1, EXIT_UNKNOWN);

    let mut reasons = ok.clone();
    reasons.detail.degraded_reasons = BoundedVec::new(vec![Text::new("why").unwrap()]).unwrap();
    assert!(
        status_text(Some(&reasons), NOW)
            .0
            .contains("reason:     why")
    );
}

/// Fake secrets seeded into every input, none of which may reach the output.
const SECRETS: &[&str] = &[
    "S3cretRegCode99",
    "hunter2pass",
    "eyJhbGciOiJIUzI1NiJ9.fake.tok",
    "QmFzaWMgdXNlcjpwYXNz",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    "proxyp4ss",
    "tok3n-value",
    "jsonAuthT0ken",
    "srvUs3rPass",
    "HealthB3arer99",
    "jsonPassw0rd",
    "quotedApiK3y",
    "escapedS3cret",
    "reasonPassw0rd",
];

fn env(k: &str) -> Option<String> {
    match k {
        "PALISADE_SERVER" => Some(format!("https://admin:{}@srv.example:8443", SECRETS[8])),
        "PALISADE_CA_PIN" => Some(format!("sha256/{}", "ab".repeat(32))),
        "PALISADE_REGCODE" => Some(SECRETS[0].into()),
        "PALISADE_PROXY" => Some(format!("http://user:{}@proxy.example:3128", SECRETS[5])),
        _ => None,
    }
}

#[test]
fn server_settings_never_show_the_code_or_proxy_credentials() {
    let text = comms_settings(env);
    // Credentials in the server URL are not accepted either.
    assert!(
        text.contains("PALISADE_SERVER = <invalid; redacted>"),
        "{text}"
    );
    assert!(text.contains("PALISADE_REGCODE = <redacted>"));
    let plain =
        comms_settings(|k| (k == "PALISADE_SERVER").then(|| "https://srv.example:8443".to_owned()));
    assert!(plain.contains("PALISADE_SERVER = https://srv.example:8443  #"));
    // Credentials in the URL are not accepted, so the whole value is hidden.
    assert!(text.contains("PALISADE_PROXY = <invalid; redacted>"));
    let plain =
        comms_settings(|k| (k == "PALISADE_PROXY").then(|| "http://proxy.example:3128".to_owned()));
    assert!(plain.contains("PALISADE_PROXY = http://proxy.example:3128  #"));
    for s in SECRETS {
        assert!(!text.contains(s), "{s} in {text}");
    }
    assert!(text.contains(&format!("sha256/{}", "ab".repeat(32))));
    let bad_pin = comms_settings(|k| (k == "PALISADE_CA_PIN").then(|| SECRETS[0].to_owned()));
    assert!(!bad_pin.contains(SECRETS[0]));
    assert!(comms_settings(|_| None).is_empty());

    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let text = config_text(&loaded, env);
    assert!(text.contains("log.level"));
    assert!(text.contains("# server communication"));
    for s in SECRETS {
        assert!(!text.contains(s), "{s} in {text}");
    }
    assert!(!config_text(&loaded, |_| None).contains("# server communication"));
}

#[test]
fn support_health_redacts_native_policy_text_and_preserves_typed_evidence() {
    use palisade_proto::comms::health::{NativePolicy, NativePolicyInventory, NativePolicySource};
    let mut health = snapshot(CheckStatus::Ok, ProtectionStatus::Unknown, 0);
    let id = "a244370e-44c9-4c06-b551-f6016e563076".parse().unwrap();
    health.detail.native_policies = Some(NativePolicyInventory {
        checked_at: health.written_at,
        source: NativePolicySource::ActiveDirectory,
        policies: BoundedVec::new(vec![NativePolicy {
            id,
            name: Some(Text::new("base password=sample-policy-credential").unwrap()),
            last_activation: None,
        }])
        .unwrap(),
        omitted: 2,
        detail: Some(Text::new(r"failed at C:\Users\private-account\policy").unwrap()),
    });
    let redactor = Redactor::new(&[r"password=\S+"]).unwrap();
    let redacted = redact_snapshot(&redactor, &health);
    let serialized = serde_json::to_string(&redacted).unwrap();
    assert!(!serialized.contains("sample-policy-credential"));
    assert!(!serialized.contains("private-account"));
    let observed = redacted.detail.native_policies.unwrap();
    assert_eq!(observed.policies.as_slice()[0].id, id);
    assert_eq!(observed.omitted, 2);
    assert_eq!(observed.source, NativePolicySource::ActiveDirectory);
}

#[test]
fn log_redaction_removes_seeded_secrets() {
    let r = redactor().unwrap();
    let log = format!(
        "2026-11-29 INFO enrol PALISADE_REGCODE={}\n\
         cmd: tool.exe --password {} -x\n\
         Authorization: Bearer {}\n\
         proxy Basic {}\n\
         -----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n\
         token={} done\n\
         {{\"authToken\":\"{}\",\"level\":\"info\"}}\n\
         {{\"Password\": \"{}\"}}\n\
         {{'apiKey': '{}'}}\n\
         {{\"message\":\"body {{\\\"client_secret\\\":\\\"{}\\\"}}\"}}\n",
        SECRETS[0],
        SECRETS[1],
        SECRETS[2],
        SECRETS[3],
        SECRETS[4],
        SECRETS[6],
        SECRETS[7],
        SECRETS[10],
        SECRETS[11],
        SECRETS[12],
    );
    let out = redact(&r, &log);
    for s in SECRETS {
        assert!(!out.contains(s), "{s} in {out}");
    }
    assert!(out.contains("2026-11-29 INFO enrol"));
    assert!(out.contains("done"));
    // Only the secret member goes; the rest of the line stays readable.
    assert!(out.contains(r#""level":"info""#), "{out}");
}

#[test]
fn a_support_bundle_has_no_secrets_and_never_overwrites() {
    let root = std::env::temp_dir().join(format!("palisade-bundle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    let logs = root.join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    // Health text is free text from subsystems: it may carry credentials.
    let mut health = snapshot(CheckStatus::Fail, ProtectionStatus::Protected, 0);
    health.detail.subsystems = BoundedVec::new(vec![SubsystemHealth {
        name: Text::new("comms").unwrap(),
        status: CheckStatus::Fail,
        message: Some(
            Text::new(format!(
                "proxy refused: Authorization: Bearer {}",
                SECRETS[9]
            ))
            .unwrap(),
        ),
        restarts: 1,
    }])
    .unwrap();
    health.detail.degraded_reasons = BoundedVec::new(vec![
        Text::new(format!("comms: {{\"password\":\"{}\"}}", SECRETS[13])).unwrap(),
    ])
    .unwrap();
    write_snapshot(&data, &health).unwrap();
    // A device identity in the data directory must never be copied.
    std::fs::write(data.join("identity.bin"), SECRETS[4]).unwrap();
    std::fs::write(
        logs.join("agent.log"),
        format!(
            "start\nAuthorization: Bearer {}\nregcode={}\n",
            SECRETS[2], SECRETS[0]
        ),
    )
    .unwrap();
    std::fs::write(
        logs.join("agent.log.1"),
        format!(
            "old password={}\n{{\"authToken\":\"{}\"}}\nroute http://user:{}@proxy.example:3128/ failed\n",
            SECRETS[1], SECRETS[7], SECRETS[5]
        ),
    )
    .unwrap();

    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: Some(data.clone()),
        log_dir: Some(logs.clone()),
        log_files: 3,
    };
    let out = root.join("bundle");
    let bundle = support_bundle(&out, &inputs, env).unwrap();
    for f in [
        "versions.json",
        "config.txt",
        "health.json",
        "logs/agent.log",
        "logs/agent.log.1",
        "MANIFEST.txt",
    ] {
        assert!(
            bundle.files.iter().any(|x| x == f),
            "{f}: {:?}",
            bundle.files
        );
    }
    assert!(!out.join("identity.bin").exists());

    // The secret scan: no seeded secret in any bundled file.
    let mut stack = vec![out.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for s in SECRETS {
                assert!(!text.contains(s), "{s} in {}", path.display());
            }
        }
    }
    // health.json keeps its schema: it still reads back as a snapshot.
    let bundled = crate::health::read_snapshot(&out).unwrap().unwrap();
    assert_eq!(bundled.detail.subsystems.len(), 1);
    assert_eq!(
        bundled.detail.subsystems.as_slice()[0].status,
        CheckStatus::Fail
    );
    assert!(
        bundled.detail.subsystems.as_slice()[0]
            .message
            .as_ref()
            .unwrap()
            .as_str()
            .starts_with("proxy refused: ")
    );
    let versions: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("versions.json")).unwrap()).unwrap();
    assert_eq!(versions["agent"], env!("CARGO_PKG_VERSION"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    // An existing directory is refused.
    assert!(
        support_bundle(&out, &inputs, env)
            .unwrap_err()
            .contains("cannot create")
    );

    // Without a data or log directory, what is missing is listed.
    let bare = BundleInputs {
        loaded: &loaded,
        data_dir: None,
        log_dir: None,
        log_files: 1,
    };
    let b = support_bundle(&root.join("bare"), &bare, |_| None).unwrap();
    assert_eq!(b.skipped.len(), 2);
    let manifest = std::fs::read_to_string(root.join("bare/MANIFEST.txt")).unwrap();
    assert!(manifest.contains("skipped:"));
    let empty = BundleInputs {
        loaded: &loaded,
        data_dir: Some(root.join("nothing")),
        log_dir: None,
        log_files: 1,
    };
    let b = support_bundle(&root.join("empty"), &empty, |_| None).unwrap();
    assert!(b.skipped[0].contains("no snapshot"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn collection_skips_an_oversized_log_and_keeps_the_remaining_rotations() {
    let root = std::env::temp_dir().join(format!("palisade-bundle-limit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let logs = root.join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    // Sparse synthetic input; the collector can decline it from its open handle.
    std::fs::File::create(logs.join("agent.log"))
        .unwrap()
        .set_len(200_000_001)
        .unwrap();
    std::fs::write(logs.join("agent.log.1"), "synthetic older rotation\n").unwrap();
    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let out = root.join("bundle");
    let bundle = support_bundle(
        &out,
        &BundleInputs {
            loaded: &loaded,
            data_dir: None,
            log_dir: Some(logs),
            log_files: 2,
        },
        |_| None,
    )
    .unwrap();
    let bytes: u64 = bundle
        .files
        .iter()
        .map(|name| std::fs::metadata(out.join(name)).unwrap().len())
        .sum();
    let manifest = std::fs::read_to_string(out.join("MANIFEST.txt")).unwrap();
    let oversized = out.join("logs/agent.log").exists();
    let kept = std::fs::read_to_string(out.join("logs/agent.log.1")).unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(bytes <= 200_000_000, "bundle contained {bytes} bytes");
    assert!(!oversized);
    assert_eq!(kept, "synthetic older rotation\n");
    assert!(manifest.contains("logs/agent.log:") && manifest.contains("size limit"));
}

#[test]
fn bundle_limit_counts_redacted_utf8_and_manifest_and_keeps_newest_first() {
    let root = std::env::temp_dir().join(format!("palisade-bundle-exact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let logs = root.join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::write(
        logs.join("agent.log"),
        format!("newest password={}\n", SECRETS[1]),
    )
    .unwrap();
    let invalid = vec![0xff; 1024];
    std::fs::write(logs.join("agent.log.1"), &invalid).unwrap();
    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: None,
        log_dir: Some(logs),
        log_files: 2,
    };
    let collect = |dir: &str, limit| {
        let out = root.join(dir);
        let bundle = collect_bundle(&out, &inputs, false, |_| None, limit).unwrap();
        let written = bundle
            .files
            .iter()
            .map(|name| {
                let text = std::fs::read_to_string(out.join(name)).unwrap();
                assert!(!text.contains(SECRETS[1]));
                text.len()
            })
            .sum::<usize>();
        assert!(written <= limit);
        (out, bundle, written)
    };
    let (reference, _, exact) = collect("reference", MAX_SUPPORT_BUNDLE_BYTES);
    let old = std::fs::read_to_string(reference.join("logs/agent.log.1")).unwrap();
    assert_eq!(old, "�".repeat(invalid.len()));
    let (_, complete, bytes) = collect("exact", exact);
    assert_eq!(bytes, exact);
    assert!(complete.files.iter().any(|file| file == "logs/agent.log.1"));
    for (dir, limit) in [
        ("one-under", exact - 1),
        ("raw-would-fit", exact - old.len() + invalid.len()),
    ] {
        let (out, _, _) = collect(dir, limit);
        assert!(
            std::fs::read_to_string(out.join("logs/agent.log"))
                .unwrap()
                .contains("newest")
        );
        assert!(!out.join("logs/agent.log.1").exists());
        let manifest = std::fs::read_to_string(out.join("MANIFEST.txt")).unwrap();
        assert!(manifest.contains("logs/agent.log.1: omitted for bundle size limit"));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn rejected_snapshot_content_is_omitted_from_bundle_errors() {
    let root =
        std::env::temp_dir().join(format!("palisade-rejected-snapshot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: Some(data.clone()),
        log_dir: None,
        log_files: 1,
    };
    // A malformed snapshot can quote input in a parser error. Both the
    // manifest and the CLI's skipped list must omit the rejected content.
    std::fs::write(
        data.join(crate::health::SNAPSHOT_FILE),
        r#"{"fixture-private-field":1}"#,
    )
    .unwrap();
    let broken_dir = root.join("bundle");
    let broken = support_bundle(&broken_dir, &inputs, env).unwrap();
    assert!(!broken.files.iter().any(|name| name == "health.json"));
    assert!(
        broken
            .skipped
            .iter()
            .any(|note| note.starts_with("health.json:"))
    );
    assert!(
        broken
            .skipped
            .iter()
            .all(|note| !note.contains("fixture-private-field"))
    );
    let manifest = std::fs::read_to_string(broken_dir.join("MANIFEST.txt")).unwrap();
    assert!(!manifest.contains("fixture-private-field"));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn explain_file_renders_text_and_json_with_recent_traces() {
    use crate::policy_cache::trace_store::{DecisionTraceStore, StoredTrace, normalise_path};
    use crate::policy_cache::{BoundedSink, PolicyCache};
    use palisade_policy::engine::EngineConfig;
    use std::sync::Arc;

    let root = std::env::temp_dir().join(format!("palisade-admin-explain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let sample_file = root.join("hello.ps1");
    std::fs::write(&sample_file, "Write-Output 'hi'\n").unwrap();

    let cache = PolicyCache::unenrolled(EngineConfig::default(), Arc::new(BoundedSink::default()));
    let active = cache.current();
    let now = Timestamp::from_unix_micros(NOW).unwrap();

    let mut traces = DecisionTraceStore::default();
    let path_str = sample_file.to_string_lossy().into_owned();
    traces.record(
        StoredTrace {
            event_id: Some("evt-explain-1".to_owned()),
            recorded_at: now,
            path: path_str.clone(),
            path_normalised: normalise_path(&path_str),
            sha256: None,
            policy_version: 0,
            policy_hash: None,
            outcome: "audit".to_owned(),
            rule_id: None,
            rule_name: Some(format!("token={}", SECRETS[6])),
            trace: serde_json::json!({"note": format!("token={}", SECRETS[6]), "authToken": SECRETS[7]}),
        },
        now,
    );

    let text = explain_file(&sample_file, &active, Some(&traces), now, false).unwrap();
    assert!(text.contains("policy_version: 0"), "{text}");
    assert!(text.contains("recent decision traces"), "{text}");
    assert!(text.contains("outcome=audit"), "{text}");
    assert!(!text.contains(SECRETS[6]));

    let json_text = explain_file(&sample_file, &active, Some(&traces), now, true).unwrap();
    assert!(!json_text.contains(SECRETS[6]));
    assert!(!json_text.contains(SECRETS[7]));
    let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed["policy_version"], 0);
    assert_eq!(parsed["recent_traces"].as_array().unwrap().len(), 1);
    assert_eq!(
        parsed["recent_traces"][0]["trace"]["authToken"],
        palisade_policy::trace::privacy::REDACTED
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn policy_import_rejects_unenrolled_and_missing_files() {
    use crate::policy_cache::{BoundedSink, PolicyCache};
    use palisade_policy::engine::EngineConfig;
    use std::sync::Arc;

    let root = std::env::temp_dir().join(format!("palisade-admin-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let bundle = root.join("offline.bundle");
    std::fs::write(&bundle, b"not-a-valid-signed-bundle").unwrap();

    let cache = PolicyCache::unenrolled(EngineConfig::default(), Arc::new(BoundedSink::default()));
    let now = Timestamp::from_unix_micros(NOW).unwrap();

    let err = policy_import(&bundle, &cache, now).unwrap_err();
    assert!(err.contains("not enrolled"), "{err}");

    let missing = policy_import(&root.join("missing.bundle"), &cache, now).unwrap_err();
    assert!(missing.contains("cannot read"), "{missing}");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn support_bundle_includes_redacted_decision_traces() {
    use crate::policy_cache::trace_store::{DecisionTraceStore, StoredTrace, normalise_path};

    let root = std::env::temp_dir().join(format!("palisade-admin-traces-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let data = root.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let now = Timestamp::from_unix_micros(now_micros()).unwrap();
    let entry = StoredTrace {
        event_id: Some("evt-bundle-1".to_owned()),
        recorded_at: now,
        path: format!("--password={} C:\\tool.exe", SECRETS[1]),
        path_normalised: normalise_path("C:\\tool.exe"),
        sha256: None,
        policy_version: 2,
        policy_hash: None,
        outcome: "block".to_owned(),
        rule_id: None,
        rule_name: None,
        trace: serde_json::json!({
            "cmdline": format!("Bearer {}", SECRETS[2]),
            "nested": [{"clientSecret": {"value": SECRETS[7]}, "safe": "visible"}],
        }),
    };
    // Simulate an older persisted file read for the first time after a day
    // offline. Only the current row and its recognised fields may be exported.
    let mut expired = entry.clone();
    expired.recorded_at =
        Timestamp::from_unix_micros(now.unix_micros() - 25 * 3_600_000_000).unwrap();
    expired.event_id = Some("expired-fixture".to_owned());
    let mut current = serde_json::to_value(&entry).unwrap();
    current["obsolete_field"] = serde_json::json!("unexpected-fixture-value");
    std::fs::write(
        DecisionTraceStore::file_path(&data),
        format!(
            "{}\n{}\n",
            serde_json::to_string(&expired).unwrap(),
            current
        ),
    )
    .unwrap();

    let loaded = LoadedConfig {
        config: AgentConfig::default(),
        source: None,
    };
    let out = root.join("bundle");
    let inputs = BundleInputs {
        loaded: &loaded,
        data_dir: Some(data),
        log_dir: None,
        log_files: 1,
    };
    let bundle = support_bundle(&out, &inputs, |_| None).unwrap();
    assert!(
        bundle
            .files
            .iter()
            .any(|f| f == crate::policy_cache::trace_store::TRACES_FILE)
    );
    let content =
        std::fs::read_to_string(out.join(crate::policy_cache::trace_store::TRACES_FILE)).unwrap();
    assert!(!content.contains(SECRETS[1]), "{content}");
    assert!(!content.contains(SECRETS[2]), "{content}");
    assert!(!content.contains(SECRETS[7]));
    assert!(!content.contains("unexpected-fixture-value"));
    assert!(!content.contains("expired-fixture"));
    let retained: StoredTrace = serde_json::from_str(content.trim_end()).unwrap();
    assert_eq!(retained.event_id.as_deref(), Some("evt-bundle-1"));
    assert_eq!(retained.trace["nested"][0]["safe"], "visible");
    assert_eq!(
        retained.trace["nested"][0]["clientSecret"],
        palisade_policy::trace::privacy::REDACTED
    );
    let _ = std::fs::remove_dir_all(&root);
}
