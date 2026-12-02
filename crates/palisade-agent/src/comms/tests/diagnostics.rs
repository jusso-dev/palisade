//! Server-commanded collection through authenticated check-in and chunk upload.
use super::*;
use crate::admin::bundle_collect::{AgentDiagnosticsCollector, LocalPlatformCollector};
use crate::config::{AgentConfig, LoadedConfig};
use palisade_proto::comms::repo::{Command, DiagnosticsRequest, RefusalReason};
use palisade_proto::support_bundle::{
    BundleError, SupportSecretKey, open_entries_with_secret_key, open_zip_with_passphrase,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_checkin_delivers_only_tenant_encrypted_diagnostics() {
    let env = start("ABCDEFGHJKMN").await;
    let dir = data_dir("diag");
    let config = CommsConfig {
        data_dir: dir.clone(),
        enrol: Some(enrol_config(&env, "ABCDEFGHJKMN", env.server.pki.pin())),
        ..CommsConfig::default()
    };
    let (identity, store) = load_or_enrol(
        &config,
        Box::new(MemoryProtector::new().unwrap()),
        device_facts("diag-fixture").unwrap(),
        now(),
    )
    .await
    .unwrap();
    let mut ctx = context(&identity, store, &config, None, None, now()).unwrap();
    let key = SupportSecretKey::generate().unwrap();
    let other = SupportSecretKey::generate().unwrap();
    let recipient = Base64::new(key.public_key().as_bytes().to_vec()).unwrap();
    let log_dir = dir.join("logs");
    std::fs::create_dir(&log_dir).unwrap();
    let source_log = crate::logfile::RotatingFile::path(&log_dir, 0);
    std::fs::write(
        &source_log,
        concat!(
            "diag-fixture-positive-control\n",
            "Authorization: Bearer DIAG_BEARER_CANARY\n",
            "proxy http://fixture:DIAG_PROXY_CANARY@proxy.invalid/\n",
            "file /home/DIAG_USER_CANARY/app\n",
            "-----BEGIN PRIVATE KEY-----\nDIAG_KEY_CANARY\n-----END PRIVATE KEY-----\n",
        ),
    )
    .unwrap();

    // A rotated log larger than the protocol ceiling must be omitted before reading it.
    let oversized = crate::logfile::RotatingFile::path(&log_dir, 1);
    std::fs::File::create(&oversized)
        .unwrap()
        .set_len(palisade_proto::comms::repo::MAX_DIAG_BUNDLE_BYTES + 1)
        .unwrap();
    let pin = |tenant: TenantId| {
        AgentConfig::from_toml(&format!(
            "[support_bundle]\ntenant = '{}'\npublic_key = '{}'",
            tenant.0,
            key.public_key().to_text()
        ))
        .unwrap()
    };
    let mut request = DiagnosticsRequest {
        id: uuid("019a0000-0000-7000-8000-00000000f067"),
        include_policy: false,
        redact_pii: true,
        include_etl: false,
        etl_duration_s: 60,
        support_public_key: Some(recipient.clone()),
        max_size: 1024 * 1024,
        reason: Text::new("support fixture").unwrap(),
        requested_by: Text::new("operator").unwrap(),
    };
    let other_tenant = TenantId(uuid("019a0000-0000-7000-8000-00000000f068"));
    let installed = pin(identity.tenant);
    let valid = Some(recipient);
    let short = Some(Base64::new(vec![1; 31]).unwrap());
    let low_order = Some(Base64::new(vec![0; 32]).unwrap());
    let foreign = Some(Base64::new(other.public_key().as_bytes().to_vec()).unwrap());
    let denied = Some(RefusalReason::NotAllowed);
    let cap = request.max_size;
    for (install_config, command_key, max_size, refusal) in [
        (AgentConfig::default(), valid.clone(), cap, denied),
        (pin(other_tenant), valid.clone(), cap, denied),
        (installed.clone(), None, cap, denied),
        (installed.clone(), short, cap, denied),
        (installed.clone(), low_order, cap, denied),
        (installed.clone(), foreign, cap, denied),
        (
            installed.clone(),
            valid.clone(),
            128,
            Some(RefusalReason::TooLarge),
        ),
        (installed, valid, cap, None),
    ] {
        request.support_public_key = command_key;
        request.max_size = max_size;
        ctx.repo
            .as_mut()
            .unwrap()
            .set_diagnostics(Arc::new(AgentDiagnosticsCollector::new(
                LoadedConfig {
                    config: install_config,
                    source: None,
                },
                identity.tenant,
                None,
                Some(log_dir.clone()),
                Arc::new(LocalPlatformCollector { data_dir: None }),
                Arc::new(crate::platform::SystemClock),
                |k| (k == "PALISADE_REGCODE").then(|| "DIAG_REGCODE_CANARY".to_owned()),
            )));
        env.server.state.lock().unwrap().commands =
            vec![Command::CollectDiagnostics(request.clone())];
        assert!(matches!(ctx.round(now()).await, Round::Ok { .. }));
        let mut state = env.server.state.lock().unwrap();
        assert_eq!(std::mem::take(&mut state.repo_refused), refusal.as_slice());
        assert_eq!(state.repo_file.is_empty(), refusal.is_some());
    }
    let delivered = std::mem::take(&mut env.server.state.lock().unwrap().repo_file);
    assert!(delivered.len() as u64 <= request.size_limit());
    assert_eq!(
        open_entries_with_secret_key(&delivered, &other),
        Err(BundleError::Authentication)
    );
    assert_eq!(
        open_zip_with_passphrase(&delivered, "fixture passphrase"),
        Err(BundleError::WrongMode)
    );
    let entries = open_entries_with_secret_key(&delivered, &key).unwrap();
    let log_name = format!("logs/{}", crate::logfile::FILE_NAME);
    assert!(entries.iter().any(|e| e.name == log_name
        && String::from_utf8_lossy(&e.data).contains("diag-fixture-positive-control")));
    let omitted = format!("logs/{}", oversized.file_name().unwrap().to_str().unwrap());
    assert!(!entries.iter().any(|entry| entry.name == omitted));
    let manifest = entries
        .iter()
        .find(|entry| entry.name == "MANIFEST.txt")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&manifest.data)
            .contains(&format!("{omitted}: omitted for bundle size limit"))
    );
    assert!(entries.iter().any(|e| e.name == "config.txt"));
    for entry in entries {
        for canary in [
            "DIAG_BEARER_CANARY",
            "DIAG_PROXY_CANARY",
            "DIAG_USER_CANARY",
            "DIAG_KEY_CANARY",
            "DIAG_REGCODE_CANARY",
        ] {
            assert!(
                !String::from_utf8_lossy(&entry.data).contains(canary),
                "canary in {}",
                entry.name
            );
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}
