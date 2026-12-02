//! Local file collection on synthetic agent data.
#![allow(clippy::unwrap_used)]
use std::path::Path;
use std::process::{Command, Stdio};

use palisade_proto::support_bundle::{BundleError, open_entries_with_passphrase};

#[test]
fn local_cli_writes_a_decryptable_file_only_after_a_valid_recipient() {
    let dir = std::env::temp_dir().join(format!("palisade-local-bundle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let output = dir.join("diagnostics.plsb");
    let config = dir.join("agent.toml");
    std::fs::write(&config, "").unwrap();
    let agent = std::env::var_os("PALISADE_TEST_AGENT")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_palisade-agent").into());
    let run = |flag: &str, path: &Path| {
        Command::new(&agent)
            .env_clear()
            .envs(std::env::var_os("SystemRoot").map(|v| ("SystemRoot", v)))
            .env("ProgramData", &dir)
            .env("PALISADE_DATA_DIR", &dir)
            .arg("--config")
            .arg(&config)
            .arg("--support-bundle")
            .arg(&output)
            .arg(flag)
            .arg(path)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };

    let password_file = dir.join("password");
    let key_file = dir.join("public-key");
    // Eleven Unicode scalar values exceed twelve bytes.
    let short = "é".repeat(11);
    std::fs::write(&password_file, short.as_bytes()).unwrap();
    let short_result = run("--password-file", &password_file);
    assert!(!short_result.status.success());
    assert!(String::from_utf8_lossy(&short_result.stderr).contains("at least 12 characters"));
    assert!(!output.exists());
    std::fs::write(&key_file, "00".repeat(32)).unwrap();
    assert!(!run("--encrypt-key", &key_file).status.success());
    assert!(!output.exists());

    let pass = format!("{short}é");
    std::fs::write(&password_file, format!("{pass}\r\n")).unwrap();
    let result = run("--password-file", &password_file);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let delivered = std::fs::read(&output).unwrap();
    assert_eq!(
        open_entries_with_passphrase(&delivered, "another test password"),
        Err(BundleError::Authentication)
    );
    let entries = open_entries_with_passphrase(&delivered, &pass).unwrap();
    assert!(entries.iter().any(|entry| entry.name == "MANIFEST.txt"));
    std::fs::remove_dir_all(dir).unwrap();
}
