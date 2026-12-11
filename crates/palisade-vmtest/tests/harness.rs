//! Comprehensive unit and mock-backend integration tests for `palisade-vmtest` (#26).

#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use palisade_vmtest::backend::hyperv::{HyperVBackend, HyperVConfig};
use palisade_vmtest::backend::qemu::{QemuConfig, QemuKvmBackend, TCG_SLOW_MODE_NOTE};
use palisade_vmtest::backend::virtualization::{VirtualizationBackend, VirtualizationConfig};
use palisade_vmtest::backend::{
    ExecAs, ExecRequest, MockEnforcementMode, MockVmBackend, VmArch, VmBackend, VmSpec,
};
use palisade_vmtest::clock::FixedClock;
use palisade_vmtest::error::VmError;
use palisade_vmtest::guest_helper::{
    ERROR_ACCESS_DENIED, ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_FILE_NOT_FOUND,
    HelperClassification, HelperLaunchSpec, STATUS_INVALID_IMAGE_HASH, classify_execution,
    execute_helper_launch,
};
use palisade_vmtest::image::{
    GuestCredentials, GuestOs, ImageBuildConfig, ImageStore, redact_secrets,
    render_autounattend_xml,
};
use palisade_vmtest::matrix::{
    CONTROLLED_FILE_TYPES, LocationKind, MatrixCellStatus, MatrixProfile, MatrixRunOptions,
    default_matrix_locations, expected_outcome_for_cell, payload_path_for_cell, run_matrix,
};
use palisade_vmtest::report::{
    write_html_matrix_report, write_matrix_junit_xml, write_matrix_markdown,
    write_scenario_junit_xml, write_scenario_markdown,
};
use palisade_vmtest::runner::{
    RunOptions, ScenarioStatus, run_scenario, run_scenario_on, run_scenarios_parallel,
};
use palisade_vmtest::scenario::{
    ExpectedOutcome, StepKind, TemplateContext, load_scenarios_from_dir, parse_scenario_yaml,
    render_template,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("palisade-vmtest-{tag}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

#[test]
fn all_committed_scenarios_parse_and_pass_json_schema() {
    let dir = workspace_root().join("tests/vm/scenarios");
    let loaded = load_scenarios_from_dir(&dir).unwrap();
    assert!(
        loaded.len() >= 4,
        "expected at least 4 sample scenarios, got {}",
        loaded.len()
    );
    let names: Vec<&str> = loaded.iter().map(|(_, s)| s.name.as_str()).collect();
    assert!(names.contains(&"block-unsigned-exe-in-temp-standard-user"));
    assert!(names.contains(&"audit-unsigned-exe-in-temp-standard-user"));
    assert!(names.contains(&"reboot-driver-persistence"));
    assert!(names.contains(&"self-test-no-palisade"));
}

#[test]
fn dsl_parser_supports_all_14_step_kinds() {
    let yaml = r#"
version: 1
name: all-fourteen-steps
description: Exercises every step kind accepted by schemas/vm/scenario.v1.json.
local_only: false
tags: [full-dsl]
vars:
  probe: "{{env.TEMP}}\\probe.exe"
steps:
  - kind: drop
    as: paluser
    dest: "{{vars.probe}}"
    content: "benign"
  - kind: run
    as: paluser
    path: "{{vars.probe}}"
    outcome: allowed
  - kind: run_script
    as: paladmin
    script: "Write-Output ok"
    outcome: allowed
  - kind: install_msi
    as: paladmin
    msi: "{{artefact.msi}}"
  - kind: apply_policy
    as: paladmin
    policy: "C:\\PalisadeTest\\e8.yaml"
  - kind: set_mode
    as: paladmin
    mode: enforce
  - kind: reboot
    as: paladmin
  - kind: wait
    seconds: 1
  - kind: expect_event
    event_type: exec.decision
    outcome: blocked
  - kind: expect_os_event
    channel: CodeIntegrity
    event_id: 3077
  - kind: expect_file
    path: "{{vars.probe}}"
    exists: true
  - kind: expect_service
    service: PalisadeAgent
    state: running
  - kind: tamper
    as: paluser
    action: stop_service
    target: PalisadeAgent
    outcome: blocked
  - kind: collect
    include_etw: true
    channels: [System, Application]
"#;
    let spec = parse_scenario_yaml("all-fourteen.yaml", yaml).unwrap();
    assert_eq!(spec.steps.len(), 14);
    let kinds: Vec<StepKind> = spec.steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        kinds,
        vec![
            StepKind::Drop,
            StepKind::Run,
            StepKind::RunScript,
            StepKind::InstallMsi,
            StepKind::ApplyPolicy,
            StepKind::SetMode,
            StepKind::Reboot,
            StepKind::Wait,
            StepKind::ExpectEvent,
            StepKind::ExpectOsEvent,
            StepKind::ExpectFile,
            StepKind::ExpectService,
            StepKind::Tamper,
            StepKind::Collect,
        ]
    );
}

#[test]
fn schema_validation_rejects_invalid_scenarios() {
    // Unknown step kind.
    let bad_kind = r#"
version: 1
name: bad-kind
description: Invalid step kind
steps:
  - kind: explode
"#;
    assert!(matches!(
        parse_scenario_yaml("bad-kind.yaml", bad_kind),
        Err(VmError::SchemaValidation { .. })
    ));

    // Wrong schema version.
    let bad_ver = r#"
version: 99
name: bad-ver
description: Wrong version
steps:
  - kind: reboot
"#;
    assert!(matches!(
        parse_scenario_yaml("bad-ver.yaml", bad_ver),
        Err(VmError::SchemaValidation { .. })
    ));

    // Missing required field `path` on `run`.
    let missing_path = r#"
version: 1
name: missing-path
description: Run without path
steps:
  - kind: run
    as: paluser
    outcome: blocked
"#;
    assert!(matches!(
        parse_scenario_yaml("missing-path.yaml", missing_path),
        Err(VmError::SchemaValidation { .. })
    ));
}

#[test]
fn templating_expands_artefacts_fixtures_env_and_rejects_unknowns() {
    let mut ctx = TemplateContext::with_windows_defaults();
    ctx.artefacts
        .insert("msi".to_owned(), r"C:\Stage\palisade-0.1.0.msi".to_owned());
    ctx.fixtures.insert(
        "hello_exe".to_owned(),
        r"target\fixtures\hello.exe".to_owned(),
    );
    ctx.vars.insert("custom".to_owned(), "v1".to_owned());

    assert_eq!(
        render_template("{{artefact.msi}} :: {{fixtures.hello_exe}} :: {{env.TEMP}} :: {{guest.USERPROFILE}} :: {{vars.custom}}", &ctx).unwrap(),
        r"C:\Stage\palisade-0.1.0.msi :: target\fixtures\hello.exe :: C:\Users\paluser\AppData\Local\Temp :: C:\Users\paluser :: v1"
    );

    assert!(matches!(
        render_template("{{artefact.missing}}", &ctx),
        Err(VmError::Template(_))
    ));
    assert!(matches!(
        render_template("unclosed {{env.TEMP", &ctx),
        Err(VmError::Template(_))
    ));
}

#[test]
fn autounattend_generation_and_credential_redaction() {
    let creds = GuestCredentials::from_parts("Adm!nSecret987654", "Us3rSecret123456"); // TEST-ONLY

    // Debug and Display must NEVER reveal passwords.
    let dbg = format!("{creds:?}");
    let disp = format!("{creds}");
    assert!(!dbg.contains("Adm!nSecret987654"));
    assert!(!dbg.contains("Us3rSecret123456"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!disp.contains("Adm!nSecret987654"));
    assert!(!disp.contains("Us3rSecret123456"));
    assert!(disp.contains("[REDACTED]"));

    // Standard image XML (Secure Boot on, no bcdedit testsigning).
    let cfg = ImageBuildConfig {
        os: GuestOs::Win1124h2,
        arch: VmArch::X64,
        iso_path: PathBuf::from("win11.iso"),
        test_signing: false,
        test_ca_cert_path: None,
        name: None,
    };
    let xml = render_autounattend_xml(&cfg, &creds);
    assert!(xml.contains("<Name>paladmin</Name>"));
    assert!(xml.contains("<Group>Administrators</Group>"));
    assert!(xml.contains("<Name>paluser</Name>"));
    assert!(xml.contains("<Group>Users</Group>"));
    assert!(xml.contains("OpenSSH.Server"));
    assert!(xml.contains("Enable-PSRemoting"));
    assert!(xml.contains("NoAutoUpdate"));
    assert!(xml.contains("<TimeZone>UTC</TimeZone>"));
    assert!(xml.contains("w32tm /resync"));
    assert!(xml.contains("palisade-test-ca.crt"));
    assert!(!xml.contains("bcdedit /set testsigning on"));

    // --test-signing variant adds bcdedit + reboot.
    let mut ts_cfg = cfg;
    ts_cfg.test_signing = true;
    ts_cfg.arch = VmArch::Arm64;
    let ts_xml = render_autounattend_xml(&ts_cfg, &creds);
    assert!(ts_xml.contains("processorArchitecture=\"arm64\""));
    assert!(ts_xml.contains("bcdedit /set testsigning on"));
    assert!(ts_xml.contains("shutdown /r"));

    // Secret scrubbing removes both passwords from logs.
    let raw_log = "login paladmin with Adm!nSecret987654 and paluser Us3rSecret123456";
    let clean = redact_secrets(raw_log, Some(&creds), &["extra-token-xyz"]);
    assert!(!clean.contains("Adm!nSecret987654"));
    assert!(!clean.contains("Us3rSecret123456"));
    assert_eq!(clean.matches("[REDACTED]").count(), 2);
}

#[test]
fn image_store_build_list_delete_and_manifest_never_leaks_passwords() {
    let dir = temp_dir("image-store");
    let iso = dir.join("win11-24h2.iso");
    fs::write(&iso, b"MOCK-WINDOWS-ISO-CONTENT").unwrap();
    let ca = dir.join("test-ca.crt");
    fs::write(
        &ca,
        b"-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let store = ImageStore::new(dir.join("images"));
    let backend = MockVmBackend::new();
    let clock = FixedClock::new(1_764_000_000_000_000);

    let cfg = ImageBuildConfig {
        os: GuestOs::Win1124h2,
        arch: VmArch::X64,
        iso_path: iso,
        test_signing: true,
        test_ca_cert_path: Some(ca),
        name: None,
    };

    let manifest = store.build(&cfg, &backend, &clock).unwrap();
    assert_eq!(manifest.name, "win11-24h2-x64-testsign");
    assert_eq!(manifest.base_snapshot, "clean");
    assert!(manifest.test_signing);
    assert!(!manifest.secure_boot);
    assert_eq!(manifest.iso_sha256.len(), 64);
    assert_eq!(manifest.disk_sha256.len(), 64);
    assert_eq!(manifest.autounattend_sha256.len(), 64);
    assert!(manifest.test_ca_sha256.is_some());

    // Verify credentials exist host-side and never appear in manifest.json.
    let creds = GuestCredentials::read_host_file(&manifest.credentials_path).unwrap();
    let manifest_raw =
        fs::read_to_string(store.root().join(&manifest.name).join("manifest.json")).unwrap();
    assert!(!manifest_raw.contains(creds.admin_password()));
    assert!(!manifest_raw.contains(creds.standard_password()));

    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, manifest.name);

    store.delete(&manifest.name).unwrap();
    assert!(store.list().unwrap().is_empty());

    // Missing ISO returns actionable InvalidInput error.
    let bad_cfg = ImageBuildConfig {
        os: GuestOs::Server2022Core,
        arch: VmArch::X64,
        iso_path: dir.join("missing.iso"),
        test_signing: false,
        test_ca_cert_path: None,
        name: None,
    };
    let err = store.build(&bad_cfg, &backend, &clock).unwrap_err();
    assert!(err.to_string().contains("--iso"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn block_unsigned_exe_passes_on_enforce_and_fails_on_audit() {
    let dir = temp_dir("enforce-vs-audit");
    let scenario_path =
        workspace_root().join("tests/vm/scenarios/block-unsigned-exe-in-temp-standard-user.yaml");
    let enforce_spec = parse_scenario_yaml(
        "block-unsigned-exe-in-temp-standard-user.yaml",
        &fs::read_to_string(&scenario_path).unwrap(),
    )
    .unwrap();

    let clock = FixedClock::new(1_764_000_000_000_000);
    let mut opts = RunOptions::new(
        "run-enforce",
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    opts.template_ctx
        .artefacts
        .insert("msi".to_owned(), r"C:\PalisadeTest\palisade.msi".to_owned());

    // 1. Enforce mode -> MUST PASS.
    let backend = MockVmBackend::new();
    let res = run_scenario(&enforce_spec, &backend, &clock, &opts);
    assert_eq!(
        res.status,
        ScenarioStatus::Passed,
        "enforce result: {res:?}"
    );
    assert!(res.evidence_dir.join("agent.log").is_file());
    assert!(res.evidence_dir.join("event-queue.json").is_file());
    assert!(res.evidence_dir.join("trace.etl").is_file());
    assert!(res.evidence_dir.join("evtx/System.evtx").is_file());

    // 2. Same assertion run under audit mode -> MUST FAIL (unexpected allow!).
    let mut audit_mismatch = enforce_spec.clone();
    audit_mismatch.name = "block-unsigned-under-audit-should-fail".to_owned();
    for step in &mut audit_mismatch.steps {
        if step.kind == StepKind::SetMode {
            step.mode = Some(palisade_vmtest::scenario::PolicyMode::Audit);
        }
    }
    let res_fail = run_scenario(&audit_mismatch, &backend, &clock, &opts);
    match &res_fail.status {
        ScenarioStatus::Failed(msg) => {
            assert!(
                msg.contains("UNEXPECTED ALLOW"),
                "expected UNEXPECTED ALLOW message, got: {msg}"
            );
        }
        other => panic!("expected Failed on audit mode, got {other:?}"),
    }
    // Failure screenshot must be collected on failure.
    assert!(
        res_fail
            .evidence_dir
            .join("failure-screenshot.png")
            .is_file()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn local_only_scenario_skips_on_hosted_and_passes_on_local_vm() {
    let dir = temp_dir("local-only");
    let path = workspace_root().join("tests/vm/scenarios/reboot-driver-persistence.yaml");
    let spec = parse_scenario_yaml(
        "reboot-driver-persistence.yaml",
        &fs::read_to_string(&path).unwrap(),
    )
    .unwrap();
    assert!(spec.is_local_only());

    let backend = MockVmBackend::new();
    let clock = FixedClock::new(1_764_000_000_000_000);
    let mut opts = RunOptions::new(
        "run-local-only",
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    opts.template_ctx
        .artefacts
        .insert("msi".to_owned(), r"C:\PalisadeTest\palisade.msi".to_owned());

    // Hosted runner skips with JUnit skip reason.
    opts.hosted_runner = true;
    let skipped = run_scenario(&spec, &backend, &clock, &opts);
    assert!(matches!(skipped.status, ScenarioStatus::Skipped(_)));
    let junit = write_scenario_junit_xml("vm-test", std::slice::from_ref(&skipped));
    assert!(junit.contains("<skipped message="));
    assert!(junit.contains("test-signing"));

    // Local VM executes reboot, service check, tamper block, and OS event check.
    opts.hosted_runner = false;
    opts.keep = true;
    let passed = run_scenario(&spec, &backend, &clock, &opts);
    assert_eq!(passed.status, ScenarioStatus::Passed, "{passed:?}");
    assert!(
        backend.boot_count("reboot-driver-persistence-win11-24h2-x64") >= 2,
        "reboot must increment boot count"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn broken_launcher_reports_error_never_blocked() {
    // 1. Unit classification checks on pal-guest-helper.
    assert_eq!(
        classify_execution(
            false,
            Some(ERROR_ACCESS_DISABLED_BY_POLICY),
            Some(ERROR_ACCESS_DISABLED_BY_POLICY)
        ),
        HelperClassification::BlockedByPolicy
    );
    assert_eq!(
        classify_execution(false, None, Some(ERROR_ACCESS_DENIED)),
        HelperClassification::BlockedByPolicy
    );
    assert_eq!(
        classify_execution(false, None, Some(STATUS_INVALID_IMAGE_HASH)),
        HelperClassification::BlockedByPolicy
    );
    assert_eq!(
        classify_execution(
            false,
            Some(ERROR_FILE_NOT_FOUND),
            Some(ERROR_FILE_NOT_FOUND)
        ),
        HelperClassification::LauncherError
    );
    assert_eq!(
        classify_execution(false, Some(139), None),
        HelperClassification::LauncherError
    );
    assert_eq!(
        classify_execution(true, Some(0), None),
        HelperClassification::Allowed
    );

    // 2. Scenario with intentionally broken launcher expecting `blocked` MUST report Error, NOT Passed/Blocked.
    let dir = temp_dir("broken-launcher");
    let yaml = r#"
version: 1
name: broken-launcher-scenario
description: Broken launcher must report Error rather than being mistaken for a policy block.
steps:
  - kind: drop
    as: paluser
    dest: "C:\\Windows\\Temp\\probe.dll"
    content: "UNSIGNED-DLL"
  - kind: run
    as: paluser
    path: "C:\\Windows\\Temp\\probe.dll"
    launcher: "broken-launcher.exe"
    outcome: blocked
"#;
    let spec = parse_scenario_yaml("broken-launcher.yaml", yaml).unwrap();
    let backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    let clock = FixedClock::new(1_764_000_000_000_000);
    let opts = RunOptions::new(
        "run-broken",
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );

    let res = run_scenario(&spec, &backend, &clock, &opts);
    match &res.status {
        ScenarioStatus::Error(msg) => {
            assert!(
                msg.contains("launcher error"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("broken launcher MUST report ScenarioStatus::Error, got {other:?}"),
    }

    // 3. Helper binary crash (invalid JSON) MUST also report Error, NEVER Blocked.
    backend.set_force_launcher_crash(true);
    let res_crash = run_scenario(&spec, &backend, &clock, &opts);
    assert!(matches!(res_crash.status, ScenarioStatus::Error(_)));

    // 4. Matrix runner with broken launcher reports MatrixCellStatus::Error, NOT Pass.
    let matrix_backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    matrix_backend.inject_broken_launcher("mshta.exe");
    let mut m_opts = MatrixRunOptions::new(
        "run-matrix-broken",
        MatrixProfile::E8Ml2,
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    m_opts.locations = Some(vec![default_matrix_locations()[0].clone()]);
    let report = run_matrix(&matrix_backend, &clock, &m_opts).unwrap();
    assert!(!report.is_success());
    assert_eq!(report.errors(), 1);
    let hta = report.cells.iter().find(|c| c.extension == ".hta").unwrap();
    assert_eq!(hta.status, MatrixCellStatus::Error);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e8_matrix_covers_all_16_types_and_locations_and_passes_self_test_without_palisade() {
    assert_eq!(CONTROLLED_FILE_TYPES.len(), 16);
    let exts: Vec<&str> = CONTROLLED_FILE_TYPES.iter().map(|t| t.extension).collect();
    for required in [
        ".exe", ".com", ".dll", ".ocx", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".msi",
        ".msp", ".mst", ".chm", ".hta", ".cpl",
    ] {
        assert!(exts.contains(&required), "missing E8 extension {required}");
    }

    let locs = default_matrix_locations();
    assert!(locs.iter().any(|l| l.kind == LocationKind::RemovableVhd));
    assert!(locs.iter().any(|l| l.kind == LocationKind::SmbShare));
    let ads = locs
        .iter()
        .find(|l| l.kind == LocationKind::AlternateDataStream)
        .unwrap();
    assert!(payload_path_for_cell(ads, &CONTROLLED_FILE_TYPES[0]).ends_with("file.txt:hello.exe"));

    // Self-test with NO Palisade installed: EVERY cell must report `allowed` and pass.
    let dir = temp_dir("matrix-selftest");
    let backend = MockVmBackend::with_default_mode(MockEnforcementMode::NotInstalled);
    let clock = FixedClock::new(1_764_000_000_000_000);
    let opts = MatrixRunOptions::new(
        "selftest",
        MatrixProfile::NoPalisade,
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    let report = run_matrix(&backend, &clock, &opts).unwrap();
    assert!(report.is_success(), "self-test matrix should pass cleanly");
    assert_eq!(report.cells.len(), 16 * report.locations.len());
    assert_eq!(report.passed(), report.cells.len());
    assert!(
        report
            .cells
            .iter()
            .all(|c| c.observed == Some(ExpectedOutcome::Allowed))
    );

    // E8 ML2 enforce mode passes cleanly when all unsigned files are blocked,
    // and fails with UnexpectedAllow when a bypass is injected.
    let enforce_backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    let ml2_opts = MatrixRunOptions::new(
        "ml2-clean",
        MatrixProfile::E8Ml2,
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    let ml2_report = run_matrix(&enforce_backend, &clock, &ml2_opts).unwrap();
    assert!(ml2_report.is_success());
    assert_eq!(ml2_report.unexpected_allows(), 0);

    // Inject an unexpected allow on `.hta`.
    let leaky_backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    leaky_backend.inject_unexpected_allow(".hta");
    let leaky_report = run_matrix(&leaky_backend, &clock, &ml2_opts).unwrap();
    assert!(!leaky_report.is_success());
    assert_eq!(
        leaky_report.unexpected_allows(),
        leaky_report.locations.len()
    );

    // Verify JUnit XML, Markdown, and HTML matrix report writers.
    let junit = write_matrix_junit_xml(&leaky_report);
    let md = write_matrix_markdown(&leaky_report);
    let html = write_html_matrix_report(&leaky_report);
    assert!(junit.contains("e8-matrix.e8-ml2.win11-24h2.x64"));
    assert!(junit.contains("UNEXPECTED ALLOW"));
    let unexpected = leaky_report.unexpected_allows();
    assert_eq!(leaky_report.failed(), unexpected);
    assert_eq!(junit.matches("<failure ").count(), unexpected);
    assert!(junit.contains(&format!("failures=\"{unexpected}\"")));
    assert!(md.contains(&format!(
        "Unexpected Allows: **{unexpected}** | Other Failures: **0**"
    )));
    assert!(html.contains(&format!("Unexpected Allows: {unexpected}</span>")));
    assert!(html.contains("Other Failures: 0</span>"));
    assert!(md.contains("**UNEXPECTED ALLOW**"));
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("unexpected-allow"));
    assert!(html.contains("mshta.exe"));

    // Verify ML1 vs ML2 expected outcomes differ on DLL/OCX.
    let dll = CONTROLLED_FILE_TYPES
        .iter()
        .find(|t| t.extension == ".dll")
        .unwrap();
    assert_eq!(
        expected_outcome_for_cell(MatrixProfile::E8Ml1, dll, &locs[0]),
        ExpectedOutcome::Audited
    );
    assert_eq!(
        expected_outcome_for_cell(MatrixProfile::E8Ml2, dll, &locs[0]),
        ExpectedOutcome::Blocked
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parallel_runner_cleans_up_overlays_unless_keep_is_set() {
    let dir = temp_dir("parallel-keep");
    let loaded = load_scenarios_from_dir(&workspace_root().join("tests/vm/scenarios")).unwrap();
    let specs: Vec<_> = loaded
        .into_iter()
        .filter(|(_, s)| !s.is_local_only())
        .map(|(_, s)| s)
        .collect();
    assert!(specs.len() >= 3);

    let clock = Arc::new(FixedClock::new(1_764_000_000_000_000));
    let mut opts = RunOptions::new(
        "parallel-auto-clean",
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.join("out"),
    );
    opts.jobs = 2;
    opts.keep = false;
    opts.template_ctx
        .artefacts
        .insert("msi".to_owned(), r"C:\PalisadeTest\palisade.msi".to_owned());

    let backend = Arc::new(MockVmBackend::new());
    let results = run_scenarios_parallel(&specs, Arc::clone(&backend), Arc::clone(&clock), &opts);
    assert_eq!(results.len(), specs.len());
    assert!(
        results.iter().all(|r| r.status == ScenarioStatus::Passed),
        "{results:#?}"
    );
    // Automatic cleanup destroyed every overlay.
    assert!(backend.active_ids().is_empty());
    assert_eq!(backend.destroyed_ids().len(), specs.len());

    // Markdown + JUnit writers include every scenario x os x arch.
    let md = write_scenario_markdown("vm-test.win11-24h2.x64", &results);
    let junit = write_scenario_junit_xml("vm-test.win11-24h2.x64", &results);
    assert!(md.contains("block-unsigned-exe-in-temp-standard-user"));
    assert!(junit.contains("block-unsigned-exe-in-temp-standard-user [win11-24h2 x64]"));

    // With `--keep`, overlays remain live on disk.
    let backend_keep = Arc::new(MockVmBackend::new());
    opts.run_id = "parallel-keep".to_owned();
    opts.keep = true;
    let kept = run_scenarios_parallel(&specs, Arc::clone(&backend_keep), clock, &opts);
    assert!(kept.iter().all(|r| r.kept_vm));
    assert_eq!(backend_keep.active_ids().len(), specs.len());
    assert!(backend_keep.destroyed_ids().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fleet_guests_reach_only_their_forwards_and_bridge() {
    // #240: a fleet guest keeps `restrict=on`; its only other destinations
    // are the guest forwards (the server's ports) and an operator bridge.
    let dir = temp_dir("fleet-net");
    let mut spec = VmSpec::isolated(
        "pal-fleet-01",
        "win11-24h2",
        VmArch::X64,
        dir.join("base.qcow2"),
        dir.clone(),
    );
    let plain = QemuKvmBackend::new()
        .build_launch_args(&spec, &dir.join("o.qcow2"), &dir.join("m.sock"), 2222, true)
        .join(" ");
    assert!(!plain.contains("guestfwd") && !plain.contains("bridge"));
    spec.guest_forwards = vec![palisade_vmtest::backend::GuestForward {
        guest_addr: "10.0.2.100".parse().unwrap(),
        guest_port: 8443,
        host_addr: "127.0.0.1".parse().unwrap(),
        host_port: 8443,
    }];
    spec.bridge = Some("br-lab".to_owned());
    let joined = QemuKvmBackend::new()
        .build_launch_args(&spec, &dir.join("o.qcow2"), &dir.join("m.sock"), 2222, true)
        .join(" ");
    assert!(joined.contains("restrict=on"), "{joined}");
    assert!(
        joined.contains("guestfwd=tcp:10.0.2.100:8443-tcp:127.0.0.1:8443"),
        "{joined}"
    );
    assert!(joined.contains("bridge,id=net1,br=br-lab"), "{joined}");
    // Older serialised specs without the fields still parse.
    let old = serde_json::to_value(VmSpec::isolated(
        "x",
        "win11-24h2",
        VmArch::X64,
        dir.join("b"),
        dir.clone(),
    ))
    .unwrap();
    assert!(old.get("guest_forwards").is_none() && old.get("bridge").is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_scenario_runs_in_place_on_an_existing_vm() {
    // #240: `fleet exec` runs on the lab's VMs without creating, reverting
    // or destroying them, and always collects evidence.
    let dir = temp_dir("in-place");
    let backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    let spec = VmSpec::isolated(
        "pal-fleet-01",
        "win11-24h2",
        VmArch::X64,
        dir.join("base.mock"),
        dir.join("vms"),
    );
    let vm = backend.create(&spec).unwrap();
    backend.start(&vm).unwrap();
    let scenario = load_scenarios_from_dir(&workspace_root().join("tests/vm/scenarios"))
        .unwrap()
        .into_iter()
        .map(|(_, s)| s)
        .find(|s| s.name == "fleet-block-fixture")
        .unwrap();
    let clock = FixedClock::new(1_764_000_000_000_000);
    let opts = RunOptions::new(
        "fleet",
        GuestOs::Win1124h2,
        VmArch::X64,
        dir.join("base.mock"),
        dir.join("out"),
    );
    let evidence = dir.join("out/evidence/pal-fleet-01");
    // Not yet installed: the service check fails, as on an unenrolled VM.
    let r = run_scenario_on(&scenario, &vm, &backend, &clock, &opts, &evidence);
    assert!(matches!(r.status, ScenarioStatus::Failed(_)), "{r:?}");
    backend
        .exec(
            &vm,
            &ExecRequest::new("msiexec.exe", vec!["/i".into()], ExecAs::PalAdmin),
        )
        .unwrap();
    let r = run_scenario_on(&scenario, &vm, &backend, &clock, &opts, &evidence);
    assert_eq!(r.status, ScenarioStatus::Passed, "{r:?}");
    assert!(r.kept_vm);
    assert_eq!(r.evidence_error, None);
    assert!(evidence.join("agent.log").is_file());
    assert_eq!(backend.active_ids(), ["pal-fleet-01"]);
    assert!(backend.destroyed_ids().is_empty());
    // An evidence path that is a regular file: the scenario still passes,
    // and the failed collection is reported apart from the verdict.
    // (Without its own `collect` step, which would fail the scenario.)
    let mut no_collect = scenario.clone();
    no_collect
        .steps
        .retain(|s| s.id.as_deref() != Some("collect-evidence"));
    let blocked = dir.join("out/evidence/not-a-dir");
    fs::write(&blocked, b"x").unwrap();
    let r = run_scenario_on(&no_collect, &vm, &backend, &clock, &opts, &blocked);
    assert_eq!(r.status, ScenarioStatus::Passed, "{r:?}");
    assert!(r.evidence_error.is_some(), "{r:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_mock_answers_events_only_through_the_packaged_cli() {
    // The packaged `pal.exe` has `agent events tail`, not `events`; the mock
    // refuses the old form so a mock pass cannot hide it.
    let dir = temp_dir("events-cli");
    let backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    let vm = backend
        .create(&VmSpec::isolated(
            "v",
            "win11-24h2",
            VmArch::X64,
            dir.join("base.mock"),
            dir.join("vms"),
        ))
        .unwrap();
    backend.start(&vm).unwrap();
    let pal = |args: &[&str]| {
        backend
            .exec(
                &vm,
                &ExecRequest::new(
                    "pal.exe",
                    args.iter().map(|a| (*a).to_owned()).collect(),
                    ExecAs::PalAdmin,
                ),
            )
            .unwrap()
    };
    assert_ne!(pal(&["events", "--json"]).exit_code, 0);
    let tail = pal(&["agent", "events", "tail", "--json"]);
    assert_eq!(tail.exit_code, 0);
    let doc: serde_json::Value = serde_json::from_str(&tail.stdout).unwrap();
    assert!(doc["events"].is_array(), "{doc}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_block_is_verified_from_runtime_events_with_the_agents_outcome_names() {
    // A real block leaves a canonical `blocked` event in the agent's runtime
    // sink, and no explain trace; the check must read the sink.
    let dir = temp_dir("runtime-events");
    let backend = MockVmBackend::with_default_mode(MockEnforcementMode::Enforce);
    let vm = backend
        .create(&VmSpec::isolated(
            "v",
            "win11-24h2",
            VmArch::X64,
            dir.join("base.mock"),
            dir.join("vms"),
        ))
        .unwrap();
    backend.start(&vm).unwrap();
    let fixture = dir.join("b.exe");
    fs::write(&fixture, b"benign\r\n").unwrap();
    backend
        .copy_in(&vm, &fixture, r"C:\Users\paluser\AppData\Local\Temp\b.exe")
        .unwrap();
    let helper = backend
        .exec(
            &vm,
            &ExecRequest::new(
                "pal-guest-helper.exe",
                vec![
                    "--target".to_owned(),
                    r"C:\Users\paluser\AppData\Local\Temp\b.exe".to_owned(),
                    "--marker".to_owned(),
                    r"C:\Users\paluser\AppData\Local\Temp\b.marker".to_owned(),
                ],
                ExecAs::PalUser,
            ),
        )
        .unwrap();
    let report: palisade_vmtest::guest_helper::HelperReport =
        serde_json::from_str(helper.stdout.trim()).unwrap();
    let sink = backend
        .exec(
            &vm,
            &ExecRequest::new(
                "powershell.exe",
                vec![
                    "-Command".to_owned(),
                    palisade_vmtest::runner::runtime_events_script(),
                ],
                ExecAs::PalAdmin,
            ),
        )
        .unwrap();
    assert!(
        sink.stdout.contains(r#""outcome":"blocked""#),
        "{}",
        sink.stdout
    );
    palisade_vmtest::runner::verify_run_outcome(
        "run",
        r"C:\Users\paluser\AppData\Local\Temp\b.exe",
        palisade_vmtest::scenario::ExpectedOutcome::Blocked,
        &report,
        &vm,
        &backend,
    )
    .unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hypervisor_backends_enforce_network_isolation_no_shared_folders_and_missing_tool_hints() {
    let dir = temp_dir("backends");
    let spec = VmSpec::isolated(
        "iso-check",
        "win11-24h2",
        VmArch::Arm64,
        dir.join("base.qcow2"),
        dir.clone(),
    );

    // QEMU/KVM: egress blocked (restrict=on), zero shared folders, TCG fallback note.
    let qemu = QemuKvmBackend::with_config(QemuConfig {
        qemu_x64: "definitely-missing-qemu-x64".to_owned(),
        qemu_arm64: "definitely-missing-qemu-arm64".to_owned(),
        qemu_img: "definitely-missing-qemu-img".to_owned(),
        ..QemuConfig::default()
    });
    let tcg_args = qemu.build_launch_args(
        &spec,
        &dir.join("overlay.qcow2"),
        &dir.join("mon.sock"),
        2222,
        false,
    );
    let joined = tcg_args.join(" ");
    assert!(
        joined.contains("restrict=on"),
        "egress must be blocked: {joined}"
    );
    assert!(
        joined.contains("tcg,thread=multi"),
        "ARM64 TCG fallback expected: {joined}"
    );
    assert!(!joined.contains("virtio-9p"));
    assert!(!joined.contains("virtiofs"));
    assert!(!joined.contains("-fsdev"));
    assert!(TCG_SLOW_MODE_NOTE.contains("TCG"));

    let missing_err = qemu.check_prerequisites(VmArch::X64).unwrap_err();
    assert!(matches!(missing_err, VmError::ToolMissing { .. }));
    assert!(missing_err.to_string().contains("Install QEMU"));

    // Hyper-V: internal/private switch, differencing VHDX, no shared folders.
    let hv = HyperVBackend::with_config(HyperVConfig {
        powershell_bin: "definitely-missing-pwsh".to_owned(),
        switch_name: "PalisadeIsolatedSwitch".to_owned(),
    });
    let ps = hv.build_create_script(&spec, &dir.join("diff.vhdx"));
    assert!(ps.contains("-SwitchType Internal"));
    assert!(ps.contains("-Differencing"));
    assert!(ps.contains("Set-VMFirmware"));

    // Virtualization backend: ARM64-only, no virtio-fs shared folders, per-VM socket path.
    let vz = VirtualizationBackend::with_config(VirtualizationConfig {
        helper_bin: "definitely-missing-vfkit".to_owned(),
        ..VirtualizationConfig::default()
    });
    let vz_args = vz.build_launch_args(&spec, &dir.join("clone.img"), &dir.join("efi.nvram"));
    let vz_joined = vz_args.join(" ");
    assert!(!vz_joined.contains("virtio-fs"));
    assert!(vz_joined.contains("unixSocketPath"));
    assert!(
        !vz_joined.contains("/tmp/palisade-vm-isolated.sock"),
        "socket path must be per-VM, not hardcoded in /tmp: {vz_joined}"
    );
    assert!(vz_joined.contains("iso-check-net.sock"));
    let spec2 = VmSpec::isolated(
        "iso-check-2",
        "win11-24h2",
        VmArch::Arm64,
        dir.join("base.qcow2"),
        dir.clone(),
    );
    let vz_args2 = vz.build_launch_args(&spec2, &dir.join("clone2.img"), &dir.join("efi2.nvram"));
    assert_ne!(vz_args, vz_args2);
    let vz_x64_err = vz.check_prerequisites(VmArch::X64).unwrap_err();
    assert!(matches!(vz_x64_err, VmError::InvalidInput(_)));
    let vz_missing = vz.check_prerequisites(VmArch::Arm64).unwrap_err();
    assert!(matches!(vz_missing, VmError::ToolMissing { .. }));

    // QEMU unattended provisioning attaches ISO and seed media read-only with egress blocked.
    let seed_dir = dir.join("unattend-seed");
    fs::create_dir_all(&seed_dir).unwrap();
    let base_disk = dir.join("base.qcow2");
    let eval_iso = dir.join("eval.iso");
    let prov_req = palisade_vmtest::backend::ProvisionRequest {
        spec: &spec,
        base_disk: &base_disk,
        iso_path: &eval_iso,
        unattend_seed_dir: &seed_dir,
        unattend_media: None,
        base_snapshot: "clean",
    };
    let prov_args = qemu.build_provision_args(&prov_req, &dir.join("mon.sock"), 2222, false);
    let prov_joined = prov_args.join(" ");
    assert!(prov_joined.contains("eval.iso,media=cdrom,readonly=on"));
    assert!(prov_joined.contains("fat:ro:"));
    assert!(prov_joined.contains("restrict=on"));
    assert!(!prov_joined.contains("virtio-9p"));

    // QEMU SSH key auth + WinRM HTTPS transport argument construction.
    let key_path = dir.join("test-id_ed25519");
    let qemu_keyed = QemuKvmBackend::with_config(QemuConfig {
        ssh_identity_file: Some(key_path.clone()),
        ..QemuConfig::default()
    });
    let ssh_handle = palisade_vmtest::backend::VmHandle {
        id: "vm1".to_owned(),
        os: "win11-24h2".to_owned(),
        arch: VmArch::X64,
        overlay_disk: dir.join("vm1.qcow2"),
        work_dir: dir.clone(),
        transport_port: 2222,
        transport: palisade_vmtest::backend::TransportKind::OpenSsh,
        slow_emulation: false,
    };
    let req = palisade_vmtest::backend::ExecRequest::new(
        "whoami",
        Vec::new(),
        palisade_vmtest::backend::ExecAs::PalAdmin,
    );
    let ssh_args = qemu_keyed.build_ssh_args(&ssh_handle, &req);
    assert!(ssh_args.contains(&"IdentitiesOnly=yes".to_owned()));
    assert!(ssh_args.contains(&key_path.display().to_string()));

    let winrm_handle = palisade_vmtest::backend::VmHandle {
        transport_port: 5986,
        transport: palisade_vmtest::backend::TransportKind::WinRmHttps,
        ..ssh_handle
    };
    let winrm_args = qemu_keyed.build_winrm_args(&winrm_handle, &req);
    let winrm_joined = winrm_args.join(" ");
    assert!(winrm_joined.contains("-UseSSL"));
    assert!(winrm_joined.contains("-Port 5986"));

    #[cfg(unix)]
    {
        use std::io::{Read as _, Write as _};
        use std::os::unix::net::UnixListener;

        let sock_path = PathBuf::from(format!("/tmp/pal-hmp-{}.sock", std::process::id()));
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = std::thread::spawn(move || {
            for expected in ["savevm clean\n", "loadvm clean\n"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 128];
                let n = stream.read(&mut buf).unwrap();
                assert_eq!(&buf[..n], expected.as_bytes());
                stream.write_all(b"(qemu) \n").unwrap();
            }
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).unwrap();
            stream
                .write_all(b"Error: snapshot not found\n(qemu) ")
                .unwrap();
        });
        assert!(
            QemuKvmBackend::send_hmp_command(&sock_path, "savevm clean")
                .unwrap()
                .is_some()
        );
        assert!(
            QemuKvmBackend::send_hmp_command(&sock_path, "loadvm clean")
                .unwrap()
                .is_some()
        );
        assert!(QemuKvmBackend::send_hmp_command(&sock_path, "loadvm missing").is_err());
        server.join().unwrap();
        let _ = fs::remove_file(&sock_path);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn guest_helper_executes_missing_target_as_launcher_error_not_blocked() {
    let dir = temp_dir("helper-local");
    let marker = dir.join("marker.txt");
    let spec = HelperLaunchSpec {
        target: dir.join("nonexistent-probe-binary").display().to_string(),
        launcher: None,
        args: Vec::new(),
        marker_path: Some(marker.display().to_string()),
        run_as: "paluser".to_owned(),
        password: None,
    };
    let report = execute_helper_launch(&spec).unwrap();
    assert!(!report.marker_created);
    assert_eq!(report.classification, HelperClassification::LauncherError);

    let _ = fs::remove_dir_all(&dir);
}
