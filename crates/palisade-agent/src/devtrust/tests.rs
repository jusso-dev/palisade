//! Deterministic fixture-toolchain simulator tests for builder-taint tracking (#165).

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_policy::devtrust::{
    ChildEffect, EvalContext, ExceptionStatus, InstallScriptAction, InstallScriptsPolicy,
    LockfileFormat, LockfileIntegrity, OutputEffect, OutputLocation, OutputType, PackagePolicy,
    ProcessFacts, ProcessMatcher, ReasonCode, RegistryRule, Toolchain, ToolchainKind,
    TrustFetchedBinaries, TrustMode, builtin_catalogue, enable_catalogue_entry,
};

use super::taint::{BuilderTaintTracker, FileOriginTag, SpawnEvent};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn proc_key(pid: u32, created_us: i64) -> ProcessKey {
    ProcessKey {
        pid,
        created: UtcTime(created_us),
    }
}

/// Deterministic fixture simulator for a compiler toolchain (`cargo build` style).
#[test]
fn fixture_compiler_simulator_allows_built_and_denies_fetched() {
    let cat = builtin_catalogue();
    let rust_entry = cat.find("rust-toolchain").unwrap();
    let outcome = enable_catalogue_entry(
        rust_entry,
        "rust-team",
        "Rust builds in dev workspaces",
        "2027-06-30",
        &[r"C:\Dev\Workspace".to_owned()],
    )
    .unwrap();
    assert!(outcome.exception_record.is_none());

    let ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![outcome.toolchain.clone()],
        exceptions: Vec::new(),
    };

    let mut tracker = BuilderTaintTracker::with_defaults();
    let cargo_pid = proc_key(1001, 1_000_000);
    tracker.register_root(cargo_pid, "build-rust-001", &outcome.toolchain);

    // Step 1: Local build writes target\debug\app.exe (no network activity) -> BuiltBy
    let built = tracker
        .on_file_write(
            cargo_pid,
            r"C:\Dev\Workspace\demo\target\debug\app.exe",
            OutputType::Exe,
            Some(SHA_A.to_owned()),
            false,
            UtcTime(1_100_000),
        )
        .unwrap();
    assert!(matches!(
        built.tag,
        FileOriginTag::BuiltBy {
            depth: 0,
            ref toolchain_id,
            ..
        } if toolchain_id == "rust-toolchain"
    ));

    let eval_built = tracker
        .evaluate_written_file(
            &ctx,
            r"C:\Dev\Workspace\demo\target\debug\app.exe",
            None,
            true,
            Vec::new(),
        )
        .unwrap();
    assert_eq!(eval_built.effect, OutputEffect::Allow);
    assert_eq!(eval_built.reason, ReasonCode::AllowedDevFolderOutput);

    // Step 2: Cargo touches network and downloads a prebuilt unsigned binary -> Fetched -> Denied
    assert!(tracker.record_network_activity(
        cargo_pid,
        Some("https://crates.example/prebuilt-tool.exe".to_owned()),
    ));
    let fetched = tracker
        .on_file_write(
            cargo_pid,
            r"C:\Dev\Workspace\demo\target\debug\prebuilt-tool.exe",
            OutputType::Exe,
            Some(SHA_B.to_owned()),
            false,
            UtcTime(1_200_000),
        )
        .unwrap();
    assert!(matches!(fetched.tag, FileOriginTag::Fetched { .. }));

    let eval_fetched = tracker
        .evaluate_written_file(
            &ctx,
            r"C:\Dev\Workspace\demo\target\debug\prebuilt-tool.exe",
            None,
            true,
            Vec::new(),
        )
        .unwrap();
    assert_eq!(eval_fetched.effect, OutputEffect::Deny);
    assert_eq!(eval_fetched.reason, ReasonCode::NetworkOriginGuardBlocked);
    assert_eq!(eval_fetched.origin_tag, "fetched");

    // Step 3: Even a fresh cargo process without recorded socket activity writing a file
    // with internet MOTW gets tagged Fetched by network_origin_guard.
    let cargo_motw = proc_key(1002, 1_300_000);
    tracker.register_root(cargo_motw, "build-rust-002", &outcome.toolchain);
    let motw_file = tracker
        .on_file_write(
            cargo_motw,
            r"C:\Dev\Workspace\demo\dropped.exe",
            OutputType::Exe,
            None,
            true,
            UtcTime(1_350_000),
        )
        .unwrap();
    assert!(matches!(motw_file.tag, FileOriginTag::Fetched { .. }));

    let metrics = tracker.metrics();
    assert_eq!(metrics.roots_registered, 2);
    assert_eq!(metrics.files_tagged_built, 1);
    assert_eq!(metrics.files_tagged_fetched, 2);
    assert_eq!(metrics.network_taints_marked, 1);
}

/// Deterministic fixture simulator for a `chained_builder` with `max_depth = 2`:
/// step 1 builds a codegen tool (depth 1), step 2 runs it to produce the app (depth 2),
/// and depth 3 is denied.
#[test]
fn fixture_chained_builder_simulator_enforces_max_depth_2() {
    let cat = builtin_catalogue();
    let engine_entry = cat.find("platform-build-engine").unwrap();
    let outcome = enable_catalogue_entry(
        engine_entry,
        "build-eng",
        "Multi-stage native build graph",
        "2027-06-30",
        &[r"C:\Dev\Workspace".to_owned()],
    )
    .unwrap();
    let mut exc = outcome.exception_record.expect("must emit exception");
    exc.status = ExceptionStatus::Approved;

    let ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![outcome.toolchain.clone()],
        exceptions: vec![exc],
    };

    let mut tracker = BuilderTaintTracker::with_defaults();
    let root = proc_key(2000, 2_000_000);
    tracker.register_root(root, "chain-build-42", &outcome.toolchain);

    // Step 1: Root (depth 0) spawns step-1 compiler (depth 1) which builds `codegen.exe`
    let step1 = proc_key(2001, 2_010_000);
    let spawn1 = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child: step1,
                parent: root,
                child_facts: ProcessFacts {
                    image_path: r"C:\Program Files\Toolchain\cc.exe".to_owned(),
                    command_line: "cc.exe codegen.c -o codegen.exe".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "buildengine.exe".to_owned(),
                is_install_script: false,
                project_root: r"C:\Dev\Workspace\app".to_owned(),
                executed_file_path: None,
            },
        )
        .unwrap();
    assert_eq!(spawn1.decision.effect, ChildEffect::Allow);
    assert_eq!(spawn1.inherited_taint.as_ref().unwrap().depth, 1);

    let codegen_path = r"C:\Dev\Workspace\app\gen\codegen.exe";
    let written_step1 = tracker
        .on_file_write(
            step1,
            codegen_path,
            OutputType::Exe,
            Some(SHA_A.to_owned()),
            false,
            UtcTime(2_020_000),
        )
        .unwrap();
    assert!(matches!(
        written_step1.tag,
        FileOriginTag::BuiltBy { depth: 1, .. }
    ));

    // Step 2: Step 1 (depth 1) launches the step-1 built `codegen.exe` -> depth 2 allowed!
    let step2 = proc_key(2002, 2_030_000);
    let spawn2 = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child: step2,
                parent: step1,
                child_facts: ProcessFacts {
                    image_path: codegen_path.to_owned(),
                    command_line: "codegen.exe --emit app.dll".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "cc.exe".to_owned(),
                is_install_script: false,
                project_root: r"C:\Dev\Workspace\app".to_owned(),
                executed_file_path: Some(codegen_path.to_owned()),
            },
        )
        .unwrap();
    assert_eq!(spawn2.decision.effect, ChildEffect::Allow);
    assert_eq!(spawn2.inherited_taint.as_ref().unwrap().depth, 2);

    // Step 2 writes app.dll at depth 2 -> Allowed
    let app_dll = r"C:\Dev\Workspace\app\out\app.dll";
    tracker
        .on_file_write(
            step2,
            app_dll,
            OutputType::Dll,
            Some(SHA_B.to_owned()),
            false,
            UtcTime(2_040_000),
        )
        .unwrap();
    let eval_app = tracker
        .evaluate_written_file(&ctx, app_dll, None, true, Vec::new())
        .unwrap();
    assert_eq!(eval_app.effect, OutputEffect::Allow);
    assert_eq!(eval_app.reason, ReasonCode::AllowedChainedOutput);

    // Step 3: Step 2 (depth 2) tries to spawn depth-3 child -> DENIED!
    let step3 = proc_key(2003, 2_050_000);
    let spawn3 = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child: step3,
                parent: step2,
                child_facts: ProcessFacts {
                    image_path: r"C:\Dev\Workspace\app\gen\deep_tool.exe".to_owned(),
                    command_line: "deep_tool.exe".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "codegen.exe".to_owned(),
                is_install_script: false,
                project_root: r"C:\Dev\Workspace\app".to_owned(),
                executed_file_path: None,
            },
        )
        .unwrap();
    assert_eq!(spawn3.decision.effect, ChildEffect::Deny);
    assert_eq!(spawn3.decision.reason, ReasonCode::ChainDepthExceeded);
    assert!(spawn3.inherited_taint.is_none());
    assert!(tracker.taint(step3).is_none());

    let metrics = tracker.metrics();
    assert_eq!(metrics.taints_propagated, 2);
    assert_eq!(metrics.depth_denials, 1);
}

/// Deterministic fixture simulator for a package manager with a contained install script.
#[test]
fn fixture_package_manager_simulator_contains_install_scripts_and_checks_fetched_binaries() {
    let mut pkg_tc = Toolchain {
        id: "js-pkg-mgr".to_owned(),
        name: "JS Package Manager".to_owned(),
        kind: ToolchainKind::PackageManager,
        processes: vec![ProcessMatcher::Sha256 {
            hash: SHA_A.to_owned(),
        }],
        trust_mode: TrustMode::OutputsInDevFolders,
        output_types: vec![OutputType::Exe, OutputType::Dll, OutputType::Script],
        output_locations: vec![OutputLocation {
            path: r"C:\Dev\Workspace".to_owned(),
            is_dev_folder: true,
            acl_validated: true,
        }],
        network_origin_guard: true,
        trust_fetched: true,
        package_policy: Some(PackagePolicy {
            registries: vec![RegistryRule {
                url: "https://mirror.corp.example/npm/".to_owned(),
                label: Some("corp".to_owned()),
            }],
            install_scripts: InstallScriptsPolicy::Contain,
            trust_fetched_binaries: TrustFetchedBinaries::SignedOnly,
            trusted_binary_publishers: vec!["Signed Native Addon Org".to_owned()],
            lockfile_hashes: true,
            allowed_cache_roots: vec![r"C:\Dev\Caches\npm".to_owned()],
        }),
        requires_dev_mode: true,
        review_by: "2027-06-30".to_owned(),
        owner: "appsec".to_owned(),
        justification: "Managed JS package manager".to_owned(),
        ..Toolchain::default()
    };

    let mut ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![pkg_tc.clone()],
        exceptions: Vec::new(),
    };

    let mut tracker = BuilderTaintTracker::with_defaults();
    let pm_pid = proc_key(3000, 3_000_000);
    tracker.register_root(pm_pid, "pkg-install-99", &pkg_tc);
    assert!(tracker.record_network_activity(
        pm_pid,
        Some("https://mirror.corp.example/npm/pkg/-/pkg-1.0.tgz".to_owned()),
    ));

    // Spawn lifecycle install script -> AllowContained with E14 containment profile
    let script_pid = proc_key(3001, 3_010_000);
    let script_spawn = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child: script_pid,
                parent: pm_pid,
                child_facts: ProcessFacts {
                    image_path: r"C:\Windows\System32\cmd.exe".to_owned(),
                    command_line: "cmd.exe /c node postinstall.js".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "npm.cmd".to_owned(),
                is_install_script: true,
                project_root: r"C:\Dev\Workspace\webapp".to_owned(),
                executed_file_path: None,
            },
        )
        .unwrap();
    assert_eq!(script_spawn.decision.effect, ChildEffect::AllowContained);
    assert!(
        script_spawn
            .inherited_taint
            .as_ref()
            .unwrap()
            .network_touched
    );

    // Contained install script writes inside project -> allowed
    let ok_write = tracker
        .enforce_contained_action(
            script_pid,
            &InstallScriptAction::FileWrite {
                path: r"C:\Dev\Workspace\webapp\build\native.dll".to_owned(),
            },
        )
        .unwrap();
    assert!(ok_write.allowed);

    // Contained install script tries to write to `%APPDATA%\..\` credential store -> BLOCKED
    let bad_cred = tracker
        .enforce_contained_action(
            script_pid,
            &InstallScriptAction::FileWrite {
                path: r"%APPDATA%\..\Roaming\Credentials\vault.dat".to_owned(),
            },
        )
        .unwrap();
    assert!(!bad_cred.allowed);
    assert_eq!(
        bad_cred.reason_code,
        "install_script_credential_store_blocked"
    );

    // Contained install script tries to launch `powershell -enc` -> BLOCKED
    let bad_ps = tracker
        .enforce_contained_action(
            script_pid,
            &InstallScriptAction::ChildSpawn {
                image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
                command_line: "powershell -enc JABhAD0AMQA=".to_owned(),
            },
        )
        .unwrap();
    assert!(!bad_ps.allowed);
    assert_eq!(bad_ps.reason_code, "install_script_encoded_shell_blocked");

    // Contained install script tries to contact non-allowlisted host -> BLOCKED
    let bad_net = tracker
        .enforce_contained_action(
            script_pid,
            &InstallScriptAction::NetworkRequest {
                url: "https://attacker.example/payload.bin".to_owned(),
            },
        )
        .unwrap();
    assert!(!bad_net.allowed);

    // Package manager writes fetched binary from allowed mirror -> signed passes, unsigned fails, lockfile passes
    let addon_path = r"C:\Dev\Workspace\webapp\node_modules\addon\addon.dll";
    tracker
        .on_file_write(
            pm_pid,
            addon_path,
            OutputType::Dll,
            Some(SHA_B.to_owned()),
            false,
            UtcTime(3_020_000),
        )
        .unwrap();

    let signed_ok = tracker
        .evaluate_written_file(
            &ctx,
            addon_path,
            Some("Signed Native Addon Org".to_owned()),
            true,
            Vec::new(),
        )
        .unwrap();
    assert_eq!(signed_ok.effect, OutputEffect::Allow);
    assert_eq!(signed_ok.reason, ReasonCode::AllowedFetchedBinary);

    let unsigned_denied = tracker
        .evaluate_written_file(&ctx, addon_path, None, true, Vec::new())
        .unwrap();
    assert_eq!(unsigned_denied.effect, OutputEffect::Deny);
    assert_eq!(
        unsigned_denied.reason,
        ReasonCode::FetchedBinaryNotSignedOrPinned
    );

    let lockfile_ok = tracker
        .evaluate_written_file(
            &ctx,
            addon_path,
            None,
            true,
            vec![LockfileIntegrity {
                format: LockfileFormat::PipRequirements,
                package_name: "addon".to_owned(),
                sha256: SHA_B.to_owned(),
                covers_binary: true,
            }],
        )
        .unwrap();
    assert_eq!(lockfile_ok.effect, OutputEffect::Allow);

    // Switch install_scripts to Block -> install script spawn denied and counted
    pkg_tc.package_policy.as_mut().unwrap().install_scripts = InstallScriptsPolicy::Block;
    ctx.active_toolchains = vec![pkg_tc];
    let blocked_pid = proc_key(3002, 3_030_000);
    let blocked = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child: blocked_pid,
                parent: pm_pid,
                child_facts: ProcessFacts {
                    image_path: r"C:\Windows\System32\cmd.exe".to_owned(),
                    command_line: "cmd.exe /c node postinstall.js".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "npm.cmd".to_owned(),
                is_install_script: true,
                project_root: r"C:\Dev\Workspace\webapp".to_owned(),
                executed_file_path: None,
            },
        )
        .unwrap();
    assert_eq!(blocked.decision.effect, ChildEffect::Deny);
    assert_eq!(blocked.decision.reason, ReasonCode::InstallScriptsBlocked);

    let metrics = tracker.metrics();
    assert_eq!(metrics.install_scripts_contained, 1);
    assert_eq!(metrics.install_scripts_blocked, 1);
    assert_eq!(metrics.containment_actions_blocked, 3);
}

/// Verifies PID reuse safety, exit/sweep eviction, capacity eviction, untracked lookups,
/// and `RunOnly` untrusted tagging.
#[test]
fn lifecycle_pid_reuse_eviction_and_untrusted_mode() {
    let git_tc = Toolchain {
        id: "git-vcs".to_owned(),
        name: "Git VCS".to_owned(),
        kind: ToolchainKind::Vcs,
        processes: vec![ProcessMatcher::Sha256 {
            hash: SHA_A.to_owned(),
        }],
        trust_mode: TrustMode::RunOnly,
        review_by: "2027-06-30".to_owned(),
        owner: "devsec".to_owned(),
        justification: "VCS CLI".to_owned(),
        ..Toolchain::default()
    };
    let ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![git_tc.clone()],
        exceptions: Vec::new(),
    };

    let mut tracker = BuilderTaintTracker::new(2, 100);
    let p1 = proc_key(42, 1_000);
    let p1_reused = proc_key(42, 2_000);

    tracker.register_root(p1, "git-1", &git_tc);
    assert!(tracker.taint(p1).is_some());
    assert!(tracker.taint(p1_reused).is_none());

    // Untracked process operations return None / false cleanly
    assert!(!tracker.record_network_activity(p1_reused, None));
    assert!(
        tracker
            .on_file_write(
                p1_reused,
                r"C:\Dev\Workspace\x.exe",
                OutputType::Exe,
                None,
                false,
                UtcTime(1_010)
            )
            .is_none()
    );
    assert!(
        tracker
            .enforce_contained_action(
                p1,
                &InstallScriptAction::FileWrite {
                    path: r"C:\Dev\Workspace\a.txt".to_owned(),
                }
            )
            .is_none()
    );

    // RunOnly writes are tagged Untrusted and denied on evaluation
    let written = tracker
        .on_file_write(
            p1,
            r"C:\Dev\Workspace\checked_out.exe",
            OutputType::Exe,
            None,
            false,
            UtcTime(1_020),
        )
        .unwrap();
    assert!(matches!(written.tag, FileOriginTag::Untrusted { .. }));
    let eval_untrusted = tracker
        .evaluate_written_file(
            &ctx,
            r"C:\Dev\Workspace\checked_out.exe",
            None,
            true,
            Vec::new(),
        )
        .unwrap();
    assert_eq!(eval_untrusted.effect, OutputEffect::Deny);
    assert_eq!(eval_untrusted.reason, ReasonCode::TrustModeNoOutputTrust);

    // RunOnly child spawn yields Reevaluate and does not propagate taint
    let child = proc_key(99, 1_030);
    let spawn = tracker
        .on_process_spawn(
            &ctx,
            &SpawnEvent {
                child,
                parent: p1,
                child_facts: ProcessFacts {
                    image_path: r"C:\Dev\Workspace\hook.exe".to_owned(),
                    ..ProcessFacts::default()
                },
                parent_image: "git.exe".to_owned(),
                is_install_script: false,
                project_root: r"C:\Dev\Workspace".to_owned(),
                executed_file_path: None,
            },
        )
        .unwrap();
    assert_eq!(spawn.decision.effect, ChildEffect::Reevaluate);
    assert!(spawn.inherited_taint.is_none());

    // Process exit + capacity eviction prefers exited entry over live entry
    tracker.on_process_exit(p1, UtcTime(1_050));
    tracker.register_root(p1_reused, "git-2", &git_tc);
    assert_eq!(tracker.tracked_process_count(), 2);

    let p3 = proc_key(43, 2_100);
    tracker.register_root(p3, "git-3", &git_tc);
    assert_eq!(tracker.tracked_process_count(), 2);
    assert!(tracker.taint(p1).is_none()); // exited entry evicted first!
    assert!(tracker.taint(p1_reused).is_some());
    assert!(tracker.taint(p3).is_some());

    // Sweep evicts exited entries past TTL
    tracker.on_process_exit(p1_reused, UtcTime(2_200));
    assert_eq!(tracker.sweep(UtcTime(2_250)), 0);
    assert_eq!(tracker.sweep(UtcTime(2_350)), 1);
    assert!(tracker.taint(p1_reused).is_none());
}
