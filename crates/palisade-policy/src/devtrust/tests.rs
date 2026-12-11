//! Comprehensive unit, acceptance, and property tests for `devtrust` (#165).

use proptest::prelude::*;

use super::catalogue::{
    CATALOGUE_VERSION, EnableError, ToolchainFamily, builtin_catalogue, enable_catalogue_entry,
};
use super::evaluate::{
    ChildEffect, ChildSpawnFacts, EvalContext, OutputEffect, OutputFacts, OutputOrigin,
    ProcessFacts, ReasonCode, evaluate_interpreter_restrictions, evaluate_toolchain_child,
    evaluate_toolchain_output, matches_process_matcher,
};
use super::model::{
    BlocklistExceptionRecord, DEFAULT_CHAIN_MAX_DEPTH, ExceptionStatus, InterpreterAction,
    InterpreterRestriction, LintSeverity, MAX_CHAIN_MAX_DEPTH, OutputLocation, OutputType,
    ProcessMatcher, Toolchain, ToolchainKind, TrustMode, VersionBound, is_valid_sha256_hex,
    normalize_win_path, validate_toolchain,
};
use super::package_policy::{
    InstallScriptAction, InstallScriptContainment, InstallScriptsPolicy, LockfileFormat,
    LockfileIntegrity, PackagePolicy, RegistryCheck, RegistryRule, ShimKind, TrustFetchedBinaries,
    check_install_script_action, check_registry_access, evaluate_project_local_shim,
    ignore_scripts_flag, is_project_local_shim, verify_lockfile_hash,
};
use super::propose::{AuditObservation, ObservedChild, ObservedOutput, propose_toolchains};

const VALID_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ALT_SHA: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn valid_cargo_toolchain() -> Toolchain {
    Toolchain {
        id: "rust-cargo".to_owned(),
        name: "Rust Cargo".to_owned(),
        kind: ToolchainKind::Compiler,
        processes: vec![ProcessMatcher::PublisherProduct {
            publisher: "Rust Project Developers".to_owned(),
            product: "Cargo Package Builder".to_owned(),
            min_version: Some(VersionBound::new(1, 80, 0, 0)),
        }],
        trust_mode: TrustMode::OutputsInDevFolders,
        max_depth: DEFAULT_CHAIN_MAX_DEPTH,
        output_types: OutputType::default_types(),
        output_locations: Vec::new(),
        trusted_children: Vec::new(),
        network_origin_guard: true,
        trust_fetched: false,
        package_policy: None,
        interpreter_restrictions: Vec::new(),
        requires_dev_mode: true,
        blocklist_conflict: false,
        review_by: "2027-06-01".to_owned(),
        owner: "platform-dev-sec".to_owned(),
        justification: "Approved Rust compiler toolchain for dev boxes".to_owned(),
    }
}

fn valid_pkg_manager_toolchain() -> Toolchain {
    Toolchain {
        id: "js-pkg-mgr".to_owned(),
        name: "JavaScript Package Manager".to_owned(),
        kind: ToolchainKind::PackageManager,
        processes: vec![ProcessMatcher::Sha256 {
            hash: VALID_SHA.to_owned(),
        }],
        trust_mode: TrustMode::OutputsInDevFolders,
        max_depth: DEFAULT_CHAIN_MAX_DEPTH,
        output_types: vec![OutputType::Exe, OutputType::Dll, OutputType::Script],
        output_locations: vec![OutputLocation {
            path: r"C:\Dev\Workspace".to_owned(),
            is_dev_folder: true,
            acl_validated: true,
        }],
        trusted_children: Vec::new(),
        network_origin_guard: true,
        trust_fetched: true,
        package_policy: Some(PackagePolicy {
            registries: vec![RegistryRule {
                url: "https://packages.corp.example/npm/".to_owned(),
                label: Some("corp-mirror".to_owned()),
            }],
            install_scripts: InstallScriptsPolicy::Contain,
            trust_fetched_binaries: TrustFetchedBinaries::SignedOnly,
            trusted_binary_publishers: vec!["Trusted Addon Publisher".to_owned()],
            lockfile_hashes: true,
            allowed_cache_roots: vec![r"C:\Dev\Caches\npm".to_owned()],
        }),
        interpreter_restrictions: vec![InterpreterRestriction {
            interpreter: "cmd.exe".to_owned(),
            action: InterpreterAction::AllowListedArgsOnly,
            allowed_arg_prefixes: vec!["/c cargo".to_owned(), "/c node-gyp".to_owned()],
            denied_arg_tokens: vec!["powershell".to_owned(), "certutil".to_owned()],
        }],
        requires_dev_mode: true,
        blocklist_conflict: false,
        review_by: "2027-06-01".to_owned(),
        owner: "appsec".to_owned(),
        justification: "Scoped JS package manager with internal registry".to_owned(),
    }
}

#[test]
fn enum_tokens_and_version_parsing() {
    let kinds = [
        (ToolchainKind::Compiler, "compiler"),
        (ToolchainKind::Linker, "linker"),
        (ToolchainKind::BuildEngine, "build_engine"),
        (ToolchainKind::PackageManager, "package_manager"),
        (ToolchainKind::TestRunner, "test_runner"),
        (ToolchainKind::Ide, "ide"),
        (ToolchainKind::LanguageRuntime, "language_runtime"),
        (ToolchainKind::Vcs, "vcs"),
        (ToolchainKind::ContainerCli, "container_cli"),
        (ToolchainKind::Other, "other"),
    ];
    for (kind, expected) in kinds {
        assert_eq!(kind.as_str(), expected);
    }

    let modes = [
        (TrustMode::RunOnly, "run_only"),
        (TrustMode::OutputsEphemeral, "outputs_ephemeral"),
        (TrustMode::OutputsInDevFolders, "outputs_in_dev_folders"),
        (TrustMode::ChildrenReevaluate, "children_reevaluate"),
        (TrustMode::ChildrenTrustedWithin, "children_trusted_within"),
        (TrustMode::ChainedBuilder, "chained_builder"),
    ];
    for (mode, expected) in modes {
        assert_eq!(mode.as_str(), expected);
    }

    assert_eq!(
        VersionBound::parse("1"),
        Some(VersionBound::new(1, 0, 0, 0))
    );
    assert_eq!(
        VersionBound::parse("1.80"),
        Some(VersionBound::new(1, 80, 0, 0))
    );
    assert_eq!(
        VersionBound::parse("14.38.33130.1"),
        Some(VersionBound::new(14, 38, 33130, 1))
    );
    assert_eq!(
        VersionBound::new(14, 38, 33130, 1).to_string(),
        "14.38.33130.1"
    );
    assert_eq!(VersionBound::parse(""), None);
    assert_eq!(VersionBound::parse("1.2.3.4.5"), None);
    assert_eq!(VersionBound::parse("1..2"), None);
    assert_eq!(VersionBound::parse("1.abc"), None);

    assert!(is_valid_sha256_hex(VALID_SHA));
    assert!(!is_valid_sha256_hex("short"));
    assert!(!is_valid_sha256_hex(&"z".repeat(64)));

    assert_eq!(
        normalize_win_path("C:/Dev//Workspace///"),
        r"c:\dev\workspace"
    );
    assert_eq!(normalize_win_path("C:\\"), r"c:\");
}

#[test]
fn validate_toolchain_accepts_valid_and_emits_expected_warnings() {
    let tc = valid_cargo_toolchain();
    let report = validate_toolchain(&tc);
    assert!(report.is_valid());
    assert_eq!(report.warning_count(), 0);

    // Valid package manager toolchain validates cleanly (warns only on Script output)
    let pm_ok = valid_pkg_manager_toolchain();
    let pm_ok_report = validate_toolchain(&pm_ok);
    assert!(pm_ok_report.is_valid());
    assert_eq!(pm_ok_report.warning_count(), 1);

    // JSON round-trip with defaults
    let json = serde_json::to_string(&tc).unwrap();
    let decoded: Toolchain = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, tc);

    // Minimal JSON triggers serde defaults
    let min_json = r#"{
        "id": "min-tool",
        "name": "Min Tool",
        "kind": "compiler",
        "processes": [{"kind": "sha256", "hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],
        "review_by": "2027-05-01",
        "owner": "devsec",
        "justification": "needed"
    }"#;
    let min_tc: Toolchain = serde_json::from_str(min_json).unwrap();
    assert_eq!(min_tc.trust_mode, TrustMode::ChildrenReevaluate);
    assert_eq!(min_tc.max_depth, DEFAULT_CHAIN_MAX_DEPTH);
    assert!(min_tc.network_origin_guard);
    assert!(min_tc.requires_dev_mode);
    assert_eq!(min_tc.output_types, vec![OutputType::Exe, OutputType::Dll]);

    // Script + MSI + disabled network_origin_guard + blocklist_conflict emit warnings only
    let mut warn_tc = valid_cargo_toolchain();
    warn_tc.output_types = vec![OutputType::Exe, OutputType::Script, OutputType::Msi];
    warn_tc.network_origin_guard = false;
    warn_tc.blocklist_conflict = true;
    let warn_report = validate_toolchain(&warn_tc);
    assert!(warn_report.is_valid());
    assert_eq!(warn_report.warning_count(), 4);
    assert!(
        warn_report
            .issues
            .iter()
            .all(|i| i.severity == LintSeverity::Warning)
    );
}

#[test]
fn validate_toolchain_rejects_invalid_fields_and_matchers() {
    let bad = Toolchain {
        id: "BAD ID!".to_owned(),
        review_by: "2027/01/01".to_owned(),
        max_depth: MAX_CHAIN_MAX_DEPTH + 1,
        trust_fetched: true,
        package_policy: Some(PackagePolicy {
            registries: vec![RegistryRule {
                url: "http://insecure.example".to_owned(),
                label: None,
            }],
            install_scripts: InstallScriptsPolicy::Allow,
            trust_fetched_binaries: TrustFetchedBinaries::Allow,
            trusted_binary_publishers: Vec::new(),
            lockfile_hashes: false,
            allowed_cache_roots: vec![r"..\escape".to_owned()],
        }),
        output_locations: vec![
            OutputLocation {
                path: "relative.exe".to_owned(),
                is_dev_folder: false,
                acl_validated: true,
            },
            OutputLocation {
                path: r"C:\BuildOut".to_owned(),
                is_dev_folder: false,
                acl_validated: false,
            },
        ],
        interpreter_restrictions: vec![InterpreterRestriction {
            interpreter: "   ".to_owned(),
            action: InterpreterAction::Deny,
            allowed_arg_prefixes: Vec::new(),
            denied_arg_tokens: Vec::new(),
        }],
        ..Toolchain::default()
    };

    let report = validate_toolchain(&bad);
    assert!(!report.is_valid());
    let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
    for expected in [
        "invalid_id",
        "empty_name",
        "empty_owner",
        "empty_justification",
        "invalid_review_by",
        "empty_processes",
        "max_depth_exceeded",
        "invalid_output_location",
        "unvalidated_external_output_location",
        "trust_fetched_non_package_manager",
        "package_policy_non_package_manager",
        "invalid_registry_url",
        "uncontained_install_scripts",
        "trust_unsigned_fetched_binaries",
        "invalid_cache_root",
        "empty_interpreter_name",
    ] {
        assert!(
            codes.contains(&expected),
            "missing expected code {expected}: {codes:?}"
        );
    }

    // Bad ISO date variants (non-numeric year/month/day)
    let mut bad_date = valid_cargo_toolchain();
    bad_date.review_by = "abcd-01-01".to_owned();
    assert!(!validate_toolchain(&bad_date).is_valid());
    bad_date.review_by = "2027-xx-01".to_owned();
    assert!(!validate_toolchain(&bad_date).is_valid());
    bad_date.review_by = "2027-01-xx".to_owned();
    assert!(!validate_toolchain(&bad_date).is_valid());
    bad_date.review_by = "2027-13-01".to_owned();
    assert!(!validate_toolchain(&bad_date).is_valid());

    // Process matcher rejections: bare filenames, traversal, unprotected paths, missing ACL, bad hashes
    let mut m_tc = valid_cargo_toolchain();
    m_tc.processes = vec![
        ProcessMatcher::PublisherProduct {
            publisher: " ".to_owned(),
            product: "".to_owned(),
            min_version: None,
        },
        ProcessMatcher::Sha256 {
            hash: "not-a-hash".to_owned(),
        },
        ProcessMatcher::ProtectedPath {
            path: "cl.exe".to_owned(),
            acl_validated: false,
        },
        ProcessMatcher::ProtectedPath {
            path: r"%ProgramFiles%\..\evil\cl.exe".to_owned(),
            acl_validated: true,
        },
        ProcessMatcher::ProtectedPath {
            path: r"C:\Users\alice\Downloads\cl.exe".to_owned(),
            acl_validated: true,
        },
        ProcessMatcher::DevFolderPath {
            path: "cargo.exe".to_owned(),
            dev_folder_root: r"C:\Dev".to_owned(),
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Dev\..\Outside\cargo.exe".to_owned(),
            dev_folder_root: r"C:\Dev".to_owned(),
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Other\cargo.exe".to_owned(),
            dev_folder_root: r"C:\Dev".to_owned(),
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Dev".to_owned(),
            dev_folder_root: r"C:\Dev".to_owned(),
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Other\tool.exe".to_owned(),
            dev_folder_root: "".to_owned(),
        },
    ];
    let m_report = validate_toolchain(&m_tc);
    assert!(!m_report.is_valid());
    let m_codes: Vec<&str> = m_report.issues.iter().map(|i| i.code.as_str()).collect();
    for expected in [
        "empty_publisher",
        "empty_product",
        "invalid_sha256",
        "bare_filename_rejected",
        "missing_acl_validation",
        "path_traversal_rejected",
        "unprotected_path_rejected",
        "outside_dev_folder",
    ] {
        assert!(
            m_codes.contains(&expected),
            "missing {expected} in {m_codes:?}"
        );
    }

    // Valid protected path & dev folder path (including drive-root dev folder) pass validation
    let mut ok_paths = valid_cargo_toolchain();
    ok_paths.processes = vec![
        ProcessMatcher::ProtectedPath {
            path: r"%ProgramFiles%\Toolchain\bin\cc.exe".to_owned(),
            acl_validated: true,
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Dev\Tools\cargo.exe".to_owned(),
            dev_folder_root: r"C:\Dev".to_owned(),
        },
        ProcessMatcher::DevFolderPath {
            path: r"D:\cargo.exe".to_owned(),
            dev_folder_root: r"D:\".to_owned(),
        },
    ];
    assert!(validate_toolchain(&ok_paths).is_valid());

    // ChainedBuilder with max_depth=0 rejected
    let mut zero_chain = valid_cargo_toolchain();
    zero_chain.trust_mode = TrustMode::ChainedBuilder;
    zero_chain.max_depth = 0;
    assert!(
        validate_toolchain(&zero_chain)
            .issues
            .iter()
            .any(|i| i.code == "chained_builder_zero_depth")
    );

    // ChildrenTrustedWithin with empty trusted_children and missing interpreter restrictions
    let mut ctw = valid_cargo_toolchain();
    ctw.trust_mode = TrustMode::ChildrenTrustedWithin;
    let ctw_report = validate_toolchain(&ctw);
    assert!(!ctw_report.is_valid());
    assert!(
        ctw_report
            .issues
            .iter()
            .any(|i| i.code == "empty_trusted_children")
    );
    assert!(
        ctw_report
            .issues
            .iter()
            .any(|i| i.code == "missing_interpreter_restrictions")
    );
    ctw.trusted_children = vec![ProcessMatcher::Sha256 {
        hash: VALID_SHA.to_owned(),
    }];
    assert!(validate_toolchain(&ctw).is_valid());

    // PackageManager with trust_fetched=true and no package_policy -> error
    let mut pm_no_policy = valid_cargo_toolchain();
    pm_no_policy.kind = ToolchainKind::PackageManager;
    pm_no_policy.trust_fetched = true;
    assert!(
        validate_toolchain(&pm_no_policy)
            .issues
            .iter()
            .any(|i| i.code == "trust_fetched_requires_package_policy")
    );

    // PackagePolicy warnings: empty registries and signed_only without publishers/lockfile
    let mut pm_empty = valid_pkg_manager_toolchain();
    pm_empty.package_policy = Some(PackagePolicy::default());
    let pm_report = validate_toolchain(&pm_empty);
    assert!(pm_report.is_valid());
    assert!(
        pm_report
            .issues
            .iter()
            .any(|i| i.code == "empty_registry_allowlist")
    );
    assert!(
        pm_report
            .issues
            .iter()
            .any(|i| i.code == "signed_only_without_publishers")
    );
}

#[test]
fn package_policy_registries_lockfiles_containment_and_shims() {
    let policy = valid_pkg_manager_toolchain().package_policy.unwrap();

    // Registry allowlist
    assert!(matches!(
        check_registry_access(
            &policy,
            "https://packages.corp.example/npm/pkg/-/pkg-1.0.tgz"
        ),
        RegistryCheck::Allowed { .. }
    ));
    assert!(matches!(
        check_registry_access(&policy, "https://packages.corp.example/npm/"),
        RegistryCheck::Allowed { .. }
    ));
    assert!(matches!(
        check_registry_access(&policy, "https://evil.registry.example/pkg.tgz"),
        RegistryCheck::Disallowed { .. }
    ));
    assert!(matches!(
        check_registry_access(&policy, "http://packages.corp.example/npm/pkg"),
        RegistryCheck::Disallowed { .. }
    ));
    assert!(matches!(
        check_registry_access(&policy, "https://user:pass@packages.corp.example/npm/"),
        RegistryCheck::Disallowed { .. }
    ));
    assert!(matches!(
        check_registry_access(&policy, "https://"),
        RegistryCheck::Disallowed { .. }
    ));
    assert!(matches!(
        check_registry_access(
            &PackagePolicy::default(),
            "https://packages.corp.example/npm/"
        ),
        RegistryCheck::Disallowed { .. }
    ));

    // Registry rule without trailing slash
    let no_slash = PackagePolicy {
        registries: vec![RegistryRule {
            url: "https://mirror.corp.example".to_owned(),
            label: None,
        }],
        ..PackagePolicy::default()
    };
    assert!(matches!(
        check_registry_access(&no_slash, "https://mirror.corp.example/pkg"),
        RegistryCheck::Allowed { .. }
    ));

    // Malformed registry rule in allowlist is safely skipped
    let bad_rule = PackagePolicy {
        registries: vec![RegistryRule {
            url: "http://not-https.example".to_owned(),
            label: None,
        }],
        ..PackagePolicy::default()
    };
    assert!(matches!(
        check_registry_access(&bad_rule, "https://mirror.corp.example/pkg"),
        RegistryCheck::Disallowed { .. }
    ));

    // Lockfile hash verification
    assert!(LockfileFormat::PipRequirements.directly_hashes_native_binaries());
    assert!(!LockfileFormat::CargoLock.directly_hashes_native_binaries());
    assert!(!LockfileFormat::PackageLockJson.directly_hashes_native_binaries());

    let entries = vec![
        LockfileIntegrity {
            format: LockfileFormat::CargoLock,
            package_name: "foo".to_owned(),
            sha256: VALID_SHA.to_owned(),
            covers_binary: false,
        },
        LockfileIntegrity {
            format: LockfileFormat::PipRequirements,
            package_name: "native-wheel".to_owned(),
            sha256: ALT_SHA.to_owned(),
            covers_binary: true,
        },
    ];
    assert!(!verify_lockfile_hash(&policy, &entries, VALID_SHA));
    assert!(verify_lockfile_hash(&policy, &entries, ALT_SHA));
    assert!(!verify_lockfile_hash(&policy, &entries, "bad-hash"));
    assert!(!verify_lockfile_hash(
        &PackagePolicy::default(),
        &entries,
        ALT_SHA
    ));

    // Ignore-scripts CLI flags
    assert_eq!(
        ignore_scripts_flag(r"C:\Tools\npm.cmd"),
        Some("--ignore-scripts")
    );
    assert_eq!(ignore_scripts_flag("pnpm.exe"), Some("--ignore-scripts"));
    assert_eq!(ignore_scripts_flag("pip3.exe"), Some("--only-binary=:all:"));
    assert_eq!(ignore_scripts_flag("custom-pm.exe"), None);

    // Acceptance criterion: JS package install script under `contain`
    // cannot write to `%APPDATA%\..\` credential stores or launch `powershell -enc`
    let containment = InstallScriptContainment::from_policy(r"C:\Dev\Workspace\app", &policy);

    let cred_write = check_install_script_action(
        &containment,
        &InstallScriptAction::FileWrite {
            path: r"%APPDATA%\..\Local\Credentials\tokens.dat".to_owned(),
        },
    );
    assert!(!cred_write.allowed);
    assert_eq!(
        cred_write.reason_code,
        "install_script_credential_store_blocked"
    );

    let traversal_write = check_install_script_action(
        &containment,
        &InstallScriptAction::FileWrite {
            path: r"C:\Dev\Workspace\app\..\..\Windows\evil.dll".to_owned(),
        },
    );
    assert!(!traversal_write.allowed);
    assert_eq!(
        traversal_write.reason_code,
        "install_script_traversal_blocked"
    );

    let outside_write = check_install_script_action(
        &containment,
        &InstallScriptAction::FileWrite {
            path: r"C:\Users\dev\Desktop\drop.exe".to_owned(),
        },
    );
    assert!(!outside_write.allowed);
    assert_eq!(
        outside_write.reason_code,
        "install_script_write_outside_scope"
    );

    let ok_proj_write = check_install_script_action(
        &containment,
        &InstallScriptAction::FileWrite {
            path: r"C:\Dev\Workspace\app\build\addon.node".to_owned(),
        },
    );
    assert!(ok_proj_write.allowed);

    let ok_cache_write = check_install_script_action(
        &containment,
        &InstallScriptAction::FileWrite {
            path: r"C:\Dev\Caches\npm\cache.bin".to_owned(),
        },
    );
    assert!(ok_cache_write.allowed);

    let ps_enc = check_install_script_action(
        &containment,
        &InstallScriptAction::ChildSpawn {
            image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
            command_line: "powershell -enc SQBFAFgA".to_owned(),
        },
    );
    assert!(!ps_enc.allowed);
    assert_eq!(ps_enc.reason_code, "install_script_encoded_shell_blocked");

    let ok_child = check_install_script_action(
        &containment,
        &InstallScriptAction::ChildSpawn {
            image: r"C:\Dev\Tools\node-gyp.exe".to_owned(),
            command_line: "node-gyp rebuild".to_owned(),
        },
    );
    assert!(ok_child.allowed);

    let ps_plain = check_install_script_action(
        &containment,
        &InstallScriptAction::ChildSpawn {
            image: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
            command_line: "powershell -NoProfile -File build.ps1".to_owned(),
        },
    );
    assert!(ps_plain.allowed);

    let ok_net = check_install_script_action(
        &containment,
        &InstallScriptAction::NetworkRequest {
            url: "https://packages.corp.example/npm/addon.tgz".to_owned(),
        },
    );
    assert!(ok_net.allowed);

    let bad_net = check_install_script_action(
        &containment,
        &InstallScriptAction::NetworkRequest {
            url: "https://exfil.attacker.example/steal".to_owned(),
        },
    );
    assert!(!bad_net.allowed);
    assert_eq!(bad_net.reason_code, "install_script_network_blocked");

    // Project-local tool shims
    assert_eq!(
        is_project_local_shim(r"C:\Dev\app\node_modules\.bin\eslint.cmd"),
        Some(ShimKind::NodeModulesBin)
    );
    assert_eq!(
        is_project_local_shim(r"C:\Dev\app\.venv\Scripts\pytest.exe"),
        Some(ShimKind::PythonVenvScripts)
    );
    assert_eq!(
        is_project_local_shim(r"C:\Dev\app\target\debug\mytool.exe"),
        Some(ShimKind::CargoTargetDebug)
    );
    assert_eq!(
        is_project_local_shim(r"C:\Dev\app\target\release\mytool.exe"),
        Some(ShimKind::CargoTargetRelease)
    );
    assert_eq!(
        is_project_local_shim(r"C:\Dev\app\..\node_modules\.bin\eslint.cmd"),
        None
    );
    assert_eq!(is_project_local_shim(r"C:\Dev\app\bin\plain.exe"), None);

    let covered =
        evaluate_project_local_shim(r"C:\Dev\app\target\debug\app.exe", true, true).unwrap();
    assert!(covered.covered);
    let no_dev =
        evaluate_project_local_shim(r"C:\Temp\app\target\debug\app.exe", true, false).unwrap();
    assert!(!no_dev.covered);
    let no_creator =
        evaluate_project_local_shim(r"C:\Dev\app\target\debug\app.exe", false, true).unwrap();
    assert!(!no_creator.covered);
    assert!(evaluate_project_local_shim(r"C:\Dev\app\bin\plain.exe", true, true).is_none());
}

#[test]
fn builtin_catalogue_covers_all_10_families_and_blocklist_exceptions() {
    let cat = builtin_catalogue();
    assert_eq!(cat.version, CATALOGUE_VERSION);

    // All 10 families must have at least one curated entry
    for family in ToolchainFamily::ALL {
        assert!(!family.as_str().is_empty());
        assert!(
            !cat.by_family(family).is_empty(),
            "catalogue missing family {:?}",
            family
        );
    }

    // All catalogue templates must validate cleanly
    for entry in &cat.entries {
        let rep = validate_toolchain(&entry.template);
        assert!(
            rep.is_valid(),
            "catalogue entry {} failed validation: {:?}",
            entry.id,
            rep.issues
        );
        assert!(!entry.risk_notes.is_empty());
        assert!(!entry.ism_controls.is_empty());
    }

    // ISM-1544 blocklist conflicts must include build engine, .NET host, interactive REPL, and WSL
    let conflict_ids: Vec<&str> = cat
        .blocklist_conflicts()
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    for id in [
        "platform-build-engine",
        "dotnet-sdk-host",
        "interactive-compiler-repl",
        "wsl-subsystem-bridge",
    ] {
        assert!(
            conflict_ids.contains(&id),
            "expected blocklist conflict for {id}"
        );
    }

    // Acceptance criterion: enabling build-engine catalogue entry creates a pending exception record
    let build_engine = cat.find("platform-build-engine").unwrap();
    let outcome = enable_catalogue_entry(
        build_engine,
        "build-team",
        "Required for compiling native platform components",
        "2027-06-30",
        &[r"C:\Dev\Workspaces".to_owned()],
    )
    .unwrap();
    let exc = outcome
        .exception_record
        .expect("must emit exception record");
    assert_eq!(exc.exception_id, "exc-blocklist-platform-build-engine");
    assert_eq!(exc.ism_control, "ISM-1544");
    assert_eq!(exc.status, ExceptionStatus::PendingApproval);
    assert!(exc.requires_approval);

    // Enabling a non-conflicting entry (Rust toolchain) emits no exception record
    let rust_entry = cat.find("rust-toolchain").unwrap();
    let rust_outcome = enable_catalogue_entry(
        rust_entry,
        "rust-team",
        "Rust workspace builds",
        "2027-06-30",
        &[r"C:\Dev\Workspaces".to_owned()],
    )
    .unwrap();
    assert!(rust_outcome.exception_record.is_none());

    // Invalid governance metadata returns EnableError::ValidationFailed
    let err = enable_catalogue_entry(rust_entry, "", "", "bad-date", &[]).unwrap_err();
    assert!(matches!(err, EnableError::ValidationFailed(_)));
    assert!(err.to_string().contains("failed to enable toolchain"));
}

#[test]
fn evaluate_outputs_covers_cargo_acceptance_and_all_modes() {
    let cargo = valid_cargo_toolchain();
    let mut ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![cargo],
        exceptions: Vec::new(),
    };

    // Acceptance criterion: cargo build output in workspace runs
    let built_bin = OutputFacts {
        toolchain_id: "rust-cargo".to_owned(),
        path: r"C:\Dev\Workspace\proj\target\debug\app.exe".to_owned(),
        output_type: OutputType::Exe,
        sha256: Some(VALID_SHA.to_owned()),
        signer_publisher: None,
        origin: OutputOrigin::Built {
            builder_id: "b-1".to_owned(),
            depth: 0,
        },
        network_touched: false,
        created_by_matches: true,
        in_dev_folder: true,
        lockfile_entries: Vec::new(),
    };
    let ok = evaluate_toolchain_output(&ctx, &built_bin);
    assert_eq!(ok.effect, OutputEffect::Allow);
    assert_eq!(ok.reason, ReasonCode::AllowedDevFolderOutput);
    assert_eq!(ok.origin_tag, "built");

    // Acceptance criterion: cargo downloading a prebuilt unsigned binary is NOT trusted
    let fetched_bin = OutputFacts {
        network_touched: true,
        origin: OutputOrigin::Fetched {
            source_url: Some("https://downloads.example/prebuilt.exe".to_owned()),
        },
        ..built_bin.clone()
    };
    let denied_fetch = evaluate_toolchain_output(&ctx, &fetched_bin);
    assert_eq!(denied_fetch.effect, OutputEffect::Deny);
    assert_eq!(denied_fetch.reason, ReasonCode::NetworkOriginGuardBlocked);
    assert_eq!(denied_fetch.origin_tag, "fetched");

    // Unknown toolchain
    let mut unknown = built_bin.clone();
    unknown.toolchain_id = "missing".to_owned();
    assert_eq!(
        evaluate_toolchain_output(&ctx, &unknown).reason,
        ReasonCode::UnknownToolchain
    );

    // Dev mode inactive
    ctx.dev_mode_active = false;
    assert_eq!(
        evaluate_toolchain_output(&ctx, &built_bin).reason,
        ReasonCode::DevModeRequired
    );
    ctx.dev_mode_active = true;

    // Disallowed output type
    let mut script_out = built_bin.clone();
    script_out.output_type = OutputType::Script;
    assert_eq!(
        evaluate_toolchain_output(&ctx, &script_out).reason,
        ReasonCode::OutputTypeNotAllowed
    );

    // Shim not covered when outside dev folder or created_by mismatch
    let mut shim_bad = built_bin.clone();
    shim_bad.in_dev_folder = false;
    assert_eq!(
        evaluate_toolchain_output(&ctx, &shim_bad).reason,
        ReasonCode::ShimNotCovered
    );

    // Non-shim outside dev folder -> OutputLocationNotAllowed
    let mut outside_out = built_bin.clone();
    outside_out.path = r"C:\Temp\app.exe".to_owned();
    outside_out.in_dev_folder = false;
    assert_eq!(
        evaluate_toolchain_output(&ctx, &outside_out).reason,
        ReasonCode::OutputLocationNotAllowed
    );

    // Missing created_by attribution on non-shim
    let mut no_creator = built_bin.clone();
    no_creator.path = r"C:\Dev\Workspace\proj\out.exe".to_owned();
    no_creator.created_by_matches = false;
    assert_eq!(
        evaluate_toolchain_output(&ctx, &no_creator).reason,
        ReasonCode::MissingCreatedByAttribution
    );

    // RunOnly and Ephemeral trust modes
    ctx.active_toolchains[0].trust_mode = TrustMode::RunOnly;
    let mut plain_built = built_bin.clone();
    plain_built.path = r"C:\Dev\Workspace\proj\out.exe".to_owned();
    assert_eq!(
        evaluate_toolchain_output(&ctx, &plain_built).reason,
        ReasonCode::TrustModeNoOutputTrust
    );

    ctx.active_toolchains[0].trust_mode = TrustMode::OutputsEphemeral;
    let eph = evaluate_toolchain_output(&ctx, &plain_built);
    assert_eq!(eph.effect, OutputEffect::AllowEphemeral);
    assert_eq!(eph.reason, ReasonCode::AllowedEphemeralOutput);

    // ChainedBuilder output depth enforcement (allowed at depth 2, denied at depth 3)
    ctx.active_toolchains[0].trust_mode = TrustMode::ChainedBuilder;
    ctx.active_toolchains[0].max_depth = 2;
    let mut depth2 = plain_built.clone();
    depth2.origin = OutputOrigin::Built {
        builder_id: "b-1".to_owned(),
        depth: 2,
    };
    assert_eq!(
        evaluate_toolchain_output(&ctx, &depth2).reason,
        ReasonCode::AllowedChainedOutput
    );
    let mut depth3 = plain_built.clone();
    depth3.origin = OutputOrigin::Built {
        builder_id: "b-1".to_owned(),
        depth: 3,
    };
    assert_eq!(
        evaluate_toolchain_output(&ctx, &depth3).reason,
        ReasonCode::ChainDepthExceeded
    );

    // ChainedBuilder with network_origin_guard disabled treats fetched origin as depth 0 built
    ctx.active_toolchains[0].network_origin_guard = false;
    let mut no_guard = plain_built.clone();
    no_guard.network_touched = true;
    no_guard.origin = OutputOrigin::Built {
        builder_id: "b-1".to_owned(),
        depth: 1,
    };
    assert_eq!(
        evaluate_toolchain_output(&ctx, &no_guard).effect,
        OutputEffect::Allow
    );

    // PackageManager fetched binary paths
    let mut pm = valid_pkg_manager_toolchain();
    let mut pm_ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![pm.clone()],
        exceptions: Vec::new(),
    };
    let fetched_addon = OutputFacts {
        toolchain_id: "js-pkg-mgr".to_owned(),
        path: r"C:\Dev\Workspace\app\addon.dll".to_owned(),
        output_type: OutputType::Dll,
        sha256: Some(ALT_SHA.to_owned()),
        signer_publisher: Some("Trusted Addon Publisher".to_owned()),
        origin: OutputOrigin::Fetched {
            source_url: Some("https://packages.corp.example/npm/addon.tgz".to_owned()),
        },
        network_touched: true,
        created_by_matches: true,
        in_dev_folder: true,
        lockfile_entries: Vec::new(),
    };
    // Signed by allowlisted publisher -> Allow
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &fetched_addon).reason,
        ReasonCode::AllowedFetchedBinary
    );

    // Unsigned, not pinned -> Denied
    let mut unsigned_addon = fetched_addon.clone();
    unsigned_addon.signer_publisher = None;
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &unsigned_addon).reason,
        ReasonCode::FetchedBinaryNotSignedOrPinned
    );

    // Unsigned, lockfile-pinned -> Allowed
    unsigned_addon.lockfile_entries = vec![LockfileIntegrity {
        format: LockfileFormat::PipRequirements,
        package_name: "addon".to_owned(),
        sha256: ALT_SHA.to_owned(),
        covers_binary: true,
    }];
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &unsigned_addon).reason,
        ReasonCode::AllowedFetchedBinary
    );

    // Disallowed registry URL -> Denied
    let mut bad_reg = fetched_addon.clone();
    bad_reg.origin = OutputOrigin::Fetched {
        source_url: Some("https://untrusted.example/addon.tgz".to_owned()),
    };
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &bad_reg).reason,
        ReasonCode::DisallowedRegistry
    );

    // Missing source URL when registries are configured -> DisallowedRegistry
    let mut no_url = fetched_addon.clone();
    no_url.origin = OutputOrigin::Built {
        builder_id: "b".to_owned(),
        depth: 0,
    };
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &no_url).reason,
        ReasonCode::DisallowedRegistry
    );

    // Fetched outside allowed output locations -> OutputLocationNotAllowed
    let mut outside_fetch = fetched_addon.clone();
    outside_fetch.path = r"C:\Temp\addon.dll".to_owned();
    outside_fetch.in_dev_folder = false;
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &outside_fetch).reason,
        ReasonCode::OutputLocationNotAllowed
    );

    // TrustFetchedBinaries::Never -> Denied
    pm_ctx.active_toolchains[0]
        .package_policy
        .as_mut()
        .unwrap()
        .trust_fetched_binaries = TrustFetchedBinaries::Never;
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &fetched_addon).reason,
        ReasonCode::FetchedBinariesDisallowed
    );

    // TrustFetchedBinaries::Allow -> Allowed even unsigned and with empty registry allowlist
    pm_ctx.active_toolchains[0]
        .package_policy
        .as_mut()
        .unwrap()
        .trust_fetched_binaries = TrustFetchedBinaries::Allow;
    let mut unsigned_only = fetched_addon.clone();
    unsigned_only.signer_publisher = None;
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &unsigned_only).reason,
        ReasonCode::AllowedFetchedBinary
    );
    pm_ctx.active_toolchains[0]
        .package_policy
        .as_mut()
        .unwrap()
        .registries
        .clear();
    let mut no_url_open = unsigned_only.clone();
    no_url_open.origin = OutputOrigin::Fetched { source_url: None };
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &no_url_open).reason,
        ReasonCode::AllowedFetchedBinary
    );

    // trust_fetched without package_policy -> PackagePolicyRequired
    pm.package_policy = None;
    pm_ctx.active_toolchains = vec![pm];
    assert_eq!(
        evaluate_toolchain_output(&pm_ctx, &fetched_addon).reason,
        ReasonCode::PackagePolicyRequired
    );
}

#[test]
fn evaluate_children_chained_depth_blocklist_exceptions_and_interpreters() {
    // Enable platform-build-engine (blocklist_conflict = true, ChainedBuilder max_depth=2)
    let cat = builtin_catalogue();
    let entry = cat.find("platform-build-engine").unwrap();
    let outcome = enable_catalogue_entry(
        entry,
        "build-team",
        "Native project builds",
        "2027-06-30",
        &[r"C:\Dev\Workspace".to_owned()],
    )
    .unwrap();
    let mut exc = outcome.exception_record.unwrap();

    let mut ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![outcome.toolchain],
        exceptions: vec![exc.clone()],
    };

    let make_spawn = |depth: u8, child_img: &str, cmd: &str| ChildSpawnFacts {
        parent_toolchain_id: "platform-build-engine".to_owned(),
        parent_depth: depth,
        parent_network_touched: false,
        parent_image: "buildengine.exe".to_owned(),
        child: ProcessFacts {
            image_path: child_img.to_owned(),
            command_line: cmd.to_owned(),
            ..ProcessFacts::default()
        },
        is_install_script: false,
        project_root: r"C:\Dev\Workspace\app".to_owned(),
    };

    // Pending exception -> both output and child denied
    let step1 = make_spawn(
        0,
        r"C:\Dev\Workspace\step1_codegen.exe",
        "step1_codegen.exe",
    );
    assert_eq!(
        evaluate_toolchain_child(&ctx, &step1).reason,
        ReasonCode::BlocklistExceptionNotApproved
    );
    let out_pending = OutputFacts {
        toolchain_id: "platform-build-engine".to_owned(),
        path: r"C:\Dev\Workspace\app.exe".to_owned(),
        output_type: OutputType::Exe,
        sha256: None,
        signer_publisher: None,
        origin: OutputOrigin::Built {
            builder_id: "b1".to_owned(),
            depth: 1,
        },
        network_touched: false,
        created_by_matches: true,
        in_dev_folder: true,
        lockfile_entries: Vec::new(),
    };
    assert_eq!(
        evaluate_toolchain_output(&ctx, &out_pending).reason,
        ReasonCode::BlocklistExceptionNotApproved
    );

    // Approve exception -> ChainedBuilder depth 1 & 2 allowed, depth 3 denied!
    exc.status = ExceptionStatus::Approved;
    ctx.exceptions = vec![exc];

    let d1 = evaluate_toolchain_child(&ctx, &step1);
    assert_eq!(d1.effect, ChildEffect::Allow);
    assert_eq!(d1.effective_depth, 1);
    assert_eq!(d1.reason, ReasonCode::ChainedBuilderChildAllowed);

    let step2 = make_spawn(1, r"C:\Dev\Workspace\step2_tool.exe", "step2_tool.exe");
    let d2 = evaluate_toolchain_child(&ctx, &step2);
    assert_eq!(d2.effect, ChildEffect::Allow);
    assert_eq!(d2.effective_depth, 2);

    let step3 = make_spawn(2, r"C:\Dev\Workspace\step3_nested.exe", "step3_nested.exe");
    let d3 = evaluate_toolchain_child(&ctx, &step3);
    assert_eq!(d3.effect, ChildEffect::Deny);
    assert_eq!(d3.effective_depth, 3);
    assert_eq!(d3.reason, ReasonCode::ChainDepthExceeded);

    // Interpreter restrictions: cmd /c allowed, cmd /c powershell denied, cmd /k denied, powershell denied
    let cmd_ok = make_spawn(
        0,
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe /c cl.exe main.c",
    );
    assert_eq!(
        evaluate_toolchain_child(&ctx, &cmd_ok).effect,
        ChildEffect::Allow
    );
    let cmd_denied_tok = make_spawn(
        0,
        r"C:\Windows\System32\cmd.exe",
        "cmd.exe /c powershell whoami",
    );
    assert_eq!(
        evaluate_toolchain_child(&ctx, &cmd_denied_tok).reason,
        ReasonCode::InterpreterRestrictionDenied
    );
    let cmd_bad_prefix = make_spawn(0, r"C:\Windows\System32\cmd.exe", "cmd.exe /k dir");
    assert_eq!(
        evaluate_toolchain_child(&ctx, &cmd_bad_prefix).reason,
        ReasonCode::InterpreterRestrictionDenied
    );
    let ps_denied = make_spawn(
        0,
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "powershell.exe -enc AAAA",
    );
    assert_eq!(
        evaluate_toolchain_child(&ctx, &ps_denied).reason,
        ReasonCode::InterpreterRestrictionDenied
    );

    // Unknown toolchain and dev mode off for children
    let mut unknown_spawn = step1.clone();
    unknown_spawn.parent_toolchain_id = "nope".to_owned();
    assert_eq!(
        evaluate_toolchain_child(&ctx, &unknown_spawn).reason,
        ReasonCode::UnknownToolchain
    );
    ctx.dev_mode_active = false;
    assert_eq!(
        evaluate_toolchain_child(&ctx, &step1).reason,
        ReasonCode::DevModeRequired
    );
    ctx.dev_mode_active = true;

    // ChildrenTrustedWithin & Reevaluate & process matcher coverage
    let mut ctw = valid_cargo_toolchain();
    ctw.id = "ctw-tool".to_owned();
    ctw.trust_mode = TrustMode::ChildrenTrustedWithin;
    ctw.trusted_children = vec![
        ProcessMatcher::PublisherProduct {
            publisher: "Rust Project Developers".to_owned(),
            product: "Rust Compiler".to_owned(),
            min_version: Some(VersionBound::new(1, 80, 0, 0)),
        },
        ProcessMatcher::Sha256 {
            hash: VALID_SHA.to_owned(),
        },
        ProcessMatcher::ProtectedPath {
            path: r"%ProgramFiles%\Linker\link.exe".to_owned(),
            acl_validated: true,
        },
        ProcessMatcher::DevFolderPath {
            path: r"C:\Dev\Workspace\tools\helper.exe".to_owned(),
            dev_folder_root: r"C:\Dev\Workspace".to_owned(),
        },
    ];
    let mut reeval = valid_cargo_toolchain();
    reeval.id = "reeval-tool".to_owned();
    reeval.trust_mode = TrustMode::ChildrenReevaluate;

    ctx.active_toolchains.push(ctw.clone());
    ctx.active_toolchains.push(reeval);

    let matched_child = ChildSpawnFacts {
        parent_toolchain_id: "ctw-tool".to_owned(),
        parent_depth: 0,
        parent_network_touched: false,
        parent_image: "cargo.exe".to_owned(),
        child: ProcessFacts {
            image_path: r"C:\Dev\Tools\rustc.exe".to_owned(),
            publisher: Some("Rust Project Developers".to_owned()),
            product: Some("Rust Compiler".to_owned()),
            version: Some(VersionBound::new(1, 82, 0, 0)),
            ..ProcessFacts::default()
        },
        is_install_script: false,
        project_root: r"C:\Dev\Workspace".to_owned(),
    };
    assert_eq!(
        evaluate_toolchain_child(&ctx, &matched_child).reason,
        ReasonCode::TrustedChildAllowed
    );

    let unmatched_child = ChildSpawnFacts {
        child: ProcessFacts {
            image_path: r"C:\Temp\random.exe".to_owned(),
            ..ProcessFacts::default()
        },
        ..matched_child.clone()
    };
    assert_eq!(
        evaluate_toolchain_child(&ctx, &unmatched_child).reason,
        ReasonCode::ChildNotInTrustedList
    );

    let reeval_spawn = ChildSpawnFacts {
        parent_toolchain_id: "reeval-tool".to_owned(),
        ..unmatched_child
    };
    assert_eq!(
        evaluate_toolchain_child(&ctx, &reeval_spawn).reason,
        ReasonCode::ChildReevaluate
    );

    // Direct matches_process_matcher coverage for all 4 variants
    assert!(matches_process_matcher(
        &ctw.trusted_children[1],
        &ProcessFacts {
            sha256: Some(VALID_SHA.to_owned()),
            ..ProcessFacts::default()
        }
    ));
    assert!(matches_process_matcher(
        &ctw.trusted_children[2],
        &ProcessFacts {
            image_path: r"%ProgramFiles%\Linker\link.exe".to_owned(),
            system_dir_acl_valid: true,
            ..ProcessFacts::default()
        }
    ));
    assert!(matches_process_matcher(
        &ctw.trusted_children[3],
        &ProcessFacts {
            image_path: r"C:\Dev\Workspace\tools\helper.exe".to_owned(),
            dev_folder_acl_valid: true,
            ..ProcessFacts::default()
        }
    ));

    // PackageManager install script modes: Contain, Block (with & without flag), Allow (allowed & restricted)
    let mut pm = valid_pkg_manager_toolchain();
    let mut pm_ctx = EvalContext {
        dev_mode_active: true,
        dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
        active_toolchains: vec![pm.clone()],
        exceptions: Vec::new(),
    };
    let mut install_spawn = ChildSpawnFacts {
        parent_toolchain_id: "js-pkg-mgr".to_owned(),
        parent_depth: 0,
        parent_network_touched: true,
        parent_image: "npm.cmd".to_owned(),
        child: ProcessFacts {
            image_path: r"C:\Windows\System32\cmd.exe".to_owned(),
            command_line: "cmd.exe /c node-gyp rebuild".to_owned(),
            ..ProcessFacts::default()
        },
        is_install_script: true,
        project_root: r"C:\Dev\Workspace\app".to_owned(),
    };
    let contained = evaluate_toolchain_child(&pm_ctx, &install_spawn);
    assert_eq!(contained.effect, ChildEffect::AllowContained);
    assert_eq!(contained.reason, ReasonCode::InstallScriptContained);
    assert!(contained.containment.is_some());

    pm.package_policy.as_mut().unwrap().install_scripts = InstallScriptsPolicy::Block;
    pm_ctx.active_toolchains = vec![pm.clone()];
    let blocked = evaluate_toolchain_child(&pm_ctx, &install_spawn);
    assert_eq!(blocked.effect, ChildEffect::Deny);
    assert_eq!(blocked.reason, ReasonCode::InstallScriptsBlocked);
    assert!(blocked.detail.contains("--ignore-scripts"));

    install_spawn.parent_image = "custom-pm.exe".to_owned();
    let blocked_no_flag = evaluate_toolchain_child(&pm_ctx, &install_spawn);
    assert_eq!(blocked_no_flag.reason, ReasonCode::InstallScriptsBlocked);
    assert!(blocked_no_flag.detail.contains("blocking install script"));

    pm.package_policy.as_mut().unwrap().install_scripts = InstallScriptsPolicy::Allow;
    pm_ctx.active_toolchains = vec![pm];
    let allowed = evaluate_toolchain_child(&pm_ctx, &install_spawn);
    assert_eq!(allowed.effect, ChildEffect::Allow);
    assert_eq!(allowed.reason, ReasonCode::InstallScriptAllowed);

    install_spawn.child.command_line = "cmd.exe /c certutil -urlcache".to_owned();
    let denied_interp = evaluate_toolchain_child(&pm_ctx, &install_spawn);
    assert_eq!(
        denied_interp.reason,
        ReasonCode::InterpreterRestrictionDenied
    );

    // Direct interpreter restriction pass-through when empty args
    assert!(
        evaluate_interpreter_restrictions(
            &[InterpreterRestriction {
                interpreter: "cmd.exe".to_owned(),
                action: InterpreterAction::AllowListedArgsOnly,
                allowed_arg_prefixes: vec!["/c".to_owned()],
                denied_arg_tokens: Vec::new(),
            }],
            "cmd.exe",
            "cmd.exe"
        )
        .is_err()
    );
}

#[test]
fn propose_toolchains_groups_and_selects_narrowest_trust_mode() {
    let dev_folders = vec![r"C:\Dev\Workspace".to_owned()];
    let observations = vec![
        // Signed compiler writing persistent outputs (2 observations merged, min version picked)
        AuditObservation {
            process_path: r"C:\Tools\rustc.exe".to_owned(),
            publisher: Some("Rust Project Developers".to_owned()),
            product: Some("Rust Compiler".to_owned()),
            version: Some(VersionBound::new(1, 82, 0, 0)),
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\app\target\debug\app.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 1,
        },
        AuditObservation {
            process_path: r"C:\Tools\rustc.exe".to_owned(),
            publisher: Some("rust project developers".to_owned()),
            product: Some("rust compiler".to_owned()),
            version: Some(VersionBound::new(1, 80, 0, 0)),
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\app\target\debug\lib.dll".to_owned(),
                output_type: OutputType::Dll,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 1,
        },
        // Ephemeral-only linker
        AuditObservation {
            process_path: r"C:\Tools\lld.exe".to_owned(),
            publisher: Some("LLVM Project".to_owned()),
            product: Some("LLD Linker".to_owned()),
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\tmp\probe.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: true,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 0,
        },
        // Test runner spawning signed + hashed children -> ChildrenTrustedWithin
        AuditObservation {
            process_path: r"C:\Tools\test-runner.exe".to_owned(),
            publisher: Some("QA Org".to_owned()),
            product: Some("Unit Test Runner".to_owned()),
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\tests\harness.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: vec![
                ObservedChild {
                    image_path: r"C:\Tools\helper.exe".to_owned(),
                    publisher: Some("QA Org".to_owned()),
                    product: Some("Test Helper".to_owned()),
                    sha256: None,
                },
                ObservedChild {
                    image_path: r"C:\Tools\helper.exe".to_owned(),
                    publisher: Some("QA Org".to_owned()),
                    product: Some("Test Helper".to_owned()),
                    sha256: None,
                },
                ObservedChild {
                    image_path: r"C:\Tools\unsigned_child.exe".to_owned(),
                    publisher: None,
                    product: None,
                    sha256: Some(VALID_SHA.to_owned()),
                },
                ObservedChild {
                    image_path: r"C:\Tools\unsigned_child.exe".to_owned(),
                    publisher: None,
                    product: None,
                    sha256: Some(VALID_SHA.to_owned()),
                },
                ObservedChild {
                    image_path: r"C:\Tools\mystery.exe".to_owned(),
                    publisher: None,
                    product: None,
                    sha256: None,
                },
            ],
            touched_network: false,
            max_observed_chain_depth: 1,
        },
        // Multi-step chained builder -> ChainedBuilder clamped to max 5; 48th char is '-'!
        AuditObservation {
            process_path: r"C:\Tools\builder.exe".to_owned(),
            publisher: Some("Org With Exactly Forty Seven Characters Here AB".to_owned()),
            product: Some("Build Orchestrator!".to_owned()),
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\gen\tool.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 7,
        },
        // Unsigned binary with SHA-256 + network + script output -> warns on all three
        AuditObservation {
            process_path: r"C:\Dev\Tools\custom-pm.exe".to_owned(),
            publisher: None,
            product: None,
            version: None,
            sha256: Some(ALT_SHA.to_owned()),
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\scripts\run.ps1".to_owned(),
                output_type: OutputType::Script,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: true,
            max_observed_chain_depth: 1,
        },
        // Trailing punctuation and repeated spaces exercise slugify edge cases
        AuditObservation {
            process_path: r"C:\Tools\ide.exe".to_owned(),
            publisher: Some("DevTools".to_owned()),
            product: Some("Code  Editor!".to_owned()),
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\ide-helper.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 0,
        },
        // Unsigned local compiler (product = None, touched_network = false) -> Compiler
        AuditObservation {
            process_path: r"C:\Dev\Tools\local-cc.exe".to_owned(),
            publisher: None,
            product: None,
            version: None,
            sha256: Some(VALID_SHA.to_owned()),
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\local.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 0,
        },
        // Ignored: writes only outside dev folders
        AuditObservation {
            process_path: r"C:\Tools\outside.exe".to_owned(),
            publisher: Some("Other".to_owned()),
            product: Some("Outside".to_owned()),
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Temp\nope.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 0,
        },
        // Ignored: unsigned without valid SHA-256
        AuditObservation {
            process_path: r"C:\Tools\unidentified.exe".to_owned(),
            publisher: None,
            product: None,
            version: None,
            sha256: None,
            written_outputs: vec![ObservedOutput {
                path: r"C:\Dev\Workspace\x.exe".to_owned(),
                output_type: OutputType::Exe,
                ephemeral: false,
            }],
            spawned_children: Vec::new(),
            touched_network: false,
            max_observed_chain_depth: 0,
        },
    ];

    let proposals = propose_toolchains(&observations, &dev_folders);
    assert_eq!(proposals.len(), 7);

    let by_name = |needle: &str| {
        proposals
            .iter()
            .find(|p| p.name.contains(needle))
            .expect("proposal present")
    };

    let rust = by_name("Rust Compiler");
    assert_eq!(rust.suggested_trust_mode, TrustMode::OutputsInDevFolders);
    assert_eq!(rust.observation_count, 2);
    assert_eq!(rust.observed_output_count, 2);
    assert_eq!(rust.kind, ToolchainKind::Compiler);
    assert_eq!(
        rust.processes[0],
        ProcessMatcher::PublisherProduct {
            publisher: "Rust Project Developers".to_owned(),
            product: "Rust Compiler".to_owned(),
            min_version: Some(VersionBound::new(1, 80, 0, 0)),
        }
    );

    let linker = by_name("LLD Linker");
    assert_eq!(linker.suggested_trust_mode, TrustMode::OutputsEphemeral);
    assert_eq!(linker.kind, ToolchainKind::Linker);

    let runner = by_name("Unit Test Runner");
    assert_eq!(
        runner.suggested_trust_mode,
        TrustMode::ChildrenTrustedWithin
    );
    assert_eq!(runner.kind, ToolchainKind::TestRunner);
    assert_eq!(runner.trusted_children.len(), 2);

    let builder = by_name("Build Orchestrator");
    assert_eq!(builder.suggested_trust_mode, TrustMode::ChainedBuilder);
    assert_eq!(builder.suggested_max_depth, MAX_CHAIN_MAX_DEPTH);
    assert_eq!(builder.kind, ToolchainKind::BuildEngine);
    assert!(builder.id.len() <= 64);

    let unsigned = by_name("fedcba987654");
    assert_eq!(unsigned.kind, ToolchainKind::PackageManager);
    assert_eq!(unsigned.warnings.len(), 3);

    let unsigned_local = by_name("0123456789ab");
    assert_eq!(unsigned_local.kind, ToolchainKind::Compiler);

    let ide = by_name("Code  Editor!");
    assert_eq!(ide.kind, ToolchainKind::Ide);
}

#[test]
fn blocklist_exception_record_constructor() {
    let rec = BlocklistExceptionRecord::new_pending(
        "dotnet-sdk-host",
        "dev-sec",
        "Managed builds",
        "2027-07-01",
    );
    assert_eq!(rec.exception_id, "exc-blocklist-dotnet-sdk-host");
    assert_eq!(rec.status, ExceptionStatus::PendingApproval);
    assert!(rec.requires_approval);
}

proptest! {
    #[test]
    fn bare_filenames_are_always_rejected_in_protected_path(
        name in "[a-zA-Z0-9._-]{1,32}"
    ) {
        let mut tc = valid_cargo_toolchain();
        tc.processes = vec![ProcessMatcher::ProtectedPath {
            path: name,
            acl_validated: true,
        }];
        let report = validate_toolchain(&tc);
        prop_assert!(!report.is_valid());
        prop_assert!(report.issues.iter().any(|i| i.code == "bare_filename_rejected"));
    }

    #[test]
    fn chained_builder_depth_strictly_bounded(
        max_depth in 1u8..=MAX_CHAIN_MAX_DEPTH,
        parent_depth in 0u8..=8u8,
    ) {
        let mut tc = valid_cargo_toolchain();
        tc.trust_mode = TrustMode::ChainedBuilder;
        tc.max_depth = max_depth;
        let ctx = EvalContext {
            dev_mode_active: true,
            dev_folders: vec![r"C:\Dev\Workspace".to_owned()],
            active_toolchains: vec![tc],
            exceptions: Vec::new(),
        };
        let spawn = ChildSpawnFacts {
            parent_toolchain_id: "rust-cargo".to_owned(),
            parent_depth,
            parent_network_touched: false,
            parent_image: "builder.exe".to_owned(),
            child: ProcessFacts {
                image_path: r"C:\Dev\Workspace\child.exe".to_owned(),
                ..ProcessFacts::default()
            },
            is_install_script: false,
            project_root: r"C:\Dev\Workspace".to_owned(),
        };
        let decision = evaluate_toolchain_child(&ctx, &spawn);
        let next_depth = parent_depth.saturating_add(1);
        if next_depth <= max_depth {
            prop_assert_eq!(decision.effect, ChildEffect::Allow);
        } else {
            prop_assert_eq!(decision.effect, ChildEffect::Deny);
            prop_assert_eq!(decision.reason, ReasonCode::ChainDepthExceeded);
        }
    }
}
