//! Exhaustive unit tests for `palisade_policy::dev_folders` (#164).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::model::{Date, Timestamp};

use super::model::path_under_root;
use super::*;

fn ts(secs: i64) -> Timestamp {
    Timestamp::checked(secs).expect("valid timestamp")
}

fn date(y: i64, m: u8, d: u8) -> Date {
    Date::parse(&format!("{y:04}-{m:02}-{d:02}")).expect("valid date")
}

fn sample_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("USERPROFILE".to_owned(), r"C:\Users\dev1".to_owned());
    env.insert("USERNAME".to_owned(), "dev1".to_owned());
    env.insert(
        "TEMP".to_owned(),
        r"C:\Users\dev1\AppData\Local\Temp".to_owned(),
    );
    env.insert(
        "TMP".to_owned(),
        r"C:\Users\dev1\AppData\Local\Temp".to_owned(),
    );
    env
}

fn rustc_matcher() -> ProcessMatcher {
    ProcessMatcher {
        name: "rustc".to_owned(),
        path_pattern: Some(r"**\rustc.exe".to_owned()),
        signer_subject: Some("CN=Toolchain Signer".to_owned()),
        product_name: Some("Rust Compiler".to_owned()),
        sha256: Some("a".repeat(64)),
        is_vcs_client: false,
    }
}

fn rustc_process() -> ProcessFacts {
    ProcessFacts {
        pid: 4242,
        start_time_secs: 1_700_000_000,
        image_path: r"C:\Users\dev1\.cargo\bin\rustc.exe".to_owned(),
        signer_subject: Some("CN=Toolchain Signer".to_owned()),
        product_name: Some("Rust Compiler".to_owned()),
        sha256: Some("A".repeat(64)),
    }
}

fn ide_matcher() -> ToolchainMatcherGroup {
    ToolchainMatcherGroup {
        group_id: "ide-launchers".to_owned(),
        matchers: vec![ProcessMatcher {
            name: "ide".to_owned(),
            path_pattern: Some(r"C:\Tools\Editor\editor.exe".to_owned()),
            signer_subject: Some("CN=Editor Signer".to_owned()),
            product_name: Some("Code Editor".to_owned()),
            sha256: None,
            is_vcs_client: false,
        }],
    }
}

fn ide_process() -> ProcessFacts {
    ProcessFacts {
        pid: 1001,
        start_time_secs: 1_700_000_000,
        image_path: r"C:\Tools\Editor\editor.exe".to_owned(),
        signer_subject: Some("CN=Editor Signer".to_owned()),
        product_name: Some("Code Editor".to_owned()),
        sha256: None,
    }
}

fn sample_dev_folder() -> DevFolder {
    DevFolder {
        id: "dev-repos".to_owned(),
        root: r"%USERPROFILE%\source\repos".to_owned(),
        owner_scope: OwnerScope::PerUser,
        allowed_types: AllowedType::default_set(),
        created_by: ToolchainMatcherGroup {
            group_id: "toolchains".to_owned(),
            matchers: vec![rustc_matcher()],
        },
        launched_by: Some(ide_matcher()),
        requires_dev_mode: true,
        max_file_age_hours: Some(24),
        exclude_patterns: vec![r"**\Downloads\**".to_owned(), r"**\*.scr".to_owned()],
        exception: ExceptionMetadata {
            exception_id: "EXC-2026-001".to_owned(),
            owner: "alice@example.test".to_owned(),
            justification: "Local compilation and unit test execution".to_owned(),
            expires_at: ts(1_800_000_000),
            review_by: date(2027, 1, 1),
        },
    }
}

fn sample_perf_exclusion() -> PerfExclusion {
    PerfExclusion {
        id: "perf-node-cache".to_owned(),
        process: Some(PerfProcessMatcher {
            path_pattern: Some(r"C:\Tools\Runtime\jsrt.exe".to_owned()),
            signer_subject: Some("CN=Runtime Signer".to_owned()),
            product_name: Some("JS Runtime".to_owned()),
            sha256: Some("b".repeat(64)),
        }),
        paths: DEFAULT_BUILD_CACHE_PATHS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
        tracking_only: true,
        owner: "alice@example.test".to_owned(),
        justification: "Reduce write-time hashing churn during package restores".to_owned(),
        expires_at: ts(1_800_000_000),
    }
}

fn sample_policy() -> DevFoldersPolicy {
    DevFoldersPolicy {
        dev_folders: vec![sample_dev_folder()],
        perf_exclusions: vec![sample_perf_exclusion()],
        intermediate_ignores: IntermediateIgnoreList::default(),
        compiler_temp: CompilerTempRule::default(),
        dev_volume_policy: DevVolumePolicy {
            attach_filter_by_default: true,
            trusted_volumes: vec![TrustedDevVolume {
                volume_id: "D:".to_owned(),
                dev_folder_id: "dev-repos".to_owned(),
                require_acl_validation: true,
            }],
        },
    }
}

fn sample_exec_request() -> ExecutionRequest {
    ExecutionRequest {
        file_path: r"C:\Users\dev1\source\repos\app\bin\Debug\app.exe".to_owned(),
        file_type: AllowedType::Exe,
        file_modified_at: ts(1_750_000_000),
        now: ts(1_750_003_600),
        dev_mode_active: true,
        acl_status: AclSafetyStatus::Safe,
        origin_kind: FileOriginKind::Toolchain,
        origin_status: OriginVerificationStatus::Verified,
        creator: Some(rustc_process()),
        launcher: Some(ide_process()),
        archive_extractor_is_toolchain: false,
        env_vars: sample_env(),
    }
}

// ---------------------------------------------------------------------------
// model.rs tests
// ---------------------------------------------------------------------------

#[test]
fn allowed_type_classification_and_scripts() {
    assert_eq!(AllowedType::from_path(r"C:\a\app.EXE"), AllowedType::Exe);
    assert_eq!(AllowedType::from_path(r"C:\a\lib.dll"), AllowedType::Dll);
    assert_eq!(
        AllowedType::from_path(r"C:\a\run.ps1"),
        AllowedType::Script(DevScriptKind::Ps1)
    );
    assert_eq!(
        AllowedType::from_path(r"C:\a\run.bat"),
        AllowedType::Script(DevScriptKind::Bat)
    );
    assert_eq!(
        AllowedType::from_path(r"C:\a\run.cmd"),
        AllowedType::Script(DevScriptKind::Cmd)
    );
    assert_eq!(AllowedType::from_path(r"C:\a\setup.msi"), AllowedType::Msi);
    assert_eq!(AllowedType::from_path(r"C:\a\README"), AllowedType::Other);
    assert_eq!(AllowedType::from_path(r"C:\a\data.bin"), AllowedType::Other);

    assert!(AllowedType::Script(DevScriptKind::Ps1).is_script());
    assert!(!AllowedType::Exe.is_script());
    assert_eq!(
        AllowedType::default_set(),
        vec![AllowedType::Exe, AllowedType::Dll]
    );
}

#[test]
fn file_origin_kind_classifications() {
    assert!(!FileOriginKind::Toolchain.is_always_disallowed());
    assert!(!FileOriginKind::CompilerTemp.is_always_disallowed());
    assert!(!FileOriginKind::ArchiveExtractor.is_always_disallowed());
    assert!(FileOriginKind::Browser.is_always_disallowed());
    assert!(FileOriginKind::EmailClient.is_always_disallowed());
    assert!(FileOriginKind::Removable.is_always_disallowed());
    assert!(FileOriginKind::Unknown.is_always_disallowed());

    assert_eq!(FileOriginKind::Toolchain.as_str(), "toolchain");
    assert_eq!(FileOriginKind::CompilerTemp.as_str(), "compiler_temp");
    assert_eq!(FileOriginKind::Browser.as_str(), "browser");
    assert_eq!(FileOriginKind::EmailClient.as_str(), "email_client");
    assert_eq!(
        FileOriginKind::ArchiveExtractor.as_str(),
        "archive_extractor"
    );
    assert_eq!(FileOriginKind::Removable.as_str(), "removable");
    assert_eq!(FileOriginKind::Unknown.as_str(), "unknown");
}

#[test]
fn normalize_unc_env_and_glob_helpers() {
    assert_eq!(normalize_path("   "), "");
    assert_eq!(
        normalize_path(r"C:/Users//dev1\\source/repos///"),
        r"C:\Users\dev1\source\repos"
    );
    assert_eq!(
        normalize_path(r"\\server\\share\dir\"),
        r"\\server\share\dir"
    );
    assert!(is_unc_path(r"\\fileserver\dev"));
    assert!(is_unc_path(r"\\?\UNC\fileserver\dev"));
    assert!(is_unc_path(r"\\.\UNC\fileserver\dev"));
    assert!(!is_unc_path(r"\\?\C:\dev"));
    assert!(!is_unc_path(r"D:\dev"));

    let env = sample_env();
    assert_eq!(
        expand_env_vars(r"%userprofile%\source\%USERNAME%", &env).unwrap(),
        r"C:\Users\dev1\source\dev1"
    );
    let err_unterm = expand_env_vars(r"%USERPROFILE\source", &env).unwrap_err();
    assert_eq!(err_unterm, PathExpandError::UnterminatedVariable);
    assert!(err_unterm.to_string().contains("unterminated"));

    let err_empty = expand_env_vars(r"%%\source", &env).unwrap_err();
    assert_eq!(err_empty, PathExpandError::MissingVariable(String::new()));

    let err_missing = expand_env_vars(r"%NO_SUCH_VAR%\source", &env).unwrap_err();
    assert_eq!(
        err_missing,
        PathExpandError::MissingVariable("NO_SUCH_VAR".to_owned())
    );
    assert!(err_missing.to_string().contains("NO_SUCH_VAR"));

    assert!(glob_match(
        r"**\node_modules\**",
        r"C:\dev\app\node_modules\pkg\index.js"
    ));
    assert!(glob_match(
        r"C:\dev\proj-?\app.exe",
        r"C:\dev\proj-a\app.exe"
    ));
    assert!(!glob_match(
        r"C:\dev\proj-?\app.exe",
        r"C:\dev\proj-ab\app.exe"
    ));
    assert!(glob_match(r"**\*.scr", r"C:\dev\bad.scr"));
    assert!(glob_match(r"**", r"C:\anything\at\all"));
    assert!(glob_match(r"**\app.exe", r"app.exe"));
}

#[test]
fn hardcoded_denied_roots_and_vcs_detection() {
    assert!(is_hardcoded_denied_root(r"%TEMP%\build").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\Downloads").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\Downloads\sub").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\Desktop").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\AppData\Local\Temp").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\INetCache").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\EmailAttachments").is_some());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\DownloadsBackup\repo").is_none());
    assert!(is_hardcoded_denied_root(r"C:\Users\dev1\source\repos").is_none());

    let git_by_name = ProcessMatcher {
        name: "git".to_owned(),
        path_pattern: Some(r"**\scm.exe".to_owned()),
        ..ProcessMatcher::default()
    };
    let git_by_path = ProcessMatcher {
        name: "vcs".to_owned(),
        path_pattern: Some(r"C:\Program Files\Vcs\bin\git.exe".to_owned()),
        ..ProcessMatcher::default()
    };
    let git_by_flag = ProcessMatcher {
        name: "custom".to_owned(),
        path_pattern: Some(r"C:\Tools\sync.exe".to_owned()),
        is_vcs_client: true,
        ..ProcessMatcher::default()
    };
    assert!(is_vcs_client_matcher(&git_by_name));
    assert!(is_vcs_client_matcher(&git_by_path));
    assert!(is_vcs_client_matcher(&git_by_flag));
    assert!(!is_vcs_client_matcher(&rustc_matcher()));
}

#[test]
fn process_matcher_criteria_checks() {
    let empty = ProcessMatcher::default();
    assert!(!empty.has_any_criterion());
    assert!(!empty.matches(&rustc_process()));

    let m = rustc_matcher();
    assert!(m.matches(&rustc_process()));

    let mut wrong_path = rustc_process();
    wrong_path.image_path = r"C:\Tools\other.exe".to_owned();
    assert!(!m.matches(&wrong_path));

    let mut wrong_signer = rustc_process();
    wrong_signer.signer_subject = Some("CN=Other".to_owned());
    assert!(!m.matches(&wrong_signer));

    let mut wrong_product = rustc_process();
    wrong_product.product_name = Some("Other Product".to_owned());
    assert!(!m.matches(&wrong_product));

    let mut wrong_hash = rustc_process();
    wrong_hash.sha256 = Some("c".repeat(64));
    assert!(!m.matches(&wrong_hash));
}

// ---------------------------------------------------------------------------
// perf.rs tests
// ---------------------------------------------------------------------------

#[test]
fn intermediate_ignore_list_defaults_edit_and_safety() {
    let mut list = IntermediateIgnoreList::default();
    assert_eq!(
        list.patterns.len(),
        DEFAULT_INTERMEDIATE_IGNORE_PATTERNS.len()
    );
    assert!(list.matches(r"C:\dev\app\target\debug\deps\foo.rlib"));
    assert!(list.matches(r"C:\dev\app\out\main.obj"));
    assert!(list.matches(r"C:\dev\app\out\app.pdb"));
    assert!(list.matches(r"C:\dev\app\tsconfig.tsbuildinfo"));
    assert!(!list.matches(r"C:\dev\app\out\app.exe"));

    // Add valid non-executable extension (including duplicate deduplication)
    list.add("*.hi").unwrap();
    let count_after_add = list.patterns.len();
    list.add("*.HI").unwrap();
    assert_eq!(list.patterns.len(), count_after_add);
    assert!(list.matches(r"C:\dev\app\Main.hi"));

    // Add pattern without dot (non-executable marker file)
    list.add("BUILD_STAMP").unwrap();
    assert!(list.matches(r"C:\dev\app\BUILD_STAMP"));

    // Remove
    assert!(list.remove("*.hi"));
    assert!(!list.remove("*.hi"));

    // Reject empty and executable patterns
    let e_empty = list.add("   ").unwrap_err();
    assert_eq!(e_empty, IntermediateIgnoreError::EmptyPattern);
    assert!(e_empty.to_string().contains("empty"));

    let e_exe = list.add("*.exe").unwrap_err();
    assert_eq!(
        e_exe,
        IntermediateIgnoreError::ExecutableExtensionForbidden("*.exe".to_owned())
    );
    assert!(e_exe.to_string().contains("executable"));
    assert!(list.add("*.dll").is_err());
    assert!(list.add("*.ps1").is_err());
    assert!(list.add("*.*").is_err());
    assert!(list.add("*").is_err());
    assert!(list.add("*.e*").is_err());
}

#[test]
fn perf_process_matcher_and_exclusion_matching() {
    let writer = ProcessFacts {
        pid: 55,
        start_time_secs: 1_700_000_000,
        image_path: r"C:\Tools\Runtime\jsrt.exe".to_owned(),
        signer_subject: Some("CN=Runtime Signer".to_owned()),
        product_name: Some("JS Runtime".to_owned()),
        sha256: Some("b".repeat(64)),
    };

    let mut excl = sample_perf_exclusion();
    let eff = excl.tracking_effect();
    assert!(eff.skip_origin_tagging && eff.skip_write_hash && eff.skip_inventory_update);
    assert!(!eff.relax_enforcement);

    assert!(excl.matches_write(
        r"C:\dev\web\node_modules\lodash\index.js",
        &writer,
        ts(1_750_000_000)
    ));
    assert!(!excl.matches_write(r"C:\dev\web\src\index.js", &writer, ts(1_750_000_000)));
    // Expired
    assert!(!excl.matches_write(
        r"C:\dev\web\node_modules\lodash\index.js",
        &writer,
        ts(1_800_000_000)
    ));
    // Mismatched process fields
    let mut bad_writer = writer.clone();
    bad_writer.image_path = r"C:\other.exe".to_owned();
    assert!(!excl.matches_write(
        r"C:\dev\web\node_modules\a.js",
        &bad_writer,
        ts(1_750_000_000)
    ));
    let mut bad_signer = writer.clone();
    bad_signer.signer_subject = Some("CN=Wrong".to_owned());
    assert!(!excl.matches_write(
        r"C:\dev\web\node_modules\a.js",
        &bad_signer,
        ts(1_750_000_000)
    ));
    let mut bad_product = writer.clone();
    bad_product.product_name = Some("Wrong".to_owned());
    assert!(!excl.matches_write(
        r"C:\dev\web\node_modules\a.js",
        &bad_product,
        ts(1_750_000_000)
    ));
    let mut bad_hash = writer.clone();
    bad_hash.sha256 = Some("0".repeat(64));
    assert!(!excl.matches_write(
        r"C:\dev\web\node_modules\a.js",
        &bad_hash,
        ts(1_750_000_000)
    ));

    // Weak process matcher (publisher-only) never matches
    let weak = PerfProcessMatcher {
        signer_subject: Some("CN=Runtime Signer".to_owned()),
        ..PerfProcessMatcher::default()
    };
    assert!(!weak.has_strong_identity());
    assert!(!weak.matches(&writer));

    // Empty scope or tracking_only=false never matches
    excl.process = None;
    excl.paths.clear();
    assert!(!excl.matches_write(r"C:\dev\web\node_modules\a.js", &writer, ts(1_750_000_000)));
    let mut relaxed = sample_perf_exclusion();
    relaxed.tracking_only = false;
    assert!(!relaxed.matches_write(r"C:\dev\web\node_modules\a.js", &writer, ts(1_750_000_000)));
}

#[test]
fn compiler_temp_host_bound_library_rule() {
    let mut rule = CompilerTempRule {
        allowed_compilers: Some(ToolchainMatcherGroup {
            group_id: "inproc-compilers".to_owned(),
            matchers: vec![rustc_matcher()],
        }),
        ..CompilerTempRule::default()
    };

    let base_req = CompilerTempLoadRequest {
        library_path: r"C:\Users\dev1\AppData\Local\Temp\dyn_xml_123.dll".to_owned(),
        origin_kind: FileOriginKind::CompilerTemp,
        origin_verified: true,
        creator: rustc_process(),
        loader: rustc_process(),
        created_at: ts(1_750_000_000),
        now: ts(1_750_000_120),
        env_vars: sample_env(),
    };

    assert_eq!(
        rule.evaluate_load(&base_req),
        CompilerTempDecision::AllowHostBound {
            host_pid: 4242,
            host_image: r"C:\Users\dev1\.cargo\bin\rustc.exe".to_owned(),
        }
    );

    // Cross-process load blocked (different PID)
    let mut cross_pid = base_req.clone();
    cross_pid.loader.pid = 9999;
    assert_eq!(
        rule.evaluate_load(&cross_pid),
        CompilerTempDecision::Deny(CompilerTempDenyReason::CrossProcessLoad)
    );

    // Not a DLL
    let mut exe_req = base_req.clone();
    exe_req.library_path = r"C:\Users\dev1\AppData\Local\Temp\payload.exe".to_owned();
    assert_eq!(
        rule.evaluate_load(&exe_req),
        CompilerTempDecision::Deny(CompilerTempDenyReason::NotDll)
    );

    // Outside temp root
    let mut outside = base_req.clone();
    outside.library_path = r"C:\Other\dyn.dll".to_owned();
    assert_eq!(
        rule.evaluate_load(&outside),
        CompilerTempDecision::Deny(CompilerTempDenyReason::OutsideTempRoot)
    );

    // Wrong origin
    let mut wrong_origin = base_req.clone();
    wrong_origin.origin_kind = FileOriginKind::Browser;
    assert_eq!(
        rule.evaluate_load(&wrong_origin),
        CompilerTempDecision::Deny(CompilerTempDenyReason::NotCompilerTempOrigin)
    );

    // Unverified origin
    let mut unverified = base_req.clone();
    unverified.origin_verified = false;
    assert_eq!(
        rule.evaluate_load(&unverified),
        CompilerTempDecision::Deny(CompilerTempDenyReason::UnverifiedOrigin)
    );

    // Unapproved compiler
    let mut unapproved = base_req.clone();
    unapproved.creator.image_path = r"C:\Tools\other.exe".to_owned();
    unapproved.loader.image_path = r"C:\Tools\other.exe".to_owned();
    assert_eq!(
        rule.evaluate_load(&unapproved),
        CompilerTempDecision::Deny(CompilerTempDenyReason::CompilerNotApproved)
    );

    // Expired
    let mut expired = base_req.clone();
    expired.now = ts(1_750_010_000);
    assert_eq!(
        rule.evaluate_load(&expired),
        CompilerTempDecision::Deny(CompilerTempDenyReason::Expired)
    );

    // Disabled
    rule.enabled = false;
    assert_eq!(
        rule.evaluate_load(&base_req),
        CompilerTempDecision::Deny(CompilerTempDenyReason::RuleDisabled)
    );
}

#[test]
fn dev_volume_policy_attaches_by_default_and_never_unenforced() {
    let default_policy = DevVolumePolicy::default();
    assert!(default_policy.attach_filter_by_default);
    assert_eq!(
        default_policy.decide("E:"),
        DevVolumeDecision::AttachAndEnforceStandard
    );

    let policy = sample_policy();
    assert_eq!(
        policy.dev_volume_policy.decide("d:\\"),
        DevVolumeDecision::AttachWithDevFolderSemantics {
            dev_folder_id: "dev-repos".to_owned()
        }
    );
    assert_eq!(
        policy.dev_volume_policy.decide("F:"),
        DevVolumeDecision::AttachAndEnforceStandard
    );
}

// ---------------------------------------------------------------------------
// lint.rs tests
// ---------------------------------------------------------------------------

#[test]
fn lint_valid_policy_produces_no_findings() {
    let policy = sample_policy();
    let findings = lint_policy(&policy, Some(ts(1_750_000_000)));
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    assert!(!has_errors(&findings));
}

#[test]
fn lint_dev_folder_rejects_unsafe_configurations() {
    // UNC root
    let mut unc = sample_dev_folder();
    unc.root = r"\\fileserver\dev\repos".to_owned();
    let f = lint_dev_folder(&unc, None);
    assert!(has_errors(&f));
    assert!(f.iter().any(|x| x.code == LintCode::UncRootNotAllowed));
    assert!(f[0].to_string().starts_with("[error]"));

    // Empty / relative root
    let mut rel = sample_dev_folder();
    rel.root = r"relative\repos".to_owned();
    assert!(
        lint_dev_folder(&rel, None)
            .iter()
            .any(|x| x.code == LintCode::RelativeRootNotAllowed)
    );
    rel.root = String::new();
    assert!(
        lint_dev_folder(&rel, None)
            .iter()
            .any(|x| x.code == LintCode::RelativeRootNotAllowed)
    );
    rel.root = r"%UNCLOSED\repos".to_owned();
    assert!(
        lint_dev_folder(&rel, None)
            .iter()
            .any(|x| x.code == LintCode::RelativeRootNotAllowed)
    );

    // Wildcard in non-final segment & recursive **
    let mut bad_wild = sample_dev_folder();
    bad_wild.root = r"D:\dev\*\repos".to_owned();
    assert!(
        lint_dev_folder(&bad_wild, None)
            .iter()
            .any(|x| x.code == LintCode::WildcardNotInFinalSegment)
    );
    bad_wild.root = r"D:\dev\**".to_owned();
    assert!(
        lint_dev_folder(&bad_wild, None)
            .iter()
            .any(|x| x.code == LintCode::WildcardNotInFinalSegment)
    );
    // Final-segment wildcard is valid
    bad_wild.root = r"D:\dev\repo-*".to_owned();
    assert!(!has_errors(&lint_dev_folder(&bad_wild, None)));

    // Hard-coded denied roots
    for denied in [
        r"%USERPROFILE%\Downloads",
        r"%USERPROFILE%\Desktop",
        r"%TEMP%\build",
        r"%USERPROFILE%\AppData\Local\INetCache",
        r"%USERPROFILE%\EmailAttachments",
    ] {
        let mut df = sample_dev_folder();
        df.root = denied.to_owned();
        assert!(
            lint_dev_folder(&df, None)
                .iter()
                .any(|x| x.code == LintCode::HardcodedDeniedRoot),
            "expected HardcodedDeniedRoot for {denied}"
        );
    }

    // MSI never allowed & empty allowed_types
    let mut msi = sample_dev_folder();
    msi.allowed_types = vec![AllowedType::Exe, AllowedType::Msi];
    assert!(
        lint_dev_folder(&msi, None)
            .iter()
            .any(|x| x.code == LintCode::MsiNotAllowed)
    );
    msi.allowed_types.clear();
    assert!(
        lint_dev_folder(&msi, None)
            .iter()
            .any(|x| x.code == LintCode::EmptyAllowedTypes)
    );

    // Empty id, empty created_by, missing exception metadata, bad dates
    let mut bad = sample_dev_folder();
    bad.id = " ".to_owned();
    bad.created_by.matchers.clear();
    bad.requires_dev_mode = false;
    bad.exception.owner = String::new();
    bad.exception.review_by = date(2030, 1, 1);
    let findings = lint_dev_folder(&bad, Some(ts(1_900_000_000)));
    assert!(findings.iter().any(|x| x.code == LintCode::EmptyId));
    assert!(findings.iter().any(|x| x.code == LintCode::EmptyCreatedBy));
    assert!(
        findings
            .iter()
            .any(|x| x.code == LintCode::DevModeDisabledWarning)
    );
    assert!(
        findings
            .iter()
            .any(|x| x.code == LintCode::MissingExceptionMetadata)
    );
    assert_eq!(
        findings
            .iter()
            .filter(|x| x.code == LintCode::InvalidReviewOrExpiry)
            .count(),
        2
    );

    // VCS warning + invalid sha256 + empty matcher
    let mut vcs = sample_dev_folder();
    vcs.created_by.matchers.push(ProcessMatcher {
        name: "git".to_owned(),
        path_pattern: Some(r"**\git.exe".to_owned()),
        sha256: Some("not-hex".to_owned()),
        ..ProcessMatcher::default()
    });
    vcs.launched_by = Some(ToolchainMatcherGroup {
        group_id: "empty".to_owned(),
        matchers: vec![ProcessMatcher::default()],
    });
    let vcs_findings = lint_dev_folder(&vcs, None);
    let warn = vcs_findings
        .iter()
        .find(|x| x.code == LintCode::VcsClientInCreatedBy)
        .expect("VCS warning");
    assert_eq!(warn.severity, LintSeverity::Warning);
    assert!(warn.to_string().starts_with("[warning]"));
    assert!(
        vcs_findings
            .iter()
            .any(|x| x.code == LintCode::InvalidSha256)
    );
    assert!(
        vcs_findings
            .iter()
            .any(|x| x.code == LintCode::EmptyMatcher)
    );
}

#[test]
fn lint_perf_exclusion_and_policy_invariants() {
    // Hash-only rejected
    let mut hash_only = sample_perf_exclusion();
    hash_only.process = Some(PerfProcessMatcher {
        sha256: Some("b".repeat(64)),
        ..PerfProcessMatcher::default()
    });
    assert!(
        lint_perf_exclusion(&hash_only, None)
            .iter()
            .any(|x| x.code == LintCode::PerfExclusionWeakProcessMatcher)
    );

    // Publisher-only rejected
    let mut pub_only = sample_perf_exclusion();
    pub_only.process = Some(PerfProcessMatcher {
        signer_subject: Some("CN=Publisher Only".to_owned()),
        ..PerfProcessMatcher::default()
    });
    assert!(
        lint_perf_exclusion(&pub_only, None)
            .iter()
            .any(|x| x.code == LintCode::PerfExclusionWeakProcessMatcher)
    );

    // Empty id, relaxed enforcement, empty scope, bad sha, missing owner, expired
    let mut bad_perf = sample_perf_exclusion();
    bad_perf.id = String::new();
    bad_perf.tracking_only = false;
    bad_perf.process = None;
    bad_perf.paths.clear();
    bad_perf.owner = String::new();
    let f = lint_perf_exclusion(&bad_perf, Some(ts(1_900_000_000)));
    assert!(f.iter().any(|x| x.code == LintCode::EmptyId));
    assert!(
        f.iter()
            .any(|x| x.code == LintCode::PerfExclusionEnforcementRelaxed)
    );
    assert!(
        f.iter()
            .any(|x| x.code == LintCode::PerfExclusionEmptyScope)
    );
    assert!(
        f.iter()
            .any(|x| x.code == LintCode::PerfExclusionMissingMetadata)
    );
    assert!(f.iter().any(|x| x.code == LintCode::InvalidReviewOrExpiry));

    let mut bad_sha = sample_perf_exclusion();
    bad_sha.process.as_mut().unwrap().sha256 = Some("short".to_owned());
    assert!(
        lint_perf_exclusion(&bad_sha, None)
            .iter()
            .any(|x| x.code == LintCode::InvalidSha256)
    );

    // Policy-level duplicate IDs, executable intermediate ignore, detached dev volume
    let mut pol = sample_policy();
    pol.dev_folders.push(sample_dev_folder());
    pol.perf_exclusions.push(sample_perf_exclusion());
    pol.intermediate_ignores.patterns.push("*.exe".to_owned());
    pol.dev_volume_policy.attach_filter_by_default = false;
    pol.dev_volume_policy
        .trusted_volumes
        .push(TrustedDevVolume {
            volume_id: "E:".to_owned(),
            dev_folder_id: "missing-folder".to_owned(),
            require_acl_validation: false,
        });
    let pf = lint_policy(&pol, None);
    assert_eq!(
        pf.iter()
            .filter(|x| x.code == LintCode::DuplicateId)
            .count(),
        2
    );
    assert!(
        pf.iter()
            .any(|x| x.code == LintCode::IntermediateIgnoreExecutable)
    );
    assert!(
        pf.iter()
            .any(|x| x.code == LintCode::DevVolumeFilterDetached)
    );
    assert!(pf.iter().any(|x| x.code == LintCode::DevVolumeAclBypassed));
    assert!(
        pf.iter()
            .any(|x| x.code == LintCode::DevVolumeUnknownFolderRef)
    );
}

// ---------------------------------------------------------------------------
// evaluate.rs tests
// ---------------------------------------------------------------------------

#[test]
fn evaluate_allows_toolchain_binary_and_emits_unsampled_audit() {
    let policy = sample_policy();
    let eval = DevFolderEvaluator::new(&policy);
    let req = sample_exec_request();

    let decision = eval.evaluate(&req);
    let DevFolderDecision::Allow(audit) = decision else {
        panic!("expected Allow, got {decision:?}");
    };
    assert_eq!(audit.allow_reason, "dev_folder");
    assert_eq!(audit.dev_folder_id, "dev-repos");
    assert_eq!(audit.exception_id, "EXC-2026-001");
    assert_eq!(
        audit.created_by_process,
        r"C:\Users\dev1\.cargo\bin\rustc.exe"
    );
    assert_eq!(
        audit.launched_by_process.as_deref(),
        Some(r"C:\Tools\Editor\editor.exe")
    );
    assert!(!audit.script_policy_required);
    assert!(!audit.sampled);
}

#[test]
fn evaluate_allows_script_with_script_policy_flag_and_toolchain_extractor() {
    let mut policy = sample_policy();
    policy.dev_folders[0]
        .allowed_types
        .push(AllowedType::Script(DevScriptKind::Ps1));
    policy.dev_folders[0].launched_by = None;
    let eval = DevFolderEvaluator::new(&policy);

    let mut req = sample_exec_request();
    req.file_path = r"C:\Users\dev1\source\repos\app\build.ps1".to_owned();
    req.file_type = AllowedType::Script(DevScriptKind::Ps1);
    req.origin_kind = FileOriginKind::ArchiveExtractor;
    req.archive_extractor_is_toolchain = true;
    req.launcher = None;

    let DevFolderDecision::Allow(audit) = eval.evaluate(&req) else {
        panic!("expected Allow for approved script");
    };
    assert!(audit.script_policy_required);
    assert!(!audit.sampled);
}

#[test]
fn evaluate_enforces_all_denial_and_degraded_branches() {
    let policy = sample_policy();
    let eval = DevFolderEvaluator::new(&policy);

    // MSI always denied
    let mut msi = sample_exec_request();
    msi.file_type = AllowedType::Msi;
    assert_eq!(
        eval.evaluate(&msi),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::MsiNeverAllowed,
        }
    );

    // Outside any dev folder
    let mut outside = sample_exec_request();
    outside.file_path = r"C:\Other\app.exe".to_owned();
    assert_eq!(
        eval.evaluate(&outside),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::NoMatchingDevFolder,
        }
    );

    // Exception expired
    let mut expired = sample_exec_request();
    expired.now = ts(1_800_000_000);
    assert_eq!(
        eval.evaluate(&expired),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::ExceptionExpired,
        }
    );

    // Excluded by pattern
    let mut excluded = sample_exec_request();
    excluded.file_path = r"C:\Users\dev1\source\repos\app\Downloads\drop.exe".to_owned();
    assert_eq!(
        eval.evaluate(&excluded),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::ExcludedByPattern {
                pattern: r"**\Downloads\**".to_owned()
            },
        }
    );

    // Dev mode inactive
    let mut no_dev = sample_exec_request();
    no_dev.dev_mode_active = false;
    assert_eq!(
        eval.evaluate(&no_dev),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::DevModeInactive,
        }
    );

    // ACL suspended & unchecked
    let mut acl_susp = sample_exec_request();
    acl_susp.acl_status = AclSafetyStatus::Suspended {
        reason: "Users write granted".to_owned(),
    };
    assert_eq!(
        eval.evaluate(&acl_susp),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::AclSuspended {
                reason: "Users write granted".to_owned(),
            },
        }
    );

    let mut acl_unchecked = sample_exec_request();
    acl_unchecked.acl_status = AclSafetyStatus::Unchecked;
    assert_eq!(
        eval.evaluate(&acl_unchecked),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::AclUnchecked,
        }
    );

    // File type not allowed (script not opted in)
    let mut script_req = sample_exec_request();
    script_req.file_type = AllowedType::Script(DevScriptKind::Bat);
    assert_eq!(
        eval.evaluate(&script_req),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::FileTypeNotAllowed,
        }
    );

    // File too old & future timestamp
    let mut stale = sample_exec_request();
    stale.now = ts(1_750_000_000 + 25 * 3_600);
    assert_eq!(
        eval.evaluate(&stale),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::FileTooOld {
                age_hours: 25,
                max_hours: 24,
            },
        }
    );

    let mut future = sample_exec_request();
    future.file_modified_at = ts(1_750_009_000);
    assert_eq!(
        eval.evaluate(&future),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::FileTooOld {
                age_hours: u64::MAX,
                max_hours: 24,
            },
        }
    );

    // Disallowed origins (browser, email, archive non-toolchain, removable, unknown)
    for origin in [
        FileOriginKind::Browser,
        FileOriginKind::EmailClient,
        FileOriginKind::ArchiveExtractor,
        FileOriginKind::Removable,
        FileOriginKind::Unknown,
    ] {
        let mut req = sample_exec_request();
        req.origin_kind = origin;
        assert_eq!(
            eval.evaluate(&req),
            DevFolderDecision::Deny {
                dev_folder_id: Some("dev-repos".to_owned()),
                reason: DevFolderDenyReason::OriginDisallowed { origin },
            }
        );
    }

    // Forged / missing origin verification
    for status in [
        OriginVerificationStatus::ForgedOrTampered,
        OriginVerificationStatus::Missing,
    ] {
        let mut req = sample_exec_request();
        req.origin_status = status;
        assert_eq!(
            eval.evaluate(&req),
            DevFolderDecision::Deny {
                dev_folder_id: Some("dev-repos".to_owned()),
                reason: DevFolderDenyReason::OriginNotVerified { status },
            }
        );
    }

    // Missing / mismatched creator
    let mut no_creator = sample_exec_request();
    no_creator.creator = None;
    assert_eq!(
        eval.evaluate(&no_creator),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::CreatorMismatch,
        }
    );
    let mut bad_creator = sample_exec_request();
    bad_creator.creator = Some(ide_process());
    assert_eq!(
        eval.evaluate(&bad_creator),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::CreatorMismatch,
        }
    );

    // Missing / mismatched launcher
    let mut no_launcher = sample_exec_request();
    no_launcher.launcher = None;
    assert_eq!(
        eval.evaluate(&no_launcher),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::LauncherMismatch,
        }
    );
    let mut bad_launcher = sample_exec_request();
    bad_launcher.launcher = Some(rustc_process());
    assert_eq!(
        eval.evaluate(&bad_launcher),
        DevFolderDecision::Deny {
            dev_folder_id: Some("dev-repos".to_owned()),
            reason: DevFolderDenyReason::LauncherMismatch,
        }
    );

    // Degraded mode (no minifilter) -> AuditOnly
    let mut degraded = sample_exec_request();
    degraded.origin_status = OriginVerificationStatus::DegradedAuditOnly;
    let DevFolderDecision::AuditOnly {
        record,
        degraded_reason,
    } = eval.evaluate(&degraded)
    else {
        panic!("expected AuditOnly in degraded mode");
    };
    assert_eq!(record.allow_reason, "dev_folder");
    assert!(!record.sampled);
    assert!(degraded_reason.contains("minifilter"));
}

#[test]
fn evaluate_skips_unsafe_or_unexpandable_roots_and_tracks_perf_without_relaxing() {
    let mut policy = sample_policy();
    // Prepend unsafe / unexpandable folders to verify defense-in-depth skips
    let mut unc = sample_dev_folder();
    unc.id = "bad-unc".to_owned();
    unc.root = r"\\server\share\repos".to_owned();

    let mut unexp = sample_dev_folder();
    unexp.id = "bad-env".to_owned();
    unexp.root = r"%MISSING_VAR%\repos".to_owned();

    let mut exp_denied = sample_dev_folder();
    exp_denied.id = "exp-denied".to_owned();
    exp_denied.root = r"%ALIAS_TO_TEMP%\sub".to_owned();

    policy.dev_folders.insert(0, exp_denied);
    policy.dev_folders.insert(0, unexp);
    policy.dev_folders.insert(0, unc);

    let eval = DevFolderEvaluator::new(&policy);
    let mut req = sample_exec_request();
    req.env_vars.insert(
        "ALIAS_TO_TEMP".to_owned(),
        r"C:\Users\dev1\Downloads".to_owned(),
    );
    assert!(matches!(eval.evaluate(&req), DevFolderDecision::Allow(_)));

    // Perf tracking decisions never relax enforcement
    let writer = ProcessFacts {
        pid: 77,
        start_time_secs: 1_700_000_000,
        image_path: r"C:\Tools\Runtime\jsrt.exe".to_owned(),
        signer_subject: Some("CN=Runtime Signer".to_owned()),
        product_name: Some("JS Runtime".to_owned()),
        sha256: Some("b".repeat(64)),
    };

    let d_obj = eval.evaluate_perf_tracking(r"C:\dev\app\main.obj", &writer, ts(1_750_000_000));
    assert!(d_obj.matched_intermediate_ignore);
    assert!(d_obj.skip_write_hash);
    assert!(d_obj.enforce_execution);

    let d_nm = eval.evaluate_perf_tracking(
        r"C:\dev\app\node_modules\pkg\index.js",
        &writer,
        ts(1_750_000_000),
    );
    assert_eq!(
        d_nm.matched_exclusion_id.as_deref(),
        Some("perf-node-cache")
    );
    assert!(d_nm.skip_origin_tagging);
    assert!(d_nm.enforce_execution);

    let d_normal =
        eval.evaluate_perf_tracking(r"C:\dev\app\src\main.rs", &writer, ts(1_750_000_000));
    assert!(!d_normal.skip_origin_tagging);
    assert!(d_normal.enforce_execution);
}

#[test]
fn serde_roundtrip_and_defaults_for_dev_folders_policy() {
    let policy = sample_policy();
    let json = serde_json::to_string_pretty(&policy).expect("serialize");
    let decoded: DevFoldersPolicy = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded, policy);

    // Deserialize minimal JSON omitting all defaulted fields to verify serde defaults
    let minimal = r#"{
        "dev_folders": [{
            "id": "min-dev",
            "root": "%USERPROFILE%\\source\\repos",
            "created_by": {
                "group_id": "g",
                "matchers": [{"name": "cc", "signer_subject": "CN=Compiler"}]
            },
            "exception": {
                "exception_id": "EXC-MIN",
                "owner": "dev@example.test",
                "justification": "Minimal defaults",
                "expires_at": "2028-01-01T00:00:00Z",
                "review_by": "2027-06-01"
            }
        }],
        "perf_exclusions": [{
            "id": "min-perf",
            "paths": ["**\\target\\**"],
            "owner": "dev@example.test",
            "justification": "Build cache",
            "expires_at": "2028-01-01T00:00:00Z"
        }],
        "compiler_temp": {},
        "dev_volume_policy": {
            "trusted_volumes": [{
                "volume_id": "D:",
                "dev_folder_id": "min-dev"
            }]
        }
    }"#;
    let parsed: DevFoldersPolicy = serde_json::from_str(minimal).expect("minimal deserialize");
    assert_eq!(parsed.dev_folders[0].owner_scope, OwnerScope::PerUser);
    assert_eq!(
        parsed.dev_folders[0].allowed_types,
        AllowedType::default_set()
    );
    assert!(parsed.dev_folders[0].requires_dev_mode);
    assert!(parsed.perf_exclusions[0].tracking_only);
    assert!(parsed.compiler_temp.enabled);
    assert_eq!(parsed.compiler_temp.temp_roots, vec!["%TEMP%", "%TMP%"]);
    assert!(parsed.dev_volume_policy.attach_filter_by_default);
    assert!(parsed.dev_volume_policy.trusted_volumes[0].require_acl_validation);
    assert!(!is_vcs_client_matcher(
        &parsed.dev_folders[0].created_by.matchers[0]
    ));

    // Shorter candidate path than root does not match
    let eval = DevFolderEvaluator::new(&parsed);
    let mut short_req = sample_exec_request();
    short_req.file_path = r"C:\Users".to_owned();
    assert_eq!(
        eval.evaluate(&short_req),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::NoMatchingDevFolder,
        }
    );
}

#[test]
fn dev_folder_traversal_device_prefix_and_ads_bypasses_are_blocked() {
    let policy = sample_policy();
    let eval = DevFolderEvaluator::new(&policy);

    // 1. Root escape via `..` must never match the dev folder.
    for escape in [
        r"C:\Users\dev1\source\repos\..\..\Downloads\evil.exe",
        r"C:\Users\dev1\source\repos\..\..\..\Users\alice\Downloads\evil.exe",
        r"C:\Users\dev1\source\repos\..\..\..\..\..\evil.exe",
        r"\\?\GLOBALROOT\??\C:\Users\dev1\source\repos\..\..\Downloads\evil.exe",
        r"C:\Users\dev1\source\repos\..::$INDEX_ALLOCATION\..\Downloads\evil.exe",
    ] {
        let mut req = sample_exec_request();
        req.file_path = escape.to_owned();
        assert_eq!(
            eval.evaluate(&req),
            DevFolderDecision::Deny {
                dev_folder_id: None,
                reason: DevFolderDenyReason::NoMatchingDevFolder,
            },
            "expected escape rejection for {escape}"
        );
    }

    // Direct path_under_root checks for root escape and escape above root.
    assert!(!path_under_root(
        r"C:\dev",
        r"C:\dev\..\Users\alice\Downloads\evil.exe"
    ));
    assert!(!path_under_root(r"C:\dev", r"C:\dev\..\..\evil.exe"));
    assert!(!path_under_root(r"C:\dev\..\..\x", r"C:\dev\app.exe"));
    assert!(path_under_root(
        r"C:\dev",
        r"\\?\GLOBALROOT\??\C:\dev\sub\.\app.exe::$DATA"
    ));

    // 2. Exclude patterns cannot be bypassed via `..`, device prefixes, or ADS.
    for excluded_bypass in [
        r"C:\Users\dev1\source\repos\app\sub\..\Downloads\drop.exe",
        r"\\?\C:\Users\dev1\source\repos\app\Downloads\drop.exe::$DATA",
        r"\GLOBAL??\C:\Users\dev1\source\repos\app\Downloads\drop.exe:alt",
        r"\\?\GLOBALROOT\DosDevices\C:\Users\dev1\source\repos\app\bad.scr::$DATA",
        r"\DosDevices\Global\C:\Users\dev1\source\repos\app\bad.scr:stream:$DATA",
    ] {
        let mut req = sample_exec_request();
        req.file_path = excluded_bypass.to_owned();
        assert!(
            matches!(
                eval.evaluate(&req),
                DevFolderDecision::Deny {
                    reason: DevFolderDenyReason::ExcludedByPattern { .. },
                    ..
                }
            ),
            "expected ExcludedByPattern for {excluded_bypass}"
        );
    }

    // 3. `MsiNeverAllowed` cannot be bypassed via ADS, trailing dots/spaces, drive-relative paths, or device prefixes.
    for msi_path in [
        r"C:\Users\dev1\source\repos\bad.msi::$DATA",
        r"C:\Users\dev1\source\repos\bad.msi:payload",
        r"C:\Users\dev1\source\repos\bad.msi:payload:$DATA",
        r"C:\Users\dev1\source\repos\bad.msi. ",
        r"C:\Users\dev1\source\repos\bad.msi::$DATA\.",
        r"\\?\GLOBALROOT\??\C:\Users\dev1\source\repos\bad.msi::$DATA",
        r"\\?\GLOBALROOT\a\..\??\C:\Users\dev1\source\repos\bad.msi::$DATA",
        r"C:bad.msi",
        r"C:bad.msi::$DATA",
        r"C:sub\bad.msi::$DATA",
        r"bad.msi::$DATA",
    ] {
        assert_eq!(
            AllowedType::from_path(msi_path),
            AllowedType::Msi,
            "expected Msi for {msi_path}"
        );
        // Even if the caller supplied a non-MSI file_type, evaluator denies MsiNeverAllowed.
        let mut req = sample_exec_request();
        req.file_path = msi_path.to_owned();
        req.file_type = AllowedType::Other;
        assert_eq!(
            eval.evaluate(&req),
            DevFolderDecision::Deny {
                dev_folder_id: None,
                reason: DevFolderDenyReason::MsiNeverAllowed,
            },
            "expected MsiNeverAllowed for {msi_path}"
        );
    }

    // 4. UNC, denied roots, traversal-revealed NT prefixes, drive-relative paths, opaque devices, and canonicalization edge cases.
    for unc in [
        r"\??\UNC\fileserver\dev",
        r"\GLOBAL??\UNC\fileserver\dev",
        r"\DosDevices\UNC\fileserver\dev",
        r"\\?\GLOBALROOT\??\UNC\fileserver\dev",
        r"\\?\GLOBALROOT\GLOBAL??\UNC\fileserver\dev",
        r"\\?\GLOBALROOT\DosDevices\UNC\fileserver\dev",
        r"\\?\GLOBALROOT\a\..\??\UNC\fileserver\dev\app.exe",
    ] {
        assert!(is_unc_path(unc), "expected UNC for {unc}");
    }
    assert!(!is_unc_path(r"\\?\Volume{1234}\dev"));
    assert!(!is_unc_path(r"\\?\GLOBALROOT\Device\HarddiskVolume3\dev"));
    assert_eq!(
        normalize_path(r"\\?\Volume{1234}\a\..\b"),
        r"\\?\Volume{1234}\b"
    );
    assert_eq!(
        normalize_path(r"\\?\GLOBALROOT\a\..\??\C:\Users\dev1\Downloads"),
        r"C:\Users\dev1\Downloads"
    );
    assert_eq!(normalize_path(r"C:Downloads"), r"C:Downloads");
    assert_eq!(normalize_path(r"C:sub\..\Downloads"), r"C:Downloads");
    assert_eq!(normalize_path(r"\Downloads\..\Desktop"), r"\Desktop");
    assert_eq!(normalize_path(r"\\server"), r"\\server");
    assert_eq!(normalize_path(r"\\.\x"), r"\\?\x");
    assert_eq!(normalize_path(r"\\..\x"), r"\\..\x");
    assert_eq!(normalize_path(r"\\server\..\x"), r"\\server\..\x");
    assert!(!glob_match(r"**\app.exe", r"C:\dev\..\..\app.exe"));
    assert!(!glob_match(r"..\app.exe", r"C:\dev\app.exe"));
    assert!(is_hardcoded_denied_root(r"C:\dev\..\Users\dev1\Downloads").is_some());
    assert!(is_hardcoded_denied_root(r"\\?\C:\Users\dev1\Downloads::$INDEX_ALLOCATION").is_some());
    assert!(is_hardcoded_denied_root(r"\\?\GLOBALROOT\a\..\??\C:\Users\dev1\Downloads").is_some());
    assert!(is_hardcoded_denied_root(r"C:Downloads").is_some());
    assert!(is_hardcoded_denied_root(r"C:Downloads\sub").is_some());
    assert!(is_hardcoded_denied_root(r"C:DownloadsBackup\repo").is_none());
    assert!(is_hardcoded_denied_root(r"%USERPROFILE%\source\..\Downloads").is_some());

    // Evaluator rejects UNC candidate paths and roots with escapes above root (including via env_vars).
    let mut unc_req = sample_exec_request();
    unc_req.file_path = r"\\?\UNC\fileserver\dev\app.exe".to_owned();
    assert_eq!(
        eval.evaluate(&unc_req),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::NoMatchingDevFolder,
        }
    );

    let mut bad_root_policy = sample_policy();
    bad_root_policy.dev_folders[0].root = r"%USERPROFILE%\..\..\evil".to_owned();
    let bad_eval = DevFolderEvaluator::new(&bad_root_policy);
    assert_eq!(
        bad_eval.evaluate(&sample_exec_request()),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::NoMatchingDevFolder,
        }
    );

    // Escaping above drive root inside an expanded environment variable must not clamp to `C:`.
    let mut env_escape_policy = sample_policy();
    env_escape_policy.dev_folders[0].root = "%USERPROFILE%".to_owned();
    let env_escape_eval = DevFolderEvaluator::new(&env_escape_policy);
    let mut env_escape_req = sample_exec_request();
    env_escape_req.env_vars.insert(
        "USERPROFILE".to_owned(),
        r"C:\Users\dev1\..\..\..".to_owned(),
    );
    assert_eq!(
        env_escape_eval.evaluate(&env_escape_req),
        DevFolderDecision::Deny {
            dev_folder_id: None,
            reason: DevFolderDenyReason::NoMatchingDevFolder,
        }
    );
}
