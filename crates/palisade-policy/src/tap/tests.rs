use super::*;
use crate::model::ControlLevel;
use crate::scripts::builtin_child_process_templates;
use crate::trust::{ValidationSeverity, has_errors};

const SUITE_PUB: &str = "Office Suite Vendor";
const SUITE_PRODUCT: &str = "Office Suite";
const BROWSER_PUB: &str = "Browser Vendor A";
const OS_PUB: &str = "OS Vendor";

fn img(
    path: &str,
    orig: Option<&str>,
    publisher: Option<&str>,
    product: Option<&str>,
) -> ImageIdentity {
    ImageIdentity {
        path: path.to_owned(),
        original_filename: orig.map(str::to_owned),
        publisher: publisher.map(str::to_owned),
        product: product.map(str::to_owned),
        os_signed: false,
        sha256: None,
    }
}

fn os_img(path: &str, orig: &str) -> ImageIdentity {
    ImageIdentity {
        os_signed: true,
        ..img(path, Some(orig), Some(OS_PUB), Some("Operating System"))
    }
}

fn word() -> ImageIdentity {
    img(
        r"C:\Program Files\Suite\root\WINWORD.EXE",
        Some("WinWord.exe"),
        Some(SUITE_PUB),
        Some(SUITE_PRODUCT),
    )
}

fn browser() -> ImageIdentity {
    img(
        r"C:\Program Files\BrowserA\Application\chrome.exe",
        Some("chrome.exe"),
        Some(BROWSER_PUB),
        Some("Browser A"),
    )
}

fn pdf_reader() -> ImageIdentity {
    img(
        r"C:\Program Files\Reader\AcroRd32.exe",
        Some("AcroRd32.exe"),
        Some("Document Suite Vendor"),
        Some("Document Reader"),
    )
}

fn powershell() -> ImageIdentity {
    os_img(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "PowerShell.EXE",
    )
}

fn cmd() -> ImageIdentity {
    os_img(r"C:\Windows\System32\cmd.exe", "Cmd.Exe")
}

fn enforce(strength: TapStrength) -> TapEvaluator {
    let cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        dll_trust: ControlLevel::Enforce,
        strength,
        ..TrustedAppProtection::default()
    };
    TapEvaluator::new(cfg).expect("built-in pack validates")
}

fn launch<'a>(
    child: &'a ImageIdentity,
    ancestors: &'a [ImageIdentity],
    main_policy: MainPolicyDecision,
) -> ChildLaunch<'a> {
    ChildLaunch {
        child,
        command_line: None,
        ancestors,
        main_policy,
        trust: DescendantTrust::default(),
        remote_session: false,
    }
}

fn pe_head() -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[0] = b'M';
    h[1] = b'Z';
    h[0x3c] = 0x80;
    h[0x80..0x84].copy_from_slice(b"PE\0\0");
    h
}

// --- Configuration and pack --------------------------------------------------

#[test]
fn builtin_pack_validates_and_defaults_to_audit_evaluated_first() {
    let cfg = TrustedAppProtection::default();
    let issues = cfg.validate();
    assert!(!has_errors(&issues), "{issues:?}");
    assert_eq!(cfg.mode, ControlLevel::Audit);
    assert_eq!(cfg.strength, TapStrength::Flexibility);
    assert!(cfg.evaluate_first && cfg.block_exe_content && cfg.block_injection);
    assert_eq!(cfg.exe_content_action, ExeContentAction::DenyExecuteTag);
    assert_eq!(TAP_PACK_VERSION, "1.0.0");
}

#[test]
fn builtin_pack_covers_required_categories_and_roles() {
    let cfg = TrustedAppProtection::default();
    for role in [
        "word_processor",
        "spreadsheet",
        "presentation",
        "publisher",
        "mail_client",
        "notebook",
        "database",
        "diagram",
        "browser",
        "legacy_os_browser",
        "pdf_reader",
        "archive_tool",
        "media_player",
    ] {
        assert!(
            cfg.protected_apps.iter().any(|a| a.role == role),
            "missing role {role}"
        );
    }
    // Optional content handlers ship disabled.
    assert!(
        cfg.protected_apps
            .iter()
            .filter(|a| a.category == AppCategory::ContentHandler)
            .all(|a| !a.enabled)
    );
}

#[test]
fn builtin_exploitables_cover_required_list() {
    let cfg = TrustedAppProtection::default();
    for id in [
        "cmd",
        "powershell",
        "pwsh",
        "powershell_ise",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "msbuild",
        "installutil",
        "regasm",
        "regsvcs",
        "wmic",
        "schtasks",
        "at",
        "forfiles",
        "msiexec",
        "hh",
        "control",
        "cmstp",
        "odbcconf",
        "msxsl",
    ] {
        assert!(cfg.exploitables.iter().any(|e| e.id == id), "missing {id}");
    }
}

#[test]
fn exploitables_are_a_superset_of_office_suite_child_process_template() {
    // One source of truth: everything the #100 office-suite template denies is
    // also an exploitable here.
    let cfg = TrustedAppProtection::default();
    let tpl = builtin_child_process_templates()
        .into_iter()
        .find(|t| t.id == "office_to_script_hosts")
        .expect("template exists");
    for name in tpl.child_set.iter().filter(|n| *n != "conhost.exe") {
        let probe = ImageIdentity::from_path(format!(r"C:\Windows\System32\{name}"));
        assert!(cfg.exploitable(&probe).is_some(), "{name} not exploitable");
    }
}

#[test]
fn validation_rejects_path_identity_unanchored_exceptions_and_bad_dll_entries() {
    let mut cfg = TrustedAppProtection::default();
    cfg.protected_apps[0].original_filenames = vec![r"C:\Suite\*.exe".to_owned()];
    cfg.exceptions.push(TapException {
        id: "too_broad".to_owned(),
        control: TapControl::ChildProcess,
        categories: Vec::new(),
        app_ids: vec!["no_such_app".to_owned()],
        subject: SubjectMatch {
            file_names: vec!["*".to_owned()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: String::new(),
    });
    cfg.exceptions.push(TapException {
        id: "write_anywhere".to_owned(),
        control: TapControl::ExecutableContent,
        categories: Vec::new(),
        app_ids: Vec::new(),
        subject: SubjectMatch {
            command_line: vec!["*".to_owned()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "x".to_owned(),
    });
    cfg.dll_allowlist.push(DllAllowEntry {
        id: "path_only".to_owned(),
        sha256: None,
        publisher: None,
        path_pattern: Some(r"C:\Temp\*.dll".to_owned()),
    });
    let issues = cfg.validate();
    let codes: Vec<&str> = issues
        .iter()
        .filter(|i| i.severity == ValidationSeverity::Error)
        .map(|i| i.code.as_str())
        .collect();
    for code in [
        "tap_app_path_identity",
        "tap_exception_unanchored",
        "tap_exception_unknown_app",
        "tap_exception_no_comment",
        "tap_exception_cmdline_scope",
        "tap_dll_allow_unanchored",
    ] {
        assert!(codes.contains(&code), "missing {code} in {codes:?}");
    }
    assert!(TapEvaluator::new(cfg).is_err());
}

#[test]
fn config_round_trips_through_json_and_rejects_unknown_fields() {
    let cfg = TrustedAppProtection {
        strength: TapStrength::Security,
        ..TrustedAppProtection::default()
    };
    let json = serde_json::to_string(&cfg).unwrap();
    let back: TrustedAppProtection = serde_json::from_str(&json).unwrap();
    assert_eq!(back, cfg);
    assert!(
        serde_json::from_str::<TrustedAppProtection>(r#"{"mode":"enforce","bogus":1}"#).is_err()
    );
    let partial: TrustedAppProtection =
        serde_json::from_str(r#"{"mode":"enforce","strength":"security"}"#).unwrap();
    assert_eq!(partial.mode, ControlLevel::Enforce);
    assert_eq!(
        partial.protected_apps,
        TrustedAppProtection::default().protected_apps
    );
}

#[test]
fn identification_uses_original_filename_and_pinned_publisher_never_path() {
    let mut cfg = TrustedAppProtection::default();
    // A renamed copy keeps its OriginalFileName and is still protected.
    let renamed = img(
        r"C:\Users\u\Desktop\notes.exe",
        Some("WINWORD.EXE"),
        None,
        None,
    );
    assert_eq!(
        cfg.identify(&renamed).map(|a| a.id.as_str()),
        Some("office_suite.word_processor")
    );
    // A different program placed in the suite folder is not protected.
    let other = img(
        r"C:\Program Files\Suite\root\WINWORD.EXE",
        Some("other.exe"),
        None,
        None,
    );
    assert!(cfg.identify(&other).is_none());
    // Pinning narrows: an unsigned image with the same name no longer matches.
    cfg.protected_apps[0].publisher = Some(SUITE_PUB.to_owned());
    cfg.protected_apps[0].product = Some(SUITE_PRODUCT.to_owned());
    assert!(cfg.identify(&renamed).is_none());
    assert!(cfg.identify(&word()).is_some());
}

// --- Child-process validation -----------------------------------------------

#[test]
fn flexibility_blocks_macro_launching_powershell() {
    let eval = enforce(TapStrength::Flexibility);
    let ps = powershell();
    let ancestors = [word()];
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::Exploitable));
    assert_eq!(v.event.as_deref(), Some("tap.child.blocked"));
    assert_eq!(v.app_id.as_deref(), Some("office_suite.word_processor"));
    assert_eq!(v.lineage, ["WinWord.exe", "PowerShell.EXE"]);
    assert_eq!(v.strength, TapStrength::Flexibility);
    assert_eq!(v.ism_refs, ["ISM-1667"]);
    assert_eq!(v.delivery, TapDelivery::Toast);
}

#[test]
fn flexibility_allows_allowlisted_signed_helper() {
    let eval = enforce(TapStrength::Flexibility);
    let helper = img(
        r"C:\Program Files\Vendor\helper.exe",
        Some("helper.exe"),
        Some("Helper Vendor"),
        Some("Helper"),
    );
    let ancestors = [word()];
    let v = eval.evaluate_child(&launch(&helper, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
    // Not allowlisted by the main policy: blocked.
    let v = eval.evaluate_child(&launch(&helper, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::NotAllowlisted));
}

#[test]
fn flexibility_ignores_grandchildren() {
    let eval = enforce(TapStrength::Flexibility);
    let helper = img(r"C:\Apps\helper.exe", None, None, None);
    let ps = powershell();
    let ancestors = [helper, word()];
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert!(v.app_id.is_none());
}

#[test]
fn security_blocks_signed_but_untrusted_publisher_grandchild() {
    let eval = enforce(TapStrength::Security);
    let helper = img(
        r"C:\Program Files\Vendor\helper.exe",
        Some("helper.exe"),
        Some("Helper Vendor"),
        None,
    );
    let grandchild = img(
        r"C:\Users\u\AppData\Local\Temp\tool.exe",
        Some("tool.exe"),
        Some("Some Signed Vendor"),
        None,
    );
    let ancestors = [helper.clone(), word()];
    let v = eval.evaluate_child(&launch(
        &grandchild,
        &ancestors,
        MainPolicyDecision::Allowed,
    ));
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::UntrustedDescendant));
    assert_eq!(v.lineage, ["WinWord.exe", "helper.exe", "tool.exe"]);
    assert_eq!(v.strength, TapStrength::Security);

    // Trusting the publisher allows it.
    let cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        strength: TapStrength::Security,
        trusted_publishers: vec![PublisherProduct {
            publisher: "Some Signed Vendor".to_owned(),
            product: None,
        }],
        ..TrustedAppProtection::default()
    };
    let eval = TapEvaluator::new(cfg).unwrap();
    let v = eval.evaluate_child(&launch(
        &grandchild,
        &ancestors,
        MainPolicyDecision::Allowed,
    ));
    assert_eq!(v.outcome, TapOutcome::Allow);
}

#[test]
fn security_accepts_owner_origin_and_zone_trust() {
    let eval = enforce(TapStrength::Security);
    let child = img(r"C:\Apps\tool.exe", None, None, None);
    let ancestors = [word()];
    for trust in [
        DescendantTrust {
            owner_trusted: true,
            ..DescendantTrust::default()
        },
        DescendantTrust {
            trusted_source_origin: true,
            ..DescendantTrust::default()
        },
        DescendantTrust {
            trusted_zone_tag: true,
            ..DescendantTrust::default()
        },
    ] {
        let mut l = launch(&child, &ancestors, MainPolicyDecision::Allowed);
        l.trust = trust;
        assert_eq!(
            eval.evaluate_child(&l).outcome,
            TapOutcome::Allow,
            "{trust:?}"
        );
    }
    let l = launch(&child, &ancestors, MainPolicyDecision::Allowed);
    assert_eq!(eval.evaluate_child(&l).outcome, TapOutcome::Block);
}

#[test]
fn security_blocks_exploitables_even_when_os_signed_or_trusted() {
    let eval = enforce(TapStrength::Security);
    let ps = powershell();
    let mut l = launch(&ps, &[], MainPolicyDecision::Allowed);
    let ancestors = [cmd(), os_img(r"C:\x\helper.exe", "helper.exe"), word()];
    l.ancestors = &ancestors;
    l.trust.owner_trusted = true;
    let v = eval.evaluate_child(&l);
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::Exploitable));
    assert_eq!(v.lineage.first().map(String::as_str), Some("WinWord.exe"));
}

#[test]
fn security_walk_is_capped_at_sixteen_ancestors() {
    let eval = enforce(TapStrength::Security);
    let child = img(r"C:\Apps\tool.exe", None, None, None);
    let mut ancestors: Vec<ImageIdentity> = (0..MAX_TAP_LINEAGE_DEPTH)
        .map(|i| img(&format!(r"C:\Apps\p{i}.exe"), None, None, None))
        .collect();
    ancestors.push(word());
    let v = eval.evaluate_child(&launch(&child, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
    ancestors.remove(0);
    let v = eval.evaluate_child(&launch(&child, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Block);
}

#[test]
fn renamed_exploitable_is_caught_by_original_filename() {
    let eval = enforce(TapStrength::Flexibility);
    let renamed = os_img(
        r"C:\Users\u\AppData\Local\Temp\notepad.exe",
        "PowerShell.EXE",
    );
    let ancestors = [word()];
    let v = eval.evaluate_child(&launch(&renamed, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.reason, Some(TapReason::Exploitable));
    assert_eq!(v.outcome, TapOutcome::Block);
}

#[test]
fn pdf_reader_child_maps_to_ism_1670_and_updater_exception_applies() {
    let eval = enforce(TapStrength::Flexibility);
    let ancestors = [pdf_reader()];
    let ps = cmd();
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.ism_refs, ["ISM-1670"]);

    let updater = img(
        r"C:\Program Files\Reader\ReaderUpdater.exe",
        Some("ReaderUpdater.exe"),
        Some("Document Suite Vendor"),
        None,
    );
    let v = eval.evaluate_child(&launch(
        &updater,
        &ancestors,
        MainPolicyDecision::NotAllowed,
    ));
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(v.exception_id.as_deref(), Some("pdf_reader.updater"));

    // Same name, foreign signer: no exception.
    let fake = img(r"C:\Temp\ReaderUpdater.exe", None, Some("Attacker"), None);
    let v = eval.evaluate_child(&launch(&fake, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Block);
}

#[test]
fn native_messaging_exception_keeps_password_manager_extension_working() {
    let eval = enforce(TapStrength::Flexibility);
    let ancestors = [browser()];
    let c = cmd();
    let mut l = launch(&c, &ancestors, MainPolicyDecision::Allowed);
    l.command_line = Some(
        r#"C:\Windows\system32\cmd.exe /d /c "C:\Program Files\PwManager\nm-host.exe" chrome-extension://abcdefgh/ --parent-window=0 < \\.\pipe\chrome.nativeMessaging.in.1a2b > \\.\pipe\chrome.nativeMessaging.out.1a2b"#,
    );
    let v = eval.evaluate_child(&l);
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(v.exception_id.as_deref(), Some("browser.native_messaging"));

    // Plain cmd from the browser stays blocked.
    l.command_line = Some("cmd.exe /c whoami");
    assert_eq!(eval.evaluate_child(&l).outcome, TapOutcome::Block);
    // The exception is scoped to browsers.
    let wanc = [word()];
    l.ancestors = &wanc;
    l.command_line = Some(r"cmd.exe /c x < \\.\pipe\chrome.nativeMessaging.in.1");
    assert_eq!(eval.evaluate_child(&l).outcome, TapOutcome::Block);
    // An unsigned cmd.exe copy does not qualify.
    let fake = img(r"C:\Temp\cmd.exe", Some("Cmd.Exe"), None, None);
    let mut l = launch(&fake, &ancestors, MainPolicyDecision::Allowed);
    l.command_line = Some(r"cmd.exe /c x < \\.\pipe\chrome.nativeMessaging.in.1");
    assert_eq!(eval.evaluate_child(&l).outcome, TapOutcome::Block);
}

#[test]
fn own_helper_and_print_exceptions() {
    let eval = enforce(TapStrength::Flexibility);
    let ancestors = [word()];
    let own = img(
        r"C:\Program Files\Suite\root\SuiteHelper.exe",
        None,
        Some(SUITE_PUB),
        Some(SUITE_PRODUCT),
    );
    let v = eval.evaluate_child(&launch(&own, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.exception_id.as_deref(), Some("office_suite.own_helpers"));
    let print = os_img(r"C:\Windows\splwow64.exe", "splwow64.exe");
    let v = eval.evaluate_child(&launch(&print, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.exception_id.as_deref(), Some("print_and_fax_helpers"));
}

#[test]
fn wildcard_exception_cannot_relax_an_exploitable() {
    let mut cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        ..TrustedAppProtection::default()
    };
    cfg.exceptions.push(TapException {
        id: "all_os_signed".to_owned(),
        control: TapControl::ChildProcess,
        categories: vec![AppCategory::OfficeSuite],
        app_ids: Vec::new(),
        subject: SubjectMatch {
            file_names: vec!["*.exe".to_owned()],
            require_os_signed: true,
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "mail merge".to_owned(),
    });
    let eval = TapEvaluator::new(cfg).unwrap();
    let ancestors = [word()];
    let ps = powershell();
    assert_eq!(
        eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed))
            .outcome,
        TapOutcome::Block
    );
    // It still relaxes a non-exploitable OS binary that the main policy does not allow.
    let notepad = os_img(r"C:\Windows\notepad.exe", "NOTEPAD.EXE");
    let v = eval.evaluate_child(&launch(
        &notepad,
        &ancestors,
        MainPolicyDecision::NotAllowed,
    ));
    assert_eq!(v.exception_id.as_deref(), Some("all_os_signed"));
}

#[test]
fn removing_an_exploitable_and_literal_exception_tuning() {
    let mut cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        ..TrustedAppProtection::default()
    };
    assert!(cfg.remove_exploitable("certutil"));
    assert!(!cfg.remove_exploitable("nope"));
    cfg.exceptions.push(TapException {
        id: "spreadsheet_cmd_report".to_owned(),
        control: TapControl::ChildProcess,
        categories: Vec::new(),
        app_ids: vec!["office_suite.spreadsheet".to_owned()],
        subject: SubjectMatch {
            file_names: vec!["cmd.exe".to_owned()],
            require_os_signed: true,
            command_line: vec![r"*\\fileserver\reports\run.cmd*".to_owned()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "finance report macro".to_owned(),
    });
    let eval = TapEvaluator::new(cfg).unwrap();
    let ancestors = [word()];
    let cu = os_img(r"C:\Windows\System32\certutil.exe", "CertUtil.exe");
    assert_eq!(
        eval.evaluate_child(&launch(&cu, &ancestors, MainPolicyDecision::Allowed))
            .outcome,
        TapOutcome::Allow
    );
    let xl = [img(r"C:\Suite\EXCEL.EXE", Some("EXCEL.EXE"), None, None)];
    let c = cmd();
    let mut l = launch(&c, &xl, MainPolicyDecision::Allowed);
    l.command_line = Some(r"cmd.exe /c \\fileserver\reports\run.cmd");
    assert_eq!(
        eval.evaluate_child(&l).exception_id.as_deref(),
        Some("spreadsheet_cmd_report")
    );
    // Scoped to the spreadsheet: the word processor is still blocked.
    l.ancestors = &ancestors;
    assert_eq!(eval.evaluate_child(&l).outcome, TapOutcome::Block);
}

#[test]
fn audit_mode_records_without_blocking_and_off_does_nothing() {
    let eval = TapEvaluator::new(TrustedAppProtection::default()).unwrap();
    let ancestors = [word()];
    let ps = powershell();
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Audit);
    assert!(!v.outcome.stops());
    assert_eq!(v.event.as_deref(), Some("tap.child.audited"));
    assert_eq!(v.delivery, TapDelivery::None);

    let off = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Off,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    let v = off.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert!(v.event.is_none());
}

#[test]
fn evaluate_first_stops_broad_allow_rule_from_overriding() {
    let ancestors = [word()];
    let helper = img(r"C:\Apps\helper.exe", None, Some("Any Vendor"), None);
    // With evaluate_first, a main-policy allow does not save an untrusted descendant.
    let eval = enforce(TapStrength::Security);
    let v = eval.evaluate_child(&launch(&helper, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Block);
    // Without it, the general allow rule wins (and validation warns).
    let cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        strength: TapStrength::Security,
        evaluate_first: false,
        ..TrustedAppProtection::default()
    };
    assert!(
        cfg.validate()
            .iter()
            .any(|i| i.code == "tap_not_evaluated_first")
    );
    let eval = TapEvaluator::new(cfg).unwrap();
    let ps = powershell();
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::Allowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
}

#[test]
fn remote_powershell_block_is_a_console_error() {
    let eval = enforce(TapStrength::Flexibility);
    let ancestors = [word()];
    let ps = powershell();
    let mut l = launch(&ps, &ancestors, MainPolicyDecision::Allowed);
    l.remote_session = true;
    assert_eq!(eval.evaluate_child(&l).delivery, TapDelivery::ConsoleError);
}

#[test]
fn unprotected_parent_is_not_restricted() {
    let eval = enforce(TapStrength::Security);
    let explorer = os_img(r"C:\Windows\explorer.exe", "EXPLORER.EXE");
    let ps = powershell();
    let ancestors = [explorer];
    let v = eval.evaluate_child(&launch(&ps, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert!(v.app_id.is_none());
}

// --- Executable content ------------------------------------------------------

#[test]
fn pe_detection_requires_valid_pe_header() {
    assert!(is_pe(&pe_head()));
    assert!(!is_pe(b"MZ"));
    assert!(!is_pe(b"MZ this is just text that starts with MZ"));
    let mut bad = pe_head();
    bad[0x3c] = 0xff;
    bad[0x3d] = 0xff;
    bad[0x3e] = 0xff;
    bad[0x3f] = 0xff;
    assert!(!is_pe(&bad));
    let mut low = pe_head();
    low[0x3c] = 0x04;
    assert!(!is_pe(&low));
}

#[test]
fn word_processor_cannot_write_payload_exe_to_temp() {
    let eval = enforce(TapStrength::Flexibility);
    let w = word();
    let head = pe_head();
    let v = eval.evaluate_write(&FileWrite {
        writer: &w,
        path: r"C:\Users\u\AppData\Local\Temp\payload.exe",
        head: &head,
        shortcut_target: None,
        remote_session: false,
    });
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::PeContent));
    assert_eq!(v.event.as_deref(), Some("tap.exe_content.blocked"));
    assert_eq!(v.content, Some(ContentDirective::DenyExecuteTag));
    assert_eq!(v.ism_refs, ["ISM-1668"]);

    // A PE disguised with a document extension is still caught.
    let v = eval.evaluate_write(&FileWrite {
        writer: &w,
        path: r"C:\Users\u\Documents\report.docx",
        head: &head,
        shortcut_target: None,
        remote_session: false,
    });
    assert_eq!(v.reason, Some(TapReason::PeContent));
}

#[test]
fn delete_action_and_audit_keep() {
    let w = word();
    let head = pe_head();
    let write = FileWrite {
        writer: &w,
        path: r"C:\Temp\a.exe",
        head: &head,
        shortcut_target: None,
        remote_session: false,
    };
    let eval = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Enforce,
        exe_content_action: ExeContentAction::Delete,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    assert_eq!(
        eval.evaluate_write(&write).content,
        Some(ContentDirective::Delete)
    );
    let audit = TapEvaluator::new(TrustedAppProtection::default()).unwrap();
    let v = audit.evaluate_write(&write);
    assert_eq!(v.outcome, TapOutcome::Audit);
    assert_eq!(v.content, Some(ContentDirective::Keep));
    assert_eq!(v.event.as_deref(), Some("tap.exe_content.audited"));
}

#[test]
fn scripts_and_shortcuts_to_executables_are_blocked_documents_are_not() {
    let eval = enforce(TapStrength::Flexibility);
    let w = word();
    type Case<'a> = (&'a str, &'a [u8], Option<&'a str>, Option<TapReason>);
    let cases: [Case<'_>; 7] = [
        (
            r"C:\Temp\run.ps1",
            b"Write-Host hi",
            None,
            Some(TapReason::ScriptContent),
        ),
        (
            r"C:\Temp\x.VBS",
            b"MsgBox 1",
            None,
            Some(TapReason::ScriptContent),
        ),
        (
            r"C:\Temp\x.hta",
            b"<html>",
            None,
            Some(TapReason::ScriptContent),
        ),
        (
            r"C:\Temp\x.js:Zone.Identifier",
            b"",
            None,
            Some(TapReason::ScriptContent),
        ),
        (
            r"C:\Users\u\Desktop\Invoice.lnk",
            b"L\0\0\0",
            Some(r"C:\Windows\System32\cmd.exe"),
            Some(TapReason::ShortcutContent),
        ),
        (
            r"C:\Users\u\Desktop\Docs.lnk",
            b"L\0\0\0",
            Some(r"C:\Users\u\Documents\a.docx"),
            None,
        ),
        (r"C:\Users\u\Documents\a.docx", b"PK\x03\x04", None, None),
    ];
    for (path, head, target, want) in cases {
        let v = eval.evaluate_write(&FileWrite {
            writer: &w,
            path,
            head,
            shortcut_target: target,
            remote_session: false,
        });
        assert_eq!(v.reason, want, "{path}");
        assert_eq!(v.outcome.stops(), want.is_some(), "{path}");
    }
}

#[test]
fn extra_script_extensions_extend_the_registry() {
    let eval = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Enforce,
        extra_script_extensions: vec![".xyz".to_owned()],
        ..TrustedAppProtection::default()
    })
    .unwrap();
    assert_eq!(
        eval.classify_content(r"C:\t\a.XYZ", b"", None),
        Some(ExeContentKind::Script)
    );
}

#[test]
fn browser_can_download_setup_exe_with_zone_tag_but_execution_is_left_to_policy() {
    let eval = enforce(TapStrength::Flexibility);
    let b = browser();
    let head = pe_head();
    let v = eval.evaluate_write(&FileWrite {
        writer: &b,
        path: r"C:\Users\u\Downloads\setup.exe",
        head: &head,
        shortcut_target: None,
        remote_session: false,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(v.content, Some(ContentDirective::ApplyZoneTag));
    assert!(v.event.is_none());

    // Running it later is decided by the main execution policy: TAP does not
    // grant anything, and the browser launching it is still child-validated.
    let setup = img(r"C:\Users\u\Downloads\setup.exe", None, None, None);
    let ancestors = [browser()];
    let v = eval.evaluate_child(&launch(&setup, &ancestors, MainPolicyDecision::NotAllowed));
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::NotAllowlisted));
}

#[test]
fn exe_content_exception_by_path() {
    let mut cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        ..TrustedAppProtection::default()
    };
    cfg.exceptions.push(TapException {
        id: "add_in_cache".to_owned(),
        control: TapControl::ExecutableContent,
        categories: vec![AppCategory::OfficeSuite],
        app_ids: Vec::new(),
        subject: SubjectMatch {
            path_patterns: vec![r"C:\Users\*\AppData\Local\Suite\AddinCache\*.js".to_owned()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "web add-in cache".to_owned(),
    });
    let eval = TapEvaluator::new(cfg).unwrap();
    let w = word();
    let v = eval.evaluate_write(&FileWrite {
        writer: &w,
        path: r"C:\Users\u\AppData\Local\Suite\AddinCache\x.js",
        head: b"",
        shortcut_target: None,
        remote_session: false,
    });
    assert_eq!(v.exception_id.as_deref(), Some("add_in_cache"));
    assert_eq!(v.outcome, TapOutcome::Allow);
}

// --- Injection ---------------------------------------------------------------

#[test]
fn office_suite_injection_access_is_stripped() {
    let eval = enforce(TapStrength::Flexibility);
    let w = word();
    let target = os_img(r"C:\Windows\explorer.exe", "EXPLORER.EXE");
    let desired = 0x1000 | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | 0x0010;
    let v = eval.evaluate_access(&ProcessAccess {
        source: &w,
        target: &target,
        desired_access: desired,
        kind: AccessKind::OpenProcess,
        target_is_self: false,
    });
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.event.as_deref(), Some("tap.injection.blocked"));
    assert_eq!(v.granted_access, Some(0x1000 | 0x0010));
    assert_eq!(v.ism_refs, ["ISM-1669"]);
    assert_eq!(v.lineage, ["WinWord.exe", "EXPLORER.EXE"]);

    // Query-only access is untouched.
    let v = eval.evaluate_access(&ProcessAccess {
        source: &w,
        target: &target,
        desired_access: 0x1000,
        kind: AccessKind::OpenProcess,
        target_is_self: false,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(v.granted_access, Some(0x1000));
    // Access to itself is untouched.
    let v = eval.evaluate_access(&ProcessAccess {
        source: &w,
        target: &w,
        desired_access: desired,
        kind: AccessKind::OpenProcess,
        target_is_self: true,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
}

#[test]
fn apc_and_thread_context_patterns_are_blocked() {
    let eval = enforce(TapStrength::Flexibility);
    let w = pdf_reader();
    let target = os_img(r"C:\Windows\System32\svchost.exe", "svchost.exe");
    for kind in [AccessKind::QueueApc, AccessKind::SetThreadContext] {
        let v = eval.evaluate_access(&ProcessAccess {
            source: &w,
            target: &target,
            desired_access: 0,
            kind,
            target_is_self: false,
        });
        assert_eq!(v.outcome, TapOutcome::Block, "{kind:?}");
        assert_eq!(v.reason, Some(TapReason::ThreadInjection));
    }
    let v = eval.evaluate_access(&ProcessAccess {
        source: &w,
        target: &target,
        desired_access: THREAD_SET_CONTEXT | 0x0040,
        kind: AccessKind::OpenThread,
        target_is_self: false,
    });
    assert_eq!(v.granted_access, Some(0x0040));
}

#[test]
fn browser_preparing_its_own_sandbox_children_is_allowed() {
    let eval = enforce(TapStrength::Flexibility);
    let b = browser();
    let renderer = browser();
    let v = eval.evaluate_access(&ProcessAccess {
        source: &b,
        target: &renderer,
        desired_access: INJECTION_PROCESS_ACCESS,
        kind: AccessKind::OpenProcess,
        target_is_self: false,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(
        v.exception_id.as_deref(),
        Some("multi_process.own_children")
    );
    assert_eq!(v.granted_access, Some(INJECTION_PROCESS_ACCESS));
}

#[test]
fn injection_disabled_or_unprotected_source_is_untouched() {
    let eval = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Enforce,
        block_injection: false,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    let w = word();
    let t = os_img(r"C:\Windows\explorer.exe", "EXPLORER.EXE");
    let a = ProcessAccess {
        source: &w,
        target: &t,
        desired_access: INJECTION_PROCESS_ACCESS,
        kind: AccessKind::OpenProcess,
        target_is_self: false,
    };
    assert_eq!(eval.evaluate_access(&a).outcome, TapOutcome::Allow);
    let eval = enforce(TapStrength::Flexibility);
    let a = ProcessAccess { source: &t, ..a };
    assert_eq!(
        eval.evaluate_access(&a).granted_access,
        Some(INJECTION_PROCESS_ACCESS)
    );
}

// --- DLL trust ---------------------------------------------------------------

#[test]
fn unsigned_sideloaded_dll_in_pdf_reader_is_blocked_in_enforce() {
    let eval = enforce(TapStrength::Flexibility);
    let reader = pdf_reader();
    let dll = img(r"C:\Users\u\Downloads\version.dll", None, None, None);
    let v = eval.evaluate_dll(&DllLoad {
        process: &reader,
        dll: &dll,
        stage: LoadStage::SectionSync,
    });
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::UntrustedDll));
    assert_eq!(v.event.as_deref(), Some("tap.dll.blocked"));
    // Only the post-mapping notification seen: cancelled, not blocked.
    let v = eval.evaluate_dll(&DllLoad {
        process: &reader,
        dll: &dll,
        stage: LoadStage::Notify,
    });
    assert_eq!(v.outcome, TapOutcome::Audit);
    assert_eq!(v.event.as_deref(), Some("tap.dll.cancelled"));
}

#[test]
fn dll_audit_mode_is_passive() {
    let eval = TapEvaluator::new(TrustedAppProtection::default()).unwrap();
    let reader = pdf_reader();
    let dll = img(r"C:\Temp\evil.dll", None, None, None);
    let v = eval.evaluate_dll(&DllLoad {
        process: &reader,
        dll: &dll,
        stage: LoadStage::SectionSync,
    });
    assert_eq!(v.outcome, TapOutcome::Audit);
    assert_eq!(v.event.as_deref(), Some("tap.dll.passive"));
}

#[test]
fn trusted_dlls_load() {
    let sha = "a".repeat(64);
    let cfg = TrustedAppProtection {
        mode: ControlLevel::Enforce,
        dll_trust: ControlLevel::Enforce,
        trusted_publishers: vec![PublisherProduct {
            publisher: "Addin Vendor".to_owned(),
            product: None,
        }],
        dll_allowlist: vec![DllAllowEntry {
            id: "legacy".to_owned(),
            sha256: Some(sha.clone()),
            publisher: None,
            path_pattern: None,
        }],
        trusted_addin_folders: vec![TrustedAddinFolder {
            path_pattern: r"C:\Program Files\Suite\AddIns\*".to_owned(),
            publisher: "Folder Vendor".to_owned(),
            categories: vec![AppCategory::OfficeSuite],
        }],
        ..TrustedAppProtection::default()
    };
    let eval = TapEvaluator::new(cfg).unwrap();
    let w = word();
    let load = |dll: &ImageIdentity| {
        eval.evaluate_dll(&DllLoad {
            process: &w,
            dll,
            stage: LoadStage::SectionSync,
        })
        .outcome
    };
    assert_eq!(
        load(&os_img(r"C:\Windows\System32\ole32.dll", "ole32.dll")),
        TapOutcome::Allow
    );
    assert_eq!(
        load(&img(r"C:\Any\a.dll", None, Some("Addin Vendor"), None)),
        TapOutcome::Allow
    );
    let mut hashed = img(r"C:\Any\b.dll", None, None, None);
    hashed.sha256 = Some(sha);
    assert_eq!(load(&hashed), TapOutcome::Allow);
    assert_eq!(
        load(&img(
            r"C:\Program Files\Suite\AddIns\c.dll",
            None,
            Some("Folder Vendor"),
            None
        )),
        TapOutcome::Allow
    );
    // Folder trust needs both the folder and the publisher.
    assert_eq!(
        load(&img(r"C:\Temp\c.dll", None, Some("Folder Vendor"), None)),
        TapOutcome::Block
    );
    assert_eq!(
        load(&img(
            r"C:\Program Files\Suite\AddIns\d.dll",
            None,
            None,
            None
        )),
        TapOutcome::Block
    );
}

#[test]
fn pinned_app_publisher_trusts_its_own_dlls() {
    let mut cfg = TrustedAppProtection {
        dll_trust: ControlLevel::Enforce,
        ..TrustedAppProtection::default()
    };
    for a in &mut cfg.protected_apps {
        if a.id == "office_suite.word_processor" {
            a.publisher = Some(SUITE_PUB.to_owned());
        }
    }
    let eval = TapEvaluator::new(cfg).unwrap();
    let w = word();
    let own = img(
        r"C:\Program Files\Suite\root\mso.dll",
        None,
        Some(SUITE_PUB),
        None,
    );
    let v = eval.evaluate_dll(&DllLoad {
        process: &w,
        dll: &own,
        stage: LoadStage::SectionSync,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
}

#[test]
fn dll_trust_off_or_unprotected_process_is_untouched() {
    let eval = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Enforce,
        dll_trust: ControlLevel::Off,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    let reader = pdf_reader();
    let dll = img(r"C:\Temp\evil.dll", None, None, None);
    let l = DllLoad {
        process: &reader,
        dll: &dll,
        stage: LoadStage::SectionSync,
    };
    assert_eq!(eval.evaluate_dll(&l).outcome, TapOutcome::Allow);
    let eval = enforce(TapStrength::Flexibility);
    let other = img(r"C:\Apps\x.exe", None, None, None);
    let l = DllLoad {
        process: &other,
        ..l
    };
    assert_eq!(eval.evaluate_dll(&l).outcome, TapOutcome::Allow);
}

// --- Macro surface (verify only) --------------------------------------------

#[test]
fn macro_surface_assessment_reports_without_enforcing() {
    let hardened = assess_macro_surface(&MacroSurfaceObservation {
        packager_prompt: Some(2),
        vba_warnings: Some(4),
        block_internet_macros: Some(true),
        user_writable_trusted_locations: Vec::new(),
    });
    assert_eq!(hardened.len(), 4);
    assert!(hardened.iter().all(|f| f.compliant), "{hardened:?}");

    let weak = assess_macro_surface(&MacroSurfaceObservation {
        packager_prompt: Some(0),
        vba_warnings: Some(1),
        block_internet_macros: Some(false),
        user_writable_trusted_locations: vec![r"C:\Users\Public\Templates".to_owned()],
    });
    assert!(weak.iter().all(|f| !f.compliant), "{weak:?}");

    let unknown = assess_macro_surface(&MacroSurfaceObservation::default());
    assert_eq!(unknown.iter().filter(|f| !f.compliant).count(), 3);
}

// --- Model helpers and remaining branches ------------------------------------

fn codes(issues: &[crate::trust::TrustValidationIssue], severity: ValidationSeverity) -> Vec<&str> {
    issues
        .iter()
        .filter(|i| i.severity == severity)
        .map(|i| i.code.as_str())
        .collect()
}

#[test]
fn enum_names_and_identity_helpers() {
    assert_eq!(TapStrength::Flexibility.as_str(), "flexibility");
    assert_eq!(TapStrength::Security.as_str(), "security");
    assert_eq!(TapControl::ChildProcess.as_str(), "child");
    assert_eq!(TapControl::ExecutableContent.as_str(), "exe_content");
    assert_eq!(TapControl::Injection.as_str(), "injection");
    assert_eq!(TapControl::DllLoad.as_str(), "dll");
    assert!(TapOutcome::Block.stops());
    assert!(!TapOutcome::Audit.stops() && !TapOutcome::Allow.stops());

    let unsigned = ImageIdentity::from_path(r"C:\Tools\tool.exe");
    assert!(!unsigned.is_signed());
    assert_eq!(unsigned.label(), "tool.exe");
    assert!(cmd().is_signed());
    assert!(img(r"C:\a.exe", None, Some("Vendor"), None).is_signed());
}

#[test]
fn publisher_product_pins_product_when_set() {
    let pp = PublisherProduct {
        publisher: SUITE_PUB.to_owned(),
        product: Some(SUITE_PRODUCT.to_owned()),
    };
    assert!(pp.matches(&word()));
    let other_product = img(r"C:\x.exe", None, Some(SUITE_PUB), Some("Other"));
    assert!(!pp.matches(&other_product));
    let no_product = img(r"C:\x.exe", None, Some(SUITE_PUB), None);
    assert!(!pp.matches(&no_product));
}

#[test]
fn protected_app_enabled_defaults_to_true_when_omitted() {
    let app: ProtectedApp = serde_json::from_str(
        r#"{"id":"x","category":"pdf_reader","role":"pdf_reader","original_filenames":["x.exe"]}"#,
    )
    .unwrap();
    assert!(app.enabled);
    assert!(app.identifies(&ImageIdentity::from_path(r"C:\x.exe")));
}

#[test]
fn subject_match_checks_every_field() {
    let app = word();
    let sha = "ab".repeat(32);
    let mut subject = img(
        r"C:\Program Files\Helper\helper.exe",
        Some("helper.exe"),
        Some(SUITE_PUB),
        Some(SUITE_PRODUCT),
    );
    subject.sha256 = Some(sha.to_uppercase());

    let by_publisher = SubjectMatch {
        publisher: Some(SUITE_PUB.to_owned()),
        product: Some(SUITE_PRODUCT.to_owned()),
        ..SubjectMatch::default()
    };
    assert!(by_publisher.has_crypto_anchor());
    assert!(by_publisher.matches(&subject, &app, None));
    let wrong_pub = SubjectMatch {
        publisher: Some("Someone Else".to_owned()),
        ..SubjectMatch::default()
    };
    assert!(!wrong_pub.matches(&subject, &app, None));
    let wrong_product = SubjectMatch {
        product: Some("Other".to_owned()),
        ..SubjectMatch::default()
    };
    assert!(!wrong_product.matches(&subject, &app, None));

    // A blank publisher is not an anchor.
    let blank = SubjectMatch {
        publisher: Some("  ".to_owned()),
        ..SubjectMatch::default()
    };
    assert!(!blank.has_crypto_anchor());

    let same_product = SubjectMatch {
        same_product_as_app: true,
        ..SubjectMatch::default()
    };
    assert!(same_product.matches(&subject, &app, None));
    let browser_app = browser();
    assert!(!same_product.matches(&subject, &browser_app, None));
    let unbranded = img(r"C:\h.exe", None, None, None);
    assert!(!same_product.matches(&unbranded, &app, None));

    // Hashes compare case-insensitively; a missing or different hash fails.
    let by_hash = SubjectMatch {
        sha256: vec![sha.clone()],
        ..SubjectMatch::default()
    };
    assert!(by_hash.has_crypto_anchor());
    assert!(by_hash.matches(&subject, &app, None));
    assert!(!by_hash.matches(&unbranded, &app, None));
    let mut other_hash = subject.clone();
    other_hash.sha256 = Some("cd".repeat(32));
    assert!(!by_hash.matches(&other_hash, &app, None));

    let by_path = SubjectMatch {
        path_patterns: vec![r"C:\Program Files\Helper\*".to_owned()],
        ..SubjectMatch::default()
    };
    assert!(by_path.matches(&subject, &app, None));
    assert!(!by_path.matches(&unbranded, &app, None));

    let by_cmdline = SubjectMatch {
        command_line: vec!["*--print*".to_owned()],
        ..SubjectMatch::default()
    };
    assert!(by_cmdline.matches(&subject, &app, Some("helper.exe --print a.docx")));
    assert!(!by_cmdline.matches(&subject, &app, Some("helper.exe --run")));
    assert!(!by_cmdline.matches(&subject, &app, None));
}

#[test]
fn dll_allow_entry_publisher_and_path_narrowing() {
    let entry = DllAllowEntry {
        id: "vendor_plugins".to_owned(),
        sha256: None,
        publisher: Some("Plugin Vendor".to_owned()),
        path_pattern: Some(r"C:\Plugins\*".to_owned()),
    };
    assert!(entry.matches(&img(r"C:\Plugins\p.dll", None, Some("Plugin Vendor"), None)));
    assert!(!entry.matches(&img(r"C:\Temp\p.dll", None, Some("Plugin Vendor"), None)));
    assert!(!entry.matches(&img(r"C:\Plugins\p.dll", None, Some("Other"), None)));
    assert!(!entry.matches(&img(r"C:\Plugins\p.dll", None, None, None)));
}

#[test]
fn validation_rejects_duplicates_missing_identities_and_bad_hashes() {
    let mut cfg = TrustedAppProtection::default();
    let dup_app = cfg.protected_apps[0].clone();
    cfg.protected_apps.push(dup_app);
    cfg.protected_apps[1].original_filenames = vec![" ".to_owned()];
    let dup_ex = cfg.exploitables[0].clone();
    cfg.exploitables.push(dup_ex);
    cfg.exploitables.push(Exploitable {
        id: "nameless".to_owned(),
        file_names: vec![String::new()],
        note: String::new(),
    });
    cfg.removed_exploitables.insert("never_listed".to_owned());
    let dup_exc = cfg.exceptions[0].clone();
    cfg.exceptions.push(dup_exc);
    cfg.exceptions.push(TapException {
        id: "bad_hash".to_owned(),
        control: TapControl::DllLoad,
        categories: Vec::new(),
        app_ids: Vec::new(),
        subject: SubjectMatch {
            sha256: vec!["not-a-hash".to_owned()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "legacy plugin".to_owned(),
    });
    cfg.trusted_addin_folders.push(TrustedAddinFolder {
        path_pattern: r"C:\AddIns\*".to_owned(),
        publisher: " ".to_owned(),
        categories: Vec::new(),
    });
    cfg.evaluate_first = false;

    let issues = cfg.validate();
    let errors = codes(&issues, ValidationSeverity::Error);
    for code in [
        "tap_duplicate_app",
        "tap_app_no_identity",
        "tap_duplicate_exploitable",
        "tap_exploitable_no_identity",
        "tap_duplicate_exception",
        "tap_exception_bad_hash",
        "tap_exception_unanchored",
        "tap_addin_folder_unanchored",
    ] {
        assert!(errors.contains(&code), "missing {code} in {errors:?}");
    }
    let warnings = codes(&issues, ValidationSeverity::Warning);
    for code in ["tap_removed_unknown_exploitable", "tap_not_evaluated_first"] {
        assert!(warnings.contains(&code), "missing {code} in {warnings:?}");
    }
    assert!(TapEvaluator::new(cfg).is_err());
}

#[test]
fn evaluator_exposes_config_and_normalises_extra_extensions() {
    let cfg = TrustedAppProtection {
        extra_script_extensions: vec![".".to_owned(), String::new(), ".AHK".to_owned()],
        ..TrustedAppProtection::default()
    };
    let eval = TapEvaluator::new(cfg.clone()).unwrap();
    assert_eq!(eval.config(), &cfg);
    assert_eq!(
        eval.classify_content(r"C:\t\x.ahk", b"", None),
        Some(ExeContentKind::Script)
    );
    // No extension, or a document extension, is not executable content.
    assert_eq!(eval.classify_content(r"C:\t\README", b"text", None), None);
    assert_eq!(eval.classify_content(r"C:\t\a.docx", b"PK", None), None);
}

#[test]
fn write_controls_off_disabled_or_unprotected_writer_allow() {
    let pe = pe_head();
    let w = word();
    let write = FileWrite {
        writer: &w,
        path: r"C:\Users\u\AppData\Local\Temp\payload.exe",
        head: &pe,
        shortcut_target: None,
        remote_session: false,
    };
    let off = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Off,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    let v = off.evaluate_write(&write);
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert!(v.app_id.is_none());

    let disabled = TapEvaluator::new(TrustedAppProtection {
        mode: ControlLevel::Enforce,
        block_exe_content: false,
        ..TrustedAppProtection::default()
    })
    .unwrap();
    assert_eq!(disabled.evaluate_write(&write).outcome, TapOutcome::Allow);

    let eval = enforce(TapStrength::Flexibility);
    let other = img(r"C:\Apps\tool.exe", None, None, None);
    let v = eval.evaluate_write(&FileWrite {
        writer: &other,
        ..write
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert!(v.app_id.is_none());
}

#[test]
fn pdf_reader_payload_write_blocks_without_office_ism_reference() {
    let eval = enforce(TapStrength::Flexibility);
    let reader = pdf_reader();
    let pe = pe_head();
    let v = eval.evaluate_write(&FileWrite {
        writer: &reader,
        path: r"C:\Users\u\AppData\Local\Temp\drop.exe",
        head: &pe,
        shortcut_target: None,
        remote_session: false,
    });
    assert_eq!(v.outcome, TapOutcome::Block);
    assert_eq!(v.reason, Some(TapReason::PeContent));
    assert_eq!(v.app_category, Some(AppCategory::PdfReader));
    assert!(v.ism_refs.is_empty());
}

#[test]
fn audit_mode_injection_keeps_requested_access() {
    let eval = TapEvaluator::new(TrustedAppProtection::default()).unwrap();
    let w = word();
    let target = img(r"C:\Apps\victim.exe", None, None, None);
    let desired = INJECTION_PROCESS_ACCESS | 0x0400;
    let v = eval.evaluate_access(&ProcessAccess {
        source: &w,
        target: &target,
        desired_access: desired,
        kind: AccessKind::OpenProcess,
        target_is_self: false,
    });
    assert_eq!(v.outcome, TapOutcome::Audit);
    assert_eq!(v.event.as_deref(), Some("tap.injection.audited"));
    assert_eq!(v.granted_access, Some(desired));
    assert_eq!(v.delivery, TapDelivery::None);
}

#[test]
fn dll_exception_relaxes_untrusted_dll() {
    let sha = "e".repeat(64);
    let mut cfg = TrustedAppProtection {
        dll_trust: ControlLevel::Enforce,
        ..TrustedAppProtection::default()
    };
    cfg.exceptions.push(TapException {
        id: "reader_legacy_plugin".to_owned(),
        control: TapControl::DllLoad,
        categories: vec![AppCategory::PdfReader],
        app_ids: Vec::new(),
        subject: SubjectMatch {
            sha256: vec![sha.clone()],
            ..SubjectMatch::default()
        },
        builtin: false,
        comment: "unsigned legacy plugin, pinned by hash".to_owned(),
    });
    let eval = TapEvaluator::new(cfg).unwrap();
    let reader = pdf_reader();
    let mut plugin = img(
        r"C:\Program Files\Reader\plug_ins\legacy.api",
        None,
        None,
        None,
    );
    plugin.sha256 = Some(sha);
    let v = eval.evaluate_dll(&DllLoad {
        process: &reader,
        dll: &plugin,
        stage: LoadStage::SectionSync,
    });
    assert_eq!(v.outcome, TapOutcome::Allow);
    assert_eq!(v.exception_id.as_deref(), Some("reader_legacy_plugin"));
    assert_eq!(
        v.lineage,
        vec!["AcroRd32.exe".to_owned(), plugin.path.clone()]
    );
    // The exception is scoped to the PDF reader: the same DLL in the word processor is blocked.
    let w = word();
    let v = eval.evaluate_dll(&DllLoad {
        process: &w,
        dll: &plugin,
        stage: LoadStage::SectionSync,
    });
    assert_eq!(v.outcome, TapOutcome::Block);
}
