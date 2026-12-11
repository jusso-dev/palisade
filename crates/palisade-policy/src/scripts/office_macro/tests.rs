use proptest::prelude::*;

use super::*;
use crate::scripts::settings::ScriptSettings;

const THUMB_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const THUMB_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn pack_rules() -> Vec<ContentRule> {
    builtin_office_macro_pack().rules
}

fn eval(content: &str) -> ContentEvaluation {
    evaluate_macro_content("Office_VBA", content, &pack_rules())
}

fn publisher(thumb: &str, reviewed: Option<&str>) -> TrustedMacroPublisher {
    TrustedMacroPublisher {
        name: "Finance tooling".to_owned(),
        sha256_thumbprint: thumb.to_owned(),
        review_owner: Some("it-security".to_owned()),
        reviewed_on: reviewed.and_then(Date::parse),
    }
}

fn internet() -> DocumentOrigin {
    DocumentOrigin {
        motw_zone: Some(3),
        palisade_internet_origin: false,
    }
}

// --- application mapping -----------------------------------------------------

#[test]
fn office_app_maps_image_names_case_insensitively() {
    assert_eq!(
        OfficeApp::from_image(r"C:\Program Files\Suite\WINWORD.EXE"),
        Some(OfficeApp::WordProcessor)
    );
    assert_eq!(
        OfficeApp::from_image("excel.exe"),
        Some(OfficeApp::Spreadsheet)
    );
    assert_eq!(OfficeApp::from_image("/opt/x/notepad.exe"), None);
    for app in OfficeApp::ALL {
        assert_eq!(OfficeApp::from_image(app.image_name()), Some(app));
        assert!(!app.registry_subkey().is_empty());
    }
}

#[test]
fn office_app_names_match_their_serde_form() {
    for app in OfficeApp::ALL {
        let json = serde_json::to_string(&app).unwrap();
        assert_eq!(json, format!("\"{}\"", app.as_str()));
    }
}

// --- policy compilation ------------------------------------------------------

#[test]
fn compile_is_empty_when_mode_off() {
    let s = OfficeMacroPolicySettings {
        defaults: OfficeAppMacroSettings {
            block_internet_macros: Managed::Enabled,
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(s.compile().is_empty());
}

#[test]
fn block_internet_macros_writes_expected_values_for_supported_apps_only() {
    let s = OfficeMacroPolicySettings {
        mode: OfficeMacroPolicyMode::Enforce,
        defaults: OfficeAppMacroSettings {
            block_internet_macros: Managed::Enabled,
            ..Default::default()
        },
        ..Default::default()
    };
    let values = s.compile();
    let apps: Vec<OfficeApp> = values.iter().filter_map(|v| v.app).collect();
    assert_eq!(
        apps.len(),
        6,
        "word processor, spreadsheet, presentation, database, diagramming, desktop publishing"
    );
    assert!(!apps.contains(&OfficeApp::MailClient));
    // The desktop publishing app has the internet-macro policy too.
    assert!(apps.contains(&OfficeApp::DesktopPublishing));
    for v in &values {
        assert_eq!(v.name, value_names::BLOCK_INTERNET);
        assert_eq!(v.data, 1);
        assert!(v.subkey.starts_with(os_ids::OFFICE_POLICY_ROOT));
        assert!(v.subkey.ends_with("\\Security"));
        assert!(v.subkey.contains("\\16.0\\"));
        assert_eq!(v.ism, &["ISM-1488"]);
    }
}

#[test]
fn per_app_override_replaces_only_managed_fields() {
    let mut apps = BTreeMap::new();
    apps.insert(
        OfficeApp::Spreadsheet,
        OfficeAppMacroSettings {
            vba_warnings: VbaWarnings::DisableExceptSigned,
            ..Default::default()
        },
    );
    let s = OfficeMacroPolicySettings {
        mode: OfficeMacroPolicyMode::Enforce,
        defaults: OfficeAppMacroSettings {
            vba_warnings: VbaWarnings::DisableAll,
            packager_prompt: PackagerPrompt::Disallow,
            ..Default::default()
        },
        apps,
        ..Default::default()
    };
    let sheet = s.for_app(OfficeApp::Spreadsheet);
    assert_eq!(sheet.vba_warnings, VbaWarnings::DisableExceptSigned);
    assert_eq!(sheet.packager_prompt, PackagerPrompt::Disallow);
    assert_eq!(
        s.for_app(OfficeApp::WordProcessor).vba_warnings,
        VbaWarnings::DisableAll
    );

    let values = s.compile();
    let sheet_warn = values
        .iter()
        .find(|v| v.app == Some(OfficeApp::Spreadsheet) && v.name == value_names::VBA_WARNINGS)
        .unwrap();
    assert_eq!(sheet_warn.data, 3);
    let packager: Vec<_> = values
        .iter()
        .filter(|v| v.name == value_names::PACKAGER_PROMPT)
        .collect();
    assert_eq!(packager.len(), 3);
    assert!(
        packager
            .iter()
            .all(|v| v.data == 2 && v.ism == ["ISM-1542"])
    );
    // The mail client has no VBAWarnings value.
    assert!(
        !values
            .iter()
            .any(|v| v.app == Some(OfficeApp::MailClient) && v.name == value_names::VBA_WARNINGS)
    );
}

#[test]
fn suite_wide_values_compile_to_documented_keys() {
    let s = OfficeMacroPolicySettings {
        mode: OfficeMacroPolicyMode::AuditOnly,
        office_version: "15.0".to_owned(),
        vba_off: Managed::Enabled,
        require_v3_signatures: Managed::Enabled,
        block_xlm_macros: Managed::Enabled,
        macro_runtime_scan: Managed::Enabled,
        ..Default::default()
    };
    let values = s.compile();
    let find = |name: &str| values.iter().find(|v| v.name == name).unwrap();
    assert_eq!(
        find(value_names::VBA_OFF).subkey,
        format!("{}\\15.0\\Common", os_ids::OFFICE_POLICY_ROOT)
    );
    assert_eq!(
        find(value_names::ONLY_V3).subkey,
        os_ids::VBA_POLICY_SECURITY
    );
    assert_eq!(find(value_names::MACRO_RUNTIME_SCAN_SCOPE).data, 2);
    let xlm = find(value_names::XL4_MACRO_OFF);
    assert_eq!(xlm.app, Some(OfficeApp::Spreadsheet));
    assert_eq!(
        xlm.subkey,
        app_security_key(os_ids::OFFICE_POLICY_ROOT, "15.0", OfficeApp::Spreadsheet)
    );
}

#[test]
fn compiled_values_snapshot() {
    let s = OfficeMacroPolicySettings {
        mode: OfficeMacroPolicyMode::Enforce,
        defaults: OfficeAppMacroSettings {
            vba_warnings: VbaWarnings::DisableExceptSigned,
            block_internet_macros: Managed::Enabled,
            disable_trusted_locations: Managed::Enabled,
            block_network_trusted_locations: Managed::Enabled,
            disable_unsigned_addins: Managed::Enabled,
            no_trust_bar_for_unsigned: Managed::Enabled,
            packager_prompt: PackagerPrompt::Disallow,
        },
        require_v3_signatures: Managed::Enabled,
        block_xlm_macros: Managed::Enabled,
        macro_runtime_scan: Managed::Enabled,
        ..Default::default()
    };
    let text: String = s
        .compile()
        .iter()
        .map(|v| {
            format!(
                "{}\\{} = {} [{}]\n",
                v.subkey,
                v.name,
                v.data,
                v.ism.join(",")
            )
        })
        .collect::<String>()
        .replace(os_ids::OFFICE_POLICY_ROOT, "<office-policy>")
        .replace(os_ids::VBA_POLICY_SECURITY, "<vba-policy-security>");
    insta::assert_snapshot!(text);
}

#[test]
fn office_version_is_validated() {
    for ok in ["16.0", "15.0", "12.0"] {
        assert!(is_office_version(ok), "{ok}");
    }
    for bad in ["", "16", "16.", ".0", "16.0\\..", "a.b", "1234.0"] {
        assert!(!is_office_version(bad), "{bad}");
    }
    let s = OfficeMacroPolicySettings {
        office_version: r"16.0\Evil".to_owned(),
        ..Default::default()
    };
    assert_eq!(s.problems().len(), 1);
}

// --- normaliser and content pack --------------------------------------------

#[test]
fn normaliser_joins_continuations_decodes_chr_and_folds_concat() {
    let src = "Set o = CreateObject(Chr(87) & \"Script.\" _\r\n  & \"Shell\")";
    let norm = normalize_vba_content(src);
    assert!(norm.contains(r#"createobject("wscript.shell")"#), "{norm}");
    // Escaped quotes inside strings survive folding.
    assert!(normalize_vba_content(r#"x = "a""b" & "c""#).contains(r#""a""bc""#));
    // Out-of-range or quote `Chr` codes are left alone.
    assert!(normalize_vba_content("Chr(34) Chr(300)").contains("chr(34) chr(300)"));
}

#[test]
fn normaliser_decodes_every_chr_spelling_and_spacing() {
    let src = r#"x = ChrW(87) & Chr$(83) & Chr (99) & ChrW$( 114 ) & Chr(105 )"#;
    assert_eq!(normalize_vba_content(src), r#"x = "wscri""#);
    // A `chr` name without a call, or with no digits, is left as written.
    assert_eq!(normalize_vba_content("chrome = Chr(x)"), "chrome = chr(x)");
    // Trailing whitespace is dropped after collapsing.
    assert_eq!(normalize_vba_content("MsgBox 1   \n\t"), "msgbox 1");
    assert_eq!(normalize_vba_content(""), "");
}

#[test]
fn normaliser_truncates_on_a_char_boundary() {
    // A two-byte character straddles the byte limit: it must be dropped whole.
    let src = format!("{}é tail", "a".repeat(MAX_MACRO_NORMALIZE_BYTES - 1));
    let norm = normalize_vba_content(&src);
    assert_eq!(norm.len(), MAX_MACRO_NORMALIZE_BYTES - 1);
    assert!(norm.bytes().all(|b| b == b'a'));
}

#[test]
fn allow_only_matches_yield_allow() {
    let allow = ContentRule {
        id: "site.allow_report".to_owned(),
        name: "Known report macro".to_owned(),
        scope: AmsiAppScope::Vba,
        matcher: ContentRuleMatch::Literal {
            needle: "formatreport".to_owned(),
        },
        action: ContentRuleAction::Allow,
        mitre_tags: Vec::new(),
        enabled: true,
    };
    let rules = vec![
        allow.clone(),
        ContentRule {
            id: "site.allow_report_2".to_owned(),
            ..allow
        },
    ];
    let e = evaluate_macro_content("Office_VBA", "Call FormatReport", &rules);
    assert_eq!(e.action, Some(ContentRuleAction::Allow));
    assert_eq!(e.matched_rule_ids.len(), 2);
}

#[test]
fn builtin_pack_blocks_dangerous_macro_behaviours() {
    let cases = [
        (
            r#"Set sh = CreateObject("WScript.Shell"): sh.Run "calc""#,
            "macro.vba.wscript_shell",
        ),
        (
            r#"IWshShell3.Run("cmd /c whoami", 0)"#,
            "macro.vba.wscript_shell",
        ),
        (r#"x = Shell("cmd.exe /c dir", vbHide)"#, "macro.vba.shell"),
        (r#"VBA.Shell "powershell""#, "macro.vba.shell"),
        (
            r#"URLDownloadToFile 0, "https://example.invalid/a", "c:\t\a", 0, 0"#,
            "macro.vba.url_download",
        ),
        (
            "Private Declare PtrSafe Function VirtualAlloc Lib \"kernel32\" (ByVal a As LongPtr) As LongPtr",
            "macro.vba.win32_declare",
        ),
        (r#"=EXEC("calc.exe")"#, "macro.xlm.exec_call_register"),
        (
            r#"=REGISTER("kernel32","VirtualAlloc","JJJJJ","VA",,1,9)"#,
            "macro.xlm.exec_call_register",
        ),
        (
            r#"GetObject("winmgmts:").Get("Win32_Process").Create "calc""#,
            "macro.vba.wmi_process_create",
        ),
        (
            r#"CreateObject("MSXML2.XMLHTTP") : Set s = CreateObject("ADODB.Stream")"#,
            "macro.vba.http_stream_download",
        ),
    ];
    for (src, id) in cases {
        let e = eval(src);
        assert_eq!(e.action, Some(ContentRuleAction::Block), "{src}");
        assert!(
            e.matched_rule_ids.iter().any(|m| m == id),
            "{src}: {:?}",
            e.matched_rule_ids
        );
    }
}

#[test]
fn builtin_pack_ignores_benign_macros_and_audits_auto_exec() {
    let benign = [
        "Sub Total()\n Range(\"A1\").Value = WorksheetFunction.Sum(Range(\"B1:B9\"))\nEnd Sub",
        "Dim shellCount As Integer: shellCount = 3",
        "MsgBox \"Shell game\"",
        "Call FormatReport",
        "Application.Run \"FormatReport\"",
    ];
    for src in benign {
        let e = eval(src);
        assert_eq!(e.action, None, "{src}: {:?}", e.matched_rule_ids);
    }
    let auto = eval("Sub AutoOpen()\n MsgBox \"hi\"\nEnd Sub");
    assert_eq!(auto.action, Some(ContentRuleAction::Audit));
}

/// `Shell` with an unparenthesized expression argument is a call too.
#[test]
fn shell_with_unquoted_expression_argument_is_blocked() {
    let calls = [
        "cmd = \"cmd.exe\": Shell cmd",
        "Shell cmd",
        "Sub X()\n  Shell cmd & \" /c dir\", vbHide\nEnd Sub",
        "If ok Then Shell path",
        "VBA.Shell target",
        "Shell \t cmd",
        "x = \"a:b\": Shell cmd",
        "Shell a",
        "Shell ax",
        "Shell isx",
        "Shell is_cmd",
    ];
    for src in calls {
        let e = eval(src);
        assert!(
            e.matched_rule_ids.iter().any(|m| m == "macro.vba.shell"),
            "{src}: {:?}",
            e.matched_rule_ids
        );
        assert_eq!(e.action, Some(ContentRuleAction::Block), "{src}");
    }
    // Strings, comments, identifiers and declarations are not calls.
    let benign = [
        "MsgBox \"Shell cmd\"",
        "x = \"a\" & \"Shell cmd\"",
        "' Shell cmd",
        "x = 1 ' Shell cmd",
        "Dim shell As Object",
        "If shell Is Nothing Then x = 1",
        "shell = 3",
        "Set shell = Nothing",
        "MyShell cmd",
        "obj.Shell cmd",
        "shellCount = 2",
    ];
    for src in benign {
        let e = eval(src);
        assert!(
            !e.matched_rule_ids.iter().any(|m| m == "macro.vba.shell"),
            "{src}: {:?}",
            e.matched_rule_ids
        );
    }
    // Through the decision, a local document is blocked in enforce mode.
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content("Office_VBA", "cmd = \"cmd.exe\": Shell cmd", &rules);
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        DocumentOrigin::default(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Block);
}

/// VBA continuation whitespace includes tabs: a tab before `_` still joins
/// the lines, so concatenation folding reveals the object name.
#[test]
fn tab_before_continuation_is_joined_and_blocked() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    for sep in [" ", "\t", " \t", "\t "] {
        let src = format!("Set o = CreateObject(\"WScript.\" &{sep}_\r\n\"Shell\")");
        let norm = normalize_vba_content(&src);
        assert!(
            norm.contains(r#"createobject("wscript.shell")"#),
            "{sep:?}: {norm}"
        );
        let content = evaluate_macro_content("Office_VBA", &src, &rules);
        let v = decide_macro_execution(
            EffectiveScriptMode::Enforce,
            &settings,
            DocumentOrigin::default(),
            None,
            &content,
        );
        assert_eq!(v.decision, MacroDecision::Block, "{sep:?}");
        assert!(v.reasons.contains(&MacroBlockReason::ContentRule(
            "macro.vba.wscript_shell".to_owned()
        )));
    }
    // An identifier ending in `_` is not a continuation.
    assert_eq!(normalize_vba_content("x = my_\ny = 1"), "x = my_\ny = 1");
}

/// Line breaks survive normalisation, and string state resets at each line,
/// so an unbalanced quote cannot hide the next line.
#[test]
fn normaliser_keeps_line_breaks_and_resets_strings_per_line() {
    assert_eq!(normalize_vba_content("A\r\n\r\n  B  \n"), "a\nb");
    assert_eq!(normalize_vba_content("\n\nA"), "a");
    assert_eq!(
        normalize_vba_content("x = \"unterminated\nShell( cmd )"),
        "x = \"unterminated\nshell(cmd)"
    );
    assert_eq!(
        normalize_vba_content("x = \"a\nCreateObject(\"WScript.\" & \"Shell\")"),
        "x = \"a\ncreateobject(\"wscript.shell\")"
    );
    let e = eval("GetObject(\"winmgmts:\")\n.Get(\"Win32_Process\").Create \"calc\"");
    assert!(
        e.matched_rule_ids
            .contains(&"macro.vba.wmi_process_create".to_owned())
    );
}

/// The block reason names the rule that actually matched: a disabled custom
/// rule sharing a built-in ID cannot relabel an audit match as a block.
#[test]
fn block_reasons_come_from_rules_that_matched() {
    let settings = OfficeMacroSettings::default();
    let shadow = ContentRule {
        id: "macro.vba.auto_exec".to_owned(),
        name: "disabled shadow".to_owned(),
        scope: AmsiAppScope::Vba,
        matcher: ContentRuleMatch::Literal {
            needle: "autoopen".to_owned(),
        },
        action: ContentRuleAction::Block,
        mitre_tags: Vec::new(),
        enabled: false,
    };
    let rules = settings.content_rules(&[shadow]);
    let content = evaluate_macro_content(
        "Office_VBA",
        "Sub AutoOpen()\n CreateObject(\"WScript.Shell\").Run \"calc\"\nEnd Sub",
        &rules,
    );
    assert_eq!(content.block_rule_ids, ["macro.vba.wscript_shell"]);
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        DocumentOrigin::default(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Block);
    assert_eq!(
        v.reasons,
        [MacroBlockReason::ContentRule(
            "macro.vba.wscript_shell".to_owned()
        )]
    );
    assert!(
        v.matched_rule_ids
            .contains(&"macro.vba.auto_exec".to_owned())
    );
}

/// Content past the normaliser's limit is never scanned, so it is never
/// treated as clean: padding cannot push a dangerous call out of view.
#[test]
fn truncated_content_is_never_clean() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let padded = format!("{}Shell(\"cmd\")", " ".repeat(MAX_MACRO_NORMALIZE_BYTES));
    let content = evaluate_macro_content("Office_VBA", &padded, &rules);
    assert!(content.truncated);
    assert!(content.block_rule_ids.is_empty(), "the call was cut off");
    let decide =
        |mode| decide_macro_execution(mode, &settings, DocumentOrigin::default(), None, &content);
    let v = decide(EffectiveScriptMode::Enforce);
    assert_eq!(v.decision, MacroDecision::Block);
    assert_eq!(v.reasons, [MacroBlockReason::ContentTruncated]);
    assert_eq!(
        decide(EffectiveScriptMode::Audit).decision,
        MacroDecision::AuditBlock
    );
    assert_eq!(
        decide(EffectiveScriptMode::Disabled).decision,
        MacroDecision::Allow
    );
    // Exactly at the limit, the whole buffer is scanned.
    let exact = "a".repeat(MAX_MACRO_NORMALIZE_BYTES);
    assert!(!evaluate_macro_content("Office_VBA", &exact, &rules).truncated);
}

#[test]
fn obfuscated_wscript_shell_is_still_blocked() {
    let src = "Set o = CreateObject(Chr(87) & Chr(83) & Chr(99) & \"ript.\" & \"Shell\")";
    let e = eval(src);
    assert!(
        e.matched_rule_ids
            .contains(&"macro.vba.wscript_shell".to_owned())
    );
}

#[test]
fn macro_rules_do_not_apply_to_other_hosts() {
    let e = evaluate_macro_content("PowerShell_7", r#"x = Shell("cmd")"#, &pack_rules());
    assert_eq!(e.action, None);
}

#[test]
fn content_rules_include_only_vba_and_any_scoped_extras() {
    let extra = vec![
        ContentRule {
            id: "org.vba".to_owned(),
            name: "x".to_owned(),
            scope: AmsiAppScope::Vba,
            matcher: ContentRuleMatch::Literal {
                needle: "x".to_owned(),
            },
            action: ContentRuleAction::Block,
            mitre_tags: Vec::new(),
            enabled: true,
        },
        ContentRule {
            id: "org.ps".to_owned(),
            name: "y".to_owned(),
            scope: AmsiAppScope::PowerShell,
            matcher: ContentRuleMatch::Literal {
                needle: "y".to_owned(),
            },
            action: ContentRuleAction::Block,
            mitre_tags: Vec::new(),
            enabled: true,
        },
    ];
    let s = OfficeMacroSettings {
        builtin_macro_pack: false,
        ..Default::default()
    };
    let ids: Vec<String> = s.content_rules(&extra).into_iter().map(|r| r.id).collect();
    assert_eq!(ids, ["org.vba"]);
    assert!(OfficeMacroSettings::default().content_rules(&[]).len() >= 10);
}

// --- runtime decisions -------------------------------------------------------

#[test]
fn enforce_blocks_wscript_shell_content_rule() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content(
        "Office_VBA",
        r#"CreateObject("WScript.Shell").Run "calc""#,
        &rules,
    );
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        DocumentOrigin::default(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Block);
    assert!(v.reasons.contains(&MacroBlockReason::ContentRule(
        "macro.vba.wscript_shell".to_owned()
    )));
}

#[test]
fn audit_mode_reports_without_blocking() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content("Office_VBA", r#"Shell("cmd")"#, &rules);
    let v = decide_macro_execution(
        EffectiveScriptMode::Audit,
        &settings,
        internet(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::AuditBlock);
    assert_eq!(v.reasons.len(), 2);
}

#[test]
fn disabled_mode_always_allows() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content("Office_VBA", r#"Shell("cmd")"#, &rules);
    let v = decide_macro_execution(
        EffectiveScriptMode::Disabled,
        &settings,
        internet(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Allow);
    assert!(v.reasons.is_empty());
}

#[test]
fn internet_origin_requires_trusted_publisher() {
    let settings = OfficeMacroSettings {
        trusted_publishers: vec![publisher(THUMB_A, None)],
        ..Default::default()
    };
    let rules = settings.content_rules(&[]);
    let benign = evaluate_macro_content("Office_VBA", "MsgBox 1", &rules);
    let decide = |origin, signer: Option<&MacroSigner>| {
        decide_macro_execution(
            EffectiveScriptMode::Enforce,
            &settings,
            origin,
            signer,
            &benign,
        )
    };

    let unsigned = decide(internet(), None);
    assert_eq!(unsigned.decision, MacroDecision::Block);
    assert_eq!(unsigned.reasons, [MacroBlockReason::InternetOriginUnsigned]);

    let untrusted = MacroSigner {
        subject: "CN=Someone".to_owned(),
        sha256_thumbprint: THUMB_B.to_owned(),
        v3: true,
    };
    assert_eq!(
        decide(internet(), Some(&untrusted)).reasons,
        [MacroBlockReason::InternetOriginUntrustedSigner]
    );

    let trusted = MacroSigner {
        sha256_thumbprint: THUMB_A.to_ascii_uppercase(),
        ..untrusted
    };
    let ok = decide(internet(), Some(&trusted));
    assert_eq!(ok.decision, MacroDecision::Allow);
    assert!(ok.trusted_publisher);

    // Palisade origin metadata counts as internet origin.
    let tagged = DocumentOrigin {
        motw_zone: None,
        palisade_internet_origin: true,
    };
    assert_eq!(decide(tagged, None).decision, MacroDecision::Block);
    // Local and intranet zones are not internet.
    for zone in [0, 1, 2] {
        let o = DocumentOrigin {
            motw_zone: Some(zone),
            palisade_internet_origin: false,
        };
        assert_eq!(
            decide(o, None).decision,
            MacroDecision::Allow,
            "zone {zone}"
        );
    }
}

#[test]
fn trusted_publisher_never_overrides_content_block() {
    let settings = OfficeMacroSettings {
        trusted_publishers: vec![publisher(THUMB_A, None)],
        ..Default::default()
    };
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content("Office_VBA", "URLDownloadToFile 0, a, b, 0, 0", &rules);
    let signer = MacroSigner {
        subject: "CN=Finance".to_owned(),
        sha256_thumbprint: THUMB_A.to_owned(),
        v3: true,
    };
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        internet(),
        Some(&signer),
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Block);
    assert_eq!(
        v.reasons,
        [MacroBlockReason::ContentRule(
            "macro.vba.url_download".to_owned()
        )]
    );
}

#[test]
fn internet_rule_can_be_turned_off() {
    let settings = OfficeMacroSettings {
        block_from_internet_origin: false,
        ..Default::default()
    };
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content("Office_VBA", "MsgBox 1", &rules);
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        internet(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Allow);
}

#[test]
fn audit_rule_matches_are_not_block_reasons() {
    let settings = OfficeMacroSettings::default();
    let rules = settings.content_rules(&[]);
    let content = evaluate_macro_content(
        "Office_VBA",
        "Sub AutoOpen()\n CreateObject(\"WScript.Shell\").Run \"calc\"\nEnd Sub",
        &rules,
    );
    assert_eq!(content.action, Some(ContentRuleAction::Block));
    assert!(
        content
            .matched_rule_ids
            .contains(&"macro.vba.auto_exec".to_owned())
    );
    let v = decide_macro_execution(
        EffectiveScriptMode::Enforce,
        &settings,
        DocumentOrigin::default(),
        None,
        &content,
    );
    assert_eq!(v.decision, MacroDecision::Block);
    assert_eq!(
        v.reasons,
        vec![MacroBlockReason::ContentRule(
            "macro.vba.wscript_shell".to_owned()
        )]
    );
    assert_eq!(v.matched_rule_ids, content.matched_rule_ids);
}

// --- publishers and review ---------------------------------------------------

#[test]
fn publisher_validation_flags_bad_and_duplicate_thumbprints() {
    let s = OfficeMacroSettings {
        trusted_publishers: vec![
            publisher(THUMB_A, None),
            publisher(&THUMB_A.to_ascii_uppercase(), None),
            publisher("not-hex", None),
            TrustedMacroPublisher {
                name: " ".to_owned(),
                ..publisher(THUMB_B, None)
            },
        ],
        publisher_review_days: 400,
        ..Default::default()
    };
    let problems: Vec<String> = s.problems().into_iter().map(|(p, _)| p).collect();
    assert!(problems.contains(&"publisher_review_days".to_owned()));
    assert!(problems.contains(&"trusted_publishers/1/sha256_thumbprint".to_owned()));
    assert!(problems.contains(&"trusted_publishers/2/sha256_thumbprint".to_owned()));
    assert!(problems.contains(&"trusted_publishers/3/name".to_owned()));
    assert!(OfficeMacroSettings::default().problems().is_empty());
}

#[test]
fn too_many_trusted_publishers_is_a_problem() {
    let s = OfficeMacroSettings {
        trusted_publishers: (0..=MAX_TRUSTED_PUBLISHERS)
            .map(|i| publisher(&format!("{i:064x}"), None))
            .collect(),
        ..Default::default()
    };
    let problems: Vec<String> = s.problems().into_iter().map(|(p, _)| p).collect();
    assert_eq!(problems, ["trusted_publishers"]);
}

#[test]
fn publisher_review_campaign_lists_due_and_never_reviewed() {
    let s = OfficeMacroSettings {
        trusted_publishers: vec![
            publisher(THUMB_A, Some("2026-01-10")),
            publisher(THUMB_B, None),
            publisher(&"c".repeat(64), Some("2026-11-01")),
        ],
        publisher_review_days: 365,
        ..Default::default()
    };
    let due = publisher_review_due(&s, Date::parse("2027-01-10").unwrap());
    assert_eq!(due.iter().map(|d| d.index).collect::<Vec<_>>(), [1, 0]);
    assert_eq!(due[0].review_by, None);
    assert_eq!(due[1].review_by, Date::parse("2027-01-10"));

    let quarterly = OfficeMacroSettings {
        publisher_review_days: 90,
        ..s
    };
    let due = publisher_review_due(&quarterly, Date::parse("2027-01-30").unwrap());
    assert_eq!(due.len(), 3);
}

// --- serde -------------------------------------------------------------------

#[test]
fn script_settings_roundtrip_with_office_sections() {
    let mut s = ScriptSettings::default();
    s.office_macro
        .trusted_publishers
        .push(publisher(THUMB_A, Some("2026-06-01")));
    s.office_macro_policy.mode = OfficeMacroPolicyMode::Enforce;
    s.office_macro_policy.apps.insert(
        OfficeApp::Spreadsheet,
        OfficeAppMacroSettings {
            vba_warnings: VbaWarnings::DisableAll,
            ..Default::default()
        },
    );
    let json = serde_json::to_string(&s).unwrap();
    assert!(json.contains("\"spreadsheet\""));
    let back: ScriptSettings = serde_json::from_str(&json).unwrap();
    assert_eq!(back, s);

    let bundled = crate::bundle::serial::to_value(&s).unwrap();
    let decoded: ScriptSettings = crate::bundle::serial::from_value(bundled).unwrap();
    assert_eq!(decoded, s);
}

#[test]
fn unknown_fields_are_rejected() {
    let err = serde_json::from_str::<OfficeMacroPolicySettings>(r#"{"vba_warn": "disable_all"}"#);
    assert!(err.is_err());
}

proptest! {
    /// Compilation is deterministic, sorted, never writes for unsupported
    /// apps, and only ever writes documented data values.
    #[test]
    fn compile_is_sorted_and_well_formed(
        mode in prop_oneof![Just(OfficeMacroPolicyMode::Off), Just(OfficeMacroPolicyMode::AuditOnly), Just(OfficeMacroPolicyMode::Enforce)],
        warn in 0u8..4, flags in any::<[bool; 9]>(), pkg in 0u8..3,
    ) {
        let m = |b: bool| if b { Managed::Enabled } else { Managed::Unmanaged };
        let s = OfficeMacroPolicySettings {
            mode,
            defaults: OfficeAppMacroSettings {
                vba_warnings: [VbaWarnings::Unmanaged, VbaWarnings::DisableAll, VbaWarnings::DisableExceptSigned, VbaWarnings::DisableWithNotification][usize::from(warn)],
                block_internet_macros: m(flags[0]),
                disable_trusted_locations: m(flags[1]),
                block_network_trusted_locations: m(flags[2]),
                disable_unsigned_addins: m(flags[3]),
                no_trust_bar_for_unsigned: m(flags[4]),
                packager_prompt: [PackagerPrompt::Unmanaged, PackagerPrompt::Prompt, PackagerPrompt::Disallow][usize::from(pkg)],
            },
            vba_off: m(flags[5]),
            require_v3_signatures: m(flags[6]),
            block_xlm_macros: m(flags[7]),
            macro_runtime_scan: m(flags[8]),
            ..Default::default()
        };
        let a = s.compile();
        prop_assert_eq!(&a, &s.compile());
        if mode == OfficeMacroPolicyMode::Off {
            prop_assert!(a.is_empty());
        }
        prop_assert!(a.windows(2).all(|w| (&w[0].subkey, &w[0].name) < (&w[1].subkey, &w[1].name)));
        for v in &a {
            prop_assert!(v.data <= 4);
            prop_assert!(!v.ism.is_empty());
            if v.name == value_names::VBA_WARNINGS {
                prop_assert_ne!(v.app, Some(OfficeApp::MailClient));
            }
        }
    }

    /// The normaliser never panics, stays bounded, and is idempotent on its output's lowercase form.
    #[test]
    fn normaliser_is_total_and_bounded(src in ".{0,512}") {
        let n = normalize_vba_content(&src);
        prop_assert!(n.len() <= src.len().saturating_mul(4) + 8);
        prop_assert_eq!(n.to_lowercase(), n.clone());
    }

    /// With no matched block rule, an unsigned non-internet macro is always allowed.
    #[test]
    fn local_unsigned_benign_macro_is_allowed(zone in prop::option::of(0u32..3), body in "[a-z ]{0,64}") {
        let settings = OfficeMacroSettings::default();
        let rules = settings.content_rules(&[]);
        let content = evaluate_macro_content("Office_VBA", &format!("MsgBox \"{body}\""), &rules);
        let v = decide_macro_execution(
            EffectiveScriptMode::Enforce,
            &settings,
            DocumentOrigin { motw_zone: zone, palisade_internet_origin: false },
            None,
            &content,
        );
        prop_assert_eq!(v.decision, MacroDecision::Allow);
    }
}
