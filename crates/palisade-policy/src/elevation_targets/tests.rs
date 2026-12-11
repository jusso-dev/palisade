//! Tests for the elevation target types (#152).

use super::admin_tasks::{
    LaunchKind, OPEN, OsFacts, TRAY_TOOL_LAUNCH_SOURCE, canonical_invocation, match_invocation,
};
use super::com::MonikerError;
use super::installers::{
    DEFAULT_TEMP_GRACE_SECS, MsiTarget, MsiexecCommand, canonical_guid, normalize_kb, parse_msiexec,
};
use super::os_ids::CANONICAL_NAME_PREFIX as PREFIX;
use super::*;

const PRODUCT: &str = "{11111111-2222-3333-4444-555555555555}";
const UPGRADE: &str = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

#[test]
fn version_range_validates_and_contains() {
    assert!(VersionRange::between("1.0", "2.0").validate("v").is_ok());
    assert_eq!(
        VersionRange::default().validate("v").unwrap_err().reason,
        "a version range needs a bound"
    );
    assert_eq!(
        VersionRange::between("x", "2")
            .validate("v")
            .unwrap_err()
            .reason,
        "not a version"
    );
    assert_eq!(
        VersionRange::between("1", "x")
            .validate("v")
            .unwrap_err()
            .reason,
        "not a version"
    );
    assert_eq!(
        VersionRange::between("3", "2")
            .validate("v")
            .unwrap_err()
            .reason,
        "the minimum is above the maximum"
    );
    let only_min = VersionRange {
        min: Some("2.1".into()),
        max: None,
    };
    assert!(only_min.validate("v").is_ok());
    assert!(only_min.contains("2.1.0.5 beta"));
    assert!(!only_min.contains("2.0"));
    let only_max = VersionRange {
        min: None,
        max: Some("5".into()),
    };
    assert!(only_max.contains("4.9"));
    assert!(!only_max.contains("5.1"));
    assert!(!only_max.contains("not a version"));
    let bad_bound = VersionRange {
        min: Some("bad".into()),
        max: None,
    };
    assert!(!bad_bound.contains("1.0"));
    let r = VersionRange::between("1.0", "2.0");
    assert!(r.contains("1.5"));
    assert!(!r.contains("2.0.1"));
}

#[test]
fn target_error_displays_field_and_reason() {
    let e = TargetError::new("kb", "not a KB number");
    assert_eq!(e.to_string(), "`kb`: not a KB number");
    let _: &dyn std::error::Error = &e;
}

#[test]
fn paths_normalise_and_mutable_locations_are_detected() {
    assert_eq!(normalize_path(r"\\?\C:\A//B\\c.EXE"), r"c:\a\b\c.exe");
    assert_eq!(normalize_path("//?/C:/x"), r"c:\x");
    assert_eq!(normalize_path(r"\\server\\share\x"), r"\\server\share\x");
    assert_eq!(normalize_path("//server/share"), r"\\server\share");
    assert_eq!(file_name(r"C:\a\b.msi"), "b.msi");
    assert!(is_mutable_location(r"C:\Users\bob\Downloads\x.ps1"));
    assert!(is_mutable_location(r"C:\ProgramData\x.ps1"));
    assert!(is_mutable_location(r"\\server\share\x.ps1"));
    assert!(is_mutable_location("relative.ps1"));
    assert!(!is_mutable_location(r"C:\Program Files\Tools\x.ps1"));
    assert!(is_sha256_hex(HASH));
    assert!(!is_sha256_hex("abc"));
    assert!(glob("Example*", "example tools"));
    assert!(opt_glob(None, None));
    assert!(!opt_glob(Some(&"x".to_owned()), None));
}

// ---------------------------------------------------------------------------
// Installers
// ---------------------------------------------------------------------------

fn msi_facts(op: InstallerOp) -> InstallerFacts {
    InstallerFacts {
        product_code: Some(PRODUCT.to_lowercase()),
        upgrade_code: Some(UPGRADE.to_owned()),
        product_name: Some("Example Viewer".into()),
        manufacturer: Some("Example Tools Ltd".into()),
        product_version: Some("4.2.1".into()),
        publisher: Some("Example Tools Ltd".into()),
        ..InstallerFacts::new(InstallerKind::Msi, op)
    }
}

fn product_rule() -> InstallerRule {
    InstallerRule {
        product_code: Some(PRODUCT.into()),
        ..InstallerRule::new("viewer")
    }
}

#[test]
fn installer_kind_from_extension() {
    assert_eq!(
        InstallerKind::from_path(r"C:\a\b.MSI"),
        Some(InstallerKind::Msi)
    );
    assert_eq!(InstallerKind::from_path("p.msp"), Some(InstallerKind::Msp));
    assert_eq!(InstallerKind::from_path("u.msu"), Some(InstallerKind::Msu));
    assert_eq!(InstallerKind::from_path("s.exe"), Some(InstallerKind::Exe));
    assert_eq!(InstallerKind::from_path("s.zip"), None);
    assert_eq!(InstallerKind::from_path("noext"), None);
}

#[test]
fn installer_rule_validation() {
    assert!(product_rule().validate().is_ok());
    let mut r = product_rule();
    r.id = " ".into();
    assert_eq!(r.validate().unwrap_err().field, "id");
    let mut r = product_rule();
    r.product_code = Some("nope".into());
    assert_eq!(r.validate().unwrap_err().field, "product_code");
    let mut r = product_rule();
    r.upgrade_code = Some("nope".into());
    assert_eq!(r.validate().unwrap_err().field, "upgrade_code");
    let mut r = product_rule();
    r.kb = Some("KBx".into());
    assert_eq!(r.validate().unwrap_err().field, "kb");
    let mut r = product_rule();
    r.product_version = Some(VersionRange::default());
    assert_eq!(r.validate().unwrap_err().field, "product_version");
    let mut r = InstallerRule::new("name-only");
    r.product_name = Some("Example*".into());
    assert_eq!(
        r.validate().unwrap_err().reason,
        "needs a product code, upgrade code, publisher or KB number"
    );
    let mut r = product_rule();
    r.installer_ops.clear();
    assert_eq!(r.validate().unwrap_err().field, "installer_ops");
    let mut r = product_rule();
    r.temp_grace_secs = 25 * 3600;
    assert_eq!(r.validate().unwrap_err().field, "temp_grace_secs");
}

#[test]
fn standard_user_installs_msi_by_product_code_and_repairs() {
    let rules = [product_rule()];
    let decision = evaluate_installer(&rules, &msi_facts(InstallerOp::Install));
    assert_eq!(
        decision,
        InstallerDecision::Elevate {
            rule_id: "viewer".into(),
            owner: InstallerOwner::Administrators,
            protect_temp: true,
            temp_grace_secs: DEFAULT_TEMP_GRACE_SECS,
            children: ChildScope::InheritWithinTree,
        }
    );
    assert!(matches!(
        evaluate_installer(&rules, &msi_facts(InstallerOp::Repair)),
        InstallerDecision::Elevate { .. }
    ));
    assert_eq!(
        evaluate_installer(&rules, &msi_facts(InstallerOp::Patch)),
        InstallerDecision::OpNotAllowed {
            rule_id: "viewer".into(),
            op: InstallerOp::Patch
        }
    );
}

#[test]
fn installer_matchers_and_block_precedence() {
    let full = InstallerRule {
        kinds: vec![InstallerKind::Msi],
        upgrade_code: Some(UPGRADE.to_lowercase()),
        product_name: Some("Example *".into()),
        manufacturer: Some("Example*".into()),
        product_version: Some(VersionRange::between("4.0", "4.9")),
        publisher: Some("Example Tools*".into()),
        ..product_rule()
    };
    let facts = msi_facts(InstallerOp::Install);
    assert!(matches!(
        evaluate_installer(std::slice::from_ref(&full), &facts),
        InstallerDecision::Elevate { .. }
    ));
    let mut old = facts.clone();
    old.product_version = Some("3.9".into());
    assert_eq!(
        evaluate_installer(std::slice::from_ref(&full), &old),
        InstallerDecision::NoMatch
    );
    let mut nover = facts.clone();
    nover.product_version = None;
    assert_eq!(
        evaluate_installer(std::slice::from_ref(&full), &nover),
        InstallerDecision::NoMatch
    );
    let mut exe = facts.clone();
    exe.kind = InstallerKind::Exe;
    assert_eq!(
        evaluate_installer(std::slice::from_ref(&full), &exe),
        InstallerDecision::NoMatch
    );
    let mut unsigned = facts.clone();
    unsigned.publisher = None;
    assert_eq!(
        evaluate_installer(std::slice::from_ref(&full), &unsigned),
        InstallerDecision::NoMatch
    );

    let block = InstallerRule {
        id: "no-uninstall".into(),
        action: TargetAction::Block,
        installer_ops: vec![InstallerOp::Uninstall],
        ..product_rule()
    };
    let rules = [full.clone(), block];
    assert_eq!(
        evaluate_installer(&rules, &msi_facts(InstallerOp::Uninstall)),
        InstallerDecision::Blocked {
            rule_id: "no-uninstall".into()
        }
    );
    assert!(matches!(
        evaluate_installer(&rules, &msi_facts(InstallerOp::Install)),
        InstallerDecision::Elevate { .. }
    ));

    let invalid = InstallerRule::new("invalid");
    assert_eq!(
        evaluate_installer(&[invalid], &facts),
        InstallerDecision::NoMatch
    );
}

#[test]
fn msu_matches_by_kb_and_signer() {
    let rule = InstallerRule {
        kinds: vec![InstallerKind::Msu],
        kb: Some("5034441".into()),
        publisher: Some("Example OS Publisher".into()),
        installer_ops: vec![InstallerOp::Patch],
        installer_owner: InstallerOwner::Keep,
        protect_installer_temp: false,
        children: ChildScope::None,
        ..InstallerRule::new("kb")
    };
    let mut facts = InstallerFacts::new(InstallerKind::Msu, InstallerOp::Patch);
    facts.kb = Some("kb5034441".into());
    facts.publisher = Some("Example OS Publisher".into());
    assert!(matches!(
        evaluate_installer(std::slice::from_ref(&rule), &facts),
        InstallerDecision::Elevate {
            owner: InstallerOwner::Keep,
            protect_temp: false,
            children: ChildScope::None,
            ..
        }
    ));
    facts.kb = Some("KB1".into());
    assert_eq!(
        evaluate_installer(&[rule], &facts),
        InstallerDecision::NoMatch
    );
}

#[test]
fn guid_and_kb_normalisation() {
    assert_eq!(
        canonical_guid("11111111-2222-3333-4444-555555555555").as_deref(),
        Some(PRODUCT)
    );
    assert_eq!(canonical_guid("x"), None);
    assert_eq!(normalize_kb(" kb123 ").as_deref(), Some("KB123"));
    assert_eq!(normalize_kb("123").as_deref(), Some("KB123"));
    assert_eq!(normalize_kb("KB"), None);
    assert_eq!(normalize_kb("KB12345678901"), None);
    assert_eq!(normalize_kb("K"), None);
}

#[test]
fn msiexec_command_lines() {
    let p = |s: &str| parse_msiexec(s);
    assert_eq!(
        p(r#"msiexec.exe /i "C:\pkgs\viewer.msi" /qn"#),
        Some(MsiexecCommand {
            op: InstallerOp::Install,
            target: MsiTarget::Package(r"C:\pkgs\viewer.msi".into())
        })
    );
    assert_eq!(
        p(&format!("msiexec /x {PRODUCT}")),
        Some(MsiexecCommand {
            op: InstallerOp::Uninstall,
            target: MsiTarget::Product(PRODUCT.into())
        })
    );
    assert_eq!(
        p(&format!("msiexec /i {PRODUCT}")).unwrap().op,
        InstallerOp::Modify
    );
    assert_eq!(
        p(&format!("msiexec /i {PRODUCT} REINSTALL=ALL"))
            .unwrap()
            .op,
        InstallerOp::Repair
    );
    assert_eq!(p("msiexec /fvomus a.msi").unwrap().op, InstallerOp::Repair);
    assert_eq!(p("msiexec -update a.msp").unwrap().op, InstallerOp::Patch);
    assert_eq!(
        p("msiexec /package a.msi").unwrap().op,
        InstallerOp::Install
    );
    assert_eq!(
        p("msiexec /uninstall a.msi").unwrap().op,
        InstallerOp::Uninstall
    );
    assert_eq!(p("msiexec /p a.msp").unwrap().op, InstallerOp::Patch);
    assert_eq!(p("msiexec /i a.msi /x b.msi"), None);
    assert_eq!(p("msiexec /i"), None);
    assert_eq!(p("msiexec /qn"), None);
    assert_eq!(p("msiexec /fz a.msi"), None);
}

#[test]
fn setup_wrapper_detection() {
    let facts = |strings: &[&str], name: &str| SetupWrapperFacts {
        file_name: name.into(),
        version_strings: strings.iter().map(|s| (*s).to_owned()).collect(),
        ..SetupWrapperFacts::default()
    };
    assert_eq!(
        detect_setup_framework(&facts(&["Nullsoft Install System v3"], "x.exe")),
        Some(SetupFramework::ScriptableInstallSystem)
    );
    assert_eq!(
        detect_setup_framework(&facts(&["Inno Setup"], "x.exe")),
        Some(SetupFramework::PascalScriptSetup)
    );
    assert_eq!(
        detect_setup_framework(&facts(&["WiX Toolset Bootstrapper"], "x.exe")),
        Some(SetupFramework::XmlToolsetBundle)
    );
    let mut embedded = facts(&[], "x.exe");
    embedded.embeds_msi = true;
    assert_eq!(
        detect_setup_framework(&embedded),
        Some(SetupFramework::MsiBootstrapper)
    );
    assert_eq!(
        detect_setup_framework(&facts(&[], "ViewerSetup.exe")),
        Some(SetupFramework::GenericSetup)
    );
    let plain = facts(&["A text editor"], "editor.exe");
    assert_eq!(detect_setup_framework(&plain), None);
    assert!(!plain.requires_elevation());
    let mut manifest = plain.clone();
    manifest.requested_execution_level = Some("requireAdministrator".into());
    assert!(manifest.requires_elevation());
    manifest.requested_execution_level = Some("highestAvailable".into());
    assert!(manifest.requires_elevation());
    manifest.requested_execution_level = Some("asInvoker".into());
    assert!(!manifest.requires_elevation());
    assert!(facts(&[], "install.exe").requires_elevation());
}

#[test]
fn distribution_install_template() {
    let mut t = DistributionInstallRule::default();
    let agent = r"C:\Program Files\Example Distribution\agent.exe";
    assert!(!t.applies(agent, Some("Example Dist")));
    t.enabled = true;
    t.agent_paths = vec![agent.into()];
    t.agent_publisher = Some("Example Dist*".into());
    assert!(t.applies(&agent.to_uppercase(), Some("Example Dist Ltd")));
    assert!(!t.applies(agent, None));
    assert!(!t.applies(r"C:\Other\agent.exe", Some("Example Dist")));
    t.agent_paths.push(r"C:\Users\x\agent.exe".into());
    assert!(!t.applies(r"C:\Users\x\agent.exe", Some("Example Dist")));
}

// ---------------------------------------------------------------------------
// Uninstallers
// ---------------------------------------------------------------------------

fn entry(source: UninstallSource) -> UninstallEntry {
    UninstallEntry {
        source,
        key_name: "ExampleViewer".into(),
        display_name: "Example Viewer".into(),
        publisher: Some("Example Tools Ltd".into()),
        display_version: Some("4.2.1".into()),
        uninstall_string: Some(r"C:\Program Files\Example Viewer\uninst.exe /S --keep data".into()),
        quiet_uninstall_string: Some(r#""C:\Program Files\Example Viewer\uninst.exe" /S"#.into()),
        modify_path: Some(r#""C:\Program Files\Example Viewer\setup.exe" /modify"#.into()),
        windows_installer: false,
    }
}

fn msi_entry() -> UninstallEntry {
    UninstallEntry {
        key_name: PRODUCT.into(),
        windows_installer: true,
        ..entry(UninstallSource::Machine64)
    }
}

fn elevate_uninstall() -> UninstallerRule {
    UninstallerRule {
        publisher: Some("Example Tools*".into()),
        ..UninstallerRule::new("viewer-uninstall", TargetAction::Elevate, "Example Viewer")
    }
}

#[test]
fn registered_command_parsing() {
    let c = RegisteredCommand::parse(r"C:\Program Files\Example\uninst.exe /S").unwrap();
    assert_eq!(c.image, r"C:\Program Files\Example\uninst.exe");
    assert_eq!(c.args, vec!["/S"]);
    let c = RegisteredCommand::parse(r#""C:\Program Files\x.exe" /q "a b""#).unwrap();
    assert_eq!(c.image, r"C:\Program Files\x.exe");
    assert_eq!(c.args, vec!["/q", "a b"]);
    let c = RegisteredCommand::parse("uninst.cmd /x").unwrap();
    assert_eq!(c.image, "uninst.cmd");
    assert_eq!(c.args, vec!["/x"]);
    let c = RegisteredCommand::parse("prog").unwrap();
    assert_eq!(c.image, "prog");
    assert!(c.args.is_empty());
    assert_eq!(RegisteredCommand::parse("   "), None);
    assert_eq!(RegisteredCommand::parse(r#""""#), None);
    let c = RegisteredCommand::parse(r"C:\a.exe.bak\b.exe").unwrap();
    assert_eq!(c.image, r"C:\a.exe.bak\b.exe");
}

#[test]
fn registered_commands_per_operation() {
    let e = entry(UninstallSource::Machine64);
    let quiet = registered_command(&e, InstallerOp::Uninstall, true).unwrap();
    assert_eq!(quiet.args, vec!["/S"]);
    let loud = registered_command(&e, InstallerOp::Uninstall, false).unwrap();
    assert_eq!(loud.args, vec!["/S", "--keep", "data"]);
    let modify = registered_command(&e, InstallerOp::Modify, false).unwrap();
    assert_eq!(modify.args, vec!["/modify"]);
    assert_eq!(registered_command(&e, InstallerOp::Repair, false), None);
    let mut no_quiet = e.clone();
    no_quiet.quiet_uninstall_string = None;
    assert_eq!(
        registered_command(&no_quiet, InstallerOp::Uninstall, true)
            .unwrap()
            .args
            .len(),
        3
    );

    let m = msi_entry();
    assert_eq!(m.product_code().as_deref(), Some(PRODUCT));
    assert_eq!(e.product_code(), None);
    let x = registered_command(&m, InstallerOp::Uninstall, true).unwrap();
    assert_eq!(x.image, "msiexec.exe");
    assert_eq!(
        x.args,
        vec!["/x".to_owned(), PRODUCT.to_owned(), "/qn".into()]
    );
    assert_eq!(
        registered_command(&m, InstallerOp::Repair, false)
            .unwrap()
            .args[0],
        "/f"
    );
    assert_eq!(
        registered_command(&m, InstallerOp::Modify, false)
            .unwrap()
            .args[0],
        "/i"
    );
    assert_eq!(registered_command(&m, InstallerOp::Install, false), None);
    assert_eq!(registered_command(&m, InstallerOp::Patch, false), None);
}

#[test]
fn uninstaller_rule_validation() {
    assert!(elevate_uninstall().validate().is_ok());
    let mut r = elevate_uninstall();
    r.id.clear();
    assert_eq!(r.validate().unwrap_err().field, "id");
    let mut r = elevate_uninstall();
    r.display_name = " ".into();
    assert_eq!(r.validate().unwrap_err().field, "display_name");
    let r = UninstallerRule::new("x", TargetAction::Elevate, "Example Viewer");
    assert_eq!(r.validate().unwrap_err().field, "publisher");
    assert!(
        UninstallerRule::new("x", TargetAction::Block, "Example*")
            .validate()
            .is_ok()
    );
    let mut r = elevate_uninstall();
    r.version_range = Some(VersionRange::default());
    assert_eq!(r.validate().unwrap_err().field, "version_range");
    let mut r = elevate_uninstall();
    r.ops = vec![InstallerOp::Install];
    assert_eq!(r.validate().unwrap_err().field, "ops");
    r.ops.clear();
    assert_eq!(r.validate().unwrap_err().field, "ops");
}

#[test]
fn uninstall_from_os_apps_list_and_restriction() {
    let e = entry(UninstallSource::Machine32);
    let rules = [elevate_uninstall()];
    let UninstallDecision::Elevate { rule_id, command } =
        evaluate_uninstall(&rules, &e, InstallerOp::Uninstall, false)
    else {
        panic!("expected elevate");
    };
    assert_eq!(rule_id, "viewer-uninstall");
    assert_eq!(command.image, r"C:\Program Files\Example Viewer\uninst.exe");

    // A restriction blocks it, whatever other rules allow, and for admins.
    let restrict = UninstallerRule {
        ops: vec![
            InstallerOp::Uninstall,
            InstallerOp::Modify,
            InstallerOp::Repair,
        ],
        display_version: Some("4.*".into()),
        version_range: Some(VersionRange::between("4.0", "5.0")),
        ..UninstallerRule::new("keep-viewer", TargetAction::Block, "Example*")
    };
    let rules = [elevate_uninstall(), restrict];
    for op in [InstallerOp::Uninstall, InstallerOp::Modify] {
        assert_eq!(
            evaluate_uninstall(&rules, &e, op, false),
            UninstallDecision::Blocked {
                rule_id: "keep-viewer".into()
            }
        );
    }
    let mut v5 = e.clone();
    v5.display_version = Some("5.1".into());
    assert!(matches!(
        evaluate_uninstall(&rules, &v5, InstallerOp::Uninstall, false),
        UninstallDecision::Elevate { .. }
    ));
    let mut nover = e.clone();
    nover.display_version = None;
    assert!(matches!(
        evaluate_uninstall(&rules, &nover, InstallerOp::Uninstall, false),
        UninstallDecision::Elevate { .. }
    ));
}

#[test]
fn uninstall_refusals() {
    let rules = [elevate_uninstall()];
    let e = entry(UninstallSource::Machine64);
    let mut other = e.clone();
    other.display_name = "Other".into();
    assert_eq!(
        evaluate_uninstall(&rules, &other, InstallerOp::Uninstall, false),
        UninstallDecision::NoMatch
    );
    assert_eq!(
        evaluate_uninstall(
            &rules,
            &entry(UninstallSource::User),
            InstallerOp::Uninstall,
            false
        ),
        UninstallDecision::UserScopeNotElevated
    );
    let mut none = e.clone();
    none.uninstall_string = None;
    assert_eq!(
        evaluate_uninstall(&rules, &none, InstallerOp::Uninstall, false),
        UninstallDecision::NoRegisteredCommand
    );
    let mut temp = e.clone();
    temp.uninstall_string = Some(r"C:\Users\bob\AppData\Local\Temp\u.exe".into());
    assert_eq!(
        evaluate_uninstall(&rules, &temp, InstallerOp::Uninstall, false),
        UninstallDecision::MutableImage {
            image: r"C:\Users\bob\AppData\Local\Temp\u.exe".into()
        }
    );
    // A bare program name is resolved by the OS search path, not a
    // user-writable folder: only path-qualified images are checked.
    let mut bare = e;
    bare.uninstall_string = Some("uninst.exe /S".into());
    assert!(matches!(
        evaluate_uninstall(&rules, &bare, InstallerOp::Uninstall, false),
        UninstallDecision::Elevate { .. }
    ));
    let m = msi_entry();
    let UninstallDecision::Elevate { command, .. } =
        evaluate_uninstall(&rules, &m, InstallerOp::Uninstall, true)
    else {
        panic!("expected elevate");
    };
    assert_eq!(command.image, "msiexec.exe");
}

#[test]
fn installer_rules_round_trip_through_serde() {
    let r = product_rule();
    let json = serde_json::to_string(&r).unwrap();
    let back: InstallerRule = serde_json::from_str(&json).unwrap();
    assert_eq!(back, r);
    let minimal: InstallerRule =
        serde_json::from_str(&format!(r#"{{"id":"a","product_code":"{PRODUCT}"}}"#)).unwrap();
    assert_eq!(minimal.installer_ops.len(), 3);
    assert!(minimal.protect_installer_temp);
    assert_eq!(minimal.temp_grace_secs, DEFAULT_TEMP_GRACE_SECS);
    let u: UninstallerRule =
        serde_json::from_str(r#"{"id":"u","display_name":"X","action":"block"}"#).unwrap();
    assert_eq!(u.ops, vec![InstallerOp::Uninstall]);
    let d: DistributionInstallRule = serde_json::from_str("{}").unwrap();
    assert!(!d.enabled);
}

// ---------------------------------------------------------------------------
// Admin tasks
// ---------------------------------------------------------------------------

fn sys() -> SystemDir {
    SystemDir::new(r"C:\Windows")
}

const WIN11: OsFacts = OsFacts {
    build: 22631,
    server: false,
};
const SERVER: OsFacts = OsFacts {
    build: 20348,
    server: true,
};

fn eval(rules: &[AdminTaskRule], image: &str, cmd: &str) -> AdminTaskDecision {
    evaluate_admin_task(rules, admin_task_catalogue(), image, cmd, &sys(), WIN11)
}

const MMC: &str = r"C:\Windows\System32\mmc.exe";
const CONTROL: &str = r"C:\Windows\System32\control.exe";
const RUNDLL: &str = r"C:\Windows\System32\rundll32.exe";

#[test]
fn catalogue_is_complete_and_consistent() {
    let cat = admin_task_catalogue();
    assert!(cat.len() >= 50, "catalogue has {} tasks", cat.len());
    assert_eq!(CATALOGUE_VERSION, 1);
    let mut ids = std::collections::BTreeSet::new();
    let mut slugs = std::collections::BTreeSet::new();
    for t in cat {
        assert!(ids.insert(t.id), "duplicate id {}", t.id);
        assert!(slugs.insert(t.slug), "duplicate slug {}", t.slug);
        assert!(!t.forms.is_empty(), "{} has no forms", t.slug);
        assert!(!t.display_name.is_empty());
        assert!(t.sub_actions().contains(&OPEN) || !t.forms.is_empty());
    }
    // Every form of every task matches its own task, and no other: the
    // catalogue's command lines are unambiguous.
    for t in cat {
        for f in t.forms {
            for (image, tokens) in f.expected() {
                let tokens: Vec<String> = tokens
                    .into_iter()
                    .map(|t| if t == "{drive}" { "c:".into() } else { t })
                    .collect();
                let inv = Invocation {
                    host: file_name(&image).to_owned(),
                    image,
                    args: tokens,
                };
                let (found, form) = match_invocation(cat, &inv).expect("form matches");
                assert_eq!(found.slug, t.slug);
                assert_eq!(form, f);
            }
        }
    }
}

#[test]
fn device_manager_elevates_and_other_msc_is_refused() {
    let rules = [AdminTaskRule::new("dm", "device_manager")];
    assert_eq!(
        eval(&rules, MMC, r"mmc.exe C:\Windows\System32\devmgmt.msc"),
        AdminTaskDecision::Elevate {
            rule_id: "dm".into(),
            task: "device_manager".into(),
            sub_action: OPEN.into(),
        }
    );
    // Other spellings of the same snap-in.
    for cmd in [
        r#""C:\Windows\System32\mmc.exe" "%windir%\system32\DEVMGMT.MSC" /s"#,
        r"mmc %SystemRoot%\Sysnative\devmgmt.msc",
        r"mmc C:/Windows/System32/devmgmt.msc",
    ] {
        assert!(
            matches!(eval(&rules, MMC, cmd), AdminTaskDecision::Elevate { .. }),
            "{cmd}"
        );
    }
    assert!(matches!(
        eval(
            &rules,
            CONTROL,
            &format!("control.exe /name {PREFIX}DeviceManager")
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(
            &rules,
            RUNDLL,
            "rundll32.exe shell32.dll, Control_RunDLL hdwwiz.cpl"
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(&rules, CONTROL, "control hdwwiz.cpl"),
        AdminTaskDecision::Elevate { .. }
    ));
    // A different `.msc`, a bare name, extra arguments, or no argument.
    for cmd in [
        r"mmc.exe C:\Windows\System32\services.msc",
        "mmc.exe devmgmt.msc",
        r"mmc.exe C:\Users\bob\devmgmt.msc",
        r"mmc.exe C:\Windows\System32\devmgmt.msc C:\Windows\System32\gpedit.msc",
        r"mmc.exe /a C:\Windows\System32\devmgmt.msc",
        "mmc.exe",
    ] {
        let d = eval(&rules, MMC, cmd);
        assert!(
            matches!(
                d,
                AdminTaskDecision::NoRule { .. } | AdminTaskDecision::ShellHostRefused { .. }
            ),
            "{cmd}: {d:?}"
        );
        assert!(!matches!(d, AdminTaskDecision::Elevate { .. }));
    }
    assert_eq!(
        eval(&rules, MMC, "mmc.exe"),
        AdminTaskDecision::ShellHostRefused {
            host: "mmc.exe".into()
        }
    );
    assert_eq!(
        eval(&rules, MMC, r"mmc.exe C:\Windows\System32\services.msc"),
        AdminTaskDecision::NoRule {
            task: "services".into()
        }
    );
}

#[test]
fn shell_hosts_are_never_elevated_wholesale() {
    let rules: Vec<AdminTaskRule> = admin_task_catalogue()
        .iter()
        .map(|t| AdminTaskRule::new(t.slug, t.slug))
        .collect();
    let unknown_name = format!("control.exe /name {PREFIX}Unknown");
    for (image, cmd) in [
        (r"C:\Windows\explorer.exe", "explorer.exe"),
        (r"C:\Windows\System32\explorer.exe", r"explorer.exe C:\"),
        (CONTROL, "control.exe"),
        (CONTROL, r"control.exe C:\Users\bob\evil.cpl"),
        (CONTROL, unknown_name.as_str()),
        (RUNDLL, r"rundll32.exe C:\Users\bob\x.dll,Entry"),
        (RUNDLL, "rundll32.exe shell32.dll,Control_RunDLL"),
        (MMC, r"mmc.exe C:\Users\bob\evil.msc"),
        (
            r"C:\Windows\System32\SystemSettingsAdminFlows.exe",
            "SystemSettingsAdminFlows.exe Anything",
        ),
    ] {
        assert!(is_shell_host(image), "{image}");
        let d = eval(&rules, image, cmd);
        assert!(
            matches!(
                d,
                AdminTaskDecision::ShellHostRefused { .. }
                    | AdminTaskDecision::NotSystemHost { .. }
            ),
            "{cmd}: {d:?}"
        );
    }
    // A copied shell host elsewhere is not the system's.
    assert_eq!(
        eval(
            &rules,
            r"C:\Users\bob\mmc.exe",
            r"mmc C:\Windows\System32\devmgmt.msc"
        ),
        AdminTaskDecision::NotSystemHost {
            image: r"c:\users\bob\mmc.exe".into()
        }
    );
    assert!(!is_shell_host("notepad.exe"));
    assert_eq!(
        eval(&rules, r"C:\Program Files\X\x.exe", "x.exe /y"),
        AdminTaskDecision::NoMatch
    );
}

#[test]
fn wow64_shell_hosts_match_but_tools_do_not() {
    let rules = [
        AdminTaskRule::new("dm", "device_manager"),
        AdminTaskRule::new("o64", "odbc_64"),
        AdminTaskRule::new("o32", "odbc_32"),
    ];
    assert!(matches!(
        eval(
            &rules,
            r"C:\Windows\SysWOW64\mmc.exe",
            r"mmc C:\Windows\System32\devmgmt.msc"
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    let d = eval(&rules, r"C:\Windows\SysWOW64\odbcad32.exe", "odbcad32.exe");
    assert_eq!(
        d,
        AdminTaskDecision::Elevate {
            rule_id: "o32".into(),
            task: "odbc_32".into(),
            sub_action: OPEN.into()
        }
    );
    let d = eval(&rules, r"C:\Windows\System32\odbcad32.exe", "odbcad32.exe");
    assert!(matches!(d, AdminTaskDecision::Elevate { ref task, .. } if task == "odbc_64"));
}

#[test]
fn sub_actions_and_drive_placeholders() {
    let rules = [AdminTaskRule {
        sub_actions: vec!["suspend".into(), "RESUME".into()],
        ..AdminTaskRule::new("enc", "disk_encryption")
    }];
    let bde = r"C:\Windows\System32\manage-bde.exe";
    assert_eq!(
        eval(&rules, bde, "manage-bde.exe -protectors -disable C:"),
        AdminTaskDecision::Elevate {
            rule_id: "enc".into(),
            task: "disk_encryption".into(),
            sub_action: "suspend".into(),
        }
    );
    assert!(matches!(
        eval(&rules, bde, "manage-bde.exe -protectors -enable d:"),
        AdminTaskDecision::Elevate { .. }
    ));
    assert_eq!(
        eval(&rules, bde, "manage-bde.exe -off C:"),
        AdminTaskDecision::SubActionNotAllowed {
            rule_id: "enc".into(),
            sub_action: "disable".into()
        }
    );
    assert_eq!(
        eval(&rules, bde, "manage-bde.exe -off CC"),
        AdminTaskDecision::NoMatch
    );
    assert_eq!(
        eval(&rules, bde, "manage-bde.exe -off 1:"),
        AdminTaskDecision::NoMatch
    );
    let sys_props = [AdminTaskRule {
        sub_actions: vec!["computer_name".into()],
        ..AdminTaskRule::new("sp", "system_properties")
    }];
    assert!(matches!(
        eval(&sys_props, CONTROL, "control.exe sysdm.cpl,,1"),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(
            &sys_props,
            r"C:\Windows\System32\SystemPropertiesComputerName.exe",
            "SystemPropertiesComputerName.exe"
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(&sys_props, CONTROL, "control.exe sysdm.cpl,,3"),
        AdminTaskDecision::SubActionNotAllowed { .. }
    ));
}

#[test]
fn rundll_and_control_keyword_forms() {
    let rules = [
        AdminTaskRule::new("env", "environment_variables_system"),
        AdminTaskRule::new("ps", "print_server_properties"),
        AdminTaskRule::new("pr", "printers"),
        AdminTaskRule::new("ua", "user_accounts"),
        AdminTaskRule::new("re", "registry_editor"),
    ];
    assert!(matches!(
        eval(
            &rules,
            RUNDLL,
            "rundll32 sysdm.cpl,EditEnvironmentVariables"
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(
            &rules,
            RUNDLL,
            r"rundll32 C:\Windows\System32\printui.dll , PrintUIEntry /s"
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(&rules, RUNDLL, "rundll32 printui.dll,PrintUIEntry /s /x"),
        AdminTaskDecision::ShellHostRefused { .. }
    ));
    assert!(matches!(
        eval(&rules, CONTROL, "control printers"),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(&rules, CONTROL, "control userpasswords2"),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        eval(&rules, r"C:\Windows\regedit.exe", "regedit.exe"),
        AdminTaskDecision::Elevate { .. }
    ));
}

#[test]
fn block_rules_server_tasks_and_validation() {
    let rules = [
        AdminTaskRule::new("svc", "services"),
        AdminTaskRule {
            action: TargetAction::Block,
            ..AdminTaskRule::new("no-svc", "4")
        },
    ];
    assert_eq!(
        eval(&rules, MMC, r"mmc C:\Windows\System32\services.msc"),
        AdminTaskDecision::Blocked {
            rule_id: "no-svc".into(),
            task: "services".into()
        }
    );
    let dns = [AdminTaskRule::new("dns", "dns_console")];
    let cmd = r"mmc C:\Windows\System32\dnsmgmt.msc";
    assert_eq!(
        eval(&dns, MMC, cmd),
        AdminTaskDecision::NotApplicable {
            task: "dns_console".into()
        }
    );
    assert!(matches!(
        evaluate_admin_task(&dns, admin_task_catalogue(), MMC, cmd, &sys(), SERVER),
        AdminTaskDecision::Elevate { .. }
    ));
    let old = OsFacts {
        build: 9600,
        server: false,
    };
    assert!(matches!(
        evaluate_admin_task(&dns, admin_task_catalogue(), MMC, cmd, &sys(), old),
        AdminTaskDecision::NotApplicable { .. }
    ));

    let cat = admin_task_catalogue();
    let mut r = AdminTaskRule::new("", "services");
    assert_eq!(r.validate(cat).unwrap_err().field, "id");
    r.id = "x".into();
    r.admin_task = "nope".into();
    assert_eq!(r.validate(cat).unwrap_err().field, "admin_task");
    r.admin_task = "services".into();
    r.sub_actions = vec!["suspend".into()];
    assert_eq!(r.validate(cat).unwrap_err().field, "sub_actions");
    // An invalid rule never matches.
    assert_eq!(
        eval(&[r], MMC, r"mmc C:\Windows\System32\services.msc"),
        AdminTaskDecision::NoRule {
            task: "services".into()
        }
    );
    assert_eq!(
        find_task(cat, " 1 ").map(|t| t.slug),
        Some("device_manager")
    );
    assert_eq!(find_task(cat, "DEVICE_MANAGER").map(|t| t.id), Some(1));
    assert!(find_task(cat, "9999").is_none());
}

#[test]
fn catalogue_builders_at_run_time() {
    use super::admin_tasks::{carg, cname, cpl, dll, exe, form, msc, server, task};
    // The catalogue is built in a `static`; build the same values at run
    // time so the builders are checked too.
    let forms: Vec<LaunchForm> = vec![
        msc("devmgmt.msc"),
        cname("DeviceManager"),
        cpl("hdwwiz.cpl", ""),
        carg("printers"),
        dll("sysdm.cpl", "EditEnvironmentVariables"),
        exe("hdwwiz.exe", "").sub("x"),
        form(LaunchKind::Msc, "a.msc", ""),
    ];
    assert_eq!(forms[0], admin_task_catalogue()[0].forms[0]);
    assert_eq!(forms[5].sub_action, "x");
    let t = server(task(1, "a", "A", Risk::High, &[]));
    assert!(t.server_only);
    assert_eq!(t.risk, Risk::High);
    assert!(Risk::Low < Risk::Medium);
}

#[test]
fn canonical_name_pages() {
    let rules = [AdminTaskRule {
        sub_actions: vec!["advanced_sharing".into()],
        ..AdminTaskRule::new("nsc", "network_sharing_center")
    }];
    assert_eq!(
        eval(
            &rules,
            CONTROL,
            &format!("control.exe /name {PREFIX}NetworkAndSharingCenter /page Advanced")
        ),
        AdminTaskDecision::Elevate {
            rule_id: "nsc".into(),
            task: "network_sharing_center".into(),
            sub_action: "advanced_sharing".into(),
        }
    );
    assert!(matches!(
        eval(
            &rules,
            CONTROL,
            &format!("control.exe /name {PREFIX}NetworkAndSharingCenter")
        ),
        AdminTaskDecision::SubActionNotAllowed { .. }
    ));
}

#[test]
fn task_applicability_bounds() {
    let t = AdminTask {
        max_build: Some(20000),
        ..admin_task_catalogue()[0]
    };
    assert!(t.applies_to(19045, false));
    assert!(!t.applies_to(22000, false));
    let s = admin_task_catalogue()
        .iter()
        .find(|t| t.server_only)
        .unwrap();
    assert!(!s.applies_to(30000, false));
    assert!(s.applies_to(30000, true));
}

#[test]
fn system_dir_token_normalisation() {
    let s = sys();
    assert_eq!(s.normalize_token("/NAME"), "/name");
    assert_eq!(
        s.normalize_token(r"C:\Windows\System32\x.msc"),
        r"%sys%\x.msc"
    );
    assert_eq!(
        s.normalize_token(r"C:\Windows\SysWOW64\x.exe"),
        r"%wow%\x.exe"
    );
    assert_eq!(
        s.normalize_token(r"C:\Windows\regedit.exe"),
        r"%win%\regedit.exe"
    );
    assert_eq!(s.normalize_token(r"%windir%\System32\a"), r"%sys%\a");
    assert_eq!(s.normalize_token(r"%SystemRoot%\a"), r"%win%\a");
    assert_eq!(s.normalize_token(r"D:\Other\a"), r"d:\other\a");
    assert_eq!(s.normalize_token("C:/Windows/System32/a"), r"%sys%\a");
    assert_eq!(s.expand(r"%sys%\a"), r"c:\windows\system32\a");
    assert_eq!(s.expand(r"%wow%\a"), r"c:\windows\syswow64\a");
    assert_eq!(s.expand(r"%win%\a"), r"c:\windows\a");
    assert_eq!(s.expand("plain"), "plain");
    let inv = canonical_invocation(CONTROL, r"control C:\Windows\System32\ncpa.cpl", &s);
    assert_eq!(inv.args, vec!["ncpa.cpl"]);
    assert_eq!(inv.host, "control.exe");
    assert_eq!(
        match_admin_task(admin_task_catalogue(), CONTROL, "control ncpa.cpl", &s)
            .map(|(t, _)| t.slug),
        Some("network_connections")
    );
}

#[test]
fn launch_forms_and_palette() {
    let cat = admin_task_catalogue();
    let s = sys();
    let dm = find_task(cat, "device_manager").unwrap();
    let launch = dm.launch(&s, "C:").unwrap();
    assert_eq!(launch.image, r"c:\windows\system32\mmc.exe");
    assert_eq!(launch.args, vec![r"c:\windows\system32\devmgmt.msc"]);
    assert_eq!(launch.launch_source, TRAY_TOOL_LAUNCH_SOURCE);
    let enc = find_task(cat, "disk_encryption").unwrap();
    let launch = enc.launch(&s, "C:").unwrap();
    assert_eq!(
        launch.args,
        vec![
            "/name".to_owned(),
            format!("{PREFIX}BitLockerDriveEncryption")
        ]
    );
    let cleanup = AdminTask {
        forms: &[LaunchForm {
            kind: LaunchKind::Exe,
            target: "cleanmgr.exe",
            args: "/d {drive}",
            sub_action: OPEN,
        }],
        ..*find_task(cat, "disk_cleanup").unwrap()
    };
    assert_eq!(cleanup.launch(&s, "D:").unwrap().args, vec!["/d", "D:"]);
    let empty = AdminTask { forms: &[], ..*dm };
    assert_eq!(empty.launch(&s, "C:"), None);
    let rundll = LaunchForm {
        kind: LaunchKind::RunDll,
        target: "x.dll",
        args: "",
        sub_action: OPEN,
    };
    assert_eq!(
        rundll.expected(),
        vec![(r"%sys%\rundll32.exe".to_owned(), vec!["x.dll,".to_owned()])]
    );

    let palette =
        parse_palette_csv("label,admin_task,icon\n\nDevices,device_manager,dm.ico\nServices, 4 \n")
            .unwrap();
    assert_eq!(palette.tools.len(), 2);
    assert_eq!(palette.tools[0].icon.as_deref(), Some("dm.ico"));
    assert_eq!(palette.tools[1].icon, None);
    assert!(palette.validate(cat).is_ok());
    assert_eq!(
        palette.launch(1, cat, &s, "C:").unwrap().args,
        vec![r"c:\windows\system32\services.msc"]
    );
    assert_eq!(palette.launch(9, cat, &s, "C:"), None);
    assert_eq!(
        parse_palette_csv("only-one-field").unwrap_err().reason,
        "expected label,admin_task[,icon]"
    );
    assert_eq!(
        parse_palette_csv("a,b,c,d").unwrap_err().reason,
        "too many fields"
    );
    let many: String = (0..25).map(|i| format!("t{i},services\n")).collect();
    assert_eq!(
        parse_palette_csv(&many).unwrap_err().reason,
        "more than 24 tools"
    );
    let mut big = palette.clone();
    big.tools = vec![big.tools[0].clone(); MAX_PALETTE_TOOLS + 1];
    assert_eq!(big.validate(cat).unwrap_err().field, "tools");
    let mut unlabelled = palette.clone();
    unlabelled.tools[0].label = " ".into();
    assert_eq!(unlabelled.validate(cat).unwrap_err().field, "label");
    let mut unknown = palette;
    unknown.tools[0].admin_task = "nope".into();
    assert_eq!(unknown.validate(cat).unwrap_err().field, "admin_task");
}

fn console_rule() -> CustomConsoleRule {
    CustomConsoleRule {
        id: "custom".into(),
        action: TargetAction::Elevate,
        path: r"C:\Program Files\Example\example.msc".into(),
        sha256: Some(HASH.into()),
        publisher: None,
    }
}

fn console_file(path: &str) -> ConsoleFileFacts {
    ConsoleFileFacts {
        path: path.into(),
        sha256: HASH.into(),
        publisher: None,
        user_writable: false,
    }
}

#[test]
fn custom_console_rules() {
    let s = sys();
    let rules = [console_rule()];
    let file = console_file(r"C:\Program Files\Example\example.msc");
    let cmd = r#"mmc.exe "C:\Program Files\Example\example.msc""#;
    assert_eq!(
        evaluate_custom_console(&rules, MMC, cmd, &s, &file),
        AdminTaskDecision::Elevate {
            rule_id: "custom".into(),
            task: "custom".into(),
            sub_action: OPEN.into()
        }
    );
    let mut wrong_hash = file.clone();
    wrong_hash.sha256 = OTHER_HASH.into();
    assert!(matches!(
        evaluate_custom_console(&rules, MMC, cmd, &s, &wrong_hash),
        AdminTaskDecision::NoRule { .. }
    ));
    let mut writable = file.clone();
    writable.user_writable = true;
    assert!(matches!(
        evaluate_custom_console(&rules, MMC, cmd, &s, &writable),
        AdminTaskDecision::NoRule { .. }
    ));
    assert!(matches!(
        evaluate_custom_console(&rules, MMC, &format!("{cmd} /extra"), &s, &file),
        AdminTaskDecision::ShellHostRefused { .. }
    ));
    assert!(matches!(
        evaluate_custom_console(&rules, r"D:\mmc.exe", cmd, &s, &file),
        AdminTaskDecision::NotSystemHost { .. }
    ));
    assert!(matches!(
        evaluate_custom_console(&rules, CONTROL, cmd, &s, &file),
        AdminTaskDecision::ShellHostRefused { .. }
    ));
    assert_eq!(
        evaluate_custom_console(
            &rules,
            r"C:\Windows\System32\notepad.exe",
            "notepad x",
            &s,
            &file
        ),
        AdminTaskDecision::NoMatch
    );

    // A signed `.cpl` applet, through control.exe and rundll32.
    let cpl = CustomConsoleRule {
        path: r"C:\Windows\System32\example.cpl".into(),
        sha256: None,
        publisher: Some("Example Tools*".into()),
        ..console_rule()
    };
    let mut cpl_file = console_file(r"C:\Windows\System32\example.cpl");
    cpl_file.publisher = Some("Example Tools Ltd".into());
    let rules = [cpl.clone()];
    assert!(matches!(
        evaluate_custom_console(&rules, CONTROL, "control example.cpl", &s, &cpl_file),
        AdminTaskDecision::Elevate { .. }
    ));
    assert!(matches!(
        evaluate_custom_console(
            &rules,
            RUNDLL,
            "rundll32 shell32.dll,Control_RunDLL example.cpl",
            &s,
            &cpl_file
        ),
        AdminTaskDecision::Elevate { .. }
    ));
    let block = CustomConsoleRule {
        id: "no".into(),
        action: TargetAction::Block,
        ..cpl
    };
    assert!(matches!(
        evaluate_custom_console(&[block], CONTROL, "control example.cpl", &s, &cpl_file),
        AdminTaskDecision::Blocked { .. }
    ));
}

#[test]
fn custom_console_validation() {
    assert!(console_rule().validate().is_ok());
    let mut r = console_rule();
    r.path = "example.msc".into();
    assert_eq!(r.validate().unwrap_err().field, "path");
    r.path = r"C:\Program Files\x.dll".into();
    assert_eq!(r.validate().unwrap_err().field, "path");
    r.path = r"C:\Users\bob\x.msc".into();
    assert_eq!(
        r.validate().unwrap_err().reason,
        "is in a user-writable location"
    );
    let mut r = console_rule();
    r.sha256 = Some("bad".into());
    assert_eq!(r.validate().unwrap_err().field, "sha256");
    r.sha256 = None;
    assert_eq!(
        r.validate().unwrap_err().reason,
        "needs a hash or a publisher"
    );
}

// ---------------------------------------------------------------------------
// COM
// ---------------------------------------------------------------------------

const CLSID: &str = "{3AD05575-8857-4850-9277-11B85BDB8E09}";
const APPID: &str = "{9E5E8E25-1B4E-4B9C-9F6A-0D7E8C1A2B3C}";

fn com_facts() -> ComServerFacts {
    ComServerFacts {
        clsid: CLSID.into(),
        appid: Some(APPID.to_lowercase()),
        display_name: Some("Example File Operation".into()),
        kind: ComServerKind::Surrogate,
        server_path: r"C:\Windows\System32\example.dll".into(),
        server_sha256: HASH.into(),
        server_publisher: Some("Example OS Publisher".into()),
        server_user_writable: false,
        elevation_enabled: true,
        registered_per_user: false,
    }
}

#[test]
fn elevation_moniker_parsing() {
    let m = parse_elevation_moniker(&format!("Elevation:Administrator!new:{CLSID}")).unwrap();
    assert_eq!(m.level, MonikerLevel::Administrator);
    assert_eq!(m.binding, MonikerBinding::New);
    assert_eq!(m.clsid, CLSID);
    let m = parse_elevation_moniker(&format!(
        " elevation:HIGHEST!Clsid:{}",
        CLSID.to_lowercase()
    ))
    .unwrap();
    assert_eq!(m.level, MonikerLevel::Highest);
    assert_eq!(m.binding, MonikerBinding::ClassObject);
    assert_eq!(m.clsid, CLSID);
    for (text, err) in [
        ("new:{x}", MonikerError::NotElevation),
        ("Session:Administrator!new:{x}", MonikerError::NotElevation),
        ("nocolon", MonikerError::NotElevation),
        ("Elevation:Administrator", MonikerError::BadLevel),
        ("Elevation:User!new:{x}", MonikerError::BadLevel),
        ("Elevation:Administrator!new", MonikerError::BadBinding),
        ("Elevation:Administrator!old:{x}", MonikerError::BadBinding),
        (
            "Elevation:Administrator!new:3AD05575-8857-4850-9277-11B85BDB8E09",
            MonikerError::BadClsid,
        ),
        ("Elevation:Administrator!new:{zz}", MonikerError::BadClsid),
    ] {
        assert_eq!(parse_elevation_moniker(text), Err(err), "{text}");
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn com_elevation_elevates_only_the_surrogate() {
    let rules = [ComElevationRule::for_clsid("fileop", CLSID, "Example OS*")];
    let d = evaluate_com(&rules, &com_facts(), r"C:\Windows\System32\");
    assert_eq!(
        d,
        ComDecision::Elevate {
            rule_id: "fileop".into(),
            host: ElevatedComHost {
                image: r"C:\Windows\System32\dllhost.exe".into(),
                args: vec![format!("/Processid:{APPID}")],
            }
        }
    );
    let mut no_appid = com_facts();
    no_appid.appid = None;
    let ComDecision::Elevate { host, .. } = evaluate_com(&rules, &no_appid, r"C:\Windows\System32")
    else {
        panic!("expected elevate");
    };
    assert_eq!(host.args, vec![format!("/Processid:{CLSID}")]);
    let mut local = com_facts();
    local.kind = ComServerKind::LocalServer;
    local.server_path = r"C:\Program Files\Example\server.exe".into();
    let ComDecision::Elevate { host, .. } = evaluate_com(&rules, &local, r"C:\Windows\System32")
    else {
        panic!("expected elevate");
    };
    assert_eq!(host.image, r"C:\Program Files\Example\server.exe");
    assert!(host.args.is_empty());
}

#[test]
fn com_server_validation_refusals() {
    let rules = [ComElevationRule {
        appid: Some(APPID.into()),
        display_name: Some("*File Operation".into()),
        server_sha256: Some(HASH.into()),
        ..ComElevationRule::for_clsid("fileop", CLSID, "Example OS*")
    }];
    let sys32 = r"C:\Windows\System32";
    let refused = |f: ComServerFacts| match evaluate_com(&rules, &f, sys32) {
        ComDecision::Refused { reason, .. } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let mut f = com_facts();
    f.elevation_enabled = false;
    assert_eq!(refused(f), ComRefusal::NotElevationEnabled);
    let mut f = com_facts();
    f.registered_per_user = true;
    assert_eq!(refused(f), ComRefusal::PerUserRegistration);
    let mut f = com_facts();
    f.server_user_writable = true;
    assert_eq!(refused(f), ComRefusal::ServerUserWritable);
    let mut f = com_facts();
    f.server_path = r"C:\Users\bob\AppData\x.dll".into();
    assert_eq!(refused(f), ComRefusal::ServerUserWritable);
    let mut f = com_facts();
    f.server_publisher = None;
    assert_eq!(refused(f), ComRefusal::ServerNotVerified);
    let mut f = com_facts();
    f.server_sha256 = OTHER_HASH.into();
    assert_eq!(refused(f), ComRefusal::ServerNotVerified);
    let mut other = com_facts();
    other.clsid = "{00000000-0000-0000-0000-000000000001}".into();
    assert_eq!(evaluate_com(&rules, &other, sys32), ComDecision::NoMatch);
    let mut renamed = com_facts();
    renamed.display_name = None;
    assert_eq!(evaluate_com(&rules, &renamed, sys32), ComDecision::NoMatch);

    let block = ComElevationRule {
        id: "no".into(),
        action: TargetAction::Block,
        clsid: None,
        appid: Some(APPID.into()),
        display_name: None,
        server_publisher: None,
        server_sha256: None,
    };
    let both = [rules[0].clone(), block];
    assert_eq!(
        evaluate_com(&both, &com_facts(), sys32),
        ComDecision::Blocked {
            rule_id: "no".into()
        }
    );
}

#[test]
fn com_rule_validation() {
    let ok = ComElevationRule::for_clsid("a", CLSID, "P");
    assert!(ok.validate().is_ok());
    let mut r = ok.clone();
    r.id = String::new();
    assert_eq!(r.validate().unwrap_err().field, "id");
    let mut r = ok.clone();
    r.clsid = Some("x".into());
    assert_eq!(r.validate().unwrap_err().field, "clsid");
    let mut r = ok.clone();
    r.appid = Some("x".into());
    assert_eq!(r.validate().unwrap_err().field, "appid");
    let mut r = ok.clone();
    r.clsid = None;
    assert_eq!(
        r.validate().unwrap_err().reason,
        "needs a CLSID or an AppID"
    );
    let mut r = ok.clone();
    r.server_sha256 = Some("x".into());
    assert_eq!(r.validate().unwrap_err().field, "server_sha256");
    let mut r = ok;
    r.server_publisher = None;
    assert_eq!(r.validate().unwrap_err().field, "server_publisher");
    // Invalid rules never match.
    assert_eq!(
        evaluate_com(&[r], &com_facts(), r"C:\Windows\System32"),
        ComDecision::NoMatch
    );
}

#[test]
fn com_catalogue_entries_build_rules() {
    let cat = com_catalogue();
    assert!(cat.len() >= 5);
    let fileop = cat.iter().find(|e| e.slug == "file_operation").unwrap();
    assert!(!fileop.description.is_empty());
    let rule = fileop.rule(CLSID, "Example OS*");
    assert_eq!(rule.id, "com_file_operation");
    assert!(rule.validate().is_ok());
    assert!(matches!(
        evaluate_com(&[rule], &com_facts(), r"C:\Windows\System32"),
        ComDecision::Elevate { .. }
    ));
}

// ---------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------

const PWSH: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
const SCRIPT: &str = r"C:\Program Files\Example\Scripts\fix-printer.ps1";

fn ps_rule() -> ScriptRule {
    ScriptRule {
        id: "fix-printer".into(),
        action: TargetAction::Elevate,
        path: SCRIPT.into(),
        sha256: Some(HASH.into()),
        publisher: None,
        interpreter: InterpreterHost::WindowsPowerShell,
        interpreter_path: PWSH.into(),
        restrict_shell_metacharacters: true,
    }
}

fn script_facts() -> ScriptFacts {
    ScriptFacts {
        sha256: HASH.into(),
        publisher: None,
        user_writable: false,
        line_count: 12,
    }
}

fn launch<'a>(image: &'a str, cmd: &'a str) -> ScriptLaunch<'a> {
    ScriptLaunch {
        image_path: image,
        command_line: cmd,
    }
}

#[test]
fn approved_powershell_script_elevates() {
    let cmd = format!(
        r#"powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{SCRIPT}" -Name Office"#
    );
    let d = evaluate_script(&[ps_rule()], launch(PWSH, &cmd), &script_facts());
    let ScriptDecision::Elevate { rule_id, launch } = d else {
        panic!("expected elevate, got {d:?}");
    };
    assert_eq!(rule_id, "fix-printer");
    assert_eq!(launch.host, InterpreterHost::WindowsPowerShell);
    assert_eq!(launch.script_args, vec!["-Name", "Office"]);
}

#[test]
fn appended_commands_are_refused() {
    let rules = [ps_rule()];
    let facts = script_facts();
    let refused = |cmd: &str| match evaluate_script(&rules, launch(PWSH, cmd), &facts) {
        ScriptDecision::Refused { reason, .. } => reason,
        other => panic!("{cmd}: expected a refusal, got {other:?}"),
    };
    assert_eq!(
        refused(&format!(
            r#"powershell -File "{SCRIPT}" ; Start-Process evil.exe"#
        )),
        ScriptRefusal::ShellMetacharacters
    );
    // Glued to the path, the `;` makes it a different file name.
    assert_eq!(
        refused(&format!(
            r#"powershell -File "{SCRIPT}"; Start-Process evil.exe"#
        )),
        ScriptRefusal::KindMismatch
    );
    assert_eq!(
        refused(&format!(
            r#"powershell -Command "& '{SCRIPT}'; Start-Process evil.exe""#
        )),
        ScriptRefusal::InlineCommand
    );
    assert_eq!(
        refused("powershell -enc SQBFAFgA"),
        ScriptRefusal::InlineCommand
    );
    assert_eq!(
        refused(&format!(r#"powershell "{SCRIPT}""#)),
        ScriptRefusal::InlineCommand
    );
    assert_eq!(
        refused(&format!(r#"powershell -File "{SCRIPT}" | Out-File x"#)),
        ScriptRefusal::ShellMetacharacters
    );
    assert_eq!(
        refused(&format!(r#"powershell -File "{SCRIPT}" `whoami`"#)),
        ScriptRefusal::ShellMetacharacters
    );
    assert_eq!(refused("powershell -NoProfile"), ScriptRefusal::NoScript);
    assert_eq!(refused("powershell -File"), ScriptRefusal::NoScript);
    assert_eq!(
        refused("powershell -ExecutionPolicy"),
        ScriptRefusal::ForbiddenArgument
    );
    assert_eq!(
        refused(&format!(r#"powershell -NoExit -File "{SCRIPT}""#)),
        ScriptRefusal::ForbiddenArgument
    );
    assert_eq!(
        refused(&format!(r#"powershell -Bogus -File "{SCRIPT}""#)),
        ScriptRefusal::ForbiddenArgument
    );
    assert_eq!(
        refused(r#"powershell -File "C:\Program Files\Example\x.bat""#),
        ScriptRefusal::KindMismatch
    );
}

#[test]
fn script_pins_and_paths() {
    let rules = [ps_rule()];
    let cmd = format!(r#"powershell.exe -File "{SCRIPT}""#);
    let refused = |image: &str, facts: &ScriptFacts| match evaluate_script(
        &rules,
        launch(image, &cmd),
        facts,
    ) {
        ScriptDecision::Refused { reason, rule_id } => {
            assert_eq!(rule_id.as_deref(), Some("fix-printer"));
            reason
        }
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!(
        refused(r"C:\Temp\powershell.exe", &script_facts()),
        ScriptRefusal::InterpreterNotPinned
    );
    let mut one_line = script_facts();
    one_line.line_count = 1;
    assert_eq!(refused(PWSH, &one_line), ScriptRefusal::SingleLineScript);
    let mut writable = script_facts();
    writable.user_writable = true;
    assert_eq!(refused(PWSH, &writable), ScriptRefusal::MutableScript);
    let mut changed = script_facts();
    changed.sha256 = OTHER_HASH.into();
    assert_eq!(refused(PWSH, &changed), ScriptRefusal::NotPinned);

    // A different script is not this rule's.
    let other = r#"powershell.exe -File "C:\Program Files\Example\Scripts\other.ps1""#;
    assert_eq!(
        evaluate_script(&rules, launch(PWSH, other), &script_facts()),
        ScriptDecision::NoMatch
    );
    // Not an interpreter.
    assert_eq!(
        evaluate_script(
            &rules,
            launch(r"C:\x\notepad.exe", "notepad"),
            &script_facts()
        ),
        ScriptDecision::NoMatch
    );
    // A pwsh rule does not accept the Windows PowerShell host.
    let pwsh7 = ScriptRule {
        interpreter: InterpreterHost::PowerShell7,
        interpreter_path: r"C:\Program Files\PowerShell\7\pwsh.exe".into(),
        ..ps_rule()
    };
    assert!(matches!(
        evaluate_script(
            std::slice::from_ref(&pwsh7),
            launch(PWSH, &cmd),
            &script_facts()
        ),
        ScriptDecision::Refused {
            reason: ScriptRefusal::InterpreterNotPinned,
            ..
        }
    ));
    let cmd7 = format!(r#"pwsh -nop -File "{SCRIPT}""#);
    assert!(matches!(
        evaluate_script(
            &[pwsh7],
            launch(r"C:\Program Files\PowerShell\7\pwsh.exe", &cmd7),
            &script_facts()
        ),
        ScriptDecision::Elevate { .. }
    ));
    // Block wins.
    let block = ScriptRule {
        id: "no".into(),
        action: TargetAction::Block,
        ..ps_rule()
    };
    assert_eq!(
        evaluate_script(&[ps_rule(), block], launch(PWSH, &cmd), &script_facts()),
        ScriptDecision::Blocked {
            rule_id: "no".into()
        }
    );
    // With the restriction off, metacharacters outside the path pass.
    let relaxed = ScriptRule {
        restrict_shell_metacharacters: false,
        publisher: Some("Example*".into()),
        sha256: None,
        ..ps_rule()
    };
    let mut signed = script_facts();
    signed.publisher = Some("Example Tools".into());
    assert!(matches!(
        evaluate_script(
            &[relaxed],
            launch(PWSH, &format!(r#"powershell -File "{SCRIPT}" a&b"#)),
            &signed
        ),
        ScriptDecision::Elevate { .. }
    ));
}

#[test]
fn quote_split_script_path_is_still_checked() {
    // `split_args` joins `fix-"printer.ps1` back into the script path, which
    // then does not appear verbatim: the whole line is checked instead.
    let cmd = r#"powershell -File C:\Program" Files\Example\Scripts\fix-printer.ps1""#;
    assert!(matches!(
        evaluate_script(&[ps_rule()], launch(PWSH, cmd), &script_facts()),
        ScriptDecision::Elevate { .. }
    ));
    let cmd = r#"powershell -File C:\Program" Files\Example\Scripts\fix-printer.ps1" > x"#;
    assert!(matches!(
        evaluate_script(&[ps_rule()], launch(PWSH, cmd), &script_facts()),
        ScriptDecision::Refused {
            reason: ScriptRefusal::ShellMetacharacters,
            ..
        }
    ));
}

#[test]
fn batch_wsh_reg_and_msc_launches() {
    let bat = ScriptRule {
        id: "bat".into(),
        path: r"C:\Program Files\Example\reset.cmd".into(),
        interpreter: InterpreterHost::Cmd,
        interpreter_path: r"C:\Windows\System32\cmd.exe".into(),
        ..ps_rule()
    };
    let cmd_exe = r"C:\Windows\System32\cmd.exe";
    let ok = r#"cmd.exe /d /c "C:\Program Files\Example\reset.cmd" all"#;
    assert!(matches!(
        evaluate_script(
            std::slice::from_ref(&bat),
            launch(cmd_exe, ok),
            &script_facts()
        ),
        ScriptDecision::Elevate { .. }
    ));
    for (cmd, reason) in [
        (
            r#"cmd.exe /c "C:\Program Files\Example\reset.cmd" & calc"#,
            ScriptRefusal::ShellMetacharacters,
        ),
        (
            r#"cmd.exe /c "C:\Program Files\Example\reset.cmd" ^& calc"#,
            ScriptRefusal::ShellMetacharacters,
        ),
        (
            r#"cmd.exe /c "C:\Program Files\Example\reset.cmd" > out.txt"#,
            ScriptRefusal::ShellMetacharacters,
        ),
        (r"cmd.exe /k reset.cmd", ScriptRefusal::InlineCommand),
        (r"cmd.exe /x reset.cmd", ScriptRefusal::ForbiddenArgument),
        ("cmd.exe /d", ScriptRefusal::NoScript),
        ("cmd.exe /c", ScriptRefusal::NoScript),
        ("cmd.exe /c calc.exe", ScriptRefusal::KindMismatch),
    ] {
        match evaluate_script(
            std::slice::from_ref(&bat),
            launch(cmd_exe, cmd),
            &script_facts(),
        ) {
            ScriptDecision::Refused { reason: r, .. } => assert_eq!(r, reason, "{cmd}"),
            other => panic!("{cmd}: {other:?}"),
        }
    }

    let wsh = r"C:\Windows\System32\cscript.exe";
    let vbs = ScriptRule {
        id: "vbs".into(),
        path: r"C:\Program Files\Example\inv.vbs".into(),
        interpreter: InterpreterHost::CScript,
        interpreter_path: wsh.into(),
        ..ps_rule()
    };
    assert!(matches!(
        evaluate_script(
            std::slice::from_ref(&vbs),
            launch(
                wsh,
                r#"cscript //nologo //B //T:30 "C:\Program Files\Example\inv.vbs" x"#
            ),
            &script_facts()
        ),
        ScriptDecision::Elevate { .. }
    ));
    for (cmd, reason) in [
        (
            r#"cscript //E:jscript "C:\Program Files\Example\inv.vbs""#,
            ScriptRefusal::ForbiddenArgument,
        ),
        (r"cscript //T:", ScriptRefusal::ForbiddenArgument),
        (r"cscript //nologo", ScriptRefusal::NoScript),
    ] {
        match evaluate_script(
            std::slice::from_ref(&vbs),
            launch(wsh, cmd),
            &script_facts(),
        ) {
            ScriptDecision::Refused { reason: r, .. } => assert_eq!(r, reason, "{cmd}"),
            other => panic!("{cmd}: {other:?}"),
        }
    }
    let wsf = r#"wscript //Job:main "C:\Program Files\Example\a.wsf""#;
    assert!(parse_script_launch(launch(r"C:\Windows\System32\wscript.exe", wsf)).is_ok());

    let reg = r"C:\Windows\regedit.exe";
    let p = parse_script_launch(launch(reg, r#"regedit /s "C:\Program Files\x.reg""#)).unwrap();
    assert_eq!(p.host, InterpreterHost::Regedit);
    assert_eq!(
        parse_script_launch(launch(reg, "regedit x.reg")),
        Err(ScriptRefusal::NoScript)
    );
    assert_eq!(
        parse_script_launch(launch(reg, "regedit /s a.reg b")),
        Err(ScriptRefusal::ForbiddenArgument)
    );
    assert_eq!(
        parse_script_launch(launch(reg, "regedit /x a.reg")),
        Err(ScriptRefusal::ForbiddenArgument)
    );
    assert_eq!(
        parse_script_launch(launch(reg, "regedit /s")),
        Err(ScriptRefusal::NoScript)
    );
    let regexe = r"C:\Windows\System32\reg.exe";
    assert!(parse_script_launch(launch(regexe, "reg import a.reg")).is_ok());
    let mmc = r"C:\Windows\System32\mmc.exe";
    assert!(parse_script_launch(launch(mmc, r#"mmc "C:\Program Files\x.msc""#)).is_ok());
}

#[test]
fn script_kinds_and_hosts() {
    use InterpreterHost as H;
    use ScriptKind as K;
    for (path, kind) in [
        ("a.ps1", K::Ps1),
        ("a.bat", K::Bat),
        ("a.cmd", K::Cmd),
        ("a.vbs", K::Vbs),
        ("a.vbe", K::Vbe),
        ("a.js", K::Js),
        ("a.jse", K::Jse),
        ("a.wsf", K::Wsf),
        ("a.reg", K::Reg),
        ("a.msc", K::Msc),
    ] {
        assert_eq!(ScriptKind::from_path(path), Some(kind));
    }
    assert_eq!(ScriptKind::from_path("a.exe"), None);
    assert_eq!(ScriptKind::from_path("noext"), None);
    assert!(K::Jse.runs_on(H::WScript));
    assert!(!K::Ps1.runs_on(H::Cmd));
    assert!(K::Reg.runs_on(H::Reg));
    for h in [
        H::WindowsPowerShell,
        H::PowerShell7,
        H::Cmd,
        H::WScript,
        H::CScript,
        H::Regedit,
        H::Reg,
        H::Mmc,
    ] {
        assert!(h.file_name().ends_with(".exe"));
    }
}

#[test]
fn script_rule_validation() {
    assert!(ps_rule().validate().is_ok());
    let field = |r: ScriptRule| r.validate().unwrap_err().field;
    assert_eq!(
        field(ScriptRule {
            id: " ".into(),
            ..ps_rule()
        }),
        "id"
    );
    assert_eq!(
        field(ScriptRule {
            path: "x.ps1".into(),
            ..ps_rule()
        }),
        "path"
    );
    assert_eq!(
        field(ScriptRule {
            path: r"C:\Users\bob\x.ps1".into(),
            ..ps_rule()
        }),
        "path"
    );
    assert_eq!(
        field(ScriptRule {
            path: r"C:\Program Files\x.exe".into(),
            ..ps_rule()
        }),
        "path"
    );
    assert_eq!(
        field(ScriptRule {
            interpreter: InterpreterHost::Cmd,
            ..ps_rule()
        }),
        "interpreter"
    );
    assert_eq!(
        field(ScriptRule {
            interpreter_path: r"C:\Windows\System32\cmd.exe".into(),
            ..ps_rule()
        }),
        "interpreter_path"
    );
    assert_eq!(
        field(ScriptRule {
            interpreter_path: r"C:\Temp\powershell.exe".into(),
            ..ps_rule()
        }),
        "interpreter_path"
    );
    assert_eq!(
        field(ScriptRule {
            sha256: Some("x".into()),
            ..ps_rule()
        }),
        "sha256"
    );
    assert_eq!(
        field(ScriptRule {
            sha256: None,
            ..ps_rule()
        }),
        "sha256"
    );
    // A `.reg` file cannot carry a signature: it needs a hash.
    let reg = ScriptRule {
        path: r"C:\Program Files\x.reg".into(),
        interpreter: InterpreterHost::Regedit,
        interpreter_path: r"C:\Windows\regedit.exe".into(),
        sha256: None,
        publisher: Some("Example".into()),
        ..ps_rule()
    };
    assert_eq!(field(reg), "sha256");
    let rule: ScriptRule = serde_json::from_str(&format!(
        r#"{{"id":"a","path":"C:\\P\\a.ps1","sha256":"{HASH}","interpreter":"windows_power_shell","interpreter_path":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}}"#
    ))
    .unwrap();
    assert!(rule.restrict_shell_metacharacters);
}

// ---------------------------------------------------------------------------
// Packaged apps
// ---------------------------------------------------------------------------

fn app_facts() -> PackagedAppFacts {
    PackagedAppFacts {
        package_family_name: "Example.Notes_8wekyb3d8bbwe".into(),
        publisher: "CN=Example Tools Ltd".into(),
        version: "3.4.0.0".into(),
        capabilities: vec!["runFullTrust".into(), "internetClient".into()],
        full_trust: true,
    }
}

fn app_rule(action: PackagedAppAction) -> PackagedAppRule {
    PackagedAppRule {
        id: "notes".into(),
        action,
        package_family_name: "Example.Notes_8wekyb3d8bbwe".into(),
        package_publisher: Some("CN=Example Tools*".into()),
        package_version: Some(VersionRange::between("3.0", "3.9")),
        capabilities: vec!["RUNFULLTRUST".into()],
    }
}

#[test]
fn packaged_app_rules() {
    let elevate = app_rule(PackagedAppAction::ElevateIfRequired);
    assert_eq!(
        evaluate_packaged_app(std::slice::from_ref(&elevate), &app_facts()),
        PackagedAppDecision::Elevate {
            rule_id: "notes".into()
        }
    );
    let mut sandboxed = app_facts();
    sandboxed.full_trust = false;
    assert_eq!(
        evaluate_packaged_app(std::slice::from_ref(&elevate), &sandboxed),
        PackagedAppDecision::NotFullTrust {
            rule_id: "notes".into()
        }
    );
    let mut newer = app_facts();
    newer.version = "4.0".into();
    assert_eq!(
        evaluate_packaged_app(std::slice::from_ref(&elevate), &newer),
        PackagedAppDecision::NoMatch
    );
    let mut no_cap = app_facts();
    no_cap.capabilities.clear();
    assert_eq!(
        evaluate_packaged_app(std::slice::from_ref(&elevate), &no_cap),
        PackagedAppDecision::NoMatch
    );
    let block = PackagedAppRule {
        id: "block-all".into(),
        package_family_name: "Example.*".into(),
        package_publisher: None,
        package_version: None,
        capabilities: Vec::new(),
        ..app_rule(PackagedAppAction::BlockElevation)
    };
    assert_eq!(
        evaluate_packaged_app(&[elevate, block], &app_facts()),
        PackagedAppDecision::Blocked {
            rule_id: "block-all".into()
        }
    );
}

#[test]
fn packaged_app_validation() {
    let field = |r: PackagedAppRule| r.validate().unwrap_err().field;
    assert!(
        app_rule(PackagedAppAction::ElevateIfRequired)
            .validate()
            .is_ok()
    );
    assert_eq!(
        field(PackagedAppRule {
            id: String::new(),
            ..app_rule(PackagedAppAction::BlockElevation)
        }),
        "id"
    );
    for pfn in [
        "",
        "NoUnderscore",
        "_8wekyb3d8bbwe",
        "Name_short",
        "Name_8wekyb3d8bb-e",
    ] {
        assert_eq!(
            field(PackagedAppRule {
                package_family_name: pfn.into(),
                ..app_rule(PackagedAppAction::BlockElevation)
            }),
            "package_family_name",
            "{pfn}"
        );
    }
    assert_eq!(
        field(PackagedAppRule {
            package_publisher: None,
            ..app_rule(PackagedAppAction::ElevateIfRequired)
        }),
        "package_publisher"
    );
    assert_eq!(
        field(PackagedAppRule {
            package_version: Some(VersionRange::default()),
            ..app_rule(PackagedAppAction::BlockElevation)
        }),
        "package_version"
    );
    let r: PackagedAppRule =
        serde_json::from_str(r#"{"id":"x","package_family_name":"A_8wekyb3d8bbwe"}"#).unwrap();
    assert_eq!(r.action, PackagedAppAction::BlockElevation);
}
