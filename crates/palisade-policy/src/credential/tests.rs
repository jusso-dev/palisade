//! Unit and scenario tests for credential-theft protection (#181).
//!
//! Every "attacker" here is a benign description of a process: an image
//! path, a signer and a command line. Nothing reads a real store.

use std::collections::BTreeMap;

use proptest::prelude::*;

use super::guard::{
    GENERIC_ALL, MAXIMUM_ALLOWED, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_VM_READ,
};
use super::os_ids;
use super::*;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

/// The OS vendor's folder name, taken from the allowlisted `os_ids` so the
/// tests do not spell it (docs/NAMING.md).
fn os_vendor() -> &'static str {
    // `HKLM\SOFTWARE\<vendor>\Windows NT\...`
    os_ids::WINLOGON_KEY.split('\\').nth(2).unwrap_or_default()
}

fn m(s: &str) -> String {
    s.to_owned()
}

/// `template` with `{OS}` replaced by the OS vendor's folder name.
fn os_path(template: &str) -> String {
    template.replace("{OS}", os_vendor())
}

fn env() -> PathEnv {
    PathEnv::default()
}

fn guard_with(config: CredentialProtection) -> CredentialGuard {
    CredentialGuard::new(config, CredentialTargets::builtin(), env())
}

fn block_all() -> CredentialProtection {
    CredentialProtection {
        mode: ProtectionMode::Block,
        groups: CredentialGroup::ALL
            .iter()
            .map(|g| (*g, ProtectionMode::Block))
            .collect(),
        ..CredentialProtection::default()
    }
}

fn host() -> HostScope {
    HostScope::default()
}

fn unsigned(image: &str) -> ProcessIdentity {
    ProcessIdentity {
        image_path: image.to_owned(),
        user: Some("alice".to_owned()),
        ..ProcessIdentity::default()
    }
}

fn signed(image: &str, publisher: &str) -> ProcessIdentity {
    ProcessIdentity {
        publisher: Some(publisher.to_owned()),
        ..unsigned(image)
    }
}

fn os(image: &str) -> ProcessIdentity {
    ProcessIdentity {
        os_component: true,
        ..signed(image, "OS Publisher")
    }
}

fn cmd(image: &str, line: &str) -> ProcessIdentity {
    ProcessIdentity {
        command_line: Some(line.to_owned()),
        ..unsigned(image)
    }
}

const LOGIN_DATA: &str =
    r"C:\Users\alice\AppData\Local\ExampleVendor\ExampleBrowser\User Data\Default\Login Data";
const BROWSER_EXE: &str = r"C:\Program Files\ExampleVendor\ExampleBrowser\Application\browser.exe";

// ---------------------------------------------------------------------------
// Patterns and normalisation
// ---------------------------------------------------------------------------

#[test]
fn normalise_folds_case_dots_streams_and_prefixes() {
    let n = normalise(
        r"\\?\c:/Users/./bob/../alice/AppData/x.db:secret:$DATA",
        &env(),
    );
    assert_eq!(n.folded, r"C:\USERS\ALICE\APPDATA\X.DB");
    assert!(!n.via_shadow_copy);
    let n = normalise(r"C:\Windows\System32\config\SAM. . ", &env());
    assert_eq!(n.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM");
}

#[test]
fn normalise_maps_shadow_copies_to_the_system_drive() {
    for p in [
        r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM",
        r"\Device\HarddiskVolumeShadowCopy12\Windows\System32\config\SAM",
    ] {
        let n = normalise(p, &env());
        assert_eq!(n.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM", "{p}");
        assert!(n.via_shadow_copy, "{p}");
    }
}

#[test]
fn dot_dot_cannot_climb_above_the_root() {
    let n = normalise(r"C:\..\..\Windows\System32\config\SAM", &env());
    assert_eq!(n.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM");
}

#[test]
fn patterns_expand_variables_and_bind_the_user() {
    let p = PathPattern::compile(r"%APPDATA%\x\{name}.db", &env()).unwrap();
    let caps = p
        .matches(
            &normalise(r"C:\Users\Bob\AppData\Roaming\x\y.db", &env()),
            &Vec::new(),
        )
        .unwrap();
    assert!(caps.contains(&("user".to_owned(), "BOB".to_owned())));
    assert!(caps.contains(&("name".to_owned(), "Y".to_owned())));
}

#[test]
fn bound_captures_must_agree() {
    let p = PathPattern::compile(r"%LOCALAPPDATA%\{v}\**", &env()).unwrap();
    let path = normalise(r"C:\Users\bob\AppData\Local\Acme\bin\a.exe", &env());
    let bob = vec![
        ("user".to_owned(), "BOB".to_owned()),
        ("v".to_owned(), "ACME".to_owned()),
    ];
    let eve = vec![
        ("user".to_owned(), "EVE".to_owned()),
        ("v".to_owned(), "ACME".to_owned()),
    ];
    let other = vec![
        ("user".to_owned(), "BOB".to_owned()),
        ("v".to_owned(), "OTHER".to_owned()),
    ];
    assert!(p.matches(&path, &bob).is_some());
    assert!(p.matches(&path, &eve).is_none());
    assert!(p.matches(&path, &other).is_none());
}

#[test]
fn deep_wildcards_match_zero_or_more_segments() {
    let p = PathPattern::compile(r"C:\a\**\z.txt", &env()).unwrap();
    for (path, ok) in [
        (r"C:\a\z.txt", true),
        (r"C:\a\b\c\z.txt", true),
        (r"C:\a\b\c\y.txt", false),
        (r"C:\b\z.txt", false),
    ] {
        assert_eq!(
            p.matches(&normalise(path, &env()), &Vec::new()).is_some(),
            ok,
            "{path}"
        );
    }
}

#[test]
fn bad_patterns_are_rejected() {
    for (p, want) in [
        ("", PatternError::Empty),
        (
            r"%NOPE%\x",
            PatternError::UnknownVariable("%NOPE%".to_owned()),
        ),
        (r"C:\{Bad}\x", PatternError::BadCapture("{Bad}".to_owned())),
        (r"C:\{open\x", PatternError::BadCapture("{open".to_owned())),
        (r"C:\a**\x", PatternError::BadDeepWildcard),
    ] {
        assert_eq!(PathPattern::compile(p, &env()), Err(want), "{p}");
    }
}

#[test]
fn pathological_patterns_fail_closed() {
    let p = PathPattern::compile(r"C:\*a*a*a*a*a*a*a*a*a*a*a*a*b", &env()).unwrap();
    let path = normalise(&format!(r"C:\{}", "a".repeat(200)), &env());
    // Either a definite non-match or the budget ran out (reported as a match):
    // it must return, and quickly.
    let _ = p.matches(&path, &Vec::new());
}

proptest! {
    #[test]
    fn normalise_never_panics_and_is_idempotent(s in "\\PC{0,200}") {
        let once = normalise(&s, &env());
        let twice = normalise(&once.folded, &env());
        prop_assert_eq!(once.folded, twice.folded);
    }

    #[test]
    fn case_never_changes_a_match(name in "[A-Za-z]{1,12}") {
        let p = PathPattern::compile(r"%USERPROFILE%\.ssh\id_rsa", &env()).unwrap();
        let upper = format!(r"C:\USERS\{}\.SSH\ID_RSA", name.to_uppercase());
        let lower = format!(r"c:\users\{}\.ssh\id_rsa", name.to_lowercase());
        prop_assert!(p.matches(&normalise(&upper, &env()), &Vec::new()).is_some());
        prop_assert!(p.matches(&normalise(&lower, &env()), &Vec::new()).is_some());
    }
}

// ---------------------------------------------------------------------------
// Definition file
// ---------------------------------------------------------------------------

#[test]
fn the_builtin_definitions_compile_and_cover_every_third_party_group() {
    let t = CredentialTargets::builtin();
    assert_eq!(t.version, "1.0.0");
    assert_eq!(t.sha256.len(), 64);
    for g in [
        CredentialGroup::Browser,
        CredentialGroup::ItTools,
        CredentialGroup::RemoteAccess,
    ] {
        assert!(t.targets.iter().any(|x| x.group == g), "{g}");
    }
    assert!(t.targets.iter().all(|x| !x.owners.is_empty()));
}

#[test]
fn the_definition_digest_changes_with_the_content() {
    let a = CredentialTargets::builtin();
    let b = CredentialTargets::parse(&format!("{BUILTIN_TARGETS_YAML}\n# edit\n"), &env()).unwrap();
    assert_ne!(a.sha256, b.sha256);
}

#[test]
fn malformed_definitions_are_rejected() {
    let ok_target = "  - id: a.b\n    group: browser\n    description: d\n    paths: ['C:\\x']\n";
    type Check = fn(&TargetsError) -> bool;
    let cases: &[(String, Check)] = &[
        ("version: '1.0'\ntargets: []\n".to_owned(), |e| matches!(e, TargetsError::BadVersion(_))),
        (format!("version: 1.0.0\ntargets:\n{ok_target}{ok_target}"), |e| {
            matches!(e, TargetsError::BadId(_))
        }),
        (
            "version: 1.0.0\ntargets:\n  - id: a.b\n    group: browser\n    description: d\n    paths: []\n".to_owned(),
            |e| matches!(e, TargetsError::NoPaths(_)),
        ),
        (
            format!("version: 1.0.0\ntargets:\n{ok_target}    owner_sets: [missing]\n"),
            |e| matches!(e, TargetsError::UnknownOwnerSet(_)),
        ),
        (
            format!("version: 1.0.0\ntargets:\n{ok_target}    owners:\n      - path: 'C:\\{{vendor}}\\**'\n"),
            |e| matches!(e, TargetsError::UnboundCapture { .. }),
        ),
        ("version: 1.0.0\ntargets:\n  - id: a.b\n    group: nope\n".to_owned(), |e| {
            matches!(e, TargetsError::Parse(_))
        }),
        ("version: 1.0.0\nextra: 1\ntargets: []\n".to_owned(), |e| {
            matches!(e, TargetsError::Parse(_))
        }),
    ];
    for (text, check) in cases {
        let err = CredentialTargets::parse(text, &env()).unwrap_err();
        assert!(check(&err), "{text}: {err}");
    }
    let huge = "#".repeat(super::targets::MAX_TARGETS_BYTES + 1);
    assert_eq!(
        CredentialTargets::parse(&huge, &env()),
        Err(TargetsError::TooLarge)
    );
}

// ---------------------------------------------------------------------------
// Config and linter
// ---------------------------------------------------------------------------

#[test]
fn group_modes_default_and_are_capped_by_the_policy_mode() {
    let mut p = CredentialProtection {
        mode: ProtectionMode::Block,
        ..CredentialProtection::default()
    };
    assert_eq!(
        p.group_mode(CredentialGroup::Browser),
        ProtectionMode::Detect
    );
    assert_eq!(
        p.group_mode(CredentialGroup::OsStores),
        ProtectionMode::Block
    );
    p.mode = ProtectionMode::Detect;
    assert_eq!(
        p.group_mode(CredentialGroup::OsStores),
        ProtectionMode::Detect
    );
    p.groups
        .insert(CredentialGroup::Browser, ProtectionMode::Block);
    assert_eq!(
        p.group_mode(CredentialGroup::Browser),
        ProtectionMode::Detect
    );
    p.mode = ProtectionMode::Off;
    for g in CredentialGroup::ALL {
        assert_eq!(p.group_mode(g), ProtectionMode::Off);
    }
}

#[test]
fn config_round_trips_through_json() {
    let p = CredentialProtection {
        mode: ProtectionMode::Block,
        groups: BTreeMap::from([(CredentialGroup::ItTools, ProtectionMode::Detect)]),
        targets: ProtectionTargets {
            computer_groups: vec!["servers".to_owned()],
            users: vec![],
        },
        exclusions: vec![CredentialExclusion {
            name: "backup".to_owned(),
            publisher: Some("Backup Co".to_owned()),
            ..CredentialExclusion::default()
        }],
    };
    let json = serde_json::to_string(&p).unwrap();
    assert!(json.contains(r#""it_tools":"detect""#), "{json}");
    assert_eq!(
        serde_json::from_str::<CredentialProtection>(&json).unwrap(),
        p
    );
    let lures: CredentialLures = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
    assert_eq!(lures.local_admin_lures, 1);
    assert_eq!(lures.rotation_days, 30);
    assert_eq!(lures.lure_names, LureNames::Auto);
    assert!(serde_json::from_str::<CredentialLures>(r#"{"bogus":1}"#).is_err());
}

#[test]
fn the_linter_rejects_path_only_exclusions() {
    let p = CredentialProtection {
        exclusions: vec![CredentialExclusion {
            name: "by path".to_owned(),
            path: Some(r"C:\Tools\**".to_owned()),
            ..CredentialExclusion::default()
        }],
        ..CredentialProtection::default()
    };
    let issues = lint_protection(&p, &env());
    assert!(
        issues
            .iter()
            .any(|i| i.path == "/exclusions/0" && i.message.contains("path alone"))
    );
}

#[test]
fn the_linter_checks_hashes_products_and_paths() {
    let p = CredentialProtection {
        exclusions: vec![
            CredentialExclusion {
                name: "bad hash".to_owned(),
                sha256: Some("ABC".to_owned()),
                ..CredentialExclusion::default()
            },
            CredentialExclusion {
                name: "product only".to_owned(),
                sha256: Some("a".repeat(64)),
                product: Some("Tool".to_owned()),
                ..CredentialExclusion::default()
            },
            CredentialExclusion {
                name: String::new(),
                publisher: Some("P".to_owned()),
                path: Some(r"%NOPE%\x".to_owned()),
                ..CredentialExclusion::default()
            },
        ],
        ..CredentialProtection::default()
    };
    let paths: Vec<String> = lint_protection(&p, &env())
        .into_iter()
        .map(|i| i.path)
        .collect();
    assert_eq!(
        paths,
        [
            "/exclusions/0/sha256",
            "/exclusions/1/product",
            "/exclusions/2/name",
            "/exclusions/2/path"
        ]
    );
    let good = CredentialProtection {
        exclusions: vec![CredentialExclusion {
            name: "ok".to_owned(),
            publisher: Some("P".to_owned()),
            product: Some("Tool".to_owned()),
            path: Some(r"%PROGRAMFILES%\Tool\**".to_owned()),
            ..CredentialExclusion::default()
        }],
        ..CredentialProtection::default()
    };
    assert!(lint_protection(&good, &env()).is_empty());
}

#[test]
fn the_linter_checks_lures() {
    assert!(lint_lures(&CredentialLures::default()).is_empty());
    let bad = CredentialLures {
        local_admin_lures: 9,
        rotation_days: 0,
        lure_names: LureNames::List(vec!["ok".to_owned(), "bad/name".to_owned()]),
        ..CredentialLures::default()
    };
    let paths: Vec<String> = lint_lures(&bad).into_iter().map(|i| i.path).collect();
    assert_eq!(
        paths,
        [
            "/local_admin_lures",
            "/rotation_days",
            "/lure_names",
            "/lure_names/1"
        ]
    );
    for n in BUILTIN_LURE_NAMES {
        assert!(valid_account_name(n), "{n}");
    }
    for n in ["", "a".repeat(21).as_str(), "...", "a@b", "tab\t"] {
        assert!(!valid_account_name(n), "{n:?}");
    }
}

#[test]
fn targets_scope_by_group_and_user() {
    let t = ProtectionTargets {
        computer_groups: vec!["Finance".to_owned()],
        users: vec!["alice".to_owned()],
    };
    assert!(t.applies(&["finance".to_owned()], Some("ALICE")));
    assert!(!t.applies(&["hr".to_owned()], Some("alice")));
    assert!(!t.applies(&["finance".to_owned()], Some("bob")));
    assert!(!t.applies(&["finance".to_owned()], None));
    assert!(ProtectionTargets::default().applies(&[], None));
}

// ---------------------------------------------------------------------------
// Browser group (acceptance: a stealer reading Login Data is blocked, the
// browser still works)
// ---------------------------------------------------------------------------

#[test]
fn a_non_browser_reading_login_data_is_blocked_and_the_browser_is_not() {
    let g = guard_with(block_all());
    let stealer = unsigned(r"C:\Users\alice\Downloads\stealer.exe");
    let f = g
        .check_file(&stealer, LOGIN_DATA, &FileOp::Read, &host())
        .unwrap();
    assert_eq!(f.object_kind, ObjectKind::File);
    assert_eq!(f.group, CredentialGroup::Browser);
    assert_eq!(f.rule_id, "browser.profile.logins");
    assert!(f.blocks());

    let browser = signed(BROWSER_EXE, "ExampleVendor");
    assert_eq!(
        g.check_file(&browser, LOGIN_DATA, &FileOp::Read, &host()),
        None
    );
    assert_eq!(
        g.check_file(&browser, LOGIN_DATA, &FileOp::Write, &host()),
        None
    );
}

#[test]
fn the_browser_updater_and_per_user_install_are_owners() {
    let g = guard_with(block_all());
    for image in [
        r"C:\Program Files (x86)\ExampleVendor\Update\updater.exe",
        r"C:\Users\alice\AppData\Local\ExampleVendor\ExampleBrowser\Application\browser.exe",
        r"C:\Program Files\ExampleVendor\ExampleBrowser\Application\120.0\crashpad_handler.exe",
    ] {
        let who = signed(image, "ExampleVendor");
        assert_eq!(
            g.check_file(&who, LOGIN_DATA, &FileOp::Read, &host()),
            None,
            "{image}"
        );
    }
}

#[test]
fn another_vendors_signed_binary_is_not_an_owner() {
    let g = guard_with(block_all());
    let other = signed(
        r"C:\Program Files\OtherVendor\OtherBrowser\Application\browser.exe",
        "OtherVendor",
    );
    assert!(
        g.check_file(&other, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn an_unsigned_copy_in_the_owner_folder_is_not_an_owner() {
    let g = guard_with(block_all());
    // A user-writable per-user install folder: the signature is what counts.
    let fake =
        unsigned(r"C:\Users\alice\AppData\Local\ExampleVendor\ExampleBrowser\Application\evil.exe");
    assert!(
        g.check_file(&fake, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn another_users_install_cannot_read_this_users_profile() {
    let g = guard_with(block_all());
    let bob = signed(
        r"C:\Users\bob\AppData\Local\ExampleVendor\ExampleBrowser\Application\browser.exe",
        "ExampleVendor",
    );
    assert!(
        g.check_file(&bob, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn gecko_family_stores_are_covered() {
    let g = guard_with(block_all());
    let stealer = unsigned(r"C:\Temp\t.exe");
    for (p, id) in [
        (
            r"C:\Users\alice\AppData\Roaming\ExampleOrg\ExampleFox\Profiles\abcd.default\logins.json",
            "browser.gecko.logins",
        ),
        (
            r"C:\Users\alice\AppData\Roaming\ExampleOrg\ExampleFox\Profiles\abcd.default\key4.db",
            "browser.gecko.logins",
        ),
        (
            r"C:\Users\alice\AppData\Roaming\ExampleMail\Profiles\x.default\cookies.sqlite",
            "browser.gecko.product_logins",
        ),
    ] {
        let f = g.check_file(&stealer, p, &FileOp::Read, &host()).unwrap();
        assert_eq!(f.rule_id, id, "{p}");
    }
    let mail = signed(r"C:\Program Files\ExampleMail\mail.exe", "ExampleOrg");
    let p = r"C:\Users\alice\AppData\Roaming\ExampleMail\Profiles\x.default\key4.db";
    assert_eq!(g.check_file(&mail, p, &FileOp::Read, &host()), None);
    let owner = signed(
        r"C:\Program Files\ExampleOrg ExampleFox\fox.exe",
        "ExampleOrg",
    );
    let p =
        r"C:\Users\alice\AppData\Roaming\ExampleOrg\ExampleFox\Profiles\abcd.default\logins.json";
    assert_eq!(g.check_file(&owner, p, &FileOp::Read, &host()), None);
}

#[test]
fn spelling_tricks_do_not_escape_the_browser_rule() {
    let g = guard_with(block_all());
    let stealer = unsigned(r"C:\Temp\t.exe");
    for p in [
        r"\\?\C:\USERS\ALICE\APPDATA\LOCAL\EXAMPLEVENDOR\EXAMPLEBROWSER\USER DATA\DEFAULT\LOGIN DATA",
        r"C:/Users/alice/AppData/Local/ExampleVendor/ExampleBrowser/User Data/Default/Login Data",
        r"C:\Users\alice\AppData\Local\Temp\..\ExampleVendor\ExampleBrowser\User Data\Default\Login Data",
        r"C:\Users\alice\AppData\Local\ExampleVendor\ExampleBrowser\User Data\Default\Login Data::$DATA",
    ] {
        assert!(
            g.check_file(&stealer, p, &FileOp::Read, &host()).is_some(),
            "{p}"
        );
    }
}

#[test]
fn detect_mode_reports_without_blocking() {
    let g = guard_with(CredentialProtection {
        mode: ProtectionMode::Block,
        ..CredentialProtection::default()
    });
    let f = g
        .check_file(
            &unsigned(r"C:\Temp\t.exe"),
            LOGIN_DATA,
            &FileOp::Read,
            &host(),
        )
        .unwrap();
    assert_eq!(f.mode, ProtectionMode::Detect);
    assert!(!f.blocks());
}

#[test]
fn identity_exclusions_let_a_backup_tool_through() {
    let backup = signed(r"C:\Program Files\BackupCo\agent.exe", "BackupCo");
    let mut config = block_all();
    let g = guard_with(config.clone());
    // Signed and installed is not enough for a browser store: only the
    // browser's own install is an owner.
    assert!(
        g.check_file(&backup, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
    let kube = r"C:\Users\alice\.kube\config";
    let unsigned_backup = unsigned(r"C:\Backup\agent.exe");
    assert!(
        g.check_file(&unsigned_backup, kube, &FileOp::Read, &host())
            .is_some()
    );
    config.exclusions.push(CredentialExclusion {
        name: "backup".to_owned(),
        sha256: Some("b".repeat(64)),
        groups: vec![CredentialGroup::ItTools],
        ..CredentialExclusion::default()
    });
    let g = guard_with(config);
    let mut hashed = unsigned_backup.clone();
    hashed.sha256 = Some("B".repeat(64));
    assert!(
        g.check_file(&hashed, kube, &FileOp::Read, &host())
            .is_none()
    );
    // The exclusion is scoped to its group.
    assert!(
        g.check_file(&hashed, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
    // And to its identity.
    assert!(
        g.check_file(&unsigned_backup, kube, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn a_path_only_exclusion_never_matches() {
    let mut config = block_all();
    config.exclusions.push(CredentialExclusion {
        name: "by path".to_owned(),
        path: Some(r"C:\Temp\**".to_owned()),
        ..CredentialExclusion::default()
    });
    let g = guard_with(config);
    assert!(
        g.check_file(
            &unsigned(r"C:\Temp\t.exe"),
            LOGIN_DATA,
            &FileOp::Read,
            &host()
        )
        .is_some()
    );
}

#[test]
fn an_exclusion_with_a_path_needs_both() {
    let mut config = block_all();
    config.exclusions.push(CredentialExclusion {
        name: "tool".to_owned(),
        publisher: Some("ToolCo".to_owned()),
        path: Some(r"%PROGRAMFILES%\ToolCo\**".to_owned()),
        ..CredentialExclusion::default()
    });
    let g = guard_with(config);
    let inside = signed(r"C:\Program Files\ToolCo\t.exe", "ToolCo");
    let outside = signed(r"C:\Temp\t.exe", "ToolCo");
    assert!(
        g.check_file(&inside, LOGIN_DATA, &FileOp::Read, &host())
            .is_none()
    );
    assert!(
        g.check_file(&outside, LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn policy_targets_limit_where_rules_apply() {
    let mut config = block_all();
    config.targets.computer_groups = vec!["finance".to_owned()];
    let g = guard_with(config);
    let stealer = unsigned(r"C:\Temp\t.exe");
    assert!(
        g.check_file(&stealer, LOGIN_DATA, &FileOp::Read, &host())
            .is_none()
    );
    let finance = HostScope {
        groups: vec!["Finance".to_owned()],
    };
    assert!(
        g.check_file(&stealer, LOGIN_DATA, &FileOp::Read, &finance)
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// IT tools and remote access
// ---------------------------------------------------------------------------

#[test]
fn it_tool_and_remote_access_stores_are_covered() {
    let g = guard_with(block_all());
    let stealer = unsigned(r"C:\Users\alice\Downloads\s.exe");
    for (p, id) in [
        (r"C:\Users\alice\.ssh\id_ed25519", "it_tools.ssh_keys"),
        (r"C:\Users\alice\.kube\config", "it_tools.cluster_config"),
        (
            r"C:\Users\alice\.docker\config.json",
            "it_tools.cluster_config",
        ),
        (r"C:\Users\alice\.npmrc", "it_tools.package_auth"),
        (r"C:\Users\alice\.pypirc", "it_tools.package_auth"),
        (r"C:\Users\alice\.git-credentials", "it_tools.package_auth"),
        (
            r"C:\Users\alice\AppData\Roaming\Composer\auth.json",
            "it_tools.package_auth",
        ),
        (
            r"C:\Users\alice\.examplecloud\credentials",
            "it_tools.cloud_cli",
        ),
        (
            r"C:\Users\alice\Documents\vault.kdbx",
            "it_tools.password_vaults",
        ),
        (
            r"C:\Users\alice\AppData\Roaming\SftpTool\sitemanager.xml",
            "it_tools.client_sessions",
        ),
        (
            r"C:\Users\alice\vpn\office.ovpn",
            "remote_access.vpn_profiles",
        ),
        (
            r"C:\Users\alice\Documents\servers.rdg",
            "remote_access.rdp_managers",
        ),
    ] {
        let f = g.check_file(&stealer, p, &FileOp::Read, &host());
        assert_eq!(f.map(|f| f.rule_id), Some(id.to_owned()), "{p}");
    }
}

#[test]
fn ssh_public_keys_are_not_protected() {
    let g = guard_with(block_all());
    let any = unsigned(r"C:\Temp\t.exe");
    assert!(
        g.check_file(
            &any,
            r"C:\Users\alice\.ssh\id_ed25519.pub",
            &FileOp::Read,
            &host()
        )
        .is_none()
    );
}

#[test]
fn installed_signed_tools_may_use_it_tool_stores() {
    let g = guard_with(block_all());
    let ssh = os(r"C:\Windows\System32\OpenSSH\ssh.exe");
    let kubectl = signed(r"C:\Program Files\ClusterTool\kubectl.exe", "ClusterTool");
    assert!(
        g.check_file(&ssh, r"C:\Users\alice\.ssh\id_rsa", &FileOp::Read, &host())
            .is_none()
    );
    assert!(
        g.check_file(
            &kubectl,
            r"C:\Users\alice\.kube\config",
            &FileOp::Read,
            &host()
        )
        .is_none()
    );
    // The same tool unsigned, or run from Downloads, is not an owner.
    let dl = signed(r"C:\Users\alice\Downloads\kubectl.exe", "ClusterTool");
    assert!(
        g.check_file(&dl, r"C:\Users\alice\.kube\config", &FileOp::Read, &host())
            .is_some()
    );
}

// ---------------------------------------------------------------------------
// OS stores
// ---------------------------------------------------------------------------

#[test]
fn os_hives_and_ntds_are_protected_from_everyone_but_the_os() {
    let g = guard_with(block_all());
    let admin_tool = signed(r"C:\Tools\copier.exe", "Somebody");
    let system = os(r"C:\Windows\System32\svchost.exe");
    let cases = [
        (m(r"C:\Windows\System32\config\SAM"), "os_stores.sam_hive"),
        (
            m(r"C:\Windows\System32\config\SECURITY"),
            "os_stores.security_hive",
        ),
        (
            m(r"C:\Windows\System32\config\SYSTEM"),
            "os_stores.system_hive",
        ),
        (
            m(r"C:\Windows\System32\config\RegBack\SAM"),
            "os_stores.regback",
        ),
        (m(r"C:\Windows\NTDS\ntds.dit"), "os_stores.ntds"),
        (
            os_path(r"C:\Users\alice\AppData\Roaming\{OS}\Credentials\ABCDEF"),
            "os_stores.credential_manager",
        ),
        (
            os_path(r"C:\Users\alice\AppData\Local\{OS}\Vault\4BF4C442\Policy.vpol"),
            "os_stores.vault",
        ),
        (
            os_path(r"C:\Users\alice\AppData\Roaming\{OS}\Protect\S-1-5-21-1\key"),
            "os_stores.dpapi_keys",
        ),
    ];
    for (p, id) in &cases {
        let f = g
            .check_file(&admin_tool, p, &FileOp::Read, &host())
            .unwrap();
        assert_eq!(f.rule_id, *id, "{p}");
        assert!(f.blocks());
        assert!(
            g.check_file(&system, p, &FileOp::Read, &host()).is_none(),
            "{p}"
        );
    }
}

#[test]
fn signed_dual_use_os_tools_get_no_exemption() {
    let g = guard_with(block_all());
    for image in [
        r"C:\Windows\System32\esentutl.exe",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\rundll32.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    ] {
        let who = os(image);
        assert!(
            g.check_file(&who, r"C:\Windows\NTDS\ntds.dit", &FileOp::Read, &host())
                .is_some(),
            "{image}"
        );
    }
}

#[test]
fn shadow_copy_reads_are_caught_even_for_os_components() {
    let g = guard_with(block_all());
    let p = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\Windows\System32\config\SAM";
    let f = g
        .check_file(&unsigned(r"C:\Temp\c.exe"), p, &FileOp::Read, &host())
        .unwrap();
    assert!(f.via_shadow_copy);
    assert_eq!(f.rule_id, "os_stores.sam_hive");
    let f = g
        .check_file(
            &os(r"C:\Windows\System32\svchost.exe"),
            p,
            &FileOp::Read,
            &host(),
        )
        .unwrap();
    assert!(f.via_shadow_copy);
    // A configured security tool (for example a backup agent registered in
    // the coexistence table) is exempt everywhere.
    let mut tool = unsigned(r"C:\Program Files\Sec\s.exe");
    tool.security_tool = true;
    assert!(g.check_file(&tool, p, &FileOp::Read, &host()).is_none());
}

#[test]
fn os_stores_ignore_owner_definitions_and_are_on_by_default_when_enabled() {
    // Block at the top level, nothing per group: OS stores default to block.
    let g = guard_with(CredentialProtection {
        mode: ProtectionMode::Block,
        ..CredentialProtection::default()
    });
    let f = g
        .check_file(
            &signed(r"C:\Program Files\Any\a.exe", "Any"),
            r"C:\Windows\System32\config\SAM",
            &FileOp::Read,
            &host(),
        )
        .unwrap();
    assert!(f.blocks());
}

#[test]
fn registry_secrets_are_protected() {
    let g = guard_with(block_all());
    let tool = unsigned(r"C:\Temp\r.exe");
    let winlogon = os_path(r"hklm\software\{OS}\windows nt\currentversion\winlogon").to_lowercase();
    for (key, value, id) in [
        (
            r"HKLM\SAM\SAM\Domains\Account\Users",
            None,
            "os_stores.sam_key",
        ),
        (
            r"HKEY_LOCAL_MACHINE\SECURITY\Policy\Secrets",
            None,
            "os_stores.lsa_secrets",
        ),
        (
            r"\REGISTRY\MACHINE\SECURITY\Policy\Secrets\DefaultPassword",
            None,
            "os_stores.lsa_secrets",
        ),
        (
            winlogon.as_str(),
            Some("DefaultPassword"),
            "os_stores.autologon_secret",
        ),
    ] {
        let f = g
            .check_registry(&tool, key, value, &RegistryOp::Read, &host())
            .unwrap();
        assert_eq!(f.rule_id, id, "{key}");
        assert_eq!(f.object_kind, ObjectKind::Registry);
    }
    // Other Winlogon values are not secrets.
    assert!(
        g.check_registry(
            &tool,
            os_ids::WINLOGON_KEY,
            Some("Shell"),
            &RegistryOp::Read,
            &host()
        )
        .is_none()
    );
    // The OS itself reads them.
    let lsa = os(r"C:\Windows\System32\lsass.exe");
    assert!(
        g.check_registry(
            &lsa,
            r"HKLM\SECURITY\Policy",
            None,
            &RegistryOp::Read,
            &host()
        )
        .is_none()
    );
}

// ---------------------------------------------------------------------------
// LSASS (acceptance: dump tools are blocked for a local admin)
// ---------------------------------------------------------------------------

#[test]
fn lsass_memory_read_rights_are_stripped_in_block_mode() {
    let g = guard_with(block_all());
    let mut admin = unsigned(r"C:\Tools\dumper.exe");
    admin.user = Some("Administrator".to_owned());
    let lsass = r"C:\Windows\System32\lsass.exe";
    let want = PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION;
    let f = g
        .check_process_access(&admin, lsass, want, &host())
        .unwrap();
    assert_eq!(f.kind, FindingKind::LsassAccess);
    assert_eq!(f.object_kind, ObjectKind::Process);
    assert_eq!(f.granted_access, Some(PROCESS_QUERY_LIMITED_INFORMATION));
    for rights in [
        PROCESS_DUP_HANDLE,
        PROCESS_CREATE_THREAD,
        MAXIMUM_ALLOWED,
        GENERIC_ALL,
    ] {
        let f = g
            .check_process_access(&admin, lsass, rights, &host())
            .unwrap();
        assert_eq!(f.granted_access, Some(0), "{rights:#x}");
    }
}

#[test]
fn harmless_lsass_handles_and_other_processes_are_ignored() {
    let g = guard_with(block_all());
    let who = unsigned(r"C:\Tools\taskview.exe");
    assert!(
        g.check_process_access(
            &who,
            r"C:\Windows\System32\lsass.exe",
            PROCESS_QUERY_LIMITED_INFORMATION,
            &host()
        )
        .is_none()
    );
    assert!(
        g.check_process_access(
            &who,
            r"C:\Windows\System32\svchost.exe",
            PROCESS_VM_READ,
            &host()
        )
        .is_none()
    );
    // A fake lsass.exe elsewhere is not the security authority.
    assert!(
        g.check_process_access(&who, r"C:\Temp\lsass.exe", PROCESS_VM_READ, &host())
            .is_none()
    );
}

#[test]
fn lsass_access_in_detect_mode_keeps_the_rights() {
    let mut config = block_all();
    config
        .groups
        .insert(CredentialGroup::OsStores, ProtectionMode::Detect);
    let g = guard_with(config);
    let f = g
        .check_process_access(
            &unsigned(r"C:\t.exe"),
            r"\\?\C:\WINDOWS\SYSTEM32\LSASS.EXE",
            PROCESS_VM_READ,
            &host(),
        )
        .unwrap();
    assert_eq!(f.granted_access, Some(PROCESS_VM_READ));
    assert!(!f.blocks());
}

#[test]
fn os_components_and_security_tools_keep_lsass_access() {
    let g = guard_with(block_all());
    let lsass = r"C:\Windows\System32\lsass.exe";
    assert!(
        g.check_process_access(
            &os(r"C:\Windows\System32\csrss.exe"),
            lsass,
            PROCESS_VM_READ,
            &host()
        )
        .is_none()
    );
    let mut sec = unsigned(r"C:\Program Files\Sec\scan.exe");
    sec.security_tool = true;
    assert!(
        g.check_process_access(&sec, lsass, PROCESS_VM_READ, &host())
            .is_none()
    );
    // The OS task viewer is dual-use: it can write a full dump.
    assert!(
        g.check_process_access(
            &os(r"C:\Windows\System32\Taskmgr.exe"),
            lsass,
            PROCESS_VM_READ,
            &host()
        )
        .is_some()
    );
}

#[test]
fn dump_tool_command_lines_against_lsass_are_blocked() {
    let g = guard_with(block_all());
    for (image, line) in [
        (
            r"C:\Tools\procdump64.exe",
            "procdump64.exe -accepteula -ma lsass.exe out.dmp",
        ),
        (
            r"C:\Tools\pd.exe",
            r#""C:\Tools\pd.exe" -ma lsass C:\out.dmp"#,
        ),
        (
            r"C:\Windows\System32\rundll32.exe",
            r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\t.dmp full",
        ),
        (
            r"C:\Windows\System32\rundll32.exe",
            "rundll32 comsvcs.dll #24 624 t.dmp full",
        ),
    ] {
        let mut who = cmd(image, line);
        who.os_component = image.contains("System32");
        let f = g.check_command(&who, &host()).unwrap();
        assert_eq!(f.rule_id, "os_stores.lsass_dump_command", "{line}");
        assert!(f.blocks());
    }
    // Dumping another process is not this rule's business.
    assert!(
        g.check_command(&cmd(r"C:\Tools\pd.exe", "pd.exe -ma notepad.exe"), &host())
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// Suspicious actions (acceptance: `reg save HKLM\SAM` is blocked)
// ---------------------------------------------------------------------------

#[test]
fn reg_save_of_credential_hives_is_blocked() {
    let g = guard_with(block_all());
    for line in [
        r"reg save HKLM\SAM C:\t\sam.save",
        r"reg.exe save hklm\security sec.save /y",
        r"REG SAVE HKEY_LOCAL_MACHINE\SYSTEM sys.save",
        r"reg export HKLM\SAM out.reg",
    ] {
        let mut who = cmd(r"C:\Windows\System32\reg.exe", line);
        who.os_component = true;
        let f = g.check_command(&who, &host()).unwrap();
        assert_eq!(f.rule_id, "suspicious_actions.hive_save", "{line}");
        assert_eq!(f.object_kind, ObjectKind::Command);
        assert!(f.blocks());
    }
    assert!(
        g.check_command(
            &cmd(
                r"C:\Windows\System32\reg.exe",
                r"reg save HKLM\SOFTWARE\Acme a.hiv"
            ),
            &host()
        )
        .is_none()
    );
    // The same through the registry API.
    let f = g
        .check_registry(
            &unsigned(r"C:\t.exe"),
            r"HKLM\SAM",
            None,
            &RegistryOp::SaveKey,
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.hive_save");
}

#[test]
fn directory_database_extraction_and_shadow_copies_are_caught() {
    let g = guard_with(block_all());
    for (image, line, id) in [
        (
            r"C:\Windows\System32\ntdsutil.exe",
            r#"ntdsutil "ac i ntds" "ifm" "create full c:\temp" q q"#,
            "suspicious_actions.ntds_ifm",
        ),
        (
            r"C:\Windows\System32\vssadmin.exe",
            "vssadmin create shadow /for=C:",
            "suspicious_actions.shadow_copy_create",
        ),
        (
            r"C:\Windows\System32\wbem\wmic.exe",
            "wmic shadowcopy call create Volume=C:\\",
            "suspicious_actions.shadow_copy_create",
        ),
    ] {
        let f = g.check_command(&cmd(image, line), &host()).unwrap();
        assert_eq!(f.rule_id, id, "{line}");
    }
    assert!(
        g.check_command(
            &cmd(r"C:\Windows\System32\vssadmin.exe", "vssadmin list shadows"),
            &host()
        )
        .is_none()
    );
}

#[test]
fn cmdkey_list_from_a_script_is_detect_only() {
    let g = guard_with(block_all());
    let mut who = cmd(r"C:\Windows\System32\cmdkey.exe", "cmdkey /list");
    who.parent_image =
        Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned());
    let f = g.check_command(&who, &host()).unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.cmdkey_list");
    assert_eq!(f.mode, ProtectionMode::Detect);
    who.parent_image = Some(r"C:\Windows\explorer.exe".to_owned());
    assert!(g.check_command(&who, &host()).is_none());
}

#[test]
fn weakening_settings_are_caught_by_command_and_by_registry_write() {
    let g = guard_with(block_all());
    let cases = [
        (
            m(
                r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /t REG_DWORD /d 1 /f",
            ),
            "suspicious_actions.wdigest_cleartext",
        ),
        (
            format!(
                r"reg add {} /v AlwaysInstallElevated /t REG_DWORD /d 1",
                os_ids::INSTALLER_POLICY_MACHINE
            ),
            "suspicious_actions.always_install_elevated",
        ),
        (
            format!(
                r"reg add HKCU\{} /v AlwaysInstallElevated /d 1",
                os_ids::INSTALLER_POLICY_USER_SUFFIX
            ),
            "suspicious_actions.always_install_elevated",
        ),
    ];
    for (line, id) in &cases {
        let f = g
            .check_command(&cmd(r"C:\Windows\System32\reg.exe", line), &host())
            .unwrap();
        assert_eq!(f.rule_id, *id, "{line}");
    }
    // Turning them off is fine.
    assert!(
        g.check_command(
            &cmd(
                r"C:\Windows\System32\reg.exe",
                r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /d 0 /f"
            ),
            &host()
        )
        .is_none()
    );
    let f = g
        .check_registry(
            &unsigned(r"C:\t.exe"),
            &format!(
                r"HKU\S-1-5-21-1-2-3-1001\{}",
                os_ids::INSTALLER_POLICY_USER_SUFFIX
            ),
            Some("AlwaysInstallElevated"),
            &RegistryOp::SetValue {
                data: "1".to_owned(),
            },
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.always_install_elevated");
}

#[test]
fn renaming_credential_stores_is_suspicious() {
    let g = guard_with(block_all());
    let who = unsigned(r"C:\t.exe");
    let f = g
        .check_file(
            &who,
            LOGIN_DATA,
            &FileOp::Rename {
                to: r"C:\Temp\x".to_owned(),
            },
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.rename_store");
    assert_eq!(f.group, CredentialGroup::SuspiciousActions);
    // Renaming something onto a store is a write to it.
    let f = g
        .check_file(
            &who,
            r"C:\Temp\x",
            &FileOp::Rename {
                to: r"C:\Users\alice\.ssh\id_rsa".to_owned(),
            },
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "it_tools.ssh_keys");
    let f = g
        .check_registry(&who, r"HKLM\SAM\SAM", None, &RegistryOp::Rename, &host())
        .unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.rename_store");
}

// ---------------------------------------------------------------------------
// Boot tamper
// ---------------------------------------------------------------------------

#[test]
fn boot_tamper_commands_are_caught() {
    let g = guard_with(block_all());
    for (line, id) in [
        (
            "bcdedit /set {current} safeboot minimal",
            "boot_tamper.safeboot",
        ),
        ("bcdedit.exe /set safeboot network", "boot_tamper.safeboot"),
        ("bcdedit /set testsigning on", "boot_tamper.testsigning"),
        ("bcdedit /debug on", "boot_tamper.debug"),
        (
            "bcdedit /set {default} nointegritychecks ON",
            "boot_tamper.nointegritychecks",
        ),
    ] {
        let f = g
            .check_command(&cmd(r"C:\Windows\System32\bcdedit.exe", line), &host())
            .unwrap();
        assert_eq!(f.rule_id, id, "{line}");
        assert_eq!(f.kind, FindingKind::BootTamper);
        assert!(f.blocks());
    }
    for line in [
        "bcdedit /enum",
        "bcdedit /deletevalue {current} safeboot",
        "bcdedit /set testsigning off",
        "bcdedit /debug off",
    ] {
        assert!(
            g.check_command(&cmd(r"C:\Windows\System32\bcdedit.exe", line), &host())
                .is_none(),
            "{line}"
        );
    }
}

#[test]
fn every_group_can_be_turned_off() {
    let g = guard_with(CredentialProtection::default());
    let stealer = unsigned(r"C:\Temp\t.exe");
    assert!(
        g.check_file(&stealer, LOGIN_DATA, &FileOp::Read, &host())
            .is_none()
    );
    assert!(
        g.check_process_access(
            &stealer,
            r"C:\Windows\System32\lsass.exe",
            PROCESS_VM_READ,
            &host()
        )
        .is_none()
    );
    assert!(
        g.check_command(
            &cmd(r"C:\Windows\System32\reg.exe", r"reg save HKLM\SAM s"),
            &host()
        )
        .is_none()
    );
}

#[test]
fn groups_that_need_the_driver_are_marked() {
    let need: Vec<CredentialGroup> = CredentialGroup::ALL
        .into_iter()
        .filter(|g| g.needs_driver())
        .collect();
    assert_eq!(
        need,
        [
            CredentialGroup::Browser,
            CredentialGroup::ItTools,
            CredentialGroup::RemoteAccess,
            CredentialGroup::OsStores
        ]
    );
}

// ---------------------------------------------------------------------------
// Coverage of remaining edges: names, messages and negative paths
// ---------------------------------------------------------------------------

#[test]
fn group_names_are_snake_case_and_display_matches() {
    let names: Vec<String> = CredentialGroup::ALL
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        names,
        [
            "browser",
            "it_tools",
            "remote_access",
            "os_stores",
            "suspicious_actions",
            "boot_tamper"
        ]
    );
    for g in CredentialGroup::ALL {
        // The name is the serde spelling, so policies and findings agree.
        assert_eq!(
            serde_json::to_value(g).unwrap(),
            serde_json::Value::String(g.as_str().to_owned())
        );
    }
}

#[test]
fn monitor_only_hosts_match_case_insensitively() {
    let lures = CredentialLures {
        monitor_hosts: vec![m("Domain-Controllers")],
        ..CredentialLures::default()
    };
    assert!(lures.monitor_only(&[m("servers"), m("domain-controllers")]));
    assert!(!lures.monitor_only(&[m("servers")]));
    assert!(!lures.monitor_only(&[]));
    assert!(!CredentialLures::default().monitor_only(&[m("servers")]));
}

#[test]
fn lint_issues_display_their_path_and_message() {
    let issue = LintIssue {
        path: m("/rotation_days"),
        message: m("too long"),
    };
    assert_eq!(issue.to_string(), "/rotation_days: too long");
    // A big enough pool of valid names is clean.
    let ok = CredentialLures {
        local_admin_lures: 2,
        lure_names: LureNames::List(vec![m("svc_a"), m("svc_b"), m("svc_c")]),
        ..CredentialLures::default()
    };
    assert!(lint_lures(&ok).is_empty());
}

#[test]
fn pattern_errors_have_readable_messages() {
    for (e, want) in [
        (PatternError::Empty, "the pattern is empty"),
        (
            PatternError::UnknownVariable(m("%X%")),
            "`%X%` is not a known path variable",
        ),
        (
            PatternError::BadCapture(m("{X}")),
            "`{X}` is not a valid capture",
        ),
        (
            PatternError::BadDeepWildcard,
            "`**` must be a whole path segment",
        ),
    ] {
        assert_eq!(e.to_string(), want);
    }
}

#[test]
fn more_bad_patterns_are_rejected() {
    for (p, want) in [
        // Only separators: no segments.
        (r"\\\", PatternError::Empty),
        // An unclosed variable.
        (
            r"%APPDATA\x",
            PatternError::UnknownVariable(m(r"%APPDATA\x")),
        ),
        // A variable that is not at the start.
        (
            r"C:\a\%APPDATA%",
            PatternError::UnknownVariable(m(r"C:\a\%APPDATA%")),
        ),
        // A stray closing brace.
        (r"C:\a}b\x", PatternError::BadCapture(m("a}b"))),
    ] {
        assert_eq!(PathPattern::compile(p, &env()), Err(want), "{p}");
    }
}

#[test]
fn patterns_keep_their_source_and_support_single_character_wildcards() {
    let p = PathPattern::compile(r"%SYSTEMDRIVE%\logs\app?.txt", &env()).unwrap();
    assert_eq!(p.source(), r"%SYSTEMDRIVE%\logs\app?.txt");
    for (path, ok) in [
        (r"C:\logs\app1.txt", true),
        (r"c:\LOGS\APPx.TXT", true),
        (r"C:\logs\app.txt", false),
        (r"C:\logs\app12.txt", false),
        (r"D:\logs\app1.txt", false),
    ] {
        assert_eq!(
            p.matches(&normalise(path, &env()), &Vec::new()).is_some(),
            ok,
            "{path}"
        );
    }
}

#[test]
fn deep_wildcards_that_exhaust_the_budget_fail_closed() {
    // Five `**` segments over a deep path that does not end in `Z` would
    // take far more steps than the budget: the matcher stops and reports a
    // match rather than letting the path through.
    let p = PathPattern::compile(r"C:\**\**\**\**\**\Z", &env()).unwrap();
    let deep = format!(r"C:\{}y", r"a\".repeat(60));
    assert!(p.matches(&normalise(&deep, &env()), &Vec::new()).is_some());
    // A short path that does not match still does not.
    assert!(
        p.matches(&normalise(r"C:\a\y", &env()), &Vec::new())
            .is_none()
    );
}

#[test]
fn normalise_settles_prefixes_that_appear_after_one_pass() {
    // A doubled leading separator hides the device prefix from the first
    // pass; the second pass strips it.
    let n = normalise(r"\\\?\C:\Windows\System32\config\SAM", &env());
    assert_eq!(n.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM");
    assert!(!n.via_shadow_copy);
    // The same trick in front of a shadow copy device still says so.
    let n = normalise(
        r"\\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\Windows\System32\config\SAM",
        &env(),
    );
    assert_eq!(n.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM");
    assert!(n.via_shadow_copy);
    // Segments of only dots and spaces name nothing and are dropped.
    let n = normalise(r"C:\a\ . \...\b", &env());
    assert_eq!(n.folded, r"C:\A\B");
}

#[test]
fn targets_errors_have_readable_messages() {
    let cases = [
        (
            TargetsError::TooLarge,
            format!(
                "the definition file is over {} bytes",
                super::targets::MAX_TARGETS_BYTES
            ),
        ),
        (
            TargetsError::Parse(m("bad")),
            m("the definition file is malformed: bad"),
        ),
        (
            TargetsError::BadVersion(m("1.0")),
            m("`1.0` is not a major.minor.patch version"),
        ),
        (
            TargetsError::BadId(m("x")),
            m("target ID `x` is invalid or repeated"),
        ),
        (
            TargetsError::NoPaths(m("a.b")),
            m("target `a.b` has no paths"),
        ),
        (
            TargetsError::UnknownOwnerSet(m("s")),
            m("owner set `s` is not defined"),
        ),
        (
            TargetsError::Pattern {
                id: m("a.b"),
                error: PatternError::Empty,
            },
            m("target `a.b`: the pattern is empty"),
        ),
        (
            TargetsError::UnboundCapture {
                id: m("a.b"),
                capture: m("vendor"),
            },
            m("target `a.b`: owner capture `{vendor}` is not set by any store path"),
        ),
    ];
    for (e, want) in cases {
        assert_eq!(e.to_string(), want);
    }
}

#[test]
fn definitions_with_bad_patterns_or_yaml_are_rejected() {
    let store = "version: 1.0.0\ntargets:\n  - id: a.b\n    group: browser\n    description: d\n    paths: ['%NOPE%\\x']\n";
    assert!(matches!(
        CredentialTargets::parse(store, &env()),
        Err(TargetsError::Pattern { ref id, error: PatternError::UnknownVariable(_) }) if id == "a.b"
    ));
    let owner = "version: 1.0.0\ntargets:\n  - id: a.b\n    group: browser\n    description: d\n    paths: ['C:\\x']\n    owners:\n      - path: '%NOPE%\\y.exe'\n";
    assert!(matches!(
        CredentialTargets::parse(owner, &env()),
        Err(TargetsError::Pattern { ref id, error: PatternError::UnknownVariable(_) }) if id == "a.b"
    ));
    assert!(matches!(
        CredentialTargets::parse("version: [1.0.0\n", &env()),
        Err(TargetsError::Parse(_))
    ));
}

/// A store whose owner must also carry a given publisher and product.
fn vendor_pinned_targets() -> CredentialTargets {
    let yaml = "version: 1.0.0\ntargets:\n  - id: remote_access.example\n    group: remote_access\n    description: d\n    paths: ['%PROGRAMDATA%\\ExampleRemote\\secrets.db']\n    owners:\n      - path: '%PROGRAMFILES%\\ExampleRemote\\*.exe'\n        publisher: Example Remote Ltd\n        product: Example Remote\n";
    CredentialTargets::parse(yaml, &env()).unwrap()
}

#[test]
fn owners_can_require_a_publisher_and_product() {
    let g = CredentialGuard::new(block_all(), vendor_pinned_targets(), env());
    let store = r"C:\ProgramData\ExampleRemote\secrets.db";
    let image = r"C:\Program Files\ExampleRemote\agent.exe";
    let owner = ProcessIdentity {
        product: Some(m("EXAMPLE REMOTE")),
        ..signed(image, "example remote ltd")
    };
    assert!(
        g.check_file(&owner, store, &FileOp::Read, &host())
            .is_none()
    );
    // Wrong publisher, missing product, wrong product: not an owner.
    for who in [
        ProcessIdentity {
            product: Some(m("Example Remote")),
            ..signed(image, "Someone Else")
        },
        signed(image, "Example Remote Ltd"),
        ProcessIdentity {
            product: Some(m("Other Product")),
            ..signed(image, "Example Remote Ltd")
        },
    ] {
        let f = g.check_file(&who, store, &FileOp::Read, &host()).unwrap();
        assert_eq!(f.rule_id, "remote_access.example");
        assert_eq!(f.group, CredentialGroup::RemoteAccess);
    }
}

#[test]
fn exclusions_can_require_a_product_and_a_compilable_path() {
    // Only the browser itself owns its store, so a signed backup tool
    // needs an exclusion.
    let tool = r"C:\Program Files\BackupCo\agent.exe";
    let mut config = block_all();
    config.exclusions = vec![
        CredentialExclusion {
            name: m("backup"),
            publisher: Some(m("BackupCo")),
            product: Some(m("Backup Agent")),
            ..CredentialExclusion::default()
        },
        // The path does not compile, so this exclusion never matches.
        CredentialExclusion {
            name: m("broken"),
            publisher: Some(m("OtherCo")),
            path: Some(m(r"%NOPE%\agent.exe")),
            ..CredentialExclusion::default()
        },
    ];
    let g = guard_with(config);
    let with_product = ProcessIdentity {
        product: Some(m("backup agent")),
        ..signed(tool, "BackupCo")
    };
    assert!(
        g.check_file(&with_product, LOGIN_DATA, &FileOp::Read, &host())
            .is_none()
    );
    assert!(
        g.check_file(
            &signed(tool, "BackupCo"),
            LOGIN_DATA,
            &FileOp::Read,
            &host()
        )
        .is_some()
    );
    assert!(
        g.check_file(&signed(tool, "OtherCo"), LOGIN_DATA, &FileOp::Read, &host())
            .is_some()
    );
}

#[test]
fn the_guard_exposes_its_settings() {
    let config = block_all();
    let g = guard_with(config.clone());
    assert_eq!(g.config(), &config);
    assert_eq!(g.targets().sha256, CredentialTargets::builtin().sha256);
}

#[test]
fn renaming_an_os_hive_file_is_suspicious() {
    let g = guard_with(block_all());
    let f = g
        .check_file(
            &unsigned(r"C:\Temp\t.exe"),
            r"C:\Windows\System32\config\SAM",
            &FileOp::Rename {
                to: r"C:\Temp\s".to_owned(),
            },
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.rename_store");
    assert_eq!(f.group, CredentialGroup::SuspiciousActions);
    assert_eq!(f.object_kind, ObjectKind::File);
}

#[test]
fn registry_saves_and_renames_outside_the_hives_are_ignored() {
    let g = guard_with(block_all());
    let who = unsigned(r"C:\Temp\t.exe");
    for key in ["HKLM", r"HKLM\SOFTWARE\ExampleVendor", r"HKCU\Environment"] {
        assert!(
            g.check_registry(&who, key, None, &RegistryOp::SaveKey, &host())
                .is_none(),
            "{key}"
        );
        assert!(
            g.check_registry(&who, key, None, &RegistryOp::Rename, &host())
                .is_none(),
            "{key}"
        );
    }
    // A configured security tool may save a hive (a backup).
    let backup = ProcessIdentity {
        security_tool: true,
        ..unsigned(r"C:\Backup\agent.exe")
    };
    assert!(
        g.check_registry(&backup, r"HKLM\SAM", None, &RegistryOp::SaveKey, &host())
            .is_none()
    );
}

#[test]
fn harmless_commands_from_watched_tools_are_ignored() {
    let g = guard_with(block_all());
    for (image, line) in [
        (
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe shell32.dll,Control_RunDLL",
        ),
        (
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe comsvcs.dll,Other",
        ),
        (r"C:\Windows\System32\reg.exe", r"reg query HKLM\SAM"),
        (
            r"C:\Windows\System32\reg.exe",
            r"reg save HKCU\Environment e",
        ),
    ] {
        assert!(
            g.check_command(&cmd(image, line), &host()).is_none(),
            "{line}"
        );
    }
}

#[test]
fn bootdebug_on_is_boot_tamper() {
    let g = guard_with(block_all());
    let f = g
        .check_command(
            &cmd(r"C:\Windows\System32\bcdedit.exe", "bcdedit /bootdebug on"),
            &host(),
        )
        .unwrap();
    assert_eq!(f.rule_id, "boot_tamper.debug");
    assert_eq!(f.kind, FindingKind::BootTamper);
    assert!(
        g.check_command(
            &cmd(r"C:\Windows\System32\bcdedit.exe", "bcdedit /bootdebug off"),
            &host()
        )
        .is_none()
    );
}

#[test]
fn nt_object_manager_prefixes_and_ads_cannot_bypass_credential_guard() {
    let g = guard_with(block_all());
    let stealer = unsigned(r"C:\Temp\stealer.exe");

    for sam_path in [
        r"\GLOBAL??\C:\Windows\System32\config\SAM",
        r"\global??\C:\Windows\System32\config\SAM::$DATA",
        r"\DosDevices\C:\Windows\System32\config\SAM",
        r"\DosDevices\Global\C:\Windows\System32\config\SAM",
        r"\\?\GLOBALROOT\??\C:\Windows\System32\config\SAM",
        r"\\?\GLOBALROOT\GLOBAL??\C:\Windows\System32\config\SAM",
        r"\\?\GLOBALROOT\DosDevices\C:\Windows\System32\config\SAM",
        r"\\?\GLOBALROOT\??\GLOBALROOT\DosDevices\C:\Windows\System32\config\SAM::$DATA",
        r"C:\Windows\System32::$INDEX_ALLOCATION\config\SAM",
        r"C:\Windows\System32:$I30:$INDEX_ALLOCATION\config\SAM::$DATA",
    ] {
        let f = g
            .check_file(&stealer, sam_path, &FileOp::Read, &host())
            .unwrap_or_else(|| panic!("expected SAM block for {sam_path}"));
        assert_eq!(f.rule_id, "os_stores.sam_hive", "{sam_path}");
        assert!(f.blocks());
    }

    // Shadow copies accessed via \GLOBAL??\ or \DosDevices\ still resolve and set via_shadow_copy.
    for shadow_path in [
        r"\GLOBAL??\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\Windows\System32\config\SAM",
        r"\DosDevices\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Windows\System32\config\SAM::$DATA",
    ] {
        let f = g
            .check_file(&stealer, shadow_path, &FileOp::Read, &host())
            .unwrap_or_else(|| panic!("expected shadow SAM block for {shadow_path}"));
        assert_eq!(f.rule_id, "os_stores.sam_hive", "{shadow_path}");
        assert!(f.via_shadow_copy, "{shadow_path}");
    }

    // LSASS handle checks catch NT object-manager spellings and ADS suffixes.
    for lsass_path in [
        r"\GLOBAL??\C:\Windows\System32\lsass.exe",
        r"\DosDevices\C:\Windows\System32\lsass.exe::$DATA",
        r"\\?\GLOBALROOT\??\C:\Windows\System32\lsass.exe",
        r"\\?\GLOBALROOT\GLOBAL??\C:\Windows\System32\lsass.exe",
        r"\\?\GLOBALROOT\DosDevices\C:\Windows\System32\lsass.exe",
    ] {
        let f = g
            .check_process_access(&stealer, lsass_path, PROCESS_VM_READ, &host())
            .unwrap_or_else(|| panic!("expected LSASS finding for {lsass_path}"));
        assert_eq!(f.rule_id, "os_stores.lsass_access", "{lsass_path}");
    }

    // UNC prefixes normalize consistently and never pop the share root via `..`.
    let unc = normalise(r"\\?\UNC\filesrv\share\..\..\secret.db::$DATA", &env());
    assert_eq!(unc.folded, r"\\FILESRV\SHARE\SECRET.DB");
    let unc_global = normalise(r"\GLOBAL??\UNC\filesrv\share\dir\..\secret.db", &env());
    assert_eq!(unc_global.folded, r"\\FILESRV\SHARE\SECRET.DB");
    let unc_nested = normalise(r"\\?\UNC\?\C:\Windows\System32\config\SAM", &env());
    assert_eq!(unc_nested.folded, r"C:\WINDOWS\SYSTEM32\CONFIG\SAM");

    // ADS and drive-relative spellings on a dual-use OS tool image path cannot obtain OS exemption.
    for tool_path in [
        r"C:\Windows\System32\reg.exe::$DATA",
        r"C:reg.exe",
        r"C:reg.exe::$DATA",
    ] {
        let mut reg_ads = os(tool_path);
        reg_ads.command_line = Some(r"reg save HKLM\SAM C:\t\sam.hiv".to_owned());
        assert!(g.check_command(&reg_ads, &host()).is_some(), "{tool_path}");
        assert!(
            g.check_file(
                &reg_ads,
                r"C:\Windows\System32\config\SAM",
                &FileOp::Read,
                &host()
            )
            .is_some(),
            "{tool_path}"
        );
    }

    // Drive-relative script host parent image still triggers cmdkey -list detection.
    let mut cmdkey_rel = cmd("C:cmdkey.exe", "cmdkey -list");
    cmdkey_rel.parent_image = Some("C:powershell.exe::$DATA".to_owned());
    let f = g.check_command(&cmdkey_rel, &host()).unwrap();
    assert_eq!(f.rule_id, "suspicious_actions.cmdkey_list");

    // Quoted numeric/hex values passed directly via RegistryOp::SetValue are parsed canonically.
    for data in ["\"1\"", "\"0x01\"", " \" 0x00000001 \" "] {
        let f = g
            .check_registry(
                &unsigned(r"C:\t.exe"),
                os_ids::WDIGEST_KEY,
                Some(os_ids::WDIGEST_USE_LOGON_CREDENTIAL),
                &RegistryOp::SetValue {
                    data: data.to_owned(),
                },
                &host(),
            )
            .unwrap_or_else(|| panic!("expected WDigest finding for {data}"));
        assert_eq!(f.rule_id, "suspicious_actions.wdigest_cleartext", "{data}");
    }
    assert!(
        g.check_registry(
            &unsigned(r"C:\t.exe"),
            os_ids::WDIGEST_KEY,
            Some(os_ids::WDIGEST_USE_LOGON_CREDENTIAL),
            &RegistryOp::SetValue {
                data: "\"0\"".to_owned(),
            },
            &host(),
        )
        .is_none()
    );
}

#[test]
fn cli_flag_dash_prefixes_and_canonical_numeric_values_are_caught() {
    let g = guard_with(block_all());

    // `reg add` with `-v`/`-d`, colon-joined forms, and padded decimal/hex representations of 1.
    for line in [
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -t REG_DWORD -d 1 -f",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -d 0x01",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential /d 0x00000001",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v:UseLogonCredential -d:01",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v:UseLogonCredential /d:+1",
    ] {
        let f = g
            .check_command(&cmd(r"C:\Windows\System32\reg.exe", line), &host())
            .unwrap_or_else(|| panic!("expected WDigest finding for {line}"));
        assert_eq!(f.rule_id, "suspicious_actions.wdigest_cleartext", "{line}");
    }
    for benign in [
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -d 0x00000000",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -d 0x",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -d +",
        r"reg add HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest -v UseLogonCredential -d 2",
    ] {
        assert!(
            g.check_command(&cmd(r"C:\Windows\System32\reg.exe", benign), &host())
                .is_none(),
            "unexpected finding for {benign}"
        );
    }

    // `bcdedit` with `-set`, `-debug`, `-bootdebug`, `{id}`, and `"1"` / `0x01` / `0x00000001`.
    for (line, id) in [
        (
            "bcdedit -set {current} testsigning on",
            "boot_tamper.testsigning",
        ),
        ("bcdedit -set testsigning 1", "boot_tamper.testsigning"),
        ("bcdedit /set testsigning \"1\"", "boot_tamper.testsigning"),
        (
            "bcdedit -set nointegritychecks 0x01",
            "boot_tamper.nointegritychecks",
        ),
        (
            "bcdedit /set {default} nointegritychecks 0x00000001",
            "boot_tamper.nointegritychecks",
        ),
        (
            "bcdedit -set {current} safeboot minimal",
            "boot_tamper.safeboot",
        ),
        ("bcdedit -debug on", "boot_tamper.debug"),
        ("bcdedit -debug {current} 1", "boot_tamper.debug"),
        ("bcdedit -bootdebug 1", "boot_tamper.debug"),
        ("bcdedit /bootdebug {bootmgr} 0x01", "boot_tamper.debug"),
    ] {
        let f = g
            .check_command(&cmd(r"C:\Windows\System32\bcdedit.exe", line), &host())
            .unwrap_or_else(|| panic!("expected bcdedit finding for {line}"));
        assert_eq!(f.rule_id, id, "{line}");
    }
    for benign in [
        "bcdedit -deletevalue {current} safeboot",
        "bcdedit -set testsigning 0",
        "bcdedit -debug off",
        "bcdedit -bootdebug 0x00",
    ] {
        assert!(
            g.check_command(&cmd(r"C:\Windows\System32\bcdedit.exe", benign), &host())
                .is_none(),
            "unexpected finding for {benign}"
        );
    }

    // `cmdkey -list` and `-list:target` from a script host (including ADS on parent image).
    for line in ["cmdkey -list", "cmdkey -list:target"] {
        let mut who = cmd(r"C:\Windows\System32\cmdkey.exe", line);
        who.parent_image =
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe::$DATA".to_owned());
        let f = g
            .check_command(&who, &host())
            .unwrap_or_else(|| panic!("expected cmdkey finding for {line}"));
        assert_eq!(f.rule_id, "suspicious_actions.cmdkey_list", "{line}");
        assert_eq!(f.mode, ProtectionMode::Detect);
    }

    // `rundll32 comsvcs.dll` ordinal `#024` / `#+24` caught, `#240` not falsely treated as `#24`.
    for line in [
        "rundll32 comsvcs.dll, #024 620 dump.bin full",
        "rundll32 comsvcs.dll,#+24 620 dump.bin full",
    ] {
        let f = g
            .check_command(&cmd(r"C:\Windows\System32\rundll32.exe", line), &host())
            .unwrap_or_else(|| panic!("expected rundll32 dump finding for {line}"));
        assert_eq!(f.rule_id, "os_stores.lsass_dump_command", "{line}");
    }
    assert!(
        g.check_command(
            &cmd(
                r"C:\Windows\System32\rundll32.exe",
                "rundll32 comsvcs.dll, #240 620"
            ),
            &host()
        )
        .is_none()
    );
}
