//! Change-control policy tests (#183).

use palisade_core::Mode;

use super::content_tracking::{
    CompiledTracking, DEFAULT_MAX_FILE_SIZE_KIB, DEFAULT_MAX_VERSIONS, TrackMode, decode,
};
use super::fim::{
    ACCOUNT_EVENT_IDS, AdvancedFilter, BuiltinPack, DecidedBy, FilterAction, FilterExpr,
    FilterField, FilterOp, ObjectState, ProgramMatch, Subject, VolumeControl, account_event_kind,
};
use super::presets::pack_rules;
use super::read_protect::ReadOperation;
use super::write_protect::{
    ApprovedSet, FileOperation, FileWriteRequest, Override, PathClass, ProtectedTarget,
    ProtectionSource, RegistryOperation, RegistryWriteRequest, TargetError, evtx_file_name,
};
use super::*;
use crate::containment_access::env::Environment;
use crate::exceptions::{ActiveWindowInstance, WindowStatus};

const SID: &str = "S-1-5-21-1-2-3-1001";
const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn env() -> Environment {
    Environment::for_user("alice", SID)
}

fn updater_actor() -> Actor {
    let mut a = Actor::new(r"C:\Program Files\App\update.exe");
    a.process.publisher = Some("Example Ltd".into());
    a.process.product = Some("App".into());
    a.process.updater = Some("app-updater".into());
    a
}

fn admin() -> Actor {
    let mut a = Actor::new(r"C:\Windows\System32\cmd.exe");
    a.user = Some("Administrator".into());
    a
}

fn file_req(actor: Actor, path: &str, op: FileOperation) -> FileWriteRequest {
    FileWriteRequest {
        actor,
        path: path.into(),
        operation: op,
        approved: false,
    }
}

fn app_protection() -> WriteProtection {
    WriteProtection {
        entries: vec![WriteProtectionEntry::new(ProtectedTarget::Path(
            r"C:\Program Files\App".into(),
        ))],
        trusted_writers: vec![TrustedProcess::new(Identity::PublisherProduct {
            publisher: "Example Ltd".into(),
            product: Some("App".into()),
        })],
        ..WriteProtection::default()
    }
}

fn no_self() -> SelfProtection {
    SelfProtection {
        paths: Vec::new(),
        registry_keys: Vec::new(),
    }
}

fn window(kind: WindowKind) -> ActiveWindowInstance {
    ActiveWindowInstance {
        window_id: "w1".into(),
        kind,
        not_before: Timestamp(100),
        not_after: Timestamp(200),
        duration_minutes: 1,
        condition: None,
        user_scope: None,
        learning_target: None,
        user_can_end: false,
        ticket_ref: Some("CHG-1".into()),
        status: WindowStatus::Active,
        triggered_at: None,
        ended_at: None,
    }
}

// ---------------------------------------------------------------- mod.rs

#[test]
fn path_helpers() {
    assert_eq!(normalise_path(r" c:\a\..\B\x.txt:s "), r"C:\B\X.TXT");
    assert_eq!(relative(r"C:\A\B", r"C:\A"), Some("B"));
    assert_eq!(relative(r"C:\A", r"C:\A"), Some(""));
    assert_eq!(relative(r"C:\AB", r"C:\A"), None);
    assert_eq!(relative(r"C:\X", r"C:\"), Some("X"));
    assert_eq!(relative(r"D:\X", r"C:\"), None);
    assert!(within(r"C:\A\B\C", r"C:\A", true));
    assert!(!within(r"C:\A\B\C", r"C:\A", false));
    assert!(within(r"C:\A\B", r"C:\A", false));
    assert!(is_ancestor(r"C:\A", r"C:\A\B"));
    assert!(!is_ancestor(r"C:\A", r"C:\A"));
    assert!(is_registry_name(r"HKLM\x"));
    assert!(is_registry_name(r"\REGISTRY\MACHINE\x"));
    assert!(!is_registry_name(r"C:\x"));
    assert!(is_absolute(r"C:\x"));
    assert!(is_absolute(r"\\srv\share\x"));
    assert!(!is_absolute(r"x\y"));
}

#[test]
fn protect_verdict_modes() {
    assert_eq!(
        ProtectVerdict::of(ProtectionMode::Report),
        ProtectVerdict::Report
    );
    assert_eq!(
        ProtectVerdict::of(ProtectionMode::Block),
        ProtectVerdict::Block
    );
    assert_eq!(
        ProtectVerdict::Block.in_mode(Mode::Enforce),
        ProtectVerdict::Block
    );
    assert_eq!(
        ProtectVerdict::Block.in_mode(Mode::Audit),
        ProtectVerdict::Report
    );
    assert_eq!(
        ProtectVerdict::Allow.in_mode(Mode::Audit),
        ProtectVerdict::Allow
    );
    assert_eq!(
        ProtectVerdict::Block.in_mode(Mode::Disabled),
        ProtectVerdict::Allow
    );
    assert_eq!(ProtectionMode::default(), ProtectionMode::Block);
}

#[test]
fn identity_and_inheritance() {
    let mut p = ProcessFacts::new(r"C:\x.exe");
    p.publisher = Some("EXAMPLE LTD".into());
    p.sha256 = Some(HASH.to_uppercase());
    let pp = Identity::PublisherProduct {
        publisher: "Example Ltd".into(),
        product: None,
    };
    assert!(pp.matches(&p));
    let pp_prod = Identity::PublisherProduct {
        publisher: "Example Ltd".into(),
        product: Some("App".into()),
    };
    assert!(!pp_prod.matches(&p));
    assert!(Identity::Sha256(HASH.into()).matches(&p));
    assert!(!Identity::Updater("u".into()).matches(&p));

    let child = Actor {
        process: ProcessFacts::new(r"C:\child.exe"),
        ancestors: vec![ProcessFacts::new(r"C:\mid.exe"), p],
        ..Actor::default()
    };
    let mut t = TrustedProcess::new(pp);
    assert!(!t.trusts(&child));
    t.inherit = true;
    assert!(t.trusts(&child));
}

#[test]
fn window_state_from_instances() {
    let ws = [
        window(WindowKind::Update),
        window(WindowKind::TamperOff),
        window(WindowKind::Monitor),
    ];
    let s = WindowState::at(&ws, Timestamp(150), None);
    assert!(s.maintenance && s.tamper_off);
    let s = WindowState::at(&ws, Timestamp(250), None);
    assert_eq!(s, WindowState::default());
    let s = WindowState::at(&ws[2..], Timestamp(150), None);
    assert!(!s.maintenance && !s.tamper_off);
}

#[test]
fn change_control_lint_aggregates_and_serde_defaults() {
    let cc: ChangeControl = serde_json::from_str("{}").unwrap();
    assert_eq!(cc, ChangeControl::default());
    assert!(!cc.read_protection.enabled);
    assert_eq!(cc.content_tracking.max_file_size_kib, 1000);
    assert_eq!(cc.content_tracking.max_versions, 200);
    assert!(cc.lint(&[]).is_empty());

    let mut cc = ChangeControl::default();
    cc.write_protection
        .entries
        .push(WriteProtectionEntry::new(ProtectedTarget::Path(
            "rel".into(),
        )));
    cc.read_protection.enabled = true;
    cc.read_protection
        .entries
        .push(ReadProtectionEntry::new(r"C:\Secret"));
    cc.integrity_monitor
        .rules
        .push(MonitorRule::UserExclude { user: " ".into() });
    cc.content_tracking.max_versions = 1;
    let codes: Vec<_> = cc.lint(&[]).iter().map(|f| f.code).collect();
    assert_eq!(
        codes,
        [
            "invalid_protected_target",
            "read_protection_without_write_protection",
            "invalid_user",
            "max_versions_too_small"
        ]
    );
    assert!(Severity::Error > Severity::Warning);
}

#[test]
fn serde_round_trip_of_entries() {
    let json = r#"{
        "write_protection": {
            "entries": [
                {"path": "C:\\Program Files\\App", "mode": "report"},
                {"registry_key": "HKLM\\SOFTWARE\\App", "recursive": false, "skip": ["@Cache"]},
                {"volume": "D:", "class": "writable_only_by_updaters"}
            ],
            "trusted_writers": [{"identity": {"updater": "app"}, "inherit": true}],
            "approved_set": "off"
        },
        "integrity_monitor": {
            "rules": [{"type": "path_include", "path": "C:\\Data"}],
            "packs": ["minimal_system"],
            "hash_max_size_kib": 64
        }
    }"#;
    let cc: ChangeControl = serde_json::from_str(json).unwrap();
    assert_eq!(cc.write_protection.entries.len(), 3);
    assert_eq!(cc.write_protection.entries[0].mode, ProtectionMode::Report);
    assert!(cc.write_protection.entries[0].recursive);
    assert!(!cc.write_protection.entries[1].recursive);
    assert_eq!(
        cc.write_protection.entries[2].class,
        PathClass::WritableOnlyByUpdaters
    );
    assert_eq!(cc.write_protection.approved_set, ApprovedSet::Off);
    assert_eq!(cc.write_protection.approved_folders.len(), 3);
    let back: ChangeControl = serde_json::from_str(&serde_json::to_string(&cc).unwrap()).unwrap();
    assert_eq!(back, cc);
}

// ---------------------------------------------------------- write_protect

#[test]
fn acceptance_admin_refused_on_protected_app() {
    let c = app_protection().compile(&env(), &no_self());
    let w = WindowState::default();
    let ops = [
        FileOperation::Write,
        FileOperation::Append,
        FileOperation::Truncate,
        FileOperation::SetAllocation,
        FileOperation::Delete,
        FileOperation::Rename {
            to: r"C:\Temp\app.exe".into(),
        },
        FileOperation::HardLink {
            link: r"C:\Temp\l.exe".into(),
        },
        FileOperation::SetOwner,
        FileOperation::SetDacl,
        FileOperation::SetSacl,
        FileOperation::SetAttributes,
        FileOperation::MapWrite,
    ];
    for op in ops {
        let d = c.evaluate_file(
            &file_req(admin(), r"C:\Program Files\App\app.exe", op.clone()),
            w,
            Mode::Enforce,
        );
        assert_eq!(d.verdict, ProtectVerdict::Block, "{op:?}");
        assert_eq!(d.source, Some(ProtectionSource::Entry(0)));
        assert!(d.reportable());
        assert_eq!(d.effective(), ProtectVerdict::Block);
    }
    // ADS create and write.
    let d = c.evaluate_file(
        &file_req(
            admin(),
            r"C:\Program Files\App\app.exe:evil",
            FileOperation::Create,
        ),
        w,
        Mode::Enforce,
    );
    assert_eq!(
        (d.verdict, d.operation),
        (ProtectVerdict::Block, "ads_create")
    );
    let d = c.evaluate_file(
        &file_req(
            admin(),
            r"C:\Program Files\App\app.exe:evil",
            FileOperation::Write,
        ),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.operation, "ads_write");
    // Renaming the protected folder itself, and its parent.
    for path in [r"C:\Program Files\App", r"C:\Program Files"] {
        let d = c.evaluate_file(
            &file_req(
                admin(),
                path,
                FileOperation::Rename {
                    to: r"C:\Moved".into(),
                },
            ),
            w,
            Mode::Enforce,
        );
        assert_eq!(d.verdict, ProtectVerdict::Block, "{path}");
        assert_eq!(d.via_ancestor, path == r"C:\Program Files");
    }
    let d = c.evaluate_file(
        &file_req(admin(), r"C:\", FileOperation::Delete),
        w,
        Mode::Enforce,
    );
    assert!(d.via_ancestor);
    // Writing to the parent folder (not a guarded op) is fine.
    let d = c.evaluate_file(
        &file_req(admin(), r"C:\Program Files\other.txt", FileOperation::Write),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    assert_eq!(d.source, None);
    assert!(!d.reportable());
    // Moving a file into the protected folder, and linking into it.
    let d = c.evaluate_file(
        &file_req(
            admin(),
            r"C:\Temp\evil.exe",
            FileOperation::Rename {
                to: r"C:\Program Files\App\app.exe".into(),
            },
        ),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    let d = c.evaluate_file(
        &file_req(
            admin(),
            r"C:\Temp\evil.exe",
            FileOperation::HardLink {
                link: r"C:\Program Files\App\x.exe".into(),
            },
        ),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    // A trusted updater may.
    let d = c.evaluate_file(
        &file_req(
            updater_actor(),
            r"C:\Program Files\App\app.exe",
            FileOperation::Write,
        ),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    assert_eq!(d.overridden_by, Some(Override::TrustedWriter(0)));
    // Audit mode reports instead.
    let d = c.evaluate_file(
        &file_req(
            admin(),
            r"C:\Program Files\App\app.exe",
            FileOperation::Write,
        ),
        w,
        Mode::Audit,
    );
    assert_eq!(d.effective(), ProtectVerdict::Report);
}

#[test]
fn operation_tokens() {
    let all = [
        (FileOperation::Create, "create"),
        (FileOperation::Write, "write"),
        (FileOperation::Append, "append"),
        (FileOperation::Truncate, "truncate"),
        (FileOperation::SetAllocation, "set_allocation"),
        (FileOperation::Delete, "delete"),
        (FileOperation::Rename { to: String::new() }, "rename"),
        (
            FileOperation::HardLink {
                link: String::new(),
            },
            "hard_link",
        ),
        (FileOperation::SetOwner, "set_owner"),
        (FileOperation::SetDacl, "set_dacl"),
        (FileOperation::SetSacl, "set_sacl"),
        (FileOperation::SetAttributes, "set_attributes"),
        (FileOperation::MapWrite, "map_write"),
    ];
    for (op, token) in all {
        assert_eq!(op.token(false), token);
    }
    assert_eq!(FileOperation::Append.token(true), "ads_write");
    assert_eq!(FileOperation::Truncate.token(true), "ads_write");
    assert_eq!(FileOperation::SetAllocation.token(true), "ads_write");
    assert_eq!(FileOperation::Delete.token(true), "delete");
    assert!(!FileOperation::Create.modifies_existing());
    for (op, t) in [
        (RegistryOperation::CreateSubkey, "create_subkey"),
        (RegistryOperation::DeleteSubkey, "delete_subkey"),
        (RegistryOperation::RenameSubkey, "rename_subkey"),
        (RegistryOperation::SetValue, "set_value"),
        (RegistryOperation::DeleteValue, "delete_value"),
        (RegistryOperation::SetSecurity, "set_security"),
    ] {
        assert_eq!(op.token(), t);
    }
}

#[test]
fn maintenance_window_and_report_mode() {
    let mut wp = app_protection();
    wp.entries[0].mode = ProtectionMode::Report;
    let c = wp.compile(&env(), &no_self());
    let req = file_req(admin(), r"C:\Program Files\App\a.dll", FileOperation::Write);
    let d = c.evaluate_file(&req, WindowState::default(), Mode::Enforce);
    assert_eq!(d.verdict, ProtectVerdict::Report);
    let d = c.evaluate_file(
        &req,
        WindowState {
            maintenance: true,
            tamper_off: false,
        },
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    assert_eq!(d.overridden_by, Some(Override::MaintenanceWindow));
}

#[test]
fn non_recursive_and_skip() {
    let mut e = WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data".into()));
    e.recursive = false;
    e.skip = vec!["Logs".into(), r"*\cache".into(), String::new()];
    let wp = WriteProtection {
        entries: vec![e],
        ..WriteProtection::default()
    };
    let c = wp.compile(&env(), &no_self());
    let w = WindowState::default();
    let check = |p: &str| {
        c.evaluate_file(
            &file_req(admin(), p, FileOperation::Write),
            w,
            Mode::Enforce,
        )
        .verdict
    };
    assert_eq!(check(r"C:\Data\a.txt"), ProtectVerdict::Block);
    assert_eq!(check(r"C:\Data\sub\a.txt"), ProtectVerdict::Allow);
    assert_eq!(check(r"C:\Data\Logs"), ProtectVerdict::Allow);
    assert!(c.is_protected(r"C:\Data\a.txt"));
    assert!(!c.is_protected(r"C:\Other"));

    let mut e = WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data".into()));
    e.skip = vec!["Logs".into(), r"*\cache".into()];
    let c = WriteProtection {
        entries: vec![e],
        ..WriteProtection::default()
    }
    .compile(&env(), &no_self());
    let check = |p: &str| {
        c.evaluate_file(
            &file_req(admin(), p, FileOperation::Write),
            w,
            Mode::Enforce,
        )
        .verdict
    };
    assert_eq!(check(r"C:\Data\Logs\today.log"), ProtectVerdict::Allow);
    assert_eq!(check(r"C:\Data\app\cache\x"), ProtectVerdict::Allow);
    assert_eq!(check(r"C:\Data\app\x"), ProtectVerdict::Block);
}

#[test]
fn volume_and_unc_entries() {
    let wp = WriteProtection {
        entries: vec![
            WriteProtectionEntry {
                recursive: false,
                ..WriteProtectionEntry::new(ProtectedTarget::Volume("e:".into()))
            },
            WriteProtectionEntry::new(ProtectedTarget::Volume(r"\Device\HarddiskVolume9".into())),
            WriteProtectionEntry::new(ProtectedTarget::Path(r"\\srv\share\cfg".into())),
        ],
        ..WriteProtection::default()
    };
    let c = wp.compile(&env(), &no_self());
    assert!(c.skipped.is_empty());
    let w = WindowState::default();
    for p in [
        r"E:\deep\a\b.txt",
        r"\Device\HarddiskVolume9\x\y",
        r"\\SRV\Share\cfg\app.ini",
    ] {
        let d = c.evaluate_file(
            &file_req(admin(), p, FileOperation::Write),
            w,
            Mode::Enforce,
        );
        assert_eq!(d.verdict, ProtectVerdict::Block, "{p}");
    }
}

#[test]
fn compile_errors_are_skipped_and_linted() {
    let targets = [
        (ProtectedTarget::Path(" ".into()), TargetError::Empty),
        (ProtectedTarget::Path("%NOPE%".into()), TargetError::Macro),
        (
            ProtectedTarget::Path(r"C:\a\*".into()),
            TargetError::Wildcard,
        ),
        (
            ProtectedTarget::Path(r"a\b".into()),
            TargetError::NotAbsolute,
        ),
        (ProtectedTarget::Volume("ZZ".into()), TargetError::BadVolume),
        (
            ProtectedTarget::Volume(r"\Device\".into()),
            TargetError::BadVolume,
        ),
        (
            ProtectedTarget::RegistryKey(r"HKXX\a".into()),
            TargetError::BadKey,
        ),
    ];
    let wp = WriteProtection {
        entries: targets
            .iter()
            .map(|(t, _)| WriteProtectionEntry::new(t.clone()))
            .collect(),
        ..WriteProtection::default()
    };
    let c = wp.compile(&env(), &no_self());
    let errs: Vec<_> = c.skipped.iter().map(|(_, e)| e.clone()).collect();
    let want: Vec<_> = targets.iter().map(|(_, e)| e.clone()).collect();
    assert_eq!(errs, want);
    let lint = wp.lint();
    assert_eq!(
        lint.iter()
            .filter(|f| f.code == "invalid_protected_target")
            .count(),
        targets.len()
    );
}

#[test]
fn lint_value_skip_and_trusted_identities() {
    let wp = WriteProtection {
        entries: vec![WriteProtectionEntry {
            skip: vec!["@Value".into()],
            ..WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data".into()))
        }],
        trusted_writers: vec![
            TrustedProcess::new(Identity::Sha256("abc".into())),
            TrustedProcess::new(Identity::Sha256("g".repeat(64))),
            TrustedProcess::new(Identity::Sha256(HASH.into())),
            TrustedProcess::new(Identity::Updater(" ".into())),
            TrustedProcess::new(Identity::PublisherProduct {
                publisher: String::new(),
                product: None,
            }),
            TrustedProcess::new(Identity::PublisherProduct {
                publisher: "P".into(),
                product: Some(String::new()),
            }),
            TrustedProcess::new(Identity::PublisherProduct {
                publisher: "P".into(),
                product: None,
            }),
        ],
        ..WriteProtection::default()
    };
    let lint = wp.lint();
    assert_eq!(lint[0].code, "value_skip_on_file_entry");
    assert_eq!(lint[0].severity, Severity::Warning);
    let bad: Vec<_> = lint
        .iter()
        .filter(|f| f.code == "invalid_trusted_identity")
        .map(|f| f.location.clone())
        .collect();
    assert_eq!(
        bad,
        [
            "write_protection.trusted_writers[0]",
            "write_protection.trusted_writers[1]",
            "write_protection.trusted_writers[3]",
            "write_protection.trusted_writers[4]",
            "write_protection.trusted_writers[5]",
        ]
    );
}

#[test]
fn self_protection_defaults_and_overrides() {
    let sp = SelfProtection::defaults(&["Palisade-Agent/Operational"]);
    assert_eq!(evtx_file_name("A/B"), "A%4B.evtx");
    let c = WriteProtection::default().compile(&env(), &sp);
    let w = WindowState::default();
    for p in [
        r"C:\Program Files\Palisade\palisade-agent.exe",
        r"C:\ProgramData\Palisade\policy\current.bin",
        r"C:\ProgramData\Palisade\spool\0001.seg",
        r"C:\Windows\System32\winevt\Logs\Palisade-Agent%4Operational.evtx",
    ] {
        let d = c.evaluate_file(
            &file_req(admin(), p, FileOperation::Delete),
            w,
            Mode::Enforce,
        );
        assert_eq!(d.verdict, ProtectVerdict::Block, "{p}");
        assert_eq!(d.source, Some(ProtectionSource::SelfProtection));
    }
    // Even a trusted updater is refused; Palisade itself and a tamper window are not.
    let mut trusted = WriteProtection::default();
    trusted
        .trusted_writers
        .push(TrustedProcess::new(Identity::Updater("app-updater".into())));
    let c = trusted.compile(&env(), &sp);
    let p = r"C:\Program Files\Palisade\palisade-agent.exe";
    let d = c.evaluate_file(
        &file_req(updater_actor(), p, FileOperation::Write),
        w,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    let d = c.evaluate_file(
        &file_req(updater_actor(), p, FileOperation::Write),
        WindowState {
            maintenance: true,
            tamper_off: false,
        },
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    let mut me = Actor::new(p);
    me.is_palisade = true;
    let d = c.evaluate_file(&file_req(me, p, FileOperation::Write), w, Mode::Enforce);
    assert_eq!(d.overridden_by, Some(Override::Palisade));
    let d = c.evaluate_file(
        &file_req(admin(), p, FileOperation::Write),
        WindowState {
            maintenance: false,
            tamper_off: true,
        },
        Mode::Enforce,
    );
    assert_eq!(d.overridden_by, Some(Override::TamperWindow));

    // Registry self-protection.
    let req = RegistryWriteRequest {
        actor: admin(),
        key: r"HKLM\SYSTEM\CurrentControlSet\Services\PalisadeMiniFilter".into(),
        value: Some("Start".into()),
        operation: RegistryOperation::SetValue,
    };
    let d = c.evaluate_registry(&req, &env(), w, Mode::Enforce);
    assert_eq!(d.verdict, ProtectVerdict::Block);
    let req = RegistryWriteRequest {
        key: r"HKLM\SOFTWARE\Palisade".into(),
        operation: RegistryOperation::SetSecurity,
        value: None,
        ..req
    };
    assert_eq!(
        c.evaluate_registry(&req, &env(), w, Mode::Enforce).verdict,
        ProtectVerdict::Block
    );
}

#[test]
fn writable_only_by_updaters_class() {
    let mut wp = WriteProtection {
        entries: vec![WriteProtectionEntry {
            class: PathClass::WritableOnlyByUpdaters,
            ..WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Tools".into()))
        }],
        trusted_writers: vec![TrustedProcess::new(Identity::PublisherProduct {
            publisher: "Admin Tools Ltd".into(),
            product: None,
        })],
        ..WriteProtection::default()
    };
    let mut tool = admin();
    tool.process.publisher = Some("Admin Tools Ltd".into());
    let w = WindowState::default();
    let c = wp.compile(&env(), &no_self());
    let req = |a: Actor| file_req(a, r"C:\Tools\x.exe", FileOperation::Write);
    // A non-updater trusted writer is refused.
    assert_eq!(
        c.evaluate_file(&req(tool.clone()), w, Mode::Enforce)
            .verdict,
        ProtectVerdict::Block
    );
    // A designated updater (E09) may.
    let d = c.evaluate_file(&req(updater_actor()), w, Mode::Enforce);
    assert_eq!(d.overridden_by, Some(Override::DesignatedUpdater));
    // A listed updater identity may, and is reported by index.
    wp.trusted_writers
        .push(TrustedProcess::new(Identity::Updater("app-updater".into())));
    let c = wp.compile(&env(), &no_self());
    let d = c.evaluate_file(&req(updater_actor()), w, Mode::Enforce);
    assert_eq!(d.overridden_by, Some(Override::TrustedWriter(1)));
    // A maintenance window lets anyone.
    let d = c.evaluate_file(
        &req(tool),
        WindowState {
            maintenance: true,
            tamper_off: false,
        },
        Mode::Enforce,
    );
    assert_eq!(d.overridden_by, Some(Override::MaintenanceWindow));
}

#[test]
fn strictest_protection_wins() {
    let wp = WriteProtection {
        entries: vec![
            WriteProtectionEntry {
                mode: ProtectionMode::Report,
                ..WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data".into()))
            },
            WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data\Critical".into())),
            WriteProtectionEntry {
                mode: ProtectionMode::Report,
                ..WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\Data\Critical\x".into()))
            },
        ],
        ..WriteProtection::default()
    };
    let c = wp.compile(&env(), &no_self());
    let d = c.evaluate_file(
        &file_req(admin(), r"C:\Data\Critical\x\a", FileOperation::Write),
        WindowState::default(),
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    assert_eq!(d.source, Some(ProtectionSource::Entry(1)));
}

#[test]
fn approved_set_protection() {
    let mut wp = WriteProtection::default();
    let c = wp.compile(&env(), &no_self());
    let w = WindowState::default();
    let mut req = file_req(
        admin(),
        r"C:\Program Files\Vendor\tool.exe",
        FileOperation::Write,
    );
    req.approved = true;
    let d = c.evaluate_file(&req, w, Mode::Enforce);
    assert_eq!(d.source, Some(ProtectionSource::ApprovedSet));
    assert_eq!(d.verdict, ProtectVerdict::Block);
    // Off outside enforce mode under `auto`.
    assert_eq!(c.evaluate_file(&req, w, Mode::Audit).source, None);
    // Creating a new file is not covered.
    let mut create = req.clone();
    create.operation = FileOperation::Create;
    assert_eq!(
        c.evaluate_file(&create, w, Mode::Enforce).verdict,
        ProtectVerdict::Allow
    );
    // Not approved, or outside the folders.
    let mut not = req.clone();
    not.approved = false;
    assert_eq!(
        c.evaluate_file(&not, w, Mode::Enforce).verdict,
        ProtectVerdict::Allow
    );
    let mut elsewhere = req.clone();
    elsewhere.path = r"C:\Users\alice\tool.exe".into();
    assert_eq!(
        c.evaluate_file(&elsewhere, w, Mode::Enforce).verdict,
        ProtectVerdict::Allow
    );
    // On always.
    wp.approved_set = ApprovedSet::On;
    let c = wp.compile(&env(), &no_self());
    assert_eq!(
        c.evaluate_file(&req, w, Mode::Audit).verdict,
        ProtectVerdict::Block
    );
    wp.approved_set = ApprovedSet::Off;
    let c = wp.compile(&env(), &no_self());
    assert_eq!(
        c.evaluate_file(&req, w, Mode::Enforce).verdict,
        ProtectVerdict::Allow
    );
    assert!(ApprovedSet::Auto.active(Mode::Enforce));
}

#[test]
fn registry_protection_with_skip() {
    let wp = WriteProtection {
        entries: vec![WriteProtectionEntry {
            skip: vec!["@Cache*".into(), "Volatile".into()],
            ..WriteProtectionEntry::new(ProtectedTarget::RegistryKey(r"HKLM\SOFTWARE\App".into()))
        }],
        ..WriteProtection::default()
    };
    let e = env();
    let c = wp.compile(&e, &no_self());
    let w = WindowState::default();
    let run = |key: &str, value: Option<&str>, op| {
        c.evaluate_registry(
            &RegistryWriteRequest {
                actor: admin(),
                key: key.into(),
                value: value.map(str::to_owned),
                operation: op,
            },
            &e,
            w,
            Mode::Enforce,
        )
    };
    for op in [
        RegistryOperation::CreateSubkey,
        RegistryOperation::DeleteSubkey,
        RegistryOperation::RenameSubkey,
        RegistryOperation::SetSecurity,
    ] {
        assert_eq!(
            run(r"HKLM\SOFTWARE\App\Sub", None, op).verdict,
            ProtectVerdict::Block
        );
    }
    assert_eq!(
        run(
            r"HKLM\SOFTWARE\App",
            Some("Path"),
            RegistryOperation::SetValue
        )
        .verdict,
        ProtectVerdict::Block
    );
    assert_eq!(
        run(
            r"HKLM\SOFTWARE\App",
            Some("Path"),
            RegistryOperation::DeleteValue
        )
        .verdict,
        ProtectVerdict::Block
    );
    // The 32-bit view is covered too.
    assert_eq!(
        run(
            r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\App",
            Some("x"),
            RegistryOperation::SetValue
        )
        .verdict,
        ProtectVerdict::Block
    );
    // Skips.
    assert_eq!(
        run(
            r"HKLM\SOFTWARE\App",
            Some("CacheSize"),
            RegistryOperation::SetValue
        )
        .verdict,
        ProtectVerdict::Allow
    );
    assert_eq!(
        run(
            r"HKLM\SOFTWARE\App\Volatile\x",
            Some("v"),
            RegistryOperation::SetValue
        )
        .verdict,
        ProtectVerdict::Allow
    );
    // Deleting or renaming an ancestor key.
    let d = run(r"HKLM\SOFTWARE", None, RegistryOperation::DeleteSubkey);
    assert!(d.via_ancestor && d.verdict == ProtectVerdict::Block);
    assert_eq!(
        run(r"HKLM\SOFTWARE", Some("x"), RegistryOperation::SetValue).verdict,
        ProtectVerdict::Allow
    );
    // An unreadable key is folded as written and matches nothing.
    assert_eq!(
        run("bogus", None, RegistryOperation::SetValue).resource,
        "BOGUS"
    );
}

// ----------------------------------------------------------- read_protect

fn reader() -> Actor {
    let mut a = Actor::new(r"C:\Program Files\Vault\vault.exe");
    a.process.sha256 = Some(HASH.into());
    a
}

fn secret_rp() -> ReadProtection {
    ReadProtection {
        enabled: true,
        entries: vec![ReadProtectionEntry::new(r"C:\Secret")],
        trusted_readers: vec![TrustedProcess::new(Identity::Sha256(HASH.into()))],
    }
}

#[test]
fn acceptance_read_protected_folder() {
    let rp = secret_rp();
    let e = env();
    let d = rp.evaluate(
        &admin(),
        r"C:\Secret\secret.txt",
        ReadOperation::Read,
        &e,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    assert_eq!(d.entry, Some(0));
    assert_eq!(d.effective(), ProtectVerdict::Block);
    let d = rp.evaluate(
        &reader(),
        r"C:\Secret\secret.txt",
        ReadOperation::Read,
        &e,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    assert_eq!(d.trusted_reader, Some(0));
    // Never executable, even by the trusted reader.
    let d = rp.evaluate(
        &reader(),
        r"C:\Secret\run.exe",
        ReadOperation::Execute,
        &e,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Block);
    // Outside the folder.
    let d = rp.evaluate(
        &admin(),
        r"C:\Public\x.txt",
        ReadOperation::Read,
        &e,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    // Off by default.
    let off = ReadProtection {
        enabled: false,
        ..secret_rp()
    };
    let d = off.evaluate(
        &admin(),
        r"C:\Secret\secret.txt",
        ReadOperation::Read,
        &e,
        Mode::Enforce,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
    // Non-recursive entry.
    let mut rp = secret_rp();
    rp.entries[0].recursive = false;
    let d = rp.evaluate(
        &admin(),
        r"C:\Secret\a\b.txt",
        ReadOperation::Read,
        &e,
        Mode::Audit,
    );
    assert_eq!(d.verdict, ProtectVerdict::Allow);
}

#[test]
fn read_protection_lint() {
    let mut rp = secret_rp();
    rp.entries.push(ReadProtectionEntry::new(r"C:\Bad\*"));
    rp.trusted_readers
        .push(TrustedProcess::new(Identity::Updater(String::new())));
    let rules = [
        AllowRuleRef {
            id: "under".into(),
            path_pattern: r"C:\Secret\tools\*.exe".into(),
        },
        AllowRuleRef {
            id: "above".into(),
            path_pattern: r"C:\**".into(),
        },
        AllowRuleRef {
            id: "exact".into(),
            path_pattern: r"C:\Secret".into(),
        },
        AllowRuleRef {
            id: "elsewhere".into(),
            path_pattern: r"D:\Apps\*".into(),
        },
        AllowRuleRef {
            id: "macro".into(),
            path_pattern: "%BAD".into(),
        },
    ];
    let write = WriteProtection::default();
    let lint = rp.lint(&write, &rules);
    let conflicts: Vec<_> = lint
        .iter()
        .filter(|f| f.code == "execution_allowed_in_read_protected_path")
        .collect();
    assert_eq!(conflicts.len(), 3);
    assert!(conflicts[0].message.contains("`under`"));
    assert!(lint.iter().any(|f| f.code == "invalid_read_protected_path"));
    assert!(
        lint.iter()
            .any(|f| f.code == "read_protection_without_write_protection")
    );
    assert!(lint.iter().any(|f| f.code == "invalid_trusted_identity"));

    // Paired with write protection: no warning.
    let write = WriteProtection {
        entries: vec![
            WriteProtectionEntry::new(ProtectedTarget::Volume("Z:".into())),
            WriteProtectionEntry::new(ProtectedTarget::Path(r"C:\".into())),
        ],
        ..WriteProtection::default()
    };
    let lint = secret_rp().lint(&write, &[]);
    assert!(lint.is_empty(), "{lint:?}");
    // Disabled: no findings at all.
    let off = ReadProtection::default();
    assert!(off.lint(&write, &rules).is_empty());
}

// -------------------------------------------------------------------- fim

fn ev(kind: FimEventKind, path: &str) -> FimEvent {
    FimEvent::new(kind, path, 0)
}

fn monitor(rules: Vec<MonitorRule>) -> IntegrityMonitor {
    IntegrityMonitor {
        rules,
        ..IntegrityMonitor::default()
    }
}

#[test]
fn kinds_and_subjects() {
    assert_eq!(FimEventKind::ALL.len(), 16);
    let names: std::collections::BTreeSet<_> =
        FimEventKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(names.len(), 16);
    for k in FimEventKind::ALL {
        let json = serde_json::to_string(&k).unwrap();
        assert_eq!(json, format!("\"{}\"", k.as_str()));
        let _ = k.subject();
    }
    assert_eq!(FimEventKind::RegistrySet.subject(), Subject::Registry);
    assert_eq!(FimEventKind::ProcessStop.subject(), Subject::Process);
    assert_eq!(FimEventKind::AccountLogon.subject(), Subject::Account);
    assert_eq!(FimEventKind::AdsDelete.subject(), Subject::File);
    for (id, _) in ACCOUNT_EVENT_IDS {
        assert!(account_event_kind(*id).is_some());
    }
    for id in [4720, 4722, 4724, 4725, 4726, 4732, 4733, 4738] {
        assert_eq!(account_event_kind(id), Some(FimEventKind::AccountChange));
    }
    assert_eq!(account_event_kind(1), None);
}

#[test]
fn acceptance_acl_change_reported_with_sddl() {
    let m = monitor(vec![MonitorRule::include(r"C:\Data")]);
    let mut e = ev(FimEventKind::ModifyAcl, r"C:\Data\config.xml");
    e.before.sddl = Some("D:(A;;FA;;;BA)".into());
    e.after.sddl = Some("D:(A;;FA;;;BA)(A;;FA;;;WD)".into());
    e.before.owner = Some("S-1-5-32-544".into());
    e.after.owner = Some("S-1-5-32-544".into());
    e.before.attributes = Some(0x20);
    e.after.attributes = Some(0x21);
    e.before.size = Some(1);
    e.after.size = Some(2);
    e.after.sha256 = Some(HASH.into());
    let v = m.evaluate(&e, &env());
    assert!(v.report);
    assert_eq!(v.decided_by, DecidedBy::Path(Some(0)));
    let changed = e.changed_fields();
    let names: Vec<_> = changed.iter().map(|c| c.0).collect();
    assert_eq!(names, ["sddl", "attributes", "size", "sha256"]);
    assert_eq!(changed[0].1.as_deref(), Some("D:(A;;FA;;;BA)"));
    assert_eq!(changed[1].2.as_deref(), Some("0x00000021"));
}

#[test]
fn precedence_filter_over_everything() {
    let mut m = monitor(vec![
        MonitorRule::PathExclude {
            path: r"C:\Data".into(),
        },
        MonitorRule::include(r"C:\Data"),
    ]);
    m.filters.push(AdvancedFilter {
        action: FilterAction::Include,
        when: FilterExpr::Test {
            field: FilterField::Extension,
            op: FilterOp::Equals,
            value: "INI".into(),
        },
    });
    let e = env();
    let v = m.evaluate(&ev(FimEventKind::ModifyContent, r"C:\Data\a.ini"), &e);
    assert_eq!((v.report, v.decided_by), (true, DecidedBy::Filter(0)));
    // Without the filter the exclude wins over the include.
    let v = m.evaluate(&ev(FimEventKind::ModifyContent, r"C:\Data\a.txt"), &e);
    assert_eq!((v.report, v.decided_by), (false, DecidedBy::Exclude(0)));
}

#[test]
fn precedence_exclude_user_program_extension_path() {
    let rules = vec![
        MonitorRule::include(r"C:\Data"),
        MonitorRule::PathExclude {
            path: r"C:\Data\Temp".into(),
        },
        MonitorRule::UserExclude {
            user: "svc-backup".into(),
        },
        MonitorRule::ProgramExclude {
            program: ProgramMatch::Path("indexer.exe".into()),
        },
        MonitorRule::ExtensionInclude {
            extensions: vec!["xml".into(), "ini".into()],
        },
    ];
    let m = monitor(rules);
    let e = env();
    let mut x = ev(FimEventKind::ModifyContent, r"C:\Data\Temp\a.xml");
    x.user = Some("SVC-BACKUP".into());
    // Exclude beats user.
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Exclude(1));
    x.path = r"C:\Data\a.xml".into();
    x.process = Some(ProcessFacts::new(r"C:\x\indexer.exe"));
    // User beats program.
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::User(2));
    x.user = Some("alice".into());
    // Program beats extension.
    x.path = r"C:\Data\a.bin".into();
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Program(Some(3)));
    x.process = Some(ProcessFacts::new(r"C:\x\notepad.exe"));
    // Extension beats path.
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Extension);
    x.path = r"C:\Data\noext".into();
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Extension);
    x.path = r"C:\Data\a.XML".into();
    let v = m.evaluate(&x, &e);
    assert_eq!((v.report, v.decided_by), (true, DecidedBy::Path(Some(0))));
    x.path = r"C:\Other\a.xml".into();
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Path(None));
}

#[test]
fn longest_path_wins_and_rule_events() {
    let m = monitor(vec![
        MonitorRule::PathInclude {
            path: r"C:\Data".into(),
            recursive: true,
            events: vec![FimEventKind::Delete],
        },
        MonitorRule::PathInclude {
            path: r"C:\Data\Config".into(),
            recursive: true,
            events: vec![FimEventKind::ModifyContent],
        },
        MonitorRule::PathInclude {
            path: r"C:\Data\*\Deep".into(),
            recursive: false,
            events: Vec::new(),
        },
        MonitorRule::PathInclude {
            path: r"C:\Data\Config".into(),
            recursive: true,
            events: vec![FimEventKind::Delete],
        },
    ]);
    let e = env();
    let v = m.evaluate(
        &ev(FimEventKind::ModifyContent, r"C:\Data\Config\a.xml"),
        &e,
    );
    assert_eq!((v.report, v.decided_by), (true, DecidedBy::Path(Some(1))));
    let v = m.evaluate(&ev(FimEventKind::Delete, r"C:\Data\Config\a.xml"), &e);
    assert_eq!((v.report, v.decided_by), (false, DecidedBy::Path(Some(1))));
    let v = m.evaluate(&ev(FimEventKind::ModifyContent, r"C:\Data\a.xml"), &e);
    assert_eq!((v.report, v.decided_by), (false, DecidedBy::Path(Some(0))));
    let v = m.evaluate(&ev(FimEventKind::ModifyAcl, r"C:\Data\x\Deep"), &e);
    assert!(v.report);
    let v = m.evaluate(&ev(FimEventKind::ModifyAcl, r"C:\Data\x\Deep\y"), &e);
    assert_eq!(v.decided_by, DecidedBy::Path(Some(0)));
}

#[test]
fn program_include_and_identity() {
    let m = monitor(vec![
        MonitorRule::include(r"C:\Data"),
        MonitorRule::ProgramInclude {
            program: ProgramMatch::Path(r"C:\Tools\*.exe".into()),
        },
        MonitorRule::ProgramInclude {
            program: ProgramMatch::Identity(Identity::Sha256(HASH.into())),
        },
    ]);
    let e = env();
    let mut x = ev(FimEventKind::Create, r"C:\Data\a");
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::Program(None));
    x.process = Some(ProcessFacts::new(r"c:\tools\edit.exe"));
    assert!(m.evaluate(&x, &e).report);
    let mut p = ProcessFacts::new(r"C:\Elsewhere\x.exe");
    assert!(
        !m.evaluate(
            &FimEvent {
                process: Some(p.clone()),
                ..x.clone()
            },
            &e
        )
        .report
    );
    p.sha256 = Some(HASH.into());
    x.process = Some(p);
    assert!(m.evaluate(&x, &e).report);
}

#[test]
fn excluded_processes_and_account_events() {
    let mut m = monitor(vec![MonitorRule::include(r"C:\Data")]);
    m.excluded_processes
        .push(TrustedProcess::new(Identity::Updater("backup".into())));
    m.events.push(FimEventKind::AccountChange);
    let e = env();
    let mut x = ev(FimEventKind::Delete, r"C:\Data\a");
    let mut p = ProcessFacts::new(r"C:\b.exe");
    p.updater = Some("backup".into());
    x.process = Some(p);
    assert_eq!(m.evaluate(&x, &e).decided_by, DecidedBy::ExcludedProcess(0));

    let mut acct = FimEvent::new(FimEventKind::AccountChange, "", 0);
    acct.event_id = Some(4720);
    acct.target_account = Some("eve".into());
    let v = m.evaluate(&acct, &e);
    assert_eq!((v.report, v.decided_by), (true, DecidedBy::Kind));
    let logon = FimEvent::new(FimEventKind::AccountLogon, "", 0);
    assert!(!m.evaluate(&logon, &e).report);
    assert!(!m.evaluate(&FimEvent::default(), &e).report);
}

#[test]
fn registry_and_process_paths() {
    let m = monitor(vec![
        MonitorRule::include(r"HKLM\SOFTWARE\App"),
        MonitorRule::PathInclude {
            path: r"C:\Tools".into(),
            recursive: true,
            events: vec![FimEventKind::ProcessStart],
        },
        MonitorRule::include("HKXX\\bad"),
        MonitorRule::include("%NOPE%\\x"),
    ]);
    let e = env();
    let mut x = ev(
        FimEventKind::RegistrySet,
        r"\REGISTRY\MACHINE\SOFTWARE\App\Sub",
    );
    x.registry_value = Some("v".into());
    assert!(m.evaluate(&x, &e).report);
    let x = ev(FimEventKind::RegistryDelete, "bogus-key");
    assert!(!m.evaluate(&x, &e).report);
    let x = ev(FimEventKind::ProcessStart, r"C:\Tools\a.exe");
    assert!(m.evaluate(&x, &e).report);
    assert_eq!(m.compile(&e).rules().len(), 4);
}

#[test]
fn advanced_filter_operators() {
    let mut x = ev(FimEventKind::Rename, r"C:\Data\Report.Docx:zone");
    x.new_path = Some(r"C:\Data\b.docx".into());
    x.registry_value = Some("Val".into());
    let mut p = ProcessFacts::new(r"C:\app.exe");
    p.publisher = Some("Pub".into());
    x.process = Some(p);
    x.user = Some("alice".into());
    x.after.size = Some(500);
    x.target_account = Some("bob".into());
    let t = |field, op, value: &str| {
        FilterExpr::Test {
            field,
            op,
            value: value.into(),
        }
        .matches(&x)
    };
    assert!(t(FilterField::Kind, FilterOp::Equals, "rename"));
    assert!(t(FilterField::Path, FilterOp::Contains, "report"));
    assert!(t(FilterField::NewPath, FilterOp::EndsWith, ".DOCX"));
    assert!(t(FilterField::Extension, FilterOp::Equals, "docx"));
    assert!(t(FilterField::Stream, FilterOp::Equals, "zone"));
    assert!(t(FilterField::RegistryValue, FilterOp::StartsWith, "v"));
    assert!(t(FilterField::Program, FilterOp::Glob, r"C:\*.exe"));
    assert!(t(FilterField::Publisher, FilterOp::NotEquals, "other"));
    assert!(t(FilterField::User, FilterOp::Equals, "ALICE"));
    assert!(t(FilterField::Size, FilterOp::GreaterThan, "100"));
    assert!(!t(FilterField::Size, FilterOp::LessThan, "100"));
    assert!(!t(FilterField::Size, FilterOp::LessThan, "abc"));
    assert!(t(FilterField::TargetAccount, FilterOp::Equals, "bob"));
    let empty = FimEvent::default();
    let absent = |op| {
        FilterExpr::Test {
            field: FilterField::User,
            op,
            value: "x".into(),
        }
        .matches(&empty)
    };
    assert!(absent(FilterOp::NotEquals));
    assert!(!absent(FilterOp::Equals));
    assert_eq!(empty.field(FilterField::Kind), None);
    assert_eq!(empty.field(FilterField::Program), None);

    let yes = FilterExpr::All(vec![]);
    let no = FilterExpr::Any(vec![]);
    assert!(yes.matches(&x));
    assert!(!no.matches(&x));
    assert!(FilterExpr::Not(Box::new(no.clone())).matches(&x));
    assert!(FilterExpr::Any(vec![no, yes.clone()]).matches(&x));
    assert!(!FilterExpr::All(vec![yes, FilterExpr::Any(vec![])]).matches(&x));

    let mut m = monitor(vec![MonitorRule::include(r"C:\Data")]);
    m.filters.push(AdvancedFilter {
        action: FilterAction::Exclude,
        when: FilterExpr::Test {
            field: FilterField::User,
            op: FilterOp::Equals,
            value: "alice".into(),
        },
    });
    let v = m.evaluate(&x, &env());
    assert_eq!((v.report, v.decided_by), (false, DecidedBy::Filter(0)));
}

#[test]
fn fim_lint_and_hashing() {
    let m = IntegrityMonitor {
        rules: vec![
            MonitorRule::include(" "),
            MonitorRule::include("%NOPE%"),
            MonitorRule::include(r"C:\Data\Rep*"),
            MonitorRule::PathExclude {
                path: r"C:\Users\*\**\x".into(),
            },
            MonitorRule::ExtensionInclude {
                extensions: vec![".ini".into()],
            },
            MonitorRule::ExtensionInclude {
                extensions: vec!["ini".into()],
            },
            MonitorRule::ProgramInclude {
                program: ProgramMatch::Path(String::new()),
            },
            MonitorRule::ProgramExclude {
                program: ProgramMatch::Identity(Identity::Updater("u".into())),
            },
            MonitorRule::UserExclude { user: "u".into() },
        ],
        events: vec![FimEventKind::AccountLogon],
        volume: VolumeControl {
            coalesce_window_ms: 0,
            ..VolumeControl::default()
        },
        excluded_processes: vec![TrustedProcess::new(Identity::Sha256("x".into()))],
        hash_max_size_kib: Some(1),
        ..IntegrityMonitor::default()
    };
    let codes: Vec<_> = m
        .lint()
        .iter()
        .map(|f| (f.code, f.location.clone()))
        .collect();
    let just: Vec<_> = codes.iter().map(|c| c.0).collect();
    assert_eq!(
        just,
        [
            "invalid_monitor_path",
            "invalid_monitor_path",
            "invalid_monitor_path",
            "invalid_extension",
            "invalid_program",
            "fim_volume_control_disabled",
            "account_audit_prerequisite",
            "invalid_trusted_identity",
        ]
    );
    let c = m.compile(&env());
    assert!(c.should_hash(1024));
    assert!(!c.should_hash(1025));
    assert!(!IntegrityMonitor::default().compile(&env()).should_hash(0));
    let d = VolumeControl::default();
    assert_eq!(
        (
            d.coalesce_window_ms,
            d.max_events_per_minute,
            d.queue_capacity
        ),
        (2000, 6000, 4096)
    );
    assert_eq!(ObjectState::default().size, None);
}

#[test]
fn builtin_packs() {
    let e = env();
    for pack in [
        BuiltinPack::MinimalSystem,
        BuiltinPack::Autostart,
        BuiltinPack::BrowserProtection,
        BuiltinPack::PalisadeSelf,
    ] {
        let rules = pack_rules(pack);
        assert!(!rules.is_empty(), "{pack:?}");
        let m = IntegrityMonitor {
            packs: vec![pack],
            ..IntegrityMonitor::default()
        };
        assert_eq!(m.effective_rules().len(), rules.len());
        assert!(m.lint().is_empty(), "{pack:?}: {:?}", m.lint());
    }
    let all = IntegrityMonitor {
        packs: vec![
            BuiltinPack::MinimalSystem,
            BuiltinPack::Autostart,
            BuiltinPack::BrowserProtection,
            BuiltinPack::PalisadeSelf,
        ],
        ..IntegrityMonitor::default()
    };
    let c = all.compile(&e);
    let startup = format!(
        "{}\\x.lnk",
        super::os_ids::USER_STARTUP.replace("%APPDATA%", r"C:\Users\alice\AppData\Roaming")
    );
    let hits = [
        (
            FimEventKind::ModifyContent,
            r"C:\Windows\System32\drivers\etc\hosts",
        ),
        (FimEventKind::Create, r"C:\Windows\System32\Tasks\Evil"),
        (FimEventKind::Create, startup.as_str()),
        (
            FimEventKind::RegistrySet,
            r"HKLM\SYSTEM\CurrentControlSet\Services\evil",
        ),
        (
            FimEventKind::RegistrySet,
            crate::containment_access::os_ids::HKLM_RUN,
        ),
        (
            FimEventKind::RegistrySet,
            r"HKLM\SOFTWARE\Policies\Browser\ExtensionInstallForcelist",
        ),
        (
            FimEventKind::Create,
            r"C:\Users\alice\AppData\Local\Vendor\Browser\User Data\Default\Extensions\abc",
        ),
        (
            FimEventKind::Delete,
            r"C:\Program Files\Palisade\palisade-agent.exe",
        ),
        (
            FimEventKind::ModifyContent,
            r"C:\Windows\System32\ntoskrnl.exe",
        ),
    ];
    for (kind, path) in hits {
        assert!(c.evaluate(&ev(kind, path), &e).report, "{path}");
    }
    assert!(
        !c.evaluate(&ev(FimEventKind::Create, r"C:\Users\alice\doc.txt"), &e)
            .report
    );
}

// ------------------------------------------------------- content_tracking

#[test]
fn encoding_detection() {
    use super::content_tracking::DetectedEncoding as D;
    use super::content_tracking::EncodingSetting as S;
    assert_eq!(decode(b"abc", S::Auto), (D::Ascii, Some("abc".into())));
    assert_eq!(decode("é".as_bytes(), S::Auto), (D::Utf8, Some("é".into())));
    assert_eq!(
        decode(b"\xEF\xBB\xBFabc", S::Auto),
        (D::Utf8, Some("abc".into()))
    );
    assert_eq!(decode(b"\xEF\xBB\xBF\xFF", S::Auto).0, D::Binary);
    assert_eq!(
        decode(b"\xFF\xFEa\0b\0", S::Auto),
        (D::Utf16Le, Some("ab".into()))
    );
    assert_eq!(
        decode(b"\xFE\xFF\0a\0b", S::Auto),
        (D::Utf16Be, Some("ab".into()))
    );
    assert_eq!(
        decode(b"a\0b\0c\0", S::Auto),
        (D::Utf16Le, Some("abc".into()))
    );
    assert_eq!(
        decode(b"\0a\0b\0c", S::Auto),
        (D::Utf16Be, Some("abc".into()))
    );
    assert_eq!(decode(b"\x00\x01\x02\xFF\x00", S::Auto).0, D::Binary);
    assert_eq!(decode(b"a\0b", S::Auto).0, D::Binary);
    assert_eq!(decode(b"\xFF\xFEa", S::Auto).0, D::Binary);
    assert_eq!(decode(b"\xFF\xFE\0\0", S::Auto).0, D::Binary);
    assert_eq!(decode(b"\xFF\xFE\x00\xD8", S::Auto).0, D::Binary);
    assert_eq!(decode(b"abc", S::Ascii), (D::Ascii, Some("abc".into())));
    assert_eq!(decode("é".as_bytes(), S::Ascii).0, D::Binary);
    assert_eq!(decode(b"abc", S::Utf8), (D::Utf8, Some("abc".into())));
    assert_eq!(decode(b"\xFF", S::Utf8).0, D::Binary);
    assert_eq!(decode(b"a\0b\0", S::Utf16), (D::Utf16Le, Some("ab".into())));
    assert_eq!(
        decode(b"\xFE\xFF\0a", S::Utf16),
        (D::Utf16Be, Some("a".into()))
    );
    assert_eq!(
        decode(b"\xFF\xFEa\0", S::Utf16),
        (D::Utf16Le, Some("a".into()))
    );
    for d in [D::Ascii, D::Utf8, D::Utf16Le, D::Utf16Be, D::Binary] {
        assert_eq!(
            serde_json::to_string(&d).unwrap(),
            format!("\"{}\"", d.as_str())
        );
    }
}

fn tracking() -> CompiledTracking {
    ContentTracking {
        entries: vec![
            TrackedEntry {
                include_patterns: vec!["*.xml".into(), r"conf\*.ini".into()],
                exclude_patterns: vec!["secret*.xml".into()],
                ..TrackedEntry::new(r"C:\App")
            },
            TrackedEntry {
                recursive: false,
                ..TrackedEntry::new(r"C:\Flat")
            },
            TrackedEntry::new(r"C:\Single\one.cfg"),
            TrackedEntry::new(r"C:\Bad\*"),
        ],
        ..ContentTracking::default()
    }
    .compile(&env())
}

#[test]
fn tracked_paths() {
    let t = tracking();
    assert_eq!(t.entry_for(r"C:\App\config.xml"), Some(0));
    assert!(t.tracks(r"C:\App\deep\x\config.XML"));
    assert!(t.tracks(r"C:\App\conf\a.ini"));
    assert!(!t.tracks(r"C:\App\other\a.ini"));
    assert!(!t.tracks(r"C:\App\secret-keys.xml"));
    assert!(!t.tracks(r"C:\App\a.txt"));
    assert!(t.tracks(r"C:\Flat\a.txt"));
    assert!(!t.tracks(r"C:\Flat\sub\a.txt"));
    assert_eq!(t.entry_for(r"C:\Single\one.cfg"), Some(2));
    assert!(!t.tracks(r"C:\Elsewhere\a.xml"));
    assert_eq!(t.max_bytes, 1000 * 1024);
    assert_eq!(t.max_versions, 200);
    use super::content_tracking::DetectedEncoding as D;
    assert_eq!(t.mode_for(10, D::Utf8), TrackMode::Content);
    assert_eq!(t.mode_for(10, D::Binary), TrackMode::HashOnly);
    assert_eq!(t.mode_for(t.max_bytes + 1, D::Ascii), TrackMode::HashOnly);
    assert_eq!(DEFAULT_MAX_FILE_SIZE_KIB, 1000);
    assert_eq!(DEFAULT_MAX_VERSIONS, 200);
}

#[test]
fn tracking_lint() {
    let ct = ContentTracking {
        entries: vec![TrackedEntry::new(r"C:\Bad\*"), TrackedEntry::new("rel")],
        max_file_size_kib: 0,
        max_versions: 1,
        ..ContentTracking::default()
    };
    let codes: Vec<_> = ct.lint().iter().map(|f| f.code).collect();
    assert_eq!(
        codes,
        [
            "invalid_tracked_base",
            "invalid_tracked_base",
            "max_versions_too_small",
            "content_never_uploaded"
        ]
    );
}

#[test]
fn serde_defaults_and_unexpandable_self_protection() {
    let ct: ContentTracking =
        serde_json::from_str(r#"{"entries": [{"path": "C:\\App"}]}"#).unwrap();
    assert!(ct.entries[0].recursive);
    assert_eq!(ct.max_file_size_kib, DEFAULT_MAX_FILE_SIZE_KIB);
    assert_eq!(ct.max_versions, DEFAULT_MAX_VERSIONS);
    assert!(ct.lint().is_empty());
    let rp: ReadProtection =
        serde_json::from_str(r#"{"enabled": true, "entries": [{"path": "C:\\S"}]}"#).unwrap();
    assert!(rp.entries[0].recursive);
    // Without the macros' values the file defaults cannot be expanded and
    // are left out; the registry keys still compile.
    let c =
        WriteProtection::default().compile(&Environment::default(), &SelfProtection::defaults(&[]));
    assert!(!c.is_protected(r"C:\Program Files\Palisade\x.exe"));
}
