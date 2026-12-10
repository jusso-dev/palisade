use serde_json::json;

use super::*;
use crate::apps::fixture::{at, device};

const ADMINS: &str = "S-1-5-32-544";
const SYSTEM: &str = "S-1-5-18";
const ALICE: &str = "S-1-5-21-1-2-3-1001";

fn ace(kind: AceKind, sid: &str, mask: u32) -> Ace {
    Ace {
        kind,
        sid: sid.to_owned(),
        mask,
        inherited: false,
        inherit_only: false,
        object_inherit: true,
        container_inherit: true,
        condition: None,
    }
}

fn allow(sid: &str, mask: u32) -> Ace {
    ace(AceKind::Allow, sid, mask)
}

fn deny(sid: &str, mask: u32) -> Ace {
    ace(AceKind::Deny, sid, mask)
}

/// A folder as the OS creates one below the Windows folder: administrators
/// and SYSTEM full control, users read and execute.
fn locked(owner: &str) -> SecurityDescriptor {
    SecurityDescriptor {
        owner: Some(owner.to_owned()),
        dacl: Some(vec![
            allow(ADMINS, FILE_ALL_ACCESS),
            allow(SYSTEM, FILE_ALL_ACCESS),
            allow(SID_USERS, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        ]),
        protected: false,
        integrity: None,
    }
}

/// A folder made at a drive root: users may add files and folders.
fn root_folder() -> SecurityDescriptor {
    let mut sd = locked(ADMINS);
    if let Some(d) = sd.dacl.as_mut() {
        d.push(allow(
            SID_USERS,
            FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_GENERIC_READ,
        ));
    }
    sd
}

fn alice() -> Principal {
    Principal {
        name: "HOST\\alice".to_owned(),
        sid: ALICE.to_owned(),
        groups: vec![
            SID_USERS.to_owned(),
            SID_INTERACTIVE.to_owned(),
            SID_AUTHENTICATED_USERS.to_owned(),
        ],
        integrity: IntegrityLevel::Medium,
    }
}

fn scan(folders: Vec<(&str, SecurityDescriptor)>) -> AclScan {
    let mut principals = Principal::standard(None);
    principals.push(alice());
    AclScan {
        host: device(1),
        at: at(0),
        kind: ScanKind::Full,
        variables: [("PROGRAMFILES".to_owned(), r"C:\Program Files".to_owned())].into(),
        principals,
        folders: folders
            .into_iter()
            .map(|(p, sd)| FolderAcl {
                path: p.to_owned(),
                sd,
            })
            .collect(),
    }
}

fn doc(rules: &[(&str, &str, &str, &str)]) -> PolicyDocument {
    // (id suffix, field, operator, value)
    let rules: Vec<_> = rules
        .iter()
        .map(|(n, field, op, value)| {
            json!({"id": format!("01936b2e-8c4a-7b3d-9f21-0a1b2c3e{n}"), "name": format!("rule {n}"),
                   "object_types": ["executable"],
                   "match": {"criterion": {"field": field, "operator": op, "values": [value]}},
                   "action": {"type": "allow"}})
        })
        .collect();
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Allow", "kind": "allowlist",
                       "rules": rules}],
    });
    PolicyDocument::from_json(&v.to_string()).unwrap()
}

#[test]
fn generic_rights_map_to_file_rights() {
    assert_eq!(map_generic(GENERIC_ALL), FILE_ALL_ACCESS);
    assert_eq!(map_generic(GENERIC_WRITE), FILE_GENERIC_WRITE);
    assert_ne!(map_generic(GENERIC_WRITE) & FILE_ADD_FILE, 0);
    assert_eq!(map_generic(GENERIC_READ) & FILE_ADD_FILE, 0);
    assert_eq!(map_generic(DELETE), DELETE);
}

#[test]
fn locked_folder_grants_users_nothing_dangerous() {
    let a = effective_access(&locked(ADMINS), &alice());
    for r in Right::ON_FOLDER {
        assert!(!a.has(r.mask()), "{r:?}");
    }
    assert!(a.has(FILE_READ_DATA));
}

#[test]
fn users_ace_makes_a_folder_writable_and_names_the_ace() {
    let a = effective_access(&root_folder(), &alice());
    assert!(a.has(FILE_ADD_FILE));
    assert!(!a.has(WRITE_DAC));
    match a.sources.get(&FILE_ADD_FILE) {
        Some(Grant::Ace { index, sid, .. }) => {
            assert_eq!(*index, 3);
            assert_eq!(sid, SID_USERS);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn deny_before_allow_wins_and_allow_before_deny_wins() {
    let mut sd = root_folder();
    if let Some(d) = sd.dacl.as_mut() {
        d.insert(0, deny(SID_USERS, FILE_ADD_FILE));
    }
    let a = effective_access(&sd, &alice());
    assert!(!a.has(FILE_ADD_FILE));
    assert!(a.has(FILE_ADD_SUBDIRECTORY));

    // Canonical order puts deny first; a non-canonical allow first still
    // grants, as an access check reads ACEs in order.
    let mut sd = root_folder();
    if let Some(d) = sd.dacl.as_mut() {
        d.push(deny(SID_USERS, FILE_ADD_FILE));
    }
    assert!(effective_access(&sd, &alice()).has(FILE_ADD_FILE));
}

#[test]
fn deny_only_admin_sid_denies_but_never_grants() {
    let mut p = alice();
    p.groups.push(ADMINS.to_owned());
    // Admins full control: not granted to a filtered token.
    let a = effective_access(&locked(ADMINS), &p);
    assert!(!a.has(FILE_ADD_FILE));
    // A deny for administrators still applies.
    let mut sd = root_folder();
    if let Some(d) = sd.dacl.as_mut() {
        d.insert(0, deny(ADMINS, FILE_ADD_FILE));
    }
    assert!(!effective_access(&sd, &p).has(FILE_ADD_FILE));
}

#[test]
fn inherit_only_and_creator_owner_aces_do_not_apply_to_the_folder() {
    let mut sd = locked(ADMINS);
    if let Some(d) = sd.dacl.as_mut() {
        let mut io = allow(SID_USERS, FILE_ALL_ACCESS);
        io.inherit_only = true;
        d.push(io);
        d.push(allow(SID_CREATOR_OWNER, FILE_ALL_ACCESS));
    }
    let a = effective_access(&sd, &alice());
    assert!(!a.has(FILE_ADD_FILE));
    let s = folder_safety(
        &scan(vec![]),
        &FolderAcl {
            path: r"C:\X".into(),
            sd: sd.clone(),
        },
    );
    assert!(s.creator_owner_grants);
    assert!(!s.writable);
}

#[test]
fn owner_gets_write_dac_unless_owner_rights_restricts_it() {
    let sd = locked(ALICE);
    let a = effective_access(&sd, &alice());
    assert!(a.has(WRITE_DAC));
    assert!(matches!(
        a.sources.get(&WRITE_DAC),
        Some(Grant::Owner { .. })
    ));

    let mut sd = locked(ALICE);
    if let Some(d) = sd.dacl.as_mut() {
        d.push(allow(SID_OWNER_RIGHTS, FILE_GENERIC_READ));
    }
    assert!(!effective_access(&sd, &alice()).has(WRITE_DAC));
}

#[test]
fn null_dacl_grants_everything_and_empty_dacl_nothing() {
    let null = SecurityDescriptor {
        owner: None,
        dacl: None,
        protected: false,
        integrity: None,
    };
    let a = effective_access(&null, &alice());
    assert!(a.has(FILE_ADD_FILE) && a.has(WRITE_DAC));
    assert_eq!(a.sources.get(&FILE_ADD_FILE), Some(&Grant::NullDacl));
    let empty = SecurityDescriptor {
        dacl: Some(Vec::new()),
        ..null
    };
    assert_eq!(effective_access(&empty, &alice()).granted, 0);
}

#[test]
fn high_integrity_label_blocks_write_up() {
    let mut sd = root_folder();
    sd.integrity = Some(IntegrityLabel {
        level: IntegrityLevel::High,
        no_write_up: true,
    });
    let a = effective_access(&sd, &alice());
    assert!(!a.has(FILE_ADD_FILE));
    assert!(a.has(FILE_READ_DATA));
    assert!(!a.sources.contains_key(&FILE_ADD_FILE));
    // A low-integrity token cannot write to an unlabelled (medium) folder.
    let mut low = alice();
    low.integrity = IntegrityLevel::Low;
    assert!(!effective_access(&root_folder(), &low).has(FILE_ADD_FILE));
}

#[test]
fn conditional_aces_are_best_effort() {
    let mut sd = locked(ADMINS);
    if let Some(d) = sd.dacl.as_mut() {
        let mut c = ace(AceKind::AllowConditional, SID_USERS, FILE_ADD_FILE);
        c.condition = Some("(Member_of {SID(BA)})".into());
        d.push(c);
    }
    let a = effective_access(&sd, &alice());
    assert!(a.conditional);
    assert!(!a.has(FILE_ADD_FILE));
    assert_ne!(a.maybe & FILE_ADD_FILE, 0);

    // A conditional deny never protects.
    let mut sd = root_folder();
    if let Some(d) = sd.dacl.as_mut() {
        d.insert(0, ace(AceKind::DenyConditional, SID_USERS, FILE_ADD_FILE));
    }
    assert!(effective_access(&sd, &alice()).has(FILE_ADD_FILE));
}

#[test]
fn acceptance_tools_folder_writable_by_users_is_user_writable_and_ism_1392_ineffective() {
    let s = scan(vec![
        (r"C:\", locked(SYSTEM)),
        (r"C:\Tools", root_folder()),
        (r"C:\Program Files", locked(SYSTEM)),
        (r"C:\Program Files\App", locked(SYSTEM)),
    ]);
    let d = doc(&[
        ("0001", "path.full", "wildcard", r"C:\Tools\*"),
        ("0002", "path.full", "wildcard", r"%PROGRAMFILES%\App\*"),
        ("0003", "hash.sha256", "equals", &"ab".repeat(32)),
    ]);
    let report = assess(&d, std::slice::from_ref(&s));
    assert_eq!(report.rules.len(), 2, "the hash rule is no path rule");
    let tools = &report.rules[0];
    assert_eq!(tools.name, "rule 0001");
    assert_eq!(tools.verdict, Verdict::UserWritable);
    let h = &tools.hosts[0];
    assert_eq!(h.folder.as_deref(), Some(r"C:\Tools"));
    let e = h.exposure.as_ref().unwrap();
    assert!(e.rights.contains(&Right::AddFile));
    assert!(matches!(&e.grant, Grant::Ace { sid, index: 3, .. } if sid == SID_USERS));
    assert!(h.note.contains(r"C:\Tools"));

    let app = &report.rules[1];
    assert_eq!(app.verdict, Verdict::Safe);
    assert_eq!(app.hosts[0].root.as_deref(), Some(r"C:\Program Files\App"));

    let ism = ism_inputs(&report);
    assert_eq!(ism[0].control, "ISM-1392");
    assert_eq!(ism[0].effectiveness, Effectiveness::Ineffective);
    assert_eq!(ism[0].evidence.len(), 1);
    assert_eq!(ism[1].control, "ISM-1746");
    assert_eq!(ism[1].effectiveness, Effectiveness::Effective);
    assert_eq!(report.counts.get(&Verdict::UserWritable), Some(&1));
    assert_eq!(report.counts.get(&Verdict::Safe), Some(&1));
}

#[test]
fn writable_subfolder_below_a_rule_root_is_found() {
    let s = scan(vec![
        (r"C:\Apps", locked(SYSTEM)),
        (r"C:\Apps\Vendor\cache", root_folder()),
    ]);
    let d = doc(&[("0001", "path.full", "wildcard", r"C:\Apps\*")]);
    let r = assess(&d, &[s]);
    assert_eq!(r.rules[0].verdict, Verdict::UserWritable);
    assert_eq!(
        r.rules[0].hosts[0].folder.as_deref(),
        Some(r"C:\Apps\Vendor\cache")
    );
}

#[test]
fn acl_changeable_folder_fails_ism_1746() {
    let mut sd = locked(SYSTEM);
    if let Some(d) = sd.dacl.as_mut() {
        d.push(allow(SID_AUTHENTICATED_USERS, WRITE_DAC));
    }
    let s = scan(vec![(r"C:\Apps", sd)]);
    let d = doc(&[("0001", "path.directory", "equals", r"C:\Apps")]);
    let r = assess(&d, &[s]);
    assert_eq!(r.rules[0].verdict, Verdict::AclChangeable);
    assert!(r.rules[0].hosts[0].acl_changeable);
    let ism = ism_inputs(&r);
    assert_eq!(ism[0].effectiveness, Effectiveness::Effective);
    assert_eq!(ism[1].effectiveness, Effectiveness::Ineffective);
}

#[test]
fn parent_delete_child_counts_as_writable() {
    let mut parent = locked(SYSTEM);
    if let Some(d) = parent.dacl.as_mut() {
        d.push(allow(SID_USERS, FILE_DELETE_CHILD));
    }
    let s = scan(vec![
        (r"C:\Apps", parent),
        (r"C:\Apps\Tool", locked(SYSTEM)),
    ]);
    let f = folder_safety(&s, &s.folders[1]);
    assert!(f.writable);
    assert!(
        f.exposures
            .iter()
            .any(|e| e.rights.contains(&Right::ParentDeleteChild))
    );
}

#[test]
fn unscanned_root_or_unknown_variable_is_unknown_never_safe() {
    let s = scan(vec![(r"C:\Other", locked(SYSTEM))]);
    let d = doc(&[
        ("0001", "path.full", "wildcard", r"C:\Apps\*"),
        ("0002", "path.full", "wildcard", r"%NOSUCHVAR%\x\*"),
    ]);
    let r = assess(&d, &[s]);
    assert!(r.rules.iter().all(|x| x.verdict == Verdict::Unknown));
    // No scans at all.
    let r = assess(&d, &[]);
    assert!(r.rules.iter().all(|x| x.verdict == Verdict::Unknown));
    assert_eq!(ism_inputs(&r)[0].effectiveness, Effectiveness::Effective);
}

#[test]
fn unknown_verdict_makes_ism_not_assessed() {
    let s = scan(vec![]);
    let d = doc(&[("0001", "path.full", "wildcard", r"C:\Apps\*")]);
    let ism = ism_inputs(&assess(&d, &[s]));
    assert_eq!(ism[0].effectiveness, Effectiveness::NotAssessed);
    assert_eq!(ism[1].effectiveness, Effectiveness::NotAssessed);
}

#[test]
fn path_roots_from_each_operator() {
    let c = |field: Field, operator: Operator| -> Criterion {
        serde_json::from_value(json!({"field": field, "operator": operator, "values": ["x"]}))
            .unwrap()
    };
    let w = c(Field::PathFull, Operator::Wildcard);
    assert_eq!(path_root(&w, r"C:\Tools\*").as_deref(), Some(r"C:\Tools"));
    assert_eq!(
        path_root(&w, r"C:\Tools\a*\b.exe").as_deref(),
        Some(r"C:\Tools")
    );
    assert_eq!(path_root(&w, r"*\x.exe"), None);
    let e = c(Field::PathFull, Operator::Equals);
    assert_eq!(
        path_root(&e, r"C:\Tools\a.exe").as_deref(),
        Some(r"C:\Tools")
    );
    let d = c(Field::PathDirectory, Operator::Equals);
    assert_eq!(path_root(&d, r"C:\Tools\").as_deref(), Some(r"C:\Tools"));
    let s = c(Field::PathFull, Operator::StartsWith);
    assert_eq!(path_root(&s, r"C:\Tools").as_deref(), Some(r"C:\Tools"));
    let r = c(Field::PathFull, Operator::Regex);
    assert_eq!(
        path_root(&r, r"^C:\\Tools\\.*\.exe$").as_deref(),
        Some(r"C:\Tools")
    );
    let n = c(Field::PathFull, Operator::Contains);
    assert_eq!(path_root(&n, r"C:\Tools"), None);
}

#[test]
fn writable_paths_and_linter_dirs_are_sorted_and_unique() {
    let a = scan(vec![
        (r"C:\Zed", root_folder()),
        (r"C:\Tools", root_folder()),
        (r"C:\Locked", locked(SYSTEM)),
    ]);
    let mut b = a.clone();
    b.host = device(2);
    b.folders[1].path = r"c:\TOOLS".into();
    let w = writable_paths(&a);
    assert_eq!(
        w.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
        [r"C:\Tools", r"C:\Zed"]
    );
    assert_eq!(writable_dirs(&[a.clone(), b]), [r"C:\Tools", r"C:\Zed"]);
    let csv = writable_paths_csv(a.host, &w);
    assert!(csv.starts_with("\"host\",\"path\""));
    assert!(csv.contains(r#""C:\Tools""#));
}

#[test]
fn linter_flags_a_rule_on_a_writable_dir() {
    let s = scan(vec![(r"C:\Tools", root_folder())]);
    let facts = palisade_policy::analysis::Facts {
        writable_dirs: writable_dirs(&[s]),
        ..Default::default()
    };
    let d = doc(&[("0001", "path.full", "wildcard", r"C:\Tools\*")]);
    let findings = palisade_policy::analysis::analyse(
        &d,
        &facts,
        palisade_policy::model::Timestamp(1_793_491_200),
    );
    assert!(
        findings
            .iter()
            .any(|f| f.code == palisade_policy::analysis::FindingCode::UserWritablePathAllow)
    );
}

#[test]
fn broad_windir_allow_needs_known_writable_exceptions() {
    let v = json!({
        "schema_version": "1.0.0",
        "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "P", "revision": 1,
                   "mode": "enforce", "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]},
        "rule_sets": [{"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001", "name": "Mixed", "kind": "mixed",
            "rules": [
                {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001", "name": "Windows", "object_types": ["executable"],
                 "match": {"all": [
                    {"criterion": {"field": "path.full", "operator": "wildcard", "values": ["%WINDIR%\\*"]}},
                    {"criterion": {"field": "path.full", "operator": "not_wildcard", "values": ["%WINDIR%\\Temp\\*"]}}]},
                 "action": {"type": "allow"}},
                {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0002", "name": "No tasks", "object_types": ["executable"],
                 "match": {"criterion": {"field": "path.full", "operator": "wildcard",
                    "values": ["%WINDIR%\\System32\\Tasks\\*"]}},
                 "action": {"type": "deny"}},
                {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0003", "name": "No crypto", "object_types": ["executable"],
                 "match": {"criterion": {"field": "path.full", "operator": "wildcard",
                    "values": ["C:\\Windows\\System32\\Platform\\Crypto\\RSA\\MachineKeys\\*"]}},
                 "action": {"type": "deny"}}]}],
    });
    let doc = PolicyDocument::from_json(&v.to_string()).unwrap();
    let missing = missing_system_exceptions(&doc);
    let folders: Vec<&str> = missing.iter().map(|m| m.folder.as_str()).collect();
    assert!(!folders.contains(&"Temp"), "carved out by the allow itself");
    assert!(!folders.contains(&r"System32\Tasks"), "denied");
    assert!(
        !folders.contains(&r"System32\*\Crypto\RSA\MachineKeys"),
        "denied"
    );
    assert!(folders.contains(&r"System32\spool\drivers\color"));
    assert!(folders.contains(&"tracing"));
    assert_eq!(missing.len(), KNOWN_WRITABLE_SYSTEM_FOLDERS.len() - 3);
    // A narrow allow needs none.
    let narrow = doc_with_one(r"%WINDIR%\System32\*");
    assert!(missing_system_exceptions(&narrow).is_empty());
}

fn doc_with_one(path: &str) -> PolicyDocument {
    doc(&[("0001", "path.full", "wildcard", path)])
}

#[test]
fn schedule_full_weekly_rules_daily_and_acl_change_immediately() {
    let sch = ScanSchedule::default();
    let folders = vec![r"C:\Tools".to_owned(), r"c:\tools".to_owned()];
    // Never scanned: a full scan.
    let jobs = plan(&sch, &ScanState::default(), &folders, at(0));
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, ScanKind::Full);
    assert_eq!(jobs[0].max_cpu_percent, 10);

    // Full scan an hour ago, nothing else: nothing due.
    let mut st = ScanState {
        last_full: Some(at(0)),
        ..ScanState::default()
    };
    assert!(plan(&sch, &st, &folders, at(3_600)).is_empty());

    // An ACL-change event after the last scan: an immediate re-check, of
    // that folder only.
    st.acl_changes.push(AclChange {
        at: at(3_600),
        path: r"C:\Tools".into(),
    });
    st.acl_changes.push(AclChange {
        at: at(3_601),
        path: r"c:\TOOLS\".into(),
    });
    let jobs = plan(&sch, &st, &folders, at(3_660));
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, ScanKind::AclChange);
    assert_eq!(jobs[0].paths, [r"C:\Tools"]);
    // Once re-checked, the event is spent.
    st.last_acl_check = Some(at(3_700));
    assert!(plan(&sch, &st, &folders, at(3_800)).is_empty());

    // A day later: the path-rule re-check, folders de-duplicated.
    let jobs = plan(&sch, &st, &folders, at(86_400));
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, ScanKind::PathRules);
    assert_eq!(jobs[0].paths.len(), 1);

    // A week later: a full scan again.
    let jobs = plan(&sch, &st, &folders, at(7 * 86_400));
    assert_eq!(jobs[0].kind, ScanKind::Full);
}

#[test]
fn acl_change_on_rule_folder_reverdicts_within_five_minutes() {
    // The acceptance flow: a scan says safe, an ACL change arrives, the
    // planner schedules a re-check inside the window, and the re-scan
    // flags the rule.
    let sch = ScanSchedule::default();
    assert!(sch.acl_change_within_secs <= 300);
    let d = doc(&[("0001", "path.full", "wildcard", r"C:\Tools\*")]);
    let before = scan(vec![(r"C:\Tools", locked(SYSTEM))]);
    assert_eq!(assess(&d, &[before]).rules[0].verdict, Verdict::Safe);
    let st = ScanState {
        last_full: Some(at(0)),
        acl_changes: vec![AclChange {
            at: at(100),
            path: r"C:\Tools".into(),
        }],
        ..ScanState::default()
    };
    let jobs = plan(&sch, &st, &rule_folders(&d), at(101));
    assert_eq!(jobs[0].kind, ScanKind::AclChange);
    let mut after = scan(vec![(r"C:\Tools", root_folder())]);
    after.kind = ScanKind::AclChange;
    after.at = at(160);
    assert_eq!(assess(&d, &[after]).rules[0].verdict, Verdict::UserWritable);
}

#[test]
fn artefact_round_trips_and_rejects_garbage() {
    let s = scan(vec![(r"C:\Tools", root_folder())]);
    let bytes = encode(&s).unwrap();
    assert!(bytes.len() < serde_json::to_vec(&s).unwrap().len());
    assert_eq!(decode(&bytes).unwrap(), s);
    assert!(matches!(
        decode(b"not deflate"),
        Err(ArtefactError::Decompress(_))
    ));
    let junk = miniz_oxide::deflate::compress_to_vec(b"{\"x\":1}", 6);
    assert!(matches!(decode(&junk), Err(ArtefactError::Json(_))));
}

#[test]
fn report_is_deterministic_and_exports() {
    let s = scan(vec![
        (r"C:\Tools", root_folder()),
        (r"C:\Apps", locked(SYSTEM)),
    ]);
    let d = doc(&[
        ("0002", "path.full", "wildcard", r"C:\Apps\*"),
        ("0001", "path.full", "wildcard", r"C:\Tools\*"),
    ]);
    let a = assess(&d, std::slice::from_ref(&s));
    let b = assess(&d, &[s]);
    assert_eq!(
        super::super::to_json(&a).unwrap(),
        super::super::to_json(&b).unwrap()
    );
    let csv = a.csv();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("\"rule_set_id\""));
    assert!(lines[1].contains("\"user_writable\""));
    assert!(lines[1].contains("add_file"));
    assert!(lines[2].contains("\"safe\""));
}

#[test]
fn standard_principals_cover_the_issue_list() {
    let p = Principal::standard(Some("S-1-5-21-9-9-9-513"));
    let sids: Vec<&str> = p.iter().map(|x| x.sid.as_str()).collect();
    for want in [
        SID_EVERYONE,
        SID_AUTHENTICATED_USERS,
        SID_USERS,
        SID_INTERACTIVE,
        SID_GUESTS,
        "S-1-5-21-9-9-9-513",
    ] {
        assert!(sids.contains(&want), "{want}");
    }
    assert!(is_admin_sid("S-1-5-21-9-9-9-512"));
    assert!(is_admin_sid("s-1-5-32-544"));
    assert!(!is_admin_sid("S-1-5-21-9-9-9-513"));
}
