use serde_json::json;

use super::*;
use crate::apps::fixture::{Rec, at, device, sha, uuid};

fn file(n: u8, path: &str, rec: Rec, written: bool) -> CapturedFile {
    CapturedFile {
        sha256: sha(n),
        path: path.into(),
        identity: rec.content(),
        written,
    }
}

fn capture(kind: CaptureKind, files: Vec<CapturedFile>) -> CaptureFile {
    CaptureFile {
        schema: CAPTURE_SCHEMA.into(),
        kind,
        name: "Line of business app".into(),
        captured_at: at(0),
        root: Some(r"C:\Program Files\Lob".into()),
        files,
    }
}

fn install() -> CaptureFile {
    capture(
        CaptureKind::Install,
        vec![
            file(
                1,
                r"bin\lob.exe",
                Rec::pe(sha(1), "exe")
                    .product("Org", "Lob", "1.0")
                    .name("lob.exe"),
                true,
            ),
            file(2, r"bin\lob.dll", Rec::pe(sha(2), "dll"), true),
            file(3, r"readme.txt", Rec::kind(sha(3), "text"), true),
            // Loaded from the Windows directory during the session: noise.
            file(
                4,
                r"C:\Windows\System32\noise.dll",
                Rec::pe(sha(4), "dll"),
                false,
            ),
            // Written there by the installer: kept.
            file(
                5,
                r"C:\Windows\System32\lobdrv.sys",
                Rec::pe(sha(5), "driver"),
                true,
            ),
            // The same content twice.
            file(2, r"bin\copy\lob.dll", Rec::pe(sha(2), "dll"), true),
        ],
    )
}

#[test]
fn an_install_capture_becomes_a_pinned_application() {
    let c = install();
    c.check().unwrap();
    let mut ev = Evidence::default();
    c.add_to(&mut ev, device(9));
    let app = application(&c, uuid(1), &ev).unwrap();
    let shas: Vec<Sha256Hex> = app.members.iter().map(|m| m.sha256).collect();
    assert_eq!(shas.len(), 3);
    for s in [sha(1), sha(2), sha(5)] {
        assert!(shas.contains(&s), "{s}");
    }
    assert!(app.members.iter().all(|m| m.pinned && m.confidence == 100));
    assert_eq!(app.source, Source::Capture);
    assert_eq!(app.name, "Line of business app");
    assert!(app.custom_name);
    assert_eq!(app.main_exe().map(|m| m.sha256), Some(sha(1)));
    assert_eq!(app.member(&sha(5)).unwrap().role, Role::Driver);
    assert_eq!(app.tags, ["capture:install"]);
    assert_eq!(app.confidence, 100);
    assert_eq!(
        c.duplicates(),
        [(
            sha(2),
            vec![r"bin\lob.dll".into(), r"bin\copy\lob.dll".into()]
        )]
    );
}

#[test]
fn a_process_or_folder_capture_keeps_windows_directory_files() {
    let mut c = install();
    c.kind = CaptureKind::Process;
    assert!(c.executable_files().iter().any(|f| f.sha256 == sha(4)));
    let mut ev = Evidence::default();
    c.add_to(&mut ev, device(9));
    assert_eq!(
        application(&c, uuid(1), &ev).unwrap().tags,
        ["capture:process"]
    );
    c.kind = CaptureKind::Folder;
    assert_eq!(
        application(&c, uuid(1), &ev).unwrap().tags,
        ["capture:folder"]
    );
}

#[test]
fn bad_captures_are_refused() {
    let ok = serde_json::to_vec(&install()).unwrap();
    assert_eq!(CaptureFile::parse(&ok).unwrap(), install());
    assert!(matches!(
        CaptureFile::parse(b"{"),
        Err(CaptureError::Malformed(_))
    ));
    let mut v: serde_json::Value = serde_json::from_slice(&ok).unwrap();
    v["unknown"] = json!(1);
    assert!(matches!(
        CaptureFile::parse(&serde_json::to_vec(&v).unwrap()),
        Err(CaptureError::Malformed(_))
    ));

    let mut c = install();
    c.schema = "other".into();
    assert!(matches!(c.check(), Err(CaptureError::Schema(_))));
    let mut c = install();
    c.files.clear();
    assert_eq!(c.check(), Err(CaptureError::FileCount(0)));
    let mut c = install();
    c.name = "\t".into();
    assert!(matches!(c.check(), Err(CaptureError::Name(_))));
    let mut c = install();
    c.files[0].sha256 = sha(99);
    assert_eq!(c.check(), Err(CaptureError::HashMismatch(sha(99))));

    // Nothing executable: no application.
    let c = capture(
        CaptureKind::Folder,
        vec![file(3, "readme.txt", Rec::kind(sha(3), "text"), false)],
    );
    let ev = Evidence::default();
    assert_eq!(
        application(&c, uuid(1), &ev),
        Err(CaptureError::FileCount(0))
    );
    for (e, want) in [
        (CaptureError::Malformed("x".into()), "not a capture"),
        (CaptureError::Schema("x".into()), CAPTURE_SCHEMA),
        (CaptureError::FileCount(0), "1 to"),
        (CaptureError::HashMismatch(sha(1)), "another hash"),
    ] {
        assert!(e.to_string().contains(want));
    }
}

#[test]
fn a_rescan_lists_changed_unchanged_missing_and_new() {
    let before = install();
    let mut now = install();
    // lob.exe patched, lob.dll copy removed, a new plugin added.
    now.files[0] = file(11, r"BIN\LOB.EXE", Rec::pe(sha(11), "exe"), true);
    now.files.remove(5);
    now.files
        .push(file(12, r"bin\plugin.dll", Rec::pe(sha(12), "dll"), true));
    let lines = rescan(&before, &now);
    let by = |s: RescanStatus| -> Vec<&str> {
        lines
            .iter()
            .filter(|l| l.status == s)
            .map(|l| l.path.as_str())
            .collect()
    };
    assert_eq!(by(RescanStatus::Changed), [r"bin\lob.exe"]);
    assert_eq!(
        by(RescanStatus::Unchanged),
        [r"bin\lob.dll", r"c:\windows\system32\lobdrv.sys"]
    );
    assert_eq!(by(RescanStatus::Missing), [r"bin\copy\lob.dll"]);
    assert_eq!(by(RescanStatus::New), [r"bin\plugin.dll"]);
    let changed = lines
        .iter()
        .find(|l| l.status == RescanStatus::Changed)
        .unwrap();
    assert_eq!(
        (changed.before, changed.after),
        (Some(sha(1)), Some(sha(11)))
    );

    let csv = rescan_csv(&lines);
    let mut rows = csv.split("\r\n");
    assert_eq!(rows.next(), Some("status,path,before_sha256,after_sha256"));
    assert_eq!(
        rows.next().unwrap(),
        format!(r"unchanged,bin\lob.dll,{},{}", sha(2), sha(2))
    );
    assert!(csv.contains(&format!("missing,bin\\copy\\lob.dll,{},\r\n", sha(2))));
}

#[test]
fn csv_fields_are_quoted_and_formula_safe() {
    assert_eq!(csv_field("plain"), "plain");
    assert_eq!(csv_field("a,b"), "\"a,b\"");
    assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(csv_field("=cmd()"), "'=cmd()");
    assert_eq!(csv_field("-1,2"), "\"'-1,2\"");
    assert_eq!(csv_field("line\nbreak"), "\"line\nbreak\"");
}

#[test]
fn capture_recommend_simulate_unsigned_lob_yields_zero_would_blocks_on_fresh_device() {
    use std::collections::{BTreeMap, BTreeSet};

    use palisade_policy::evaluate::Evaluator;
    use palisade_policy::model::PolicyDocument;
    use palisade_proto::events::Event;

    use crate::apps::fixture::{at, event};
    use crate::lookback::{self, ReadinessParams};
    use crate::recommend::{self, Config as RecConfig, Identity as RecIdentity, change};

    // 1. Capture an unsigned line-of-business app on packaging device(1).
    let lob_exe = sha(101);
    let lob_dll = sha(102);
    let lob_helper = sha(103);
    let raw = json!({
        "schema": CAPTURE_SCHEMA,
        "kind": "install",
        "name": "Internal Ledger",
        "captured_at": at(100).to_string(),
        "root": r"C:\Program Files\Internal\Ledger",
        "files": [
            {
                "sha256": lob_exe.to_string(),
                "path": "ledger.exe",
                "identity": Rec::pe(lob_exe, "exe")
                    .product("Internal IT", "Ledger", "1.4.0.0")
                    .name("ledger.exe")
                    .content(),
                "written": true
            },
            {
                "sha256": lob_dll.to_string(),
                "path": "ledger_core.dll",
                "identity": Rec::pe(lob_dll, "dll")
                    .product("Internal IT", "Ledger", "1.4.0.0")
                    .name("ledger_core.dll")
                    .content(),
                "written": true
            },
            {
                "sha256": lob_helper.to_string(),
                "path": r"tools\ledger_sync.exe",
                "identity": Rec::pe(lob_helper, "exe")
                    .product("Internal IT", "Ledger", "1.4.0.0")
                    .name("ledger_sync.exe")
                    .content(),
                "written": true
            }
        ]
    });
    let capture = CaptureFile::parse(raw.to_string().as_bytes()).unwrap();
    let mut ev = Evidence::default();
    capture.add_to(&mut ev, device(1));
    let app = application(&capture, uuid(500), &ev).unwrap();
    assert_eq!(app.source, Source::Capture);
    assert_eq!(app.members.len(), 3);

    // 2. Deny-by-default baseline policy (audit mode) with no allow rules for the LoB app.
    let base_doc = PolicyDocument::from_json(
        &json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Default Audit",
                "revision": 1,
                "mode": "audit",
                "rule_sets": ["01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001"]
            },
            "rule_sets": [{
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d0001",
                "name": "Baseline Allow",
                "kind": "allowlist",
                "rules": [{
                    "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3e0001",
                    "name": "unrelated",
                    "object_types": ["executable"],
                    "match": {
                        "criterion": {
                            "field": "hash.sha256",
                            "operator": "equals",
                            "values": [sha(250).to_string()]
                        }
                    },
                    "action": {"type": "allow"}
                }]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let base_policy = base_doc.clone().validate().unwrap();
    let base_eval = Evaluator::new(&base_policy).unwrap();

    // 3. Generate recommendations (#74) from the captured app and apply them to a draft policy.
    let mut seq = 600u32;
    let mut next_id = || {
        seq += 1;
        uuid(seq)
    };
    let rec_report = recommend::recommend(
        &ev,
        std::slice::from_ref(&app),
        Some(&base_eval),
        &RecConfig::default(),
        at(200),
        &mut next_id,
    );
    assert!(
        !rec_report.recommendations.is_empty(),
        "expected recommendations for captured unsigned LoB app"
    );
    assert!(
        rec_report
            .recommendations
            .iter()
            .all(|r| r.chosen.identity == RecIdentity::Hash),
        "unsigned LoB app must be recommended by hash"
    );
    let recommended_rules: Vec<_> = rec_report
        .recommendations
        .iter()
        .flat_map(|r| r.chosen.rules.iter().cloned())
        .collect();
    assert!(!recommended_rules.is_empty());

    let draft = change::with_rules(&base_doc, &recommended_rules, &[], &mut next_id).unwrap();
    let recommended_policy = draft.document.clone().validate().unwrap();

    // 4. Construct a fresh device's (device(99)) execution & library-load stream.
    let fresh_device = device(99);
    let day_base = 1_764_201_600i64;
    let make_decision =
        |eid: u32, seq_no: u64, ty: &str, h: Sha256Hex, path: &str, obj: &str| -> Event {
            let ts = Timestamp::from_unix_micros(
                (day_base + 3_600 + i64::try_from(seq_no).unwrap()) * 1_000_000,
            )
            .unwrap();
            let mut extra = json!({
                "event_id": uuid(eid).to_string(),
                "seq": seq_no,
                "ts": ts.to_string(),
                "mode": "audit",
                "outcome": "audited",
                "user": {"sid": "S-1-5-21-1-2-3-1001"},
                "file": {
                    "path": path,
                    "path_normalised": path,
                    "object_type": obj,
                    "hashes": {"sha256": h.to_string()},
                    "user_writable_location": false,
                    "device_type": "fixed"
                }
            });
            if seq_no > 0 {
                extra["prev_hash"] = json!("aa".repeat(32));
            }
            event(ty, 99, extra)
        };
    let fresh_events = vec![
        make_decision(
            701,
            0,
            "exec.decision",
            lob_exe,
            r"C:\Program Files\Internal\Ledger\ledger.exe",
            "executable",
        ),
        make_decision(
            702,
            1,
            "library.decision",
            lob_dll,
            r"C:\Program Files\Internal\Ledger\ledger_core.dll",
            "library",
        ),
        make_decision(
            703,
            2,
            "exec.decision",
            lob_helper,
            r"C:\Program Files\Internal\Ledger\tools\ledger_sync.exe",
            "executable",
        ),
    ];

    let mut scope_devices = BTreeSet::new();
    scope_devices.insert(fresh_device);
    let params = ReadinessParams {
        period_days: 7,
        min_observation_days: 1,
        ..ReadinessParams::default()
    };

    // 5a. Simulate (#71) against baseline audit policy: all 3 files would block.
    let base_report = lookback::analyse(
        &lookback::Request {
            policy: &base_policy,
            library: None,
            candidate: None,
            devices: scope_devices.clone(),
            until: day_base + 86_400,
            params,
            unresolved_triage_by_device: BTreeMap::new(),
            inbox_coverage: None,
        },
        &fresh_events,
    )
    .unwrap();
    assert_eq!(base_report.totals.events, 3);
    assert_eq!(base_report.totals.would_block, 3);

    // 5b. Simulate (#71) directly against the recommended policy: ZERO would-blocks!
    let rec_sim = lookback::analyse(
        &lookback::Request {
            policy: &recommended_policy,
            library: None,
            candidate: None,
            devices: scope_devices.clone(),
            until: day_base + 86_400,
            params,
            unresolved_triage_by_device: BTreeMap::new(),
            inbox_coverage: None,
        },
        &fresh_events,
    )
    .unwrap();
    assert_eq!(rec_sim.totals.events, 3);
    assert_eq!(rec_sim.totals.would_block, 0);
    assert_eq!(rec_sim.totals.blocked, 0);
    assert!(rec_sim.top_items.is_empty());
    assert!(rec_sim.all_ready());

    // 5c. Enforce-mode candidate diff confirms all 3 files transition from blocked -> newly allowed.
    let mut enforce_base = base_doc.clone();
    enforce_base.policy.mode = palisade_policy::model::Mode::Enforce;
    let enforce_base_validated = enforce_base.validate().unwrap();
    let mut enforce_candidate = draft.document.clone();
    enforce_candidate.policy.mode = palisade_policy::model::Mode::Enforce;
    let enforce_events: Vec<Event> = fresh_events
        .iter()
        .cloned()
        .map(|mut e| {
            e.mode = None;
            e
        })
        .collect();
    let enforce_diff = lookback::analyse(
        &lookback::Request {
            policy: &enforce_base_validated,
            library: None,
            candidate: Some(enforce_candidate),
            devices: scope_devices,
            until: day_base + 86_400,
            params,
            unresolved_triage_by_device: BTreeMap::new(),
            inbox_coverage: None,
        },
        &enforce_events,
    )
    .unwrap();
    assert_eq!(enforce_diff.totals.blocked, 3);
    let diff = enforce_diff.candidate.as_ref().unwrap();
    assert_eq!(diff.newly_allowed.len(), 3);
    assert!(diff.newly_blocked.is_empty());
}
