use std::collections::BTreeMap;

use palisade_proto::events::{HostId, Timestamp, Uuid7};

use super::*;
use crate::apps::fixture::{at, device, sha, uuid};
use crate::apps::{Member, Role, Source};
use crate::baseline::{BaselineSource, Capture, Filter, InventoryFile, Meta, capture, source};
use crate::recommend::Identity;
use crate::recommend::guard::{self, Destination, Settings};

fn file(n: u8, path: &str, kind: FileKind) -> InventoryFile {
    let mut f = InventoryFile::new(sha(n));
    f.path = Some(path.to_owned());
    f.facts.kind = Some(kind);
    f
}

fn signed(mut f: InventoryFile, publisher: &str) -> InventoryFile {
    f.facts.publisher = Some(publisher.to_owned());
    f.facts.signer_product = Some("Product".to_owned());
    f.facts.product_name = Some("Product".to_owned());
    f.facts.file_version = Some("1.0.0.0".to_owned());
    f
}

fn inv(n: u32, files: Vec<InventoryFile>) -> Inventory {
    Inventory {
        device: device(n),
        name: Some(format!("D{n}")),
        group: Some(uuid(0xbb)),
        arch: None,
        files,
        partial: false,
    }
}

fn entries(files: &[InventoryFile]) -> Vec<Entry> {
    files.iter().map(Entry::from_file).collect()
}

fn run(reference: &[Entry], i: &Inventory, o: &Options) -> DeviceDrift {
    let f = Filter::default();
    compare(
        Reference {
            entries: reference,
            filter: &f,
        },
        i,
        o,
    )
}

fn changes(d: &DeviceDrift) -> Vec<(Change, Sha256Hex)> {
    let mut v: Vec<_> = d
        .findings
        .iter()
        .map(|f| (f.change, f.entry().unwrap().sha256))
        .collect();
    v.sort();
    v
}

fn base() -> Vec<InventoryFile> {
    vec![
        signed(file(1, r"C:\Windows\System32\a.dll", FileKind::Dll), "OS"),
        signed(file(2, r"C:\Windows\b.exe", FileKind::Exe), "OS"),
        file(3, r"C:\Program Files\App\c.exe", FileKind::Exe),
        file(4, r"C:\Program Files\App\readme.txt", FileKind::Other),
    ]
}

#[test]
fn every_change_is_found() {
    let reference = entries(&base());
    let mut files = base();
    // 1: unchanged. 2: replaced at its path. 3: moved. 4: removed.
    files[1] = file(20, r"C:\Windows\b.exe", FileKind::Exe);
    files[2].path = Some(r"C:\Program Files\App2\c.exe".into());
    files.remove(3);
    // 5: new.
    files.push(file(5, r"C:\Tools\new.exe", FileKind::Exe));
    let d = run(&reference, &inv(1, files), &Options::default());
    assert_eq!(
        changes(&d),
        [
            (Change::Added, sha(5)),
            (Change::Changed, sha(20)),
            (Change::Missing, sha(4)),
            (Change::Moved, sha(3)),
        ]
    );
    assert_eq!((d.added, d.changed, d.missing, d.moved), (1, 1, 1, 1));
    // Moves do not count as drift.
    assert_eq!(d.metrics.drift, 3);
    // Weighted by kind: exe 5 + exe 5 + other 1.
    assert_eq!(d.metrics.weighted_drift, 11);
    let changed = d
        .findings
        .iter()
        .find(|f| f.change == Change::Changed)
        .unwrap();
    assert_eq!(changed.reference.as_ref().unwrap().sha256, sha(2));
    let moved = d
        .findings
        .iter()
        .find(|f| f.change == Change::Moved)
        .unwrap();
    assert_eq!(
        moved.reference.as_ref().unwrap().path.as_deref(),
        Some(r"%programfiles%\app\c.exe")
    );
    assert!(!d.missing_unknown);
}

#[test]
fn duplicate_copies_count_once_and_run_if_any_ran() {
    let mut ran = file(9, r"C:\T\x.exe", FileKind::Exe);
    ran.executed = true;
    let idle = file(9, r"c:\t\X.EXE", FileKind::Exe);
    let d = run(
        &entries(&base()),
        &inv(1, [base(), vec![idle, ran]].concat()),
        &Options::default(),
    );
    assert_eq!(d.added, 1);
    assert!(d.findings[0].executed);
}

#[test]
fn current_aliases_merge_location_risk_and_recalculate_after_removal() {
    let mut safe = file(9, r"C:\Windows\x.exe", FileKind::Exe);
    safe.fixed_volume = Some(true);
    safe.user_writable = Some(false);
    let mut alias = file(9, r"E:\Windows\x.exe", FileKind::Exe);
    alias.fixed_volume = Some(false);
    alias.user_writable = Some(true);
    alias.executed = true;
    let mut other = alias.clone();
    other.path = Some(r"D:\Tools\x.exe".into());
    other.executed = false;
    for match_by in [MatchBy::ContentAndLocation, MatchBy::Content] {
        let options = Options {
            match_by,
            ..Options::default()
        };
        let mut inventory = inv(1, vec![other.clone(), alias.clone(), safe.clone()]);
        let mut cache = DriftCache::new(&[], Filter::default(), options.clone());
        cache.seed_device(&inventory);
        let report = run(&[], &inventory, &options);
        inventory.files.reverse();
        assert_eq!(report, run(&[], &inventory, &options));
        assert_eq!(cache.device_drift(inventory.device).unwrap(), report);
        let flags = |report: &DeviceDrift| {
            let finding = report
                .findings
                .iter()
                .find(|f| f.entry().unwrap().path.as_deref() == Some(r"%windir%\x.exe"))
                .unwrap();
            let e = finding.entry().unwrap();
            (e.fixed_volume, e.user_writable, finding.executed)
        };
        assert_eq!(flags(&report), (Some(false), Some(true), true));
        for removed in [&alias, &safe] {
            let path = removed.path.clone().unwrap();
            inventory.files.retain(|file| file.path != removed.path);
            cache
                .apply_deltas(inventory.device, &[DriftDelta::Removed { path }])
                .unwrap();
            let report = run(&[], &inventory, &options);
            assert_eq!(cache.device_drift(inventory.device).unwrap(), report);
            if removed == &alias {
                // The remaining writable D:\Tools copy is a distinct location.
                assert_eq!(flags(&report), (Some(true), Some(false), false));
            } else {
                assert_eq!(report.findings.len(), 1);
                assert_eq!(
                    report.findings[0].entry().unwrap(),
                    &Entry::from_file(&other)
                );
            }
        }
    }
}

#[test]
fn an_unchanged_device_has_no_drift() {
    let d = run(&entries(&base()), &inv(1, base()), &Options::default());
    assert!(d.findings.is_empty());
    assert_eq!(d.metrics, Metrics::default());
}

#[test]
fn match_modes_change_what_is_reported() {
    let reference = entries(&base());
    let mut files = base();
    files[1] = file(20, r"C:\Windows\b.exe", FileKind::Exe);
    files[2].path = Some(r"C:\Program Files\App2\c.exe".into());
    let i = inv(1, files);
    // By content: the move is no change; the replacement is added plus a
    // missing original.
    let content = run(
        &reference,
        &i,
        &Options {
            match_by: MatchBy::Content,
            ..Options::default()
        },
    );
    assert_eq!(
        changes(&content),
        [(Change::Added, sha(20)), (Change::Missing, sha(2))]
    );
    // By location: the move is added at its new path and missing at its
    // old one.
    let location = run(
        &reference,
        &i,
        &Options {
            match_by: MatchBy::Location,
            ..Options::default()
        },
    );
    assert_eq!(
        changes(&location),
        [
            (Change::Added, sha(3)),
            (Change::Changed, sha(20)),
            (Change::Missing, sha(3)),
        ]
    );
}

#[test]
fn entries_without_paths_match_by_content() {
    let mut r = base();
    r[0].path = None;
    let mut files = base();
    files[0].path = None;
    let mut extra = file(9, "x", FileKind::Exe);
    extra.path = None;
    files.push(extra);
    let d = run(&entries(&r), &inv(1, files), &Options::default());
    assert_eq!(changes(&d), [(Change::Added, sha(9))]);
    // A path-less reference entry absent from the device is missing.
    let d = run(
        &entries(&r),
        &inv(1, base()[1..].to_vec()),
        &Options::default(),
    );
    assert_eq!(changes(&d), [(Change::Missing, sha(1))]);
}

#[test]
fn a_partial_inventory_never_claims_missing_files() {
    let mut i = inv(1, Vec::new());
    i.partial = true;
    let d = run(&entries(&base()), &i, &Options::default());
    assert!(d.findings.is_empty());
    assert!(d.missing_unknown);
}

#[test]
fn the_capture_filter_applies_to_the_device() {
    let mut files = base();
    files.push(file(
        9,
        r"C:\Users\bob\AppData\Local\Temp\x.exe",
        FileKind::Exe,
    ));
    let d = run(&entries(&base()), &inv(1, files), &Options::default());
    assert!(d.findings.is_empty());
}

#[test]
fn severity_ranks_unsigned_code_in_protected_locations_highest() {
    let reference = entries(&base());
    let cases = [
        (
            file(10, r"C:\Windows\System32\evil.dll", FileKind::Dll),
            Severity::Critical,
        ),
        (
            file(11, r"C:\Windows\System32\drivers\x.sys", FileKind::Driver),
            Severity::Critical,
        ),
        (
            file(12, r"D:\Tools\x.sys", FileKind::Driver),
            Severity::Critical,
        ),
        (
            signed(file(13, r"D:\Tools\y.sys", FileKind::Driver), "V"),
            Severity::High,
        ),
        (
            file(14, r"D:\Tools\tool.exe", FileKind::Exe),
            Severity::High,
        ),
        (
            signed(file(15, r"D:\Tools\s.exe", FileKind::Exe), "V"),
            Severity::Medium,
        ),
        (
            file(16, r"C:\Windows\x.txt", FileKind::Other),
            Severity::Info,
        ),
        (
            file(17, r"C:\Windows\Tasks\x.exe", FileKind::Exe),
            Severity::Critical,
        ),
    ];
    for (f, want) in cases {
        let path = f.path.clone();
        let d = run(
            &reference,
            &inv(1, [base(), vec![f]].concat()),
            &Options::default(),
        );
        assert_eq!(d.findings.len(), 1, "{path:?}");
        assert_eq!(d.findings[0].severity, want, "{path:?}");
    }
    // A masquerade is critical wherever it is.
    let mut m = signed(file(18, r"D:\x.txt", FileKind::Other), "V");
    m.facts.masquerade = 90;
    let d = run(
        &reference,
        &inv(1, [base(), vec![m]].concat()),
        &Options::default(),
    );
    assert_eq!(d.findings[0].severity, Severity::Critical);
    assert!(
        d.findings[0]
            .reasons
            .iter()
            .any(|r| r.contains("masquerade"))
    );
    // Missing code is low; a moved unsigned program medium, a moved signed
    // one low.
    let d = run(
        &reference,
        &inv(1, base()[1..].to_vec()),
        &Options::default(),
    );
    assert_eq!(d.findings[0].severity, Severity::Low);
    let mut files = base();
    files[2].path = Some(r"D:\c.exe".into());
    files[1].path = Some(r"D:\b.exe".into());
    let d = run(&reference, &inv(1, files), &Options::default());
    let sev: BTreeMap<Sha256Hex, Severity> = d
        .findings
        .iter()
        .map(|f| (f.entry().unwrap().sha256, f.severity))
        .collect();
    assert_eq!(sev[&sha(3)], Severity::Medium);
    assert_eq!(sev[&sha(2)], Severity::Low);
}

#[test]
fn risk_and_ordering() {
    let mut w = file(10, r"D:\a.exe", FileKind::Exe);
    w.user_writable = Some(true);
    w.executed = true;
    let s = signed(file(11, r"D:\b.exe", FileKind::Exe), "V");
    let d = run(&[], &inv(1, vec![s, w]), &Options::default());
    // Unsigned (4) + writable (3) + executed (2) + 1.
    assert_eq!(d.findings[0].risk, 10);
    assert_eq!(d.findings[0].current.as_ref().unwrap().sha256, sha(10));
    assert_eq!(d.findings[1].risk, 1);
    assert_eq!(d.metrics.risk_drift, 11);
    let o = Options {
        risk: RiskWeights {
            unsigned: 0,
            user_writable: 0,
            masquerade: 0,
            executed: 0,
        },
        weights: Weights {
            exe: 7,
            ..Weights::default()
        },
        ..Options::default()
    };
    let d = run(&[], &inv(1, vec![file(10, r"D:\a.exe", FileKind::Exe)]), &o);
    assert_eq!(d.metrics.risk_drift, 1);
    assert_eq!(d.metrics.weighted_drift, 7);
    let w = Weights::default();
    assert_eq!(
        [
            FileKind::Driver,
            FileKind::Exe,
            FileKind::Dll,
            FileKind::Script,
            FileKind::Installer,
            FileKind::Package,
            FileKind::Other
        ]
        .map(|k| w.of(k)),
        [10, 5, 3, 3, 2, 2, 1]
    );
}

#[test]
fn filters_narrow_the_findings() {
    let reference = entries(&base());
    let mut ran = file(10, r"C:\Tools\ran.exe", FileKind::Exe);
    ran.executed = true;
    let files = vec![
        base()[0].clone(),
        ran,
        file(11, r"C:\Tools\lib.dll", FileKind::Dll),
        signed(file(12, r"C:\Other\s.exe", FileKind::Exe), "V"),
    ];
    let i = inv(1, files);
    let with = |filters: Filters| {
        let mut v: Vec<Sha256Hex> = run(
            &reference,
            &i,
            &Options {
                filters,
                ..Options::default()
            },
        )
        .findings
        .iter()
        .map(|f| f.entry().unwrap().sha256)
        .collect();
        v.sort();
        v
    };
    assert_eq!(
        with(Filters::default()),
        [sha(2), sha(3), sha(4), sha(10), sha(11), sha(12)]
    );
    assert_eq!(
        with(Filters {
            executed_only: true,
            ..Filters::default()
        }),
        [sha(10)]
    );
    assert_eq!(
        with(Filters {
            include_removals: false,
            ..Filters::default()
        }),
        [sha(10), sha(11), sha(12)]
    );
    assert_eq!(
        with(Filters {
            kinds: [FileKind::Dll].into(),
            ..Filters::default()
        }),
        [sha(11)]
    );
    assert_eq!(
        with(Filters {
            changes: [Change::Missing].into(),
            ..Filters::default()
        }),
        [sha(2), sha(3), sha(4)]
    );
    assert_eq!(
        with(Filters {
            signed: Some(true),
            include_removals: false,
            ..Filters::default()
        }),
        [sha(12)]
    );
    assert_eq!(
        with(Filters {
            signed: Some(false),
            include_removals: false,
            ..Filters::default()
        }),
        [sha(10), sha(11)]
    );
    assert_eq!(
        with(Filters {
            path_prefixes: vec![r"C:\Tools\".into()],
            ..Filters::default()
        }),
        [sha(10), sha(11)]
    );
    assert_eq!(
        with(Filters {
            exclude_paths: vec![r"C:\Tools".into(), r"C:\Program Files".into()],
            include_removals: false,
            ..Filters::default()
        }),
        [sha(12)]
    );
}

#[test]
fn consensus_keeps_files_on_enough_devices() {
    let common = file(1, r"C:\Windows\a.exe", FileKind::Exe);
    let invs: Vec<Inventory> = (1..=10)
        .map(|n| {
            let mut files = vec![common.clone()];
            if n <= 9 {
                files.push(file(2, r"C:\Windows\b.exe", FileKind::Exe));
            }
            if n <= 8 {
                files.push(file(3, r"C:\Windows\c.exe", FileKind::Exe));
            }
            // Listed twice on one device: counted once.
            if n == 1 {
                files.push(file(4, r"C:\x.exe", FileKind::Exe));
                files.push(file(4, r"C:\x.exe", FileKind::Exe));
            }
            inv(n, files)
        })
        .collect();
    let shas = |p: u8| -> Vec<Sha256Hex> { consensus(&invs, p).iter().map(|e| e.sha256).collect() };
    assert_eq!(shas(90), [sha(1), sha(2)]);
    assert_eq!(shas(80), [sha(1), sha(2), sha(3)]);
    assert_eq!(shas(100), [sha(1)]);
    // Out-of-range shares are clamped, and one device is always enough
    // at the lowest share.
    assert_eq!(shas(0).len(), 4);
    assert!(consensus(&[], 90).is_empty());
}

fn baseline(id: u32, version: u32, files: &[InventoryFile]) -> Baseline {
    let m = Meta {
        name: "img".into(),
        ..Meta::default()
    };
    let f = Filter::default();
    capture(
        &Capture {
            id: uuid(id),
            version,
            meta: &m,
            source: BaselineSource::TemplateImage,
            source_ref: "d".into(),
            at: at(0),
            by: "a",
            filter: &f,
        },
        &inv(1, files.to_vec()),
    )
    .unwrap()
}

#[test]
fn two_baselines_are_diffed() {
    let v1 = baseline(0x10, 1, &base());
    let mut files = base();
    files[1] = signed(file(20, r"C:\Windows\b.exe", FileKind::Exe), "OS");
    files.push(file(21, r"C:\Windows\new.exe", FileKind::Exe));
    let v2 = baseline(0x11, 2, &files);
    let d = diff(&v1, &v2, &Options::default());
    assert_eq!(
        changes(&d),
        [(Change::Added, sha(21)), (Change::Changed, sha(20))]
    );
    assert_eq!(d.name.as_deref(), Some("img v2"));
    // Removed from the image.
    let v3 = baseline(0x12, 3, &base()[1..]);
    assert_eq!(
        changes(&diff(&v1, &v3, &Options::default())),
        [(Change::Missing, sha(1))]
    );
    let back = as_inventory(&v1);
    assert_eq!(back.files.len(), v1.entries.len());
    assert_eq!(back.files[0].facts.publisher, v1.entries[0].signer);
}

fn definition(target: Target, thresholds: Thresholds) -> Definition {
    Definition {
        id: uuid(0x600),
        name: "r".into(),
        target,
        reference: ReferenceSpec::Baseline { id: uuid(0x10) },
        options: Options::default(),
        schedule: None,
        thresholds,
        created_at: at(0),
        created_by: "a".into(),
    }
}

#[test]
fn evaluate_totals_targets_and_alerts() {
    let reference = entries(&base());
    let f = Filter::default();
    let r = Reference {
        entries: &reference,
        filter: &f,
    };
    let clean = inv(1, base());
    let drifted = inv(
        2,
        [base(), vec![file(9, r"C:\T\x.exe", FileKind::Exe)]].concat(),
    );
    let mut elsewhere = inv(3, Vec::new());
    elsewhere.group = Some(uuid(0xcc));
    let all = [clean.clone(), drifted.clone(), elsewhere.clone()];
    let th = Thresholds {
        device: [(Metric::Drift, 0), (Metric::WeightedDrift, 100)].into(),
        total: [(Metric::RiskDrift, 1)].into(),
    };
    let run = evaluate(
        &definition(Target::Group { group: uuid(0xbb) }, th),
        r,
        false,
        &all,
        uuid(0x700),
        at(5),
    );
    assert_eq!(run.devices.len(), 2);
    assert_eq!(run.devices[0].device, device(2));
    assert_eq!(run.totals.drift, 1);
    assert_eq!(run.reference_entries, 4);
    assert!(!run.partial);
    assert_eq!(
        run.alerts,
        [
            Alert {
                device: Some(device(2)),
                metric: Metric::Drift,
                value: 1,
                threshold: 0
            },
            Alert {
                device: None,
                metric: Metric::RiskDrift,
                value: 5,
                threshold: 1
            },
        ]
    );
    let only = evaluate(
        &definition(
            Target::Devices {
                devices: [device(3)].into(),
            },
            Thresholds::default(),
        ),
        r,
        true,
        &all,
        uuid(0x701),
        at(5),
    );
    assert_eq!(only.devices.len(), 1);
    assert!(only.partial);
    assert!(only.alerts.is_empty());
    let every = evaluate(
        &definition(Target::All, Thresholds::default()),
        r,
        false,
        &all,
        uuid(0x702),
        at(5),
    );
    assert_eq!(every.devices.len(), 3);
}

#[test]
fn definitions_are_checked() {
    let ok = definition(Target::All, Thresholds::default());
    assert!(ok.check().is_ok());
    let bad = |f: &dyn Fn(&mut Definition)| {
        let mut d = ok.clone();
        f(&mut d);
        d.check().unwrap_err()
    };
    assert!(bad(&|d| d.name = " ".into()).contains("name"));
    assert!(bad(&|d| d.name = "a\u{0}".into()).contains("name"));
    assert!(bad(&|d| d.created_by = String::new()).contains("creator"));
    assert!(bad(&|d| d.schedule = Some(Schedule { every_hours: 0 })).contains("schedule"));
    assert!(
        bad(&|d| d.schedule = Some(Schedule {
            every_hours: MAX_EVERY_HOURS + 1
        }))
        .contains("schedule")
    );
    assert!(bad(&|d| d.reference = ReferenceSpec::Consensus { percent: 0 }).contains("consensus"));
    assert!(
        bad(&|d| d.target = Target::Devices {
            devices: Default::default()
        })
        .contains("device")
    );
    assert!(
        bad(&|d| d.options.filters.exclude_paths = vec!["x".into(); 65]).contains("path filters")
    );
}

#[test]
fn due_reports_follow_their_schedule() {
    let mut a = definition(Target::All, Thresholds::default());
    a.schedule = Some(Schedule { every_hours: 6 });
    let mut b = a.clone();
    b.id = uuid(0x601);
    let mut never = a.clone();
    never.id = uuid(0x602);
    let mut manual = a.clone();
    manual.id = uuid(0x603);
    manual.schedule = None;
    let last: BTreeMap<Uuid7, Timestamp> =
        [(a.id, at(0)), (b.id, at(6 * 3600 - 1)), (manual.id, at(0))].into();
    let defs = [a.clone(), b.clone(), never.clone(), manual];
    assert_eq!(due(&defs, &last, at(6 * 3600)), [a.id, never.id]);
    assert_eq!(due(&defs, &last, at(12 * 3600)), [a.id, b.id, never.id]);
}

#[test]
fn presets_are_daily_drift_and_new_executables() {
    let b = baseline(0x10, 1, &base());
    let mut n = 0;
    let mut next = || {
        n += 1;
        uuid(0x900 + n)
    };
    let p = presets(&b.summary(), &Target::All, at(0), "a", &mut next);
    assert_eq!(p.len(), 2);
    assert!(
        p.iter()
            .all(|d| d.schedule == Some(Schedule { every_hours: 24 }))
    );
    assert!(p.iter().all(|d| d.check().is_ok()));
    assert!(p[0].name.starts_with("Daily drift"));
    assert!(p[1].options.filters.executed_only);
    assert_eq!(p[1].options.filters.changes, [Change::Added].into());
}

#[test]
fn views_by_file_and_application_and_csv() {
    let reference = entries(&base());
    let f = Filter::default();
    let r = Reference {
        entries: &reference,
        filter: &f,
    };
    let mut odd = file(9, r"C:\T\x.exe", FileKind::Exe);
    let a = inv(1, [base(), vec![odd.clone()]].concat());
    odd.path = Some(r"C:\U\x.exe".into());
    let b = inv(
        2,
        [
            base(),
            vec![odd, file(8, r"C:\T\=cmd,\x.exe", FileKind::Exe)],
        ]
        .concat(),
    );
    let run = evaluate(
        &definition(Target::All, Thresholds::default()),
        r,
        false,
        &[a, b],
        uuid(0x700),
        at(0),
    );
    let files = by_file(&run);
    assert_eq!(files.len(), 2);
    let nine = files.iter().find(|x| x.sha256 == sha(9)).unwrap();
    assert_eq!(nine.devices[&Change::Added], 2);
    // Two paths: none named.
    assert_eq!(nine.path, None);

    let app = Application {
        id: uuid(0x42),
        keys: Vec::new(),
        name: "Tool".into(),
        custom_name: false,
        vendor: None,
        version_range: None,
        members: vec![Member {
            sha256: sha(9),
            role: Role::Exe,
            confidence: 100,
            version: None,
            pinned: false,
        }],
        publishers: Vec::new(),
        install_locations: Vec::new(),
        product_codes: Vec::new(),
        pfns: Vec::new(),
        source: Source::Heuristic,
        confidence: 100,
        shared_component: false,
        first_seen: None,
        last_active: None,
        last_seen: None,
        device_count: 2,
        user_count: 0,
        tags: Vec::new(),
        category: None,
        excluded: Vec::new(),
    };
    let apps = by_application(&run, &[app]);
    assert_eq!(apps.len(), 2);
    let tool = apps.iter().find(|a| a.name == "Tool").unwrap();
    assert_eq!((tool.files, tool.devices), (1, 2));
    assert!(apps.iter().any(|a| a.application.is_none()));

    let text = csv(&run);
    let mut lines = text.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("device,device_name,change")
    );
    assert_eq!(text.lines().count(), 4);
    // Commas are quoted; nothing starts with a formula character.
    assert!(text.contains(r#""c:\t\=cmd,\x.exe""#));
    assert_eq!(csv_field("=1+1"), "'=1+1");
    assert_eq!(csv_field("  =1+1"), "'  =1+1");
    assert_eq!(csv_field("\tvalue"), "'\tvalue");
    assert_eq!(csv_field("\nvalue"), "\"'\nvalue\"");
    assert_eq!(csv_field("a\"b"), "\"a\"\"b\"");
    assert_eq!(csv_field("plain"), "plain");
}

#[test]
fn a_changed_file_has_its_reference_sha_in_the_csv() {
    let reference = entries(&base());
    let mut files = base();
    files[1] = file(20, r"C:\Windows\b.exe", FileKind::Exe);
    let f = Filter::default();
    let run = evaluate(
        &definition(Target::All, Thresholds::default()),
        Reference {
            entries: &reference,
            filter: &f,
        },
        false,
        &[inv(1, files)],
        uuid(0x700),
        at(0),
    );
    assert!(csv(&run).contains(&format!("{},{}", sha(20), sha(2))));
}

#[test]
fn an_agent_baseline_proposes_signer_rules_and_a_hash_remainder() {
    let mut files: Vec<InventoryFile> = (1..=6)
        .map(|n| {
            signed(
                file(n, &format!(r"C:\Windows\System32\f{n}.dll"), FileKind::Dll),
                "OS Vendor",
            )
        })
        .collect();
    files.push(file(7, r"C:\Program Files\App\tool.exe", FileKind::Exe));
    files.push(file(
        8,
        r"C:\Windows\System32\drivers\d.sys",
        FileKind::Driver,
    ));
    let b = baseline(0x10, 1, &files);
    let mut n = 0;
    let mut next = || {
        n += 1;
        uuid(0x1000 + n)
    };
    let (props, ev) = source::propose(&b, None, at(0), &mut next);
    let ids: Vec<Identity> = props
        .iter()
        .map(|p| p.recommendation.chosen.identity)
        .collect();
    assert!(ids.contains(&Identity::PublisherProductVersion), "{ids:?}");
    assert!(ids.contains(&Identity::Hash), "{ids:?}");
    assert!(!ids.contains(&Identity::Path));
    // The six signed libraries are one rule, not six hashes.
    let signer = props
        .iter()
        .find(|p| p.recommendation.chosen.identity == Identity::PublisherProductVersion)
        .unwrap();
    assert_eq!(signer.recommendation.evidence.files.len(), 6);
    assert!(
        props
            .iter()
            .all(|p| p.auto_approvable && p.confidence == 100)
    );
    let destination = Destination::default();
    let ctx = guard::Context {
        evidence: &ev,
        current: None,
        destination: &destination,
        simulation: None,
        catalogue: None,
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };
    let g = source::guardrails(signer, &ctx, &Settings::default());
    assert!(
        !g.iter()
            .any(|r| r.message.contains("never approved automatically"))
    );
}

#[test]
fn a_partial_or_imported_baseline_is_never_auto_approvable() {
    let mut b = baseline(
        0x10,
        1,
        &[signed(file(1, r"C:\Windows\a.exe", FileKind::Exe), "V")],
    );
    b.partial = true;
    let mut next = || uuid(0x2000);
    let (props, ev) = source::propose(&b, None, at(0), &mut next);
    assert!(!props.is_empty());
    let destination = Destination::default();
    let ctx = guard::Context {
        evidence: &ev,
        current: None,
        destination: &destination,
        simulation: None,
        catalogue: None,
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };
    for p in &props {
        assert!(!p.auto_approvable);
        let g = source::guardrails(p, &ctx, &Settings::default());
        assert!(g.iter().any(|r| r.severity == guard::Severity::Hold
            && r.message.contains("never approved automatically")));
    }
    // An imported baseline's signer is ignored even if an entry has one.
    b.partial = false;
    b.source = BaselineSource::OfflineScan;
    let (props, _) = source::propose(&b, None, at(0), &mut next);
    assert!(
        !props.is_empty(),
        "the imported file still gets a hash rule"
    );
    assert!(props.iter().all(|p| !p.auto_approvable));
    assert!(
        props
            .iter()
            .all(|p| p.recommendation.chosen.identity == Identity::Hash)
    );
}

#[test]
fn a_baseline_script_gets_its_kind_from_the_path() {
    let b = baseline(0x10, 1, &[file(1, r"C:\Windows\a.ps1", FileKind::Script)]);
    let (ev, app) = source::evidence(&b);
    assert_eq!(
        ev.files[&sha(1)].script_kind.as_deref(),
        Some("power_shell")
    );
    assert_eq!(app.members.len(), 1);
    assert_eq!(app.members[0].role, Role::Script);
    // Non-code files are not members.
    let b = baseline(0x10, 1, &[file(1, r"C:\Windows\a.txt", FileKind::Other)]);
    assert!(source::evidence(&b).1.members.is_empty());
    let _ = HostId(uuid(1));
}

#[test]
fn a_moved_file_names_the_first_reference_copy() {
    // Two reference copies of one file; the device has it at a third path.
    let reference = entries(&[
        file(1, r"C:\Program Files\A\x.exe", FileKind::Exe),
        file(1, r"C:\Program Files\B\x.exe", FileKind::Exe),
    ]);
    let i = inv(1, vec![file(1, r"C:\Program Files\C\x.exe", FileKind::Exe)]);
    let d = run(&reference, &i, &Options::default());
    assert_eq!(d.moved, 1);
    let m = d
        .findings
        .iter()
        .find(|f| f.change == Change::Moved)
        .unwrap();
    assert_eq!(
        m.reference.as_ref().unwrap().path.as_deref(),
        Some(r"%programfiles%\a\x.exe")
    );
    // Many moved files, each found against the index.
    let many: Vec<InventoryFile> = (0..200u8)
        .map(|n| file(n, &format!(r"C:\Program Files\Old\{n}.exe"), FileKind::Exe))
        .collect();
    let moved: Vec<InventoryFile> = (0..200u8)
        .map(|n| file(n, &format!(r"C:\Program Files\New\{n}.exe"), FileKind::Exe))
        .collect();
    let d = run(&entries(&many), &inv(1, moved), &Options::default());
    assert_eq!((d.moved, d.added, d.missing), (200, 0, 0));
}

#[test]
fn a_baseline_diff_never_claims_files_outside_the_second_capture() {
    let wide = baseline(
        0x10,
        1,
        &[
            file(1, r"C:\Windows\a.exe", FileKind::Exe),
            file(2, r"C:\Program Files\App\b.exe", FileKind::Exe),
            file(3, r"C:\Windows\gone.exe", FileKind::Exe),
        ],
    );
    let mut narrow = baseline(0x11, 2, &[file(1, r"C:\Windows\a.exe", FileKind::Exe)]);
    narrow.filter = Filter {
        path_prefixes: vec![r"C:\Windows".into()],
        ..Filter::default()
    };
    let d = diff(&wide, &narrow, &Options::default());
    // b.exe was never looked for; gone.exe was, and is missing.
    assert_eq!(changes(&d), [(Change::Missing, sha(3))]);
    // Within the same scope, every removal is still reported.
    let d = diff(
        &wide,
        &narrow,
        &Options {
            match_by: MatchBy::Content,
            ..Options::default()
        },
    );
    assert_eq!(changes(&d), [(Change::Missing, sha(3))]);
}

#[test]
fn content_mode_counts_a_hash_once() {
    let reference = entries(&[
        file(1, r"C:\Windows\a.exe", FileKind::Exe),
        file(2, r"C:\Windows\b.exe", FileKind::Exe),
        file(2, r"C:\Windows\c.exe", FileKind::Exe),
    ]);
    let mut copy = file(9, r"C:\Tools\y.exe", FileKind::Exe);
    copy.executed = true;
    let i = inv(
        1,
        vec![
            file(1, r"C:\Windows\a.exe", FileKind::Exe),
            file(9, r"C:\Tools\x.exe", FileKind::Exe),
            copy,
        ],
    );
    let o = Options {
        match_by: MatchBy::Content,
        ..Options::default()
    };
    let d = run(&reference, &i, &o);
    // One new content identity, and one gone, each counted once.
    assert_eq!(
        changes(&d),
        [(Change::Added, sha(9)), (Change::Missing, sha(2))]
    );
    assert_eq!(d.metrics.drift, 2);
    let added = d
        .findings
        .iter()
        .find(|f| f.change == Change::Added)
        .unwrap();
    assert!(added.executed, "executed if any copy ran");
    // Location-aware modes still see each path.
    let d = run(&reference, &i, &Options::default());
    assert_eq!(d.added, 2);
}

#[test]
fn the_new_executables_preset_skips_unclassified_files() {
    let b = baseline(0x10, 1, &base());
    let mut next = || uuid(0x900);
    let p = presets(&b.summary(), &Target::All, at(0), "a", &mut next);
    let f = Filter::default();
    let r = Reference {
        entries: &b.entries,
        filter: &f,
    };
    // A hash-only execution: no identity, no path.
    let mut bare = InventoryFile::new(sha(30));
    bare.executed = true;
    let mut tool = file(31, r"C:\Tools\t.exe", FileKind::Exe);
    tool.executed = true;
    let d = compare(
        r,
        &inv(1, [base(), vec![bare, tool]].concat()),
        &p[1].options,
    );
    assert_eq!(changes(&d), [(Change::Added, sha(31))]);
}

#[test]
fn the_file_view_counts_devices_not_copies() {
    let reference = entries(&base());
    let f = Filter::default();
    let r = Reference {
        entries: &reference,
        filter: &f,
    };
    let one = inv(
        1,
        [
            base(),
            vec![
                file(9, r"C:\Tools\x.exe", FileKind::Exe),
                file(9, r"C:\Other\x.exe", FileKind::Exe),
            ],
        ]
        .concat(),
    );
    let run = evaluate(
        &definition(Target::All, Thresholds::default()),
        r,
        false,
        &[one],
        uuid(0x700),
        at(0),
    );
    assert_eq!(run.devices[0].added, 2, "the device view keeps both paths");
    let nine = by_file(&run)
        .into_iter()
        .find(|x| x.sha256 == sha(9))
        .unwrap();
    assert_eq!(nine.devices[&Change::Added], 1);
}

#[test]
fn a_pathless_script_keeps_its_language() {
    let mut f = InventoryFile::new(sha(1));
    f.facts.kind = Some(FileKind::Script);
    f.facts.script_kind = Some("power_shell".into());
    let b = baseline(0x10, 1, &[f.clone()]);
    assert_eq!(b.entries[0].path, None);
    assert_eq!(b.entries[0].script_kind.as_deref(), Some("power_shell"));
    let (ev, _) = source::evidence(&b);
    assert_eq!(
        crate::recommend::draft::object_type(&ev.files[&sha(1)]),
        crate::recommend::draft::object_type(&f.facts)
    );
}

#[test]
fn member_hashes_are_listed_once_in_order() {
    let mut files: Vec<InventoryFile> = (0..50u8)
        .map(|n| file(n, &format!(r"C:\Windows\{n}.exe"), FileKind::Exe))
        .collect();
    // The same file at a second path, and a non-code file.
    files.push(file(7, r"C:\Windows\copy\7.exe", FileKind::Exe));
    files.push(file(60, r"C:\Windows\readme.txt", FileKind::Other));
    let b = baseline(0x10, 1, &files);
    let (_, app) = source::evidence(&b);
    let want: Vec<Sha256Hex> = b
        .entries
        .iter()
        .filter(|e| e.kind != FileKind::Other)
        .map(|e| e.sha256)
        .fold(Vec::new(), |mut v, s| {
            if !v.contains(&s) {
                v.push(s);
            }
            v
        });
    assert_eq!(
        app.members.iter().map(|m| m.sha256).collect::<Vec<_>>(),
        want
    );
    assert_eq!(app.members.len(), 50);
}

#[test]
fn unverified_baseline_guardrail_g020_applies_tenant_settings() {
    let mut b = baseline(
        0x10,
        1,
        &[signed(file(1, r"C:\Windows\a.exe", FileKind::Exe), "V")],
    );
    b.partial = true;
    let mut next = || uuid(0x2100);
    let (props, ev) = source::propose(&b, None, at(0), &mut next);
    assert!(!props.is_empty());
    let destination = Destination::default();
    let ctx = guard::Context {
        evidence: &ev,
        current: None,
        destination: &destination,
        simulation: None,
        catalogue: None,
        malicious_files: None,
        provenance: None,
        reference_baseline: None,
        reputation: None,
    };

    // Default severity is Hold under dedicated G020 (`UnverifiedBaseline`).
    let default_g = source::guardrails(&props[0], &ctx, &Settings::default());
    let g20 = default_g
        .iter()
        .find(|r| r.id == guard::GuardId::UnverifiedBaseline)
        .expect("partial baseline must emit G020");
    assert_eq!(g20.id.code(), "G020");
    assert_eq!(g20.severity, guard::Severity::Hold);

    // Tenant can raise G020 to Block, and cannot lower it below Hold.
    let mut settings = Settings::default();
    assert!(
        settings
            .set_severity(guard::GuardId::UnverifiedBaseline, guard::Severity::Warn)
            .is_err()
    );
    settings
        .set_severity(guard::GuardId::UnverifiedBaseline, guard::Severity::Block)
        .unwrap();
    let strict_g = source::guardrails(&props[0], &ctx, &settings);
    let strict_g20 = strict_g
        .iter()
        .find(|r| r.id == guard::GuardId::UnverifiedBaseline)
        .unwrap();
    assert_eq!(strict_g20.severity, guard::Severity::Block);
}

fn allow_executable(
    field: palisade_policy::model::Field,
    value: &str,
) -> palisade_policy::model::Rule {
    palisade_policy::model::Rule {
        id: palisade_policy::model::RuleId(uuid(0x3001)),
        display_id: None,
        name: "Allow matching executable".to_owned(),
        description: None,
        enabled: true,
        activates_at: None,
        expires_at: None,
        on_expire: palisade_policy::model::OnExpire::default(),
        object_types: vec![palisade_policy::model::ObjectType::Executable],
        match_: crate::recommend::draft::equals_chunks(field, &[value.to_owned()])
            .pop()
            .unwrap(),
        catch_all: false,
        attribute: false,
        action: palisade_policy::model::Action::Allow {},
        effects: palisade_policy::model::Effects::default(),
        order: None,
        priority: None,
        enforcement_override: palisade_policy::model::EnforcementOverride::default(),
        scope: None,
        metadata: palisade_policy::model::RuleMetadata::default(),
    }
}

#[test]
fn drift_policy_path_approval_requires_observed_fixed_volume_and_safe_acl() {
    let rule = allow_executable(palisade_policy::model::Field::PathFull, r"C:\Tools\app.exe");
    let policy = crate::recommend::draft::validate(&[rule]).unwrap();
    let eval = Evaluator::new(&policy).unwrap();
    let mut app = file(1, r"C:\Tools\app.exe", FileKind::Exe);
    app.executed = true;
    for (fixed, writable, approved) in [
        (Some(true), Some(false), true),
        (Some(true), Some(true), false),
        (Some(false), Some(false), false),
        (None, Some(false), false),
        (Some(true), None, false),
    ] {
        app.fixed_volume = fixed;
        app.user_writable = writable;
        let d = compare_with_policy(
            Reference {
                entries: &[],
                filter: &Filter::default(),
            },
            &inv(1, vec![app.clone()]),
            Some(&eval),
            &Options::default(),
        );
        assert_eq!(
            d.exec_mismatch.is_empty(),
            approved,
            "{fixed:?} {writable:?}"
        );
    }
}

#[test]
fn policy_replay_checks_each_physical_copy_before_template_paths_collapse() {
    let rule = allow_executable(
        palisade_policy::model::Field::PathFull,
        r"C:\Windows\app.exe",
    );
    let policy = crate::recommend::draft::validate(&[rule]).unwrap();
    let eval = Evaluator::new(&policy).unwrap();
    let mut allowed = file(1, r"C:\Windows\app.exe", FileKind::Exe);
    allowed.fixed_volume = Some(true);
    allowed.user_writable = Some(false);
    allowed.blocked = true;
    let mut denied = allowed.clone();
    denied.path = Some(r"D:\Windows\app.exe".into());
    denied.blocked = false;
    denied.executed = true;
    let inventory = inv(1, vec![allowed, denied]);
    let reference = entries(&inventory.files[..1]);
    for approved in [true, false] {
        let options = Options {
            match_by: MatchBy::Content,
            filters: Filters {
                approved_state: Some(approved),
                ..Filters::default()
            },
            ..Options::default()
        };
        let d = compare_with_policy(
            Reference {
                entries: &reference,
                filter: &Filter::default(),
            },
            &inventory,
            Some(&eval),
            &options,
        );
        assert!(d.findings.is_empty());
        assert_eq!(d.exec_mismatch.len(), 1);
        assert_eq!(d.exec_mismatch[0].approved, approved);
        assert_eq!(d.exec_mismatch[0].executed, !approved);
    }
}

#[test]
fn exec_mismatch_detects_unapproved_executions_and_blocked_approvals() {
    let reference = entries(&base());
    let mut files = base();
    // Baseline file 1 ran normally -> no mismatch.
    files[0].executed = true;
    // Baseline file 2 was blocked despite being in baseline -> ApprovedButBlocked.
    files[1].blocked = true;
    // Added unsigned exe ran -> ExecutedNotApproved (Critical in protected path).
    let mut rogue = file(99, r"C:\Windows\System32\rogue.exe", FileKind::Exe);
    rogue.executed = true;
    files.push(rogue);
    // Added unsigned exe that did NOT run -> no exec_mismatch.
    files.push(file(98, r"C:\Tools\dormant.exe", FileKind::Exe));

    let d = run(&reference, &inv(1, files.clone()), &Options::default());
    assert_eq!(d.exec_mismatch.len(), 2, "{:#?}", d.exec_mismatch);
    assert_eq!(
        d.exec_mismatch[0].kind,
        ExecMismatchKind::ExecutedNotApproved
    );
    assert_eq!(d.exec_mismatch[0].entry.sha256, sha(99));
    assert_eq!(d.exec_mismatch[0].severity, Severity::Critical);
    assert!(d.exec_mismatch[0].executed);
    assert!(!d.exec_mismatch[0].approved);

    assert_eq!(
        d.exec_mismatch[1].kind,
        ExecMismatchKind::ApprovedButBlocked
    );
    assert_eq!(d.exec_mismatch[1].entry.sha256, sha(2));
    assert_eq!(d.exec_mismatch[1].severity, Severity::Medium);
    assert!(d.exec_mismatch[1].approved);

    // Policy-backed comparison: a policy that only allows sha(99) flips both verdicts.
    let allow_rule = allow_executable(
        palisade_policy::model::Field::HashSha256,
        &sha(99).to_string(),
    );
    let validated = crate::recommend::draft::validate(&[allow_rule]).unwrap();
    let evaluator = palisade_policy::evaluate::Evaluator::new(&validated).unwrap();
    let f = Filter::default();
    // One missing baseline entry is also denied by this policy.
    files.retain(|file| file.sha256 != sha(3));
    let device_inventory = inv(1, files);
    let dp = compare_with_policy(
        Reference {
            entries: &reference,
            filter: &f,
        },
        &device_inventory,
        Some(&evaluator),
        &Options::default(),
    );
    // Now sha(99) IS policy-approved (no mismatch), while sha(1) ran without policy approval!
    assert_eq!(dp.exec_mismatch.len(), 1, "{:#?}", dp.exec_mismatch);
    assert_eq!(
        dp.exec_mismatch[0].kind,
        ExecMismatchKind::ExecutedNotApproved
    );
    assert_eq!(dp.exec_mismatch[0].entry.sha256, sha(1));
    for approved in [false, true] {
        let options = Options {
            filters: Filters {
                approved_state: Some(approved),
                ..Filters::default()
            },
            ..Options::default()
        };
        let filtered = compare_with_policy(
            Reference {
                entries: &reference,
                filter: &f,
            },
            &device_inventory,
            Some(&evaluator),
            &options,
        );
        if approved {
            assert_eq!(changes(&filtered), [(Change::Added, sha(99))]);
            assert!(filtered.exec_mismatch.is_empty());
        } else {
            assert_eq!(filtered.missing, 1);
            assert_eq!(filtered.added, 1);
            assert_eq!(filtered.exec_mismatch, dp.exec_mismatch);
        }
    }
}

#[test]
fn baseline_replay_preserves_script_language_and_version_resource_product() {
    let mut script = signed(file(1, r"C:\Tools\run", FileKind::Script), "Publisher");
    script.facts.script_kind = Some("power_shell".into());
    let mut exe = signed(file(2, r"C:\Tools\tool.exe", FileKind::Exe), "Publisher");
    exe.facts.signer_product = Some("Signed suite".into());
    exe.facts.product_name = Some("Installed product".into());
    let mut signer_only = signed(file(3, r"C:\Tools\other.exe", FileKind::Exe), "Publisher");
    signer_only.facts.product_name = None;
    let b = baseline(0x10, 1, &[script, exe, signer_only]);
    let replayed = as_inventory(&b);
    assert_eq!(entries(&replayed.files), b.entries);
    let (evidence, _) = source::evidence(&b);
    assert_eq!(
        evidence.files[&sha(2)].product_name.as_deref(),
        Some("Installed product")
    );
    assert_eq!(
        evidence.files[&sha(2)].signer_product.as_deref(),
        Some("Signed suite")
    );
    assert_eq!(evidence.files[&sha(3)].product_name, None);
}

#[test]
fn executed_only_filters_blocked_approvals_by_observed_execution() {
    let mut blocked = file(1, r"C:\Tools\blocked.exe", FileKind::Exe);
    blocked.blocked = true;
    let mut both = file(2, r"C:\Tools\both.exe", FileKind::Exe);
    both.blocked = true;
    both.executed = true;
    let inventory = inv(1, vec![blocked, both]);
    let reference = entries(&inventory.files);
    let options = Options {
        filters: Filters {
            executed_only: true,
            ..Filters::default()
        },
        ..Options::default()
    };
    let result = run(&reference, &inventory, &options);
    assert_eq!(result.exec_mismatch.len(), 1);
    assert_eq!(
        result.exec_mismatch[0].kind,
        ExecMismatchKind::ApprovedButBlocked
    );
    assert_eq!(result.exec_mismatch[0].entry.sha256, sha(2));
}

#[test]
fn incremental_drift_cache_matches_full_recomputation_across_all_modes() {
    let reference = entries(&base());
    let filter = Filter::default();
    let ref_view = Reference {
        entries: &reference,
        filter: &filter,
    };

    let configs = [
        Options {
            filters: Filters {
                approved_state: Some(true),
                ..Filters::default()
            },
            ..Options::default()
        },
        Options {
            filters: Filters {
                approved_state: Some(false),
                ..Filters::default()
            },
            ..Options::default()
        },
        Options {
            match_by: MatchBy::ContentAndLocation,
            ..Options::default()
        },
        Options {
            match_by: MatchBy::Location,
            ..Options::default()
        },
        Options {
            match_by: MatchBy::Content,
            ..Options::default()
        },
        Options {
            match_by: MatchBy::ContentAndLocation,
            filters: Filters {
                include_removals: false,
                ..Filters::default()
            },
            ..Options::default()
        },
    ];

    for options in configs {
        let mut cache = DriftCache::new(&reference, filter.clone(), options.clone());
        let initial = inv(1, base());
        cache.seed_device(&initial);
        assert_eq!(
            cache.device_drift(device(1)).unwrap(),
            compare(ref_view, &initial, &options),
            "initial seed mismatch for {options:?}"
        );

        let steps: Vec<Vec<DriftDelta>> = vec![
            // Step 1: Add an unsigned tool and an excluded user-profile file.
            vec![
                DriftDelta::present(file(50, r"C:\Tools\new.exe", FileKind::Exe)),
                DriftDelta::present(file(51, r"C:\Users\bob\ignored.exe", FileKind::Exe)),
            ],
            // Step 2: Overwrite a baseline file (Changed) and move another baseline file.
            vec![
                DriftDelta::present(file(60, r"C:\Windows\b.exe", FileKind::Exe)),
                DriftDelta::Removed {
                    path: r"C:\Program Files\App\c.exe".to_owned(),
                },
                DriftDelta::present(file(3, r"C:\Program Files\Moved\c.exe", FileKind::Exe)),
            ],
            // Step 3: Duplicate copy under SysWOW64 colliding with System32 baseline path.
            vec![DriftDelta::present(signed(
                file(1, r"C:\Windows\SysWOW64\a.dll", FileKind::Dll),
                "OS",
            ))],
            // Step 4: Remove the System32 copy while SysWOW64 copy remains.
            vec![DriftDelta::Removed {
                path: r"C:\Windows\System32\a.dll".to_owned(),
            }],
            // Step 5: Remove the remaining SysWOW64 copy -> a.dll becomes Missing.
            vec![DriftDelta::Removed {
                path: r"C:\Windows\SysWOW64\a.dll".to_owned(),
            }],
            // Step 6: Execution and block events trigger exec_mismatch updates.
            vec![
                DriftDelta::Execution {
                    sha256: sha(50),
                    executed: true,
                    blocked: false,
                },
                DriftDelta::Execution {
                    sha256: sha(60),
                    executed: true,
                    blocked: false,
                },
            ],
            // Step 7: Transition to partial -> Missing cleared; then back to complete.
            vec![DriftDelta::SetPartial(true)],
            vec![DriftDelta::SetPartial(false)],
            // Step 8: Restore original baseline file b.exe and remove new.exe.
            vec![
                DriftDelta::present(signed(file(2, r"C:\Windows\b.exe", FileKind::Exe), "OS")),
                DriftDelta::Removed {
                    path: r"C:\Tools\new.exe".to_owned(),
                },
                DriftDelta::Execution {
                    sha256: sha(2),
                    executed: false,
                    blocked: true,
                },
            ],
        ];

        for (step_idx, deltas) in steps.iter().enumerate() {
            let summary = cache.apply_deltas(device(1), deltas).unwrap();
            let cached = cache.device_drift(device(1)).unwrap();
            let full_inv = cache.device_inventory(device(1)).unwrap();
            let expected = compare(ref_view, &full_inv, &options);
            assert_eq!(
                cached, expected,
                "delta step {step_idx} mismatch for {options:?}"
            );
            assert_eq!(summary.added, expected.added);
            assert_eq!(summary.changed, expected.changed);
            assert_eq!(summary.missing, expected.missing);
            assert_eq!(summary.moved, expected.moved);
            assert_eq!(summary.exec_mismatches, expected.exec_mismatch.len() as u64);
            assert_eq!(summary.metrics, expected.metrics);
            assert_eq!(summary.missing_unknown, expected.missing_unknown);
        }
    }
}

#[test]
fn arch_checked_drift_and_implicit_baseline_capture() {
    let mut b = baseline(0x10, 1, &base());
    b.arch = Some("x86_64".to_owned());

    let mut matching = inv(1, base());
    matching.arch = Some("amd64".to_owned());
    assert!(compare_checked(&b, &matching, &Options::default()).is_ok());

    let mut mismatched = inv(2, base());
    mismatched.arch = Some("arm64".to_owned());
    let err = compare_checked(&b, &mismatched, &Options::default()).unwrap_err();
    assert_eq!(err.baseline_arch, "x64");
    assert_eq!(err.target_arch, "arm64");

    // Implicit device-local initial-scan baseline (#69).
    let implicit = crate::baseline::capture_implicit(
        uuid(0x4000),
        &matching,
        at(10),
        "agent",
        &Filter::default(),
    )
    .unwrap();
    assert_eq!(implicit.source, BaselineSource::DeviceSnapshot);
    assert_eq!(implicit.arch.as_deref(), Some("amd64"));
    assert!(implicit.tags.contains(&"implicit".to_owned()));
    assert_eq!(implicit.entries.len(), base().len());
}

#[test]
fn content_only_missing_applies_filters_before_deduplicating_hash() {
    let filter = Filter::default();
    let ref_files = vec![
        file(77, r"C:\Windows\a.exe", FileKind::Exe),
        file(77, r"D:\Tools\a.exe", FileKind::Exe),
        file(77, r"D:\Tools\b.exe", FileKind::Exe),
    ];
    let b = baseline(0x20, 1, &ref_files);
    let ref_view = Reference {
        entries: &b.entries,
        filter: &filter,
    };
    let options = Options {
        match_by: MatchBy::Content,
        filters: Filters {
            path_prefixes: vec![r"D:\Tools".to_owned()],
            ..Filters::default()
        },
        ..Options::default()
    };
    let empty_inv = inv(1, vec![]);
    let expected = compare(ref_view, &empty_inv, &options);
    assert_eq!(expected.missing, 1);
    assert_eq!(expected.findings.len(), 1);
    assert_eq!(expected.findings[0].change, Change::Missing);
    assert_eq!(
        expected.findings[0]
            .reference
            .as_ref()
            .and_then(|e| e.path.as_deref()),
        Some(r"d:\tools\a.exe")
    );

    let mut cache = DriftCache::new(&b.entries, filter, options.clone());
    cache.seed_device(&empty_inv);
    assert_eq!(cache.device_drift(device(1)).unwrap(), expected);

    // Adding the content hash clears the missing finding; removing it restores it.
    cache
        .apply_deltas(
            device(1),
            &[DriftDelta::present(file(
                77,
                r"E:\Apps\a.exe",
                FileKind::Exe,
            ))],
        )
        .unwrap();
    assert_eq!(cache.device_drift(device(1)).unwrap().missing, 0);
    cache
        .apply_deltas(
            device(1),
            &[DriftDelta::Removed {
                path: r"E:\Apps\a.exe".to_owned(),
            }],
        )
        .unwrap();
    assert_eq!(cache.device_drift(device(1)).unwrap(), expected);
}
