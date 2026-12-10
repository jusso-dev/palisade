use super::*;
use crate::apps::fixture::{at, device, sha, uuid};
use crate::baseline::drift::{self as base, Reference};
use crate::baseline::{Filter, Inventory, InventoryFile};

const D: i64 = 86_400;

fn file(n: u8, path: &str, kind: FileKind, signer: Option<&str>) -> InventoryFile {
    let mut f = InventoryFile::new(sha(n));
    f.path = Some(path.to_owned());
    f.facts.kind = Some(kind);
    f.facts.publisher = signer.map(str::to_owned);
    f.fixed_volume = Some(true);
    f.user_writable = Some(false);
    f
}

fn golden_files() -> Vec<InventoryFile> {
    vec![
        file(1, r"C:\Windows\System32\a.dll", FileKind::Dll, Some("OS")),
        file(
            2,
            r"C:\Program Files\App\app.exe",
            FileKind::Exe,
            Some("Vendor"),
        ),
        file(3, r"C:\Program Files\App\readme.txt", FileKind::Other, None),
    ]
}

fn host(n: u32, files: Vec<InventoryFile>) -> Inventory {
    Inventory {
        device: device(n),
        name: Some(format!("H{n}")),
        group: Some(uuid(0xbb)),
        arch: None,
        files,
        partial: false,
    }
}

fn entries(files: &[InventoryFile]) -> Vec<Entry> {
    let mut e: Vec<Entry> = files.iter().map(Entry::from_file).collect();
    e.sort();
    e
}

/// Host 1 is clean; host 2 gained an unsigned tool in a user-writable
/// folder, an unsigned tool in a protected folder, a signed program and a
/// text file.
fn fleet() -> Vec<Inventory> {
    let mut drifted = golden_files();
    let mut writable = file(10, r"C:\Tools\tool.exe", FileKind::Exe, None);
    writable.user_writable = Some(true);
    writable.executed = true;
    drifted.push(writable);
    drifted.push(file(
        11,
        r"C:\Program Files\App\helper.exe",
        FileKind::Exe,
        None,
    ));
    drifted.push(file(
        12,
        r"C:\Program Files\Other\other.exe",
        FileKind::Exe,
        Some("Other"),
    ));
    drifted.push(file(
        13,
        r"C:\Program Files\App\notes.txt",
        FileKind::Other,
        None,
    ));
    vec![host(1, golden_files()), host(2, drifted)]
}

fn run_golden(id: u32, secs: i64, inventories: &[Inventory]) -> Run {
    let def = golden_image(
        uuid(0x60),
        Thresholds::default(),
        uuid(0x61),
        at(0),
        "alice",
    );
    let reference = entries(&golden_files());
    let filter = Filter::default();
    base::evaluate(
        &def,
        Reference {
            entries: &reference,
            filter: &filter,
        },
        false,
        inventories,
        uuid(id),
        at(secs),
    )
}

#[test]
fn built_in_definitions_check_and_have_their_names() {
    let g = golden_image(uuid(1), Thresholds::default(), uuid(2), at(0), "alice");
    assert_eq!(g.name, "Drift of all hosts vs golden image");
    assert_eq!(g.target, Target::All);
    assert!(g.options.filters.include_removals);
    assert!(!g.options.filters.kinds.contains(&FileKind::Other));
    g.check().unwrap();
    let d = daily(
        Target::Devices {
            devices: [device(1)].into(),
        },
        ReferenceSpec::Device { device: device(1) },
        uuid(3),
        at(0),
        "alice",
    );
    assert_eq!(d.name, "Daily drift");
    assert_eq!(d.schedule.map(|s| s.every_hours), Some(24));
    d.check().unwrap();
}

#[test]
fn acceptance_golden_drift_lists_added_unsigned_binaries_by_risk() {
    let run = run_golden(0x70, D, &fleet());
    let risky = risky_additions(&run);
    let paths: Vec<&str> = risky
        .iter()
        .filter_map(|r| r.entry.path.as_deref())
        .collect();
    // Both unsigned programs, nothing signed or inert; the user-writable
    // one that ran first.
    assert_eq!(
        paths,
        [r"c:\tools\tool.exe", r"%programfiles%\app\helper.exe"]
    );
    assert!(risky[0].risk > risky[1].risk);
    assert!(
        risky[0]
            .reasons
            .iter()
            .any(|r| r.contains("non-administrator"))
    );
    assert!(
        risky
            .iter()
            .all(|r| r.host == device(2) && r.change == Change::Added)
    );
    // The clean host has no drift.
    let clean = run.devices.iter().find(|d| d.device == device(1)).unwrap();
    assert_eq!(clean.metrics.drift, 0);

    let csv = risky_additions_csv(&risky);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[1].contains(r"c:\tools\tool.exe"));
    assert!(lines[1].contains("\"true\",\"true\""), "{}", lines[1]);
}

#[test]
fn trend_takes_the_last_run_per_day() {
    let clean = vec![host(1, golden_files())];
    let runs = vec![
        run_golden(0x73, 2 * D + 10, &fleet()),
        run_golden(0x71, D + 10, &clean),
        run_golden(0x72, D + 20, &fleet()),
    ];
    let t = trend(&runs);
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].day, at(D).unix_micros().div_euclid(DAY_MICROS));
    assert_eq!(t[0].run, Some(uuid(0x72)));
    assert_eq!(t[0].hosts, 2);
    assert!(t[0].metrics.drift > 0);
    assert_eq!(t[1].run, Some(uuid(0x73)));
    // Order of input does not matter.
    let mut rev = runs.clone();
    rev.reverse();
    assert_eq!(trend(&rev), t);
    let csv = trend_csv(&t);
    assert_eq!(csv.lines().count(), 3);
}

#[test]
fn unreconciled_fim_changes_join_the_report() {
    let mut run = run_golden(0x74, D, &[host(1, golden_files())]);
    assert_eq!(run.totals.drift, 0);
    let fim = vec![
        FimChange {
            host: device(1),
            at: at(D - 10),
            path: r"C:\Program Files\App\app.exe".into(),
            change: Change::Changed,
            sha256: Some(sha(40)),
            previous_sha256: Some(sha(2)),
            kind: FileKind::Exe,
            user_writable: Some(false),
            reconciled: false,
        },
        FimChange {
            host: device(1),
            at: at(D - 5),
            path: r"C:\Tools\drop.exe".into(),
            change: Change::Added,
            sha256: Some(sha(41)),
            previous_sha256: None,
            kind: FileKind::Exe,
            user_writable: Some(true),
            reconciled: false,
        },
        FimChange {
            host: device(1),
            at: at(D - 1),
            path: r"C:\Tools\ok.exe".into(),
            change: Change::Added,
            sha256: Some(sha(42)),
            previous_sha256: None,
            kind: FileKind::Exe,
            user_writable: Some(true),
            reconciled: true,
        },
        FimChange {
            host: device(9),
            at: at(D - 1),
            path: r"C:\Tools\elsewhere.exe".into(),
            change: Change::Added,
            sha256: Some(sha(43)),
            previous_sha256: None,
            kind: FileKind::Exe,
            user_writable: None,
            reconciled: false,
        },
    ];
    let opts = Options::default();
    let f = fim_findings(&fim, device(1), &opts).findings;
    assert_eq!(f.len(), 2);
    // The baseline classification: an unsigned program that changed in a
    // protected location is critical, above the user-writable addition.
    assert_eq!(f[0].severity, Severity::Critical);
    assert_eq!(f[0].change, Change::Changed);
    assert_eq!(f[0].reference.as_ref().map(|e| e.sha256), Some(sha(2)));
    assert_eq!(f[1].severity, Severity::High);
    assert_eq!(f[1].change, Change::Added);
    assert!(f[1].reasons.iter().any(|r| r.contains("non-administrator")));

    assert!(merge_fim(&mut run, &fim, &opts).is_empty());
    let d = &run.devices[0];
    assert_eq!((d.added, d.changed), (1, 1));
    assert_eq!(d.metrics.drift, 2);
    assert_eq!(run.totals, d.metrics);

    let thresholds = Thresholds {
        device: [(Metric::Drift, 1)].into(),
        total: [(Metric::RiskDrift, 1_000)].into(),
    };
    let alerts = threshold_alerts(&run, &thresholds);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].host, Some(device(1)));
    assert_eq!((alerts[0].value, alerts[0].threshold), (2, 1));
    assert_eq!(alerts[0].run, uuid(0x74));
}

/// A tiny deterministic generator, so the property loop needs no new
/// dependency and always explores the same cases.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

#[test]
fn drift_properties_hold_over_generated_fleets() {
    let mut rng = Lcg(0x5eed);
    let kinds = [
        FileKind::Exe,
        FileKind::Dll,
        FileKind::Script,
        FileKind::Other,
    ];
    for case in 0..200u32 {
        let mut files = Vec::new();
        let count = rng.next(12);
        for i in 0..count {
            let n = u8::try_from(rng.next(40) + 1).unwrap();
            let kind = kinds[usize::try_from(rng.next(4)).unwrap()];
            let signer = (rng.next(2) == 0).then_some("Vendor");
            let mut f = file(
                n,
                &format!(r"C:\Program Files\P\f{i}_{n}.bin"),
                kind,
                signer,
            );
            f.user_writable = Some(rng.next(3) == 0);
            files.push(f);
        }
        let inv = vec![host(1, files.clone())];
        let run = run_golden(0x100 + case, D, &inv);
        let d = &run.devices[0];

        // drift = added + changed + missing (moved is not drift).
        assert_eq!(
            d.metrics.drift,
            d.added + d.changed + d.missing,
            "case {case}"
        );
        // Weights are at least 1, so weighted and risk drift bound drift.
        assert!(d.metrics.weighted_drift >= d.metrics.drift, "case {case}");
        // Every risky addition is an unsigned runnable finding of the run.
        for r in risky_additions(&run) {
            assert!(r.entry.signer.is_none() && r.entry.kind != FileKind::Other);
            assert!(matches!(r.change, Change::Added | Change::Changed));
        }
        // Risk ranking is non-increasing.
        let risks: Vec<u32> = risky_additions(&run).iter().map(|r| r.risk).collect();
        assert!(risks.windows(2).all(|w| w[0] >= w[1]), "case {case}");
        // A host identical to the golden image never drifts.
        let same = run_golden(0x400 + case, D, &[host(2, golden_files())]);
        assert_eq!(same.totals.drift, 0);
        // Deterministic.
        let again = run_golden(0x100 + case, D, &inv);
        assert_eq!(
            super::super::to_json(&run).unwrap(),
            super::super::to_json(&again).unwrap()
        );
        // Merging no FIM changes changes nothing.
        let mut merged = run.clone();
        assert!(merge_fim(&mut merged, &[], &Options::default()).is_empty());
        assert_eq!(merged.totals, run.totals);
    }
}

fn fim(n: u8, path: &str, change: Change, kind: FileKind, writable: Option<bool>) -> FimChange {
    FimChange {
        host: device(1),
        at: at(D - 1),
        path: path.into(),
        change,
        sha256: (change != Change::Missing).then(|| sha(n)),
        previous_sha256: (change != Change::Added).then(|| sha(n.wrapping_add(100))),
        kind,
        user_writable: writable,
        reconciled: false,
    }
}

#[test]
fn fim_findings_apply_the_report_filters() {
    let other = fim(
        50,
        r"C:\Data\notes.txt",
        Change::Added,
        FileKind::Other,
        None,
    );
    let gone = fim(
        51,
        r"C:\Tools\old.exe",
        Change::Missing,
        FileKind::Exe,
        None,
    );
    let exe = fim(
        52,
        r"C:\Tools\new.exe",
        Change::Added,
        FileKind::Exe,
        Some(false),
    );
    let changes = [other, gone, exe];
    let golden = golden_image(uuid(1), Thresholds::default(), uuid(2), at(0), "t");
    let f = fim_findings(&changes, device(1), &golden.options).findings;
    assert!(f.iter().all(|x| x.entry().unwrap().kind != FileKind::Other));
    assert_eq!(f.len(), 2, "executables only, removals kept");
    let daily = daily(
        Target::All,
        ReferenceSpec::Baseline { id: uuid(1) },
        uuid(3),
        at(0),
        "t",
    );
    let f = fim_findings(&changes, device(1), &daily.options).findings;
    assert!(
        f.iter().all(|x| x.change != Change::Missing),
        "no deletions"
    );
    assert!(
        f.iter()
            .any(|x| x.change == Change::Added && x.entry().unwrap().kind == FileKind::Exe)
    );
    // Default filters keep the executable addition.
    let f = fim_findings(&changes, device(1), &Options::default()).findings;
    assert_eq!(f.len(), 3);
}

#[test]
fn fim_severity_is_the_baseline_classification() {
    let driver = fim(
        60,
        r"C:\Drivers\x.sys",
        Change::Added,
        FileKind::Driver,
        Some(false),
    );
    let gone = fim(
        61,
        r"C:\Tools\old.exe",
        Change::Missing,
        FileKind::Exe,
        Some(false),
    );
    let f = fim_findings(&[driver, gone], device(1), &Options::default()).findings;
    assert_eq!(
        f[0].severity,
        Severity::Critical,
        "unsigned driver appeared"
    );
    assert_eq!(f[1].severity, Severity::Low, "a runnable file went missing");
    let mut run = run_golden(0x75, D, &[host(1, golden_files())]);
    let driver = fim(
        60,
        r"C:\Drivers\x.sys",
        Change::Added,
        FileKind::Driver,
        Some(false),
    );
    merge_fim(&mut run, &[driver], &Options::default());
    let risky = risky_additions(&run);
    assert_eq!(risky[0].severity, Severity::Critical);
    assert!(risky_additions_csv(&risky).contains("\"critical\""));
}

#[test]
fn deletions_without_any_hash_are_reported_unsupported() {
    let mut gone = fim(
        70,
        r"C:\Tools\old.exe",
        Change::Missing,
        FileKind::Exe,
        None,
    );
    gone.previous_sha256 = None;
    let f = fim_findings(std::slice::from_ref(&gone), device(1), &Options::default());
    assert!(f.findings.is_empty());
    assert_eq!(f.unsupported, [gone.clone()]);
    let mut run = run_golden(0x76, D, &[host(1, golden_files())]);
    let unsupported = merge_fim(&mut run, &[gone], &Options::default());
    assert_eq!(unsupported.len(), 1);
    assert!(run.partial);
    assert!(run.devices[0].missing_unknown);
}

#[test]
fn merged_findings_and_devices_stay_most_severe_first() {
    // Two clean hosts; host 2 gains a critical driver, host 1 a low change.
    let mut run = run_golden(0x77, D, &[host(1, golden_files()), host(2, golden_files())]);
    let mut low = fim(80, r"C:\Tools\a.exe", Change::Missing, FileKind::Exe, None);
    let mut crit = fim(
        81,
        r"C:\Drivers\x.sys",
        Change::Added,
        FileKind::Driver,
        None,
    );
    let mut low2 = fim(82, r"C:\Tools\b.exe", Change::Missing, FileKind::Exe, None);
    low.host = device(1);
    crit.host = device(2);
    low2.host = device(2);
    merge_fim(&mut run, &[low, low2, crit], &Options::default());
    assert_eq!(run.devices[0].device, device(2), "most drift first");
    let sev: Vec<Severity> = run.devices[0].findings.iter().map(|f| f.severity).collect();
    let mut sorted = sev.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(sev, sorted);
}
