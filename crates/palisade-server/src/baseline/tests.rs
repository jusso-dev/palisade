use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::comms::repo::{IdentityUpload, LibVersion, Observation, Trigger};
use palisade_proto::discovery::Limits;
use palisade_proto::events::{TenantId, Text, Timestamp};
use palisade_proto::pki::Clock;
use tower::ServiceExt as _;

use super::store::{BaselineStore, MemoryBaselines};
use super::*;
use crate::apps::fixture::{Rec, at, device, sha, uuid};
use crate::enrol::repo::{FileRepository, MemoryRepository};
use crate::enrol::store::{DeviceRecord, EnrolStore, MemoryStore};
use palisade_proto::comms::KeyProtection;

fn tenant() -> TenantId {
    TenantId(uuid(0xaa))
}

fn file(n: u8, path: &str, kind: FileKind, signer: Option<&str>) -> InventoryFile {
    let mut f = InventoryFile::new(sha(n));
    f.path = Some(path.to_owned());
    f.facts.kind = Some(kind);
    f.facts.publisher = signer.map(str::to_owned);
    f.facts.product_name = Some(format!("Product {n}"));
    f
}

fn inv(files: Vec<InventoryFile>) -> Inventory {
    Inventory {
        device: device(1),
        name: Some("REF".into()),
        group: Some(uuid(0xbb)),
        files,
        partial: false,
    }
}

fn meta(name: &str) -> Meta {
    Meta {
        name: name.into(),
        ..Meta::default()
    }
}

fn cap<'a>(m: &'a Meta, f: &'a Filter, source: BaselineSource) -> Capture<'a> {
    Capture {
        id: uuid(0x500),
        version: 1,
        meta: m,
        source,
        source_ref: "ref".into(),
        at: at(0),
        by: "alice",
        filter: f,
    }
}

#[test]
fn paths_are_normalised_with_variables() {
    for (raw, want) in [
        (r"C:\Windows\System32\x.dll", r"%system32%\x.dll"),
        (r"D:\WINDOWS\SysWOW64\X.DLL", r"%system32%\x.dll"),
        (r"C:\Windows\notepad.exe", r"%windir%\notepad.exe"),
        (r"C:\Program Files (x86)\A\a.exe", r"%programfiles%\a\a.exe"),
        (r"C:\Program Files\A\a.exe", r"%programfiles%\a\a.exe"),
        (r"C:\ProgramData\A\a.exe", r"%programdata%\a\a.exe"),
        (r"C:\Users\Public\a.exe", r"%public%\a.exe"),
        (r"C:\Users\bob\AppData\Local\Temp\x.exe", r"%temp%\x.exe"),
        (r"C:\Users\bob\AppData\Local\x.exe", r"%localappdata%\x.exe"),
        (r"C:\Users\bob\AppData\Roaming\x.exe", r"%appdata%\x.exe"),
        (
            r"C:\Users\bob\Desktop\x.exe",
            r"%userprofile%\desktop\x.exe",
        ),
        (r"C:\Users\bob", "%userprofile%"),
        (r"C:\Users", r"c:\users"),
        (r"C:\Windowsx\a.exe", r"c:\windowsx\a.exe"),
        (r"C:\Tools\a.exe", r"c:\tools\a.exe"),
        (r"\\server\share\a.exe", r"\\server\share\a.exe"),
        ("relative.exe", "relative.exe"),
    ] {
        assert_eq!(normalise_path(raw), want, "{raw}");
    }
}

#[test]
fn locations_are_classified() {
    assert!(in_user_profile(r"%appdata%\x.exe"));
    assert!(in_user_profile("%userprofile%"));
    assert!(!in_user_profile(r"%programfiles%\x.exe"));
    assert!(in_temp(r"%temp%\x.exe"));
    assert!(in_temp(r"%windir%\temp\x.exe"));
    assert!(in_temp(r"c:\build\tmp\x.exe"));
    assert!(in_protected_location(r"%system32%\x.dll"));
    assert!(in_protected_location(r"%programfiles%\a\a.exe"));
    assert!(!in_protected_location(r"%windir%\temp\x.exe"));
    assert!(!in_protected_location(r"c:\tools\a.exe"));
}

#[test]
fn the_default_filter_drops_profiles_and_temp() {
    let f = Filter::default();
    let e = |p: &str, kind| Entry::from_file(&file(1, p, kind, None));
    assert!(f.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    assert!(!f.keeps(&e(r"C:\Users\bob\a.exe", FileKind::Exe)));
    assert!(!f.keeps(&e(r"C:\Windows\Temp\a.exe", FileKind::Exe)));
    assert!(f.keeps(&e(r"C:\ProgramData\a.exe", FileKind::Exe)));
    let data = Filter {
        exclude_data: true,
        ..Filter::default()
    };
    assert!(!data.keeps(&e(r"C:\ProgramData\a.exe", FileKind::Exe)));
    let kinds = Filter {
        kinds: [FileKind::Driver].into(),
        ..Filter::default()
    };
    assert!(!kinds.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    let prefix = Filter {
        path_prefixes: vec![r"C:\Program Files".into()],
        ..Filter::default()
    };
    assert!(prefix.keeps(&e(r"C:\Program Files\A\a.exe", FileKind::Exe)));
    assert!(!prefix.keeps(&e(r"C:\Windows\a.exe", FileKind::Exe)));
    // An entry with no path is kept unless prefixes are asked for.
    let mut no_path = e(r"C:\x", FileKind::Exe);
    no_path.path = None;
    assert!(Filter::default().keeps(&no_path));
    assert!(!prefix.keeps(&no_path));
    let keep_all = Filter {
        exclude_user_profiles: false,
        exclude_temp: false,
        ..Filter::default()
    };
    assert!(keep_all.keeps(&e(r"C:\Users\bob\a.exe", FileKind::Exe)));
}

#[test]
fn capture_builds_a_sorted_deduplicated_baseline() {
    let m = Meta {
        name: "  Win11 image ".into(),
        description: Some("gold".into()),
        os: Some("Windows 11".into()),
        os_build: Some("26100".into()),
        arch: Some("x64".into()),
        tags: vec!["b".into(), "a".into(), "a".into()],
    };
    let f = Filter::default();
    let mut dup = file(2, r"C:\Windows\b.exe", FileKind::Exe, None);
    dup.path = Some(r"c:\windows\B.EXE".into());
    let i = inv(vec![
        file(2, r"C:\Windows\b.exe", FileKind::Exe, None),
        file(1, r"C:\Windows\a.exe", FileKind::Exe, Some("Pub")),
        dup,
        file(3, r"C:\Users\bob\x.exe", FileKind::Exe, None),
    ]);
    let b = capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).unwrap();
    assert_eq!(b.name, "Win11 image");
    assert_eq!(b.tags, ["a", "b"]);
    assert_eq!(b.entries.len(), 2);
    assert_eq!(b.entries[0].path.as_deref(), Some(r"%windir%\a.exe"));
    assert_eq!(b.entries[0].signer.as_deref(), Some("Pub"));
    assert_eq!(b.confidence, 100);
    assert!(!b.partial);
    assert_eq!(b.digest, digest(&b.entries));
    assert_eq!(b.summary().entries, 2);
    // The digest changes with the content.
    let mut other = b.entries.clone();
    other[0].sha256 = sha(9);
    assert_ne!(digest(&other), b.digest);
}

#[test]
fn capture_refuses_bad_labels_large_and_empty_inventories() {
    let f = Filter::default();
    let i = inv(vec![file(1, r"C:\Windows\a.exe", FileKind::Exe, None)]);
    for bad in ["", " ", "a\nb", &"x".repeat(MAX_TEXT_CHARS + 1)] {
        let m = meta(bad);
        assert!(matches!(
            capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i),
            Err(BaselineError::Text(_))
        ));
    }
    let mut m = meta("n");
    m.tags = (0..=MAX_TAGS).map(|n| n.to_string()).collect();
    assert!(capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).is_err());
    let mut m = meta("n");
    m.os = Some("\u{7}".into());
    assert!(capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).is_err());
    let m = meta("n");
    let mut c = cap(&m, &f, BaselineSource::DeviceSnapshot);
    c.by = "";
    assert!(capture(&c, &i).is_err());
    let only_profile = inv(vec![file(1, r"C:\Users\a\x.exe", FileKind::Exe, None)]);
    assert_eq!(
        capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &only_profile),
        Err(BaselineError::Empty)
    );
    let big = Inventory {
        files: vec![InventoryFile::new(sha(1)); MAX_ENTRIES + 1],
        ..inv(Vec::new())
    };
    assert_eq!(
        capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &big),
        Err(BaselineError::TooLarge(MAX_ENTRIES + 1))
    );
    assert!(BaselineError::Empty.to_string().contains("no file"));
    assert!(BaselineError::TooLarge(3).to_string().contains('3'));
}

#[test]
fn sources_and_confidence() {
    for s in [
        BaselineSource::DeviceSnapshot,
        BaselineSource::TemplateImage,
        BaselineSource::OfflineScan,
    ] {
        assert_eq!(BaselineSource::parse(s.as_str()), Some(s));
    }
    assert_eq!(BaselineSource::parse("x"), None);
    assert_eq!(BaselineSource::TemplateImage.confidence(), 100);
    assert_eq!(BaselineSource::OfflineScan.confidence(), 60);
    assert!(!BaselineSource::OfflineScan.agent_collected());
}

#[test]
fn an_entry_without_a_known_kind_takes_it_from_the_path() {
    let mut f = InventoryFile::new(sha(1));
    f.path = Some(r"C:\Windows\x.sys".into());
    assert_eq!(Entry::from_file(&f).kind, FileKind::Driver);
    f.path = None;
    assert_eq!(Entry::from_file(&f).kind, FileKind::Other);
}

fn scan_json() -> String {
    let id = Rec::pe(sha(2), "exe").signed("Pub", "P").content();
    serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T03:15:22Z",
        "device": { "name": "LAB-07", "os": "Windows 11", "os_build": "26100" },
        "entries": [
            { "path": r"C:\Windows\a.exe", "sha256": sha(1).to_string() },
            { "path": r"C:\Windows\b.exe", "sha256": sha(2).to_string(),
              "identity": serde_json::Value::Object(id.as_map().clone()) },
            { "path": r"C:\Windows\c.exe" }
        ]
    })
    .to_string()
}

#[test]
fn an_offline_scan_becomes_an_untrusted_inventory() {
    let scan =
        palisade_proto::discovery::scan::import(scan_json().as_bytes(), Limits::DEFAULT).unwrap();
    let i = scan_inventory(tenant(), &scan);
    assert_eq!(i.files.len(), 2);
    assert_eq!(i.name.as_deref(), Some("LAB-07"));
    assert!(i.files.iter().all(|f| !f.executed));
    // The scan's identity names a trusted signer; it is dropped.
    assert!(i.files.iter().all(|f| f.facts.publisher.is_none()));
    let m = meta("lab");
    let f = Filter::default();
    let b = capture(&cap(&m, &f, BaselineSource::OfflineScan), &i).unwrap();
    assert_eq!(b.confidence, 60);
    assert!(b.entries.iter().all(|e| e.signer.is_none()));
}

#[test]
fn identity_extras_read_size_and_a_conformant_authenticode_hash() {
    let mut r = Rec::pe(sha(1), "exe");
    let auth = "AB".repeat(32);
    let content = |r: &Rec| r.content();
    let set = |r: &mut Rec, conformant: bool| {
        let mut m = r.map().clone();
        m.insert(
            "hashes".into(),
            serde_json::json!({"status": "computed", "value": {
                "size": 42, "sha256": sha(1).to_string(), "empty": false,
                "authenticode": {"status": "computed", "value": {
                    "sha256": auth, "conformant": conformant}}}}),
        );
        *r = Rec::from_map(m);
    };
    set(&mut r, true);
    let (size, a) = identity_extras(&content(&r));
    assert_eq!(size, Some(42));
    assert_eq!(a.map(|a| a.to_string()), Some("ab".repeat(32)));
    set(&mut r, false);
    assert_eq!(identity_extras(&content(&r)).1, None);
    assert_eq!(
        identity_extras(&Rec::kind(sha(1), "text").content()).0,
        None
    );
}

#[test]
fn device_inventory_merges_observations_and_events() {
    use crate::apps::evidence::{Execution, Sighting};
    let repo_files = vec![(
        sha(1),
        Observation {
            path: Some(Text::new(r"C:\Windows\a.exe").unwrap()),
            owner_sid: None,
            user_writable: Some(false),
            first_seen: None,
        },
    )];
    let mut ev = crate::apps::Evidence::default();
    ev.add_sighting(
        sha(2),
        Sighting {
            device: device(1),
            path: Some(r"C:\Tools\b.exe".into()),
            user_writable: Some(true),
            fixed_volume: None,
            first_seen: None,
        },
    );
    // Another device's sighting is not this device's.
    ev.add_sighting(
        sha(3),
        Sighting {
            device: device(2),
            path: Some(r"C:\Tools\c.exe".into()),
            user_writable: None,
            fixed_volume: None,
            first_seen: None,
        },
    );
    ev.executions.push(Execution {
        device: device(1),
        at: at(1),
        sha256: sha(2),
        load: false,
        host: None,
        user: None,
        blocked: false,
    });
    ev.executions.push(Execution {
        device: device(1),
        at: at(1),
        sha256: sha(4),
        load: false,
        host: None,
        user: None,
        blocked: false,
    });
    ev.files.insert(
        sha(2),
        crate::apps::FileFacts {
            kind: Some(FileKind::Exe),
            ..crate::apps::FileFacts::default()
        },
    );
    let id = Rec::pe(sha(1), "exe").signed("Pub", "P").content();
    let lookup = move |s: &Sha256Hex| (*s == sha(1)).then(|| id.clone());
    let i = device_inventory(device(1), None, None, &repo_files, &ev, &lookup);
    assert!(i.partial);
    let shas: Vec<_> = i.files.iter().map(|f| f.sha256).collect();
    assert_eq!(shas, [sha(1), sha(2), sha(4)]);
    assert_eq!(i.files[0].facts.publisher.as_deref(), Some("Pub"));
    assert_eq!(i.files[0].user_writable, Some(false));
    assert!(!i.files[0].executed);
    assert_eq!(i.files[1].facts.kind, Some(FileKind::Exe));
    assert!(i.files[1].executed);
    assert_eq!(i.files[1].user_writable, Some(true));
    assert_eq!(i.files[2].path, None);
}

#[tokio::test]
async fn the_memory_store_versions_and_scopes_baselines() {
    use super::drift::{Definition, ReferenceSpec, Run, Target};
    let s = MemoryBaselines::default();
    let m = meta("img");
    let f = Filter::default();
    let i = inv(vec![file(1, r"C:\Windows\a.exe", FileKind::Exe, None)]);
    let b = capture(&cap(&m, &f, BaselineSource::DeviceSnapshot), &i).unwrap();
    s.save(tenant(), &b).await.unwrap();
    assert!(s.save(tenant(), &b).await.is_err());
    let mut same_version = b.clone();
    same_version.id = uuid(0x501);
    assert!(s.save(tenant(), &same_version).await.is_err());
    let mut v2 = same_version.clone();
    v2.version = 2;
    s.save(tenant(), &v2).await.unwrap();
    assert_eq!(s.latest_version(tenant(), "img").await.unwrap(), 2);
    assert_eq!(s.latest_version(tenant(), "none").await.unwrap(), 0);
    let l = s.list(tenant()).await.unwrap();
    assert_eq!(l.iter().map(|b| b.version).collect::<Vec<_>>(), [2, 1]);
    assert_eq!(s.get(tenant(), b.id).await.unwrap(), Some(b.clone()));
    let other = TenantId(uuid(0xcc));
    assert_eq!(s.get(other, b.id).await.unwrap(), None);
    assert!(s.list(other).await.unwrap().is_empty());

    let d = Definition {
        id: uuid(0x600),
        name: "r".into(),
        target: Target::All,
        reference: ReferenceSpec::Baseline { id: b.id },
        options: drift::Options::default(),
        schedule: None,
        thresholds: drift::Thresholds::default(),
        created_at: at(0),
        created_by: "a".into(),
    };
    let run = |id: u32, t: i64| Run {
        id: uuid(id),
        report: d.id,
        at: at(t),
        reference_entries: 1,
        devices: Vec::new(),
        totals: drift::Metrics::default(),
        alerts: Vec::new(),
        partial: false,
    };
    // A run needs its report.
    assert!(s.save_run(tenant(), &run(0x700, 1)).await.is_err());
    s.save_report(tenant(), &d).await.unwrap();
    assert_eq!(s.report(tenant(), d.id).await.unwrap(), Some(d.clone()));
    assert_eq!(s.reports(tenant()).await.unwrap(), std::slice::from_ref(&d));
    assert_eq!(s.report(other, d.id).await.unwrap(), None);
    s.save_run(tenant(), &run(0x700, 1)).await.unwrap();
    s.save_run(tenant(), &run(0x701, 5)).await.unwrap();
    assert!(s.save_run(tenant(), &run(0x701, 5)).await.is_err());
    let rs = s.runs(tenant(), d.id, 1).await.unwrap();
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].id, uuid(0x701));
    assert_eq!(s.last_runs(tenant()).await.unwrap()[&d.id], at(5));
    assert!(s.last_runs(other).await.unwrap().is_empty());
    assert!(s.remove_report(tenant(), d.id).await.unwrap());
    assert!(!s.remove_report(tenant(), d.id).await.unwrap());
    assert!(s.runs(tenant(), d.id, 10).await.unwrap().is_empty());
}

#[derive(Debug)]
struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> Timestamp {
        at(1_000_000)
    }
}

struct Dev {
    routes: routes::DevBaselines,
    repo: Arc<MemoryRepository>,
    devices: Arc<MemoryStore>,
}

fn enrol(store: &MemoryStore, n: u32, t: TenantId) {
    store.add_device(DeviceRecord {
        device: device(n),
        tenant: t,
        group: uuid(0xbb),
        key_sha256: sha(0xee),
        serial: vec![u8::try_from(n).unwrap()],
        key_protection: KeyProtection::Software,
        hostname: format!("HOST-{n}"),
        enrolled_at: at(0),
        last_seen: None,
        revoked: false,
    });
}

fn observe(repo: &MemoryRepository, n: u32, file: u8, path: &str, rec: Rec) {
    let content = rec.content();
    repo.put_identity(
        tenant(),
        device(n),
        &IdentityUpload {
            sha256: sha(file),
            trigger: Trigger::Inventory,
            content,
            observation: Some(Observation {
                path: Some(Text::new(path).unwrap()),
                owner_sid: None,
                user_writable: Some(false),
                first_seen: None,
            }),
            refresh: false,
        },
        LibVersion::new("0.1.0").unwrap(),
        at(0),
    );
}

fn dev() -> Dev {
    let repo = Arc::new(MemoryRepository::default());
    let devices = Arc::new(MemoryStore::default());
    Dev {
        routes: routes::DevBaselines {
            tenant: tenant(),
            store: Arc::new(MemoryBaselines::default()),
            devices: Arc::clone(&devices),
            events: Arc::new(crate::enrol::MemoryEvents::default()),
            repo: Arc::clone(&repo),
            clock: Arc::new(Fixed),
            limits: Limits::DEFAULT,
        },
        repo,
        devices,
    }
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value, String) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 24)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
        text,
    )
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri).body(Body::empty()).unwrap()
}

fn post(uri: &str, body: impl Into<Body>) -> Request<Body> {
    Request::post(uri)
        .header("x-palisade-uploader", "alice")
        .body(body.into())
        .unwrap()
}

/// The acceptance scenario of #77: capture a baseline from a template
/// device, assign it to a group of clones, install an extra application
/// on two of them, and the drift report lists exactly that application's
/// files as added on those two devices; a threshold raises an alert.
#[tokio::test]
async fn dev_routes_capture_drift_and_alert() {
    let d = dev();
    let app = d.routes.clone().routes();
    let image = [
        (1, r"C:\Windows\System32\kernel.dll", "dll"),
        (2, r"C:\Windows\explorer.exe", "exe"),
        (3, r"C:\Program Files\Office\word.exe", "exe"),
    ];
    // Device 1 is the template; 2 to 11 are clones.
    for n in 1..=11 {
        enrol(&d.devices, n, tenant());
        for (f, p, k) in image {
            observe(&d.repo, n, f, p, Rec::pe(sha(f), k).signed("Pub", "OS"));
        }
    }
    // Another tenant's device is never seen.
    enrol(&d.devices, 99, TenantId(uuid(0xcc)));

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({
                "device": device(1).0.to_string(),
                "template_image": true,
                "meta": { "name": "Gold", "arch": "x64" },
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["source"], "template_image");
    assert_eq!(v["baseline"]["entries"], 3);
    assert_eq!(v["baseline"]["created_by"], "alice");
    assert_eq!(v["baseline"]["partial"], true);
    assert_eq!(v["reports"].as_array().unwrap().len(), 2);
    let id = v["baseline"]["id"].as_str().unwrap().to_owned();

    // Two clones install an unsigned tool.
    for n in [4, 7] {
        observe(
            &d.repo,
            n,
            50,
            r"C:\Program Files\Tool\tool.exe",
            Rec::pe(sha(50), "exe"),
        );
        observe(
            &d.repo,
            n,
            51,
            r"C:\Program Files\Tool\tool.dll",
            Rec::pe(sha(51), "dll"),
        );
    }

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({
                "name": "Gold drift",
                "target": { "kind": "group", "group": uuid(0xbb).to_string() },
                "reference": { "kind": "baseline", "id": id },
                "thresholds": { "device": { "drift": 1 } },
                "schedule": { "every_hours": 6 },
            })
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let report = v["id"].as_str().unwrap().to_owned();

    let (s, run, _) = call(
        &app,
        post(&format!("/dev/v1/drift/reports/{report}/run"), ""),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{run}");
    let devices = run["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 11);
    let drifted: Vec<&serde_json::Value> = devices
        .iter()
        .filter(|d| d["metrics"]["drift"] != 0)
        .collect();
    assert_eq!(drifted.len(), 2);
    for x in &drifted {
        assert!(["HOST-4", "HOST-7"].contains(&x["name"].as_str().unwrap()));
        assert_eq!(x["added"], 2);
        assert_eq!(x["changed"], 0);
        // Partial inventories: missing files are not claimed.
        assert_eq!(x["missing_unknown"], true);
        let findings = x["findings"].as_array().unwrap();
        let shas: Vec<&str> = findings
            .iter()
            .map(|f| f["current"]["sha256"].as_str().unwrap())
            .collect();
        assert!(shas.contains(&sha(50).to_string().as_str()));
        assert!(shas.contains(&sha(51).to_string().as_str()));
        // Unsigned code in a protected location ranks highest.
        assert_eq!(findings[0]["severity"], "critical");
    }
    let alerts = run["alerts"].as_array().unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0]["metric"], "drift");

    // Views.
    let (s, v, _) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=file")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["files"].as_array().unwrap().len(), 2);
    assert_eq!(v["files"][0]["devices"]["added"], 2);
    let (s, v, _) = call(
        &app,
        get(&format!(
            "/dev/v1/drift/reports/{report}/latest?view=application"
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!v["applications"].as_array().unwrap().is_empty());
    let (s, _, text) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=csv")),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(text.lines().count(), 5);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/latest"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["report"], report.as_str());
    let (s, _, _) = call(
        &app,
        get(&format!("/dev/v1/drift/reports/{report}/latest?view=x")),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/runs"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["runs"].as_array().unwrap().len(), 1);

    // Scheduled: the two presets never ran; ours ran just now.
    let (s, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ran"].as_array().unwrap().len(), 2);
    let (_, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert!(v["ran"].as_array().unwrap().is_empty());

    // One device against the baseline, and every device.
    let (s, v, _) = call(
        &app,
        get(&format!(
            "/dev/v1/baselines/{id}/drift?device={}",
            device(4).0
        )),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["devices"][0]["added"], 2);
    let (_, v, _) = call(&app, get(&format!("/dev/v1/baselines/{id}/drift"))).await;
    assert_eq!(v["devices"].as_array().unwrap().len(), 11);
    let (s, _, _) = call(&app, get(&format!("/dev/v1/baselines/{id}/drift?device=x"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = call(
        &app,
        get(&format!(
            "/dev/v1/baselines/{id}/drift?device={}",
            device(99).0
        )),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Delete the report: gone, with its runs.
    let del = |u: String| Request::delete(u).body(Body::empty()).unwrap();
    let (s, _, _) = call(&app, del(format!("/dev/v1/drift/reports/{report}"))).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _, _) = call(&app, del(format!("/dev/v1/drift/reports/{report}"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = call(&app, get(&format!("/dev/v1/drift/reports/{report}/latest"))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dev_routes_import_list_diff_and_recommend() {
    let d = dev();
    let app = d.routes.clone().routes();
    let (s, v, _) = call(
        &app,
        post("/dev/v1/baselines/import?name=Lab%20image", scan_json()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["baseline"]["source"], "offline_scan");
    assert_eq!(v["baseline"]["confidence"], 60);
    assert_eq!(v["baseline"]["version"], 1);
    assert_eq!(v["baseline"]["os"], "Windows 11");
    assert_eq!(v["rejected"].as_array().unwrap().len(), 1);
    let v1 = v["baseline"]["id"].as_str().unwrap().to_owned();
    let (_, v, _) = call(
        &app,
        post("/dev/v1/baselines/import?name=Lab%20image", scan_json()),
    )
    .await;
    assert_eq!(v["baseline"]["version"], 2);
    let v2 = v["baseline"]["id"].as_str().unwrap().to_owned();

    let (s, v, _) = call(&app, get("/dev/v1/baselines")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["baselines"].as_array().unwrap().len(), 2);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/baselines/{v1}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    let (s, v, _) = call(&app, get(&format!("/dev/v1/baselines/{v1}/diff/{v2}"))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["diff"]["metrics"]["drift"], 0);

    // Imported: every proposal is held for a person.
    let (s, v, _) = call(
        &app,
        get(&format!("/dev/v1/baselines/{v1}/recommendations")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let recs = v["recommendations"].as_array().unwrap();
    assert!(!recs.is_empty());
    for r in recs {
        assert_eq!(r["proposal"]["auto_approvable"], false);
        assert_eq!(r["proposal"]["confidence"], 60);
        assert_eq!(r["proposal"]["chosen"]["identity"], "hash");
        assert!(
            r["guardrails"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["severity"] == "hold"
                    && g["message"].as_str().unwrap().contains("offline_scan"))
        );
    }

    // Bad requests.
    for (req, want) in [
        (
            post("/dev/v1/baselines/import", scan_json()),
            StatusCode::BAD_REQUEST,
        ),
        (
            post("/dev/v1/baselines/import?name=x", "{}"),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post("/dev/v1/baselines/import?name=%0A", scan_json()),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (get("/dev/v1/baselines/nope"), StatusCode::BAD_REQUEST),
        (
            get(&format!("/dev/v1/baselines/{}", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{v1}/diff/{}", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{}/recommendations", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            get(&format!("/dev/v1/baselines/{}/drift", uuid(1))),
            StatusCode::NOT_FOUND,
        ),
        (
            post("/dev/v1/baselines/capture", "{"),
            StatusCode::BAD_REQUEST,
        ),
        (
            post(
                "/dev/v1/baselines/capture",
                serde_json::json!({"device": device(5).0.to_string(), "meta": {"name": "x"}})
                    .to_string(),
            ),
            StatusCode::NOT_FOUND,
        ),
        (post("/dev/v1/drift/reports", "{"), StatusCode::BAD_REQUEST),
        (
            post(
                "/dev/v1/drift/reports",
                serde_json::json!({"name": "", "target": {"kind": "all"},
                    "reference": {"kind": "consensus"}})
                .to_string(),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post(
                "/dev/v1/drift/reports",
                serde_json::json!({"name": "r", "target": {"kind": "all"},
                    "reference": {"kind": "baseline", "id": uuid(1).to_string()}})
                .to_string(),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            post(&format!("/dev/v1/drift/reports/{}/run", uuid(1)), ""),
            StatusCode::NOT_FOUND,
        ),
        (
            post("/dev/v1/drift/reports/x/run", ""),
            StatusCode::BAD_REQUEST,
        ),
        (get("/dev/v1/drift/reports/x/runs"), StatusCode::BAD_REQUEST),
        (
            get("/dev/v1/drift/reports/x/latest"),
            StatusCode::BAD_REQUEST,
        ),
        (
            Request::delete("/dev/v1/drift/reports/x")
                .body(Body::empty())
                .unwrap(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let uri = req.uri().to_string();
        let (s, v, _) = call(&app, req).await;
        assert_eq!(s, want, "{uri}: {v}");
    }
    // A revoked device is not captured.
    enrol(&d.devices, 6, tenant());
    observe(&d.repo, 6, 1, r"C:\Windows\a.exe", Rec::pe(sha(1), "exe"));
    d.devices.revoke_device(device(6));
    let (s, _, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({"device": device(6).0.to_string(), "meta": {"name": "x"}})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // A capture whose filter leaves nothing.
    enrol(&d.devices, 5, tenant());
    observe(&d.repo, 5, 9, r"C:\Users\bob\x.exe", Rec::pe(sha(9), "exe"));
    let (s, _, _) = call(
        &app,
        post(
            "/dev/v1/baselines/capture",
            serde_json::json!({"device": device(5).0.to_string(), "meta": {"name": "x"}})
                .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn dev_reports_against_a_device_and_a_consensus() {
    let d = dev();
    let app = d.routes.clone().routes();
    for n in 1..=3 {
        enrol(&d.devices, n, tenant());
        observe(&d.repo, n, 1, r"C:\Windows\a.exe", Rec::pe(sha(1), "exe"));
    }
    observe(&d.repo, 3, 2, r"C:\Tools\x.exe", Rec::pe(sha(2), "exe"));
    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "consensus", "target": {"kind": "all"},
                "reference": {"kind": "consensus", "percent": 60},
                "thresholds": {"total": {"risk_drift": 0}}})
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (_, run, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(run["totals"]["drift"], 1);
    assert_eq!(run["alerts"][0]["metric"], "risk_drift");
    assert!(run["alerts"][0].get("device").is_none());

    let (s, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "vs device 1",
                "target": {"kind": "devices", "devices": [device(3).0.to_string()]},
                "reference": {"kind": "device", "device": device(1).0.to_string()}})
            .to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (_, run, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(run["devices"].as_array().unwrap().len(), 1);
    assert_eq!(run["devices"][0]["added"], 1);

    // A report on a device that is not enrolled cannot run.
    let (_, v, _) = call(
        &app,
        post(
            "/dev/v1/drift/reports",
            serde_json::json!({"name": "ghost", "target": {"kind": "all"},
                "reference": {"kind": "device", "device": device(42).0.to_string()}})
            .to_string(),
        ),
    )
    .await;
    let id = v["id"].as_str().unwrap().to_owned();
    let (s, _, _) = call(&app, post(&format!("/dev/v1/drift/reports/{id}/run"), "")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // The scheduled hook skips reports without a schedule.
    let (_, v, _) = call(&app, post("/dev/v1/drift/scheduled", "")).await;
    assert!(v["ran"].as_array().unwrap().is_empty());
    let (_, v, _) = call(&app, get("/dev/v1/drift/reports")).await;
    assert_eq!(v["reports"].as_array().unwrap().len(), 3);
}

#[test]
fn routes_debug_hides_state() {
    let d = dev();
    assert!(format!("{:?}", d.routes).contains("DevBaselines"));
}
