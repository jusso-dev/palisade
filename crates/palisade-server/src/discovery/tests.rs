#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::discovery::csv::Profile;
use palisade_proto::eventlog::evtx::fixture;
use palisade_proto::events::Timestamp;
use palisade_proto::pki::Clock;
use tower::ServiceExt as _;

use super::store::{ImportStore, MemoryImports};
use super::*;
use crate::apps::fixture::{Ev, Rec, at, ids, sha, uuid};
use crate::apps::grouping::group;
use crate::recommend::{Config, Identity, recommend};

fn tenant() -> TenantId {
    TenantId(uuid(0x7e01))
}

fn hex(n: u8) -> String {
    sha(n).to_string()
}

const HEADER: &str =
    "Timestamp,DeviceName,ActionType,FileName,FolderPath,SHA256,PublisherName,PublisherTBSHash";

/// A CSV with `runs` blocked runs of the file `n` on each of `devices`,
/// "signed" by a reported publisher.
fn csv(n: u8, devices: &[&str], runs: usize) -> String {
    let mut out = vec![HEADER.to_owned()];
    for d in devices {
        for i in 0..runs {
            out.push(format!(
                "2026-11-24T03:15:{i:02}Z,{d},AppControlCodeIntegrityPolicyBlocked,tool{n}.exe,C:\\Program Files\\Tool{n},{},Reported Vendor,{}",
                hex(n),
                "4".repeat(64)
            ));
        }
    }
    out.join("\n")
}

fn upload(source: DiscoverySource) -> Upload<'static> {
    Upload {
        id: uuid(0x1000),
        source,
        file_name: "export.csv",
        uploaded_by: "admin@example.test",
        at: at(100),
        device_name: None,
        csv_profile: None,
        scan_key_sha256: None,
    }
}

fn import_csv(text: &str) -> Import {
    run(
        &upload(DiscoverySource::Csv),
        text.as_bytes(),
        &MappingSet::builtin().unwrap(),
        Limits::DEFAULT,
    )
    .unwrap()
}

fn recommend_all(ev: &Evidence) -> Report {
    let apps = group(ev, &[], &mut ids()).applications;
    recommend(ev, &apps, None, &Config::default(), at(0), &mut ids())
}

#[test]
fn imported_sources_are_below_the_agent() {
    for s in DiscoverySource::ALL {
        assert!(confidence(s) < AGENT_CONFIDENCE);
        assert!(confidence(s) > 0);
    }
}

#[test]
fn an_import_records_its_audit_line() {
    let text = csv(1, &["HOST-1"], 2) + "\nbad,row";
    let i = import_csv(&text);
    assert_eq!(i.source, DiscoverySource::Csv);
    assert_eq!(i.uploaded_by, "admin@example.test");
    assert_eq!(i.bytes, text.len() as u64);
    assert_eq!(i.sha256, Sha256Hex::from_bytes(digest(text.as_bytes())));
    assert_eq!(i.items.len(), 2);
    assert_eq!(i.rejected_total, 1);
    let s = i.summary();
    assert_eq!((s.items, s.rejected), (2, 1));
}

#[test]
fn bad_labels_and_formats_are_refused() {
    let mappings = MappingSet::builtin().unwrap();
    let mut u = upload(DiscoverySource::Csv);
    u.file_name = " ";
    assert!(run(&u, b"", &mappings, Limits::DEFAULT).is_err());
    let mut u = upload(DiscoverySource::Osquery);
    u.device_name = Some("a\u{7}b");
    assert!(run(&u, b"[]", &mappings, Limits::DEFAULT).is_err());
    for s in [
        DiscoverySource::Evtx,
        DiscoverySource::Csv,
        DiscoverySource::OfflineScan,
    ] {
        assert!(
            run(&upload(s), b"\x00garbage", &mappings, Limits::DEFAULT).is_err(),
            "{s:?}"
        );
    }
    // osquery logger output is line by line: a bad line is a rejected row.
    let i = run(
        &upload(DiscoverySource::Osquery),
        b"\x00garbage",
        &mappings,
        Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!((i.items.len(), i.rejected_total), (0, 1));
}

#[test]
fn every_source_runs() {
    let mappings = MappingSet::builtin().unwrap();
    let evtx = fixture::file(&fixture::audit_pair(
        1,
        1_764_000_000,
        [0xab; 32],
        "C:\\t\\a.exe",
    ));
    let osq = format!(r#"[{{"path":"C:\\t\\a.exe","sha256":"{}"}}]"#, hex(2));
    let scan = format!(
        r#"{{"schema":"palisade.offline-scan.v1","scanned_at":"2026-11-24T00:00:00Z","device":{{"name":"LAB"}},"entries":[{{"path":"C:\\a.exe","sha256":"{}"}}]}}"#,
        hex(3)
    );
    let profile = Profile::builtin();
    for (source, data) in [
        (DiscoverySource::Evtx, evtx),
        (DiscoverySource::Osquery, osq.into_bytes()),
        (DiscoverySource::OfflineScan, scan.into_bytes()),
        (DiscoverySource::Csv, csv(4, &["H"], 1).into_bytes()),
    ] {
        let mut u = upload(source);
        u.device_name = Some("dev-x");
        u.csv_profile = Some(&profile);
        let i = run(&u, &data, &mappings, Limits::DEFAULT).unwrap();
        assert_eq!(i.items.len(), 1, "{source:?}: {:?}", i.rejected);
        assert!(i.items.iter().all(|it| it.source == source));
        if source == DiscoverySource::OfflineScan {
            assert_eq!(i.device_name.as_deref(), Some("LAB"));
        }
    }
}

#[test]
fn virtual_devices_are_stable_and_never_collide_with_tenants() {
    let a = virtual_device(tenant(), DiscoverySource::Csv, Some("Host-1"));
    assert_eq!(
        a,
        virtual_device(tenant(), DiscoverySource::Evtx, Some(" host-1 "))
    );
    assert_ne!(
        a,
        virtual_device(tenant(), DiscoverySource::Csv, Some("host-2"))
    );
    assert_ne!(
        a,
        virtual_device(TenantId(uuid(0x7e02)), DiscoverySource::Csv, Some("host-1"))
    );
    assert_ne!(
        virtual_device(tenant(), DiscoverySource::Csv, None),
        virtual_device(tenant(), DiscoverySource::Evtx, None)
    );
    assert_eq!(&a.0.as_bytes()[..6], &[0; 6]);
}

#[test]
fn paths_give_kinds() {
    assert_eq!(kind_from_path("C:\\A.EXE").0, FileKind::Exe);
    assert_eq!(kind_from_path("x.dll").0, FileKind::Dll);
    assert_eq!(kind_from_path("x.sys").0, FileKind::Driver);
    assert_eq!(kind_from_path("x.msi").0, FileKind::Installer);
    assert_eq!(kind_from_path("x.msix").0, FileKind::Package);
    assert_eq!(
        kind_from_path("x.ps1"),
        (FileKind::Script, Some("power_shell"))
    );
    for (p, k) in [
        ("a.bat", "batch"),
        ("a.vbs", "vb_script"),
        ("a.js", "j_script"),
        ("a.wsf", "wsf"),
        ("a.py", "python"),
    ] {
        assert_eq!(kind_from_path(p).1, Some(k));
    }
    assert_eq!(kind_from_path("readme").0, FileKind::Other);
}

#[test]
fn imported_evidence_feeds_grouping_and_recommendation() {
    let i = import_csv(&csv(1, &["HOST-1", "HOST-2"], 3));
    let mut ev = Evidence::default();
    let prov = merge(&mut ev, tenant(), &i.items);
    // Two virtual devices, three runs each, all blocked.
    assert_eq!(ev.executions.len(), 6);
    assert!(ev.executions.iter().all(|x| x.blocked));
    assert_eq!(ev.devices_of(&sha(1)).len(), 2);
    let f = &ev.files[&sha(1)];
    assert_eq!(f.kind, Some(FileKind::Exe));
    assert_eq!(f.file_name.as_deref(), Some("tool1.exe"));
    // A reported signer is never a trusted publisher.
    assert_eq!(f.publisher, None);
    assert_eq!(f.signer_tbs, None);
    assert!(prov[&sha(1)].imported_only());
    assert_eq!(prov[&sha(1)].imported[&DiscoverySource::Csv], 6);

    let report = recommend_all(&ev);
    let r = &report.recommendations[0];
    // Only a hash rule: no publisher (unverified) and no path (unknown
    // writability).
    assert_eq!(r.chosen.identity, Identity::Hash);
    assert!(r.alternatives.is_empty(), "{:?}", r.alternatives);
}

/// The guardrail contract (#75): evidence from imports alone never makes
/// a recommendation auto-approvable.
#[test]
fn imported_only_evidence_is_never_auto_approvable() {
    let i = import_csv(&csv(1, &["HOST-1", "HOST-2"], 3));
    let mut ev = Evidence::default();
    let prov = merge(&mut ev, tenant(), &i.items);
    let labelled = label(&recommend_all(&ev), &prov);
    assert_eq!(labelled.len(), 1);
    let l = &labelled[0];
    assert!(l.imported_only);
    assert!(!l.auto_approvable);
    assert_eq!(l.sources, ["csv"]);
    assert_eq!(l.confidence, confidence(DiscoverySource::Csv));
    let v = serde_json::to_value(l).unwrap();
    assert_eq!(v["auto_approvable"], false);
    assert_eq!(v["chosen"]["identity"], "hash");
}

#[test]
fn agent_evidence_keeps_its_facts_and_its_confidence() {
    // The agent saw and ran file 1 (signed); an import adds file 1 again
    // and file 2 alone.
    let mut ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "1.0.0.0"),
            r"C:\Program Files\Suite\suite.exe",
            &[1, 2],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .build();
    let mut text = csv(1, &["HOST-9"], 1);
    text.push('\n');
    text.push_str(
        csv(2, &["HOST-9", "HOST-8"], 3)
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n")
            .as_str(),
    );
    let i = import_csv(&text);
    let prov = merge(&mut ev, tenant(), &i.items);
    assert_eq!(ev.files[&sha(1)].publisher.as_deref(), Some("Vendor"));
    assert!(!prov[&sha(1)].imported_only());
    assert_eq!(prov[&sha(1)].confidence(), AGENT_CONFIDENCE);
    let labelled = label(&recommend_all(&ev), &prov);
    let by_file = |n: u8| {
        labelled
            .iter()
            .find(|l| l.recommendation.evidence.files.contains(&sha(n)))
            .unwrap()
    };
    let agent = by_file(1);
    assert!(agent.auto_approvable);
    assert_eq!(agent.sources, ["agent", "csv"]);
    assert_eq!(agent.confidence, AGENT_CONFIDENCE);
    let imported = by_file(2);
    assert!(!imported.auto_approvable);
    assert_eq!(imported.confidence, confidence(DiscoverySource::Csv));
}

/// An Authenticode digest is not the file's SHA-256: a file known only by
/// one must never get a `hash.sha256` rule built from it.
#[test]
fn an_authenticode_only_file_never_gets_a_file_hash_rule() {
    let mut out =
        vec!["Timestamp,DeviceName,ActionType,FileName,FolderPath,AuthenticodeHash".to_owned()];
    for d in ["HOST-1", "HOST-2"] {
        for i in 0..3 {
            out.push(format!(
                "2026-11-24T03:15:{i:02}Z,{d},AppControlCodeIntegrityPolicyBlocked,tool.exe,C:\\Tools,{}",
                hex(7)
            ));
        }
    }
    let i = import_csv(&out.join("\n"));
    assert_eq!(i.items.len(), 6);
    assert!(i.items.iter().all(|x| x.sha256.is_none()));
    let mut ev = Evidence::default();
    let prov = merge(&mut ev, tenant(), &i.items);
    // Still deduplicated, counted and grouped under the Authenticode key.
    assert_eq!(prov[&sha(7)].imported[&DiscoverySource::Csv], 6);
    assert_eq!(ev.files[&sha(7)].sha256, None);
    let report = recommend_all(&ev);
    let rule_text = serde_json::to_string(&report.recommendations).unwrap();
    assert!(!rule_text.contains(&hex(7)), "{rule_text}");
    assert!(
        report
            .skipped
            .iter()
            .any(|s| s.sha256 == sha(7) && s.reason == crate::recommend::SkipReason::NoIdentity),
        "{:?}",
        report.skipped
    );
}

/// A whole-file SHA-256 alongside the Authenticode one still gets its rule.
#[test]
fn a_file_with_both_digests_gets_its_file_hash_rule() {
    let mut out = vec![
        "Timestamp,DeviceName,ActionType,FileName,FolderPath,SHA256,AuthenticodeHash".to_owned(),
    ];
    for d in ["HOST-1", "HOST-2"] {
        for i in 0..3 {
            out.push(format!(
                "2026-11-24T03:15:{i:02}Z,{d},AppControlCodeIntegrityPolicyBlocked,tool.exe,C:\\Tools,{},{}",
                hex(8),
                hex(7)
            ));
        }
    }
    let i = import_csv(&out.join("\n"));
    let mut ev = Evidence::default();
    merge(&mut ev, tenant(), &i.items);
    assert_eq!(ev.files[&sha(8)].sha256, Some(sha(8)));
    let report = recommend_all(&ev);
    assert_eq!(report.recommendations.len(), 1);
    assert_eq!(report.recommendations[0].chosen.identity, Identity::Hash);
    let rule_text = serde_json::to_string(&report.recommendations[0]).unwrap();
    assert!(rule_text.contains(&hex(8)) && !rule_text.contains(&hex(7)));
}

/// Imported sightings stay distinct when their times differ, a repeat is
/// kept once, and sightings already held are not duplicated.
#[test]
fn imported_sightings_deduplicate_without_losing_distinct_ones() {
    let mut text = csv(1, &["HOST-1"], 3);
    // The same row again: the same sighting.
    let again = text.lines().nth(1).unwrap().to_owned();
    text.push('\n');
    text.push_str(&again);
    let i = import_csv(&text);
    assert_eq!(i.items.len(), 4);
    let mut ev = Evidence::default();
    merge(&mut ev, tenant(), &i.items);
    assert_eq!(ev.sightings[&sha(1)].len(), 3);
    // Merging the same items again adds no sighting.
    merge(&mut ev, tenant(), &i.items);
    assert_eq!(ev.sightings[&sha(1)].len(), 3);
}

#[test]
fn a_scan_identity_alone_leaves_a_file_partial() {
    let scan = serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T00:00:00Z",
        "device": {"name": "LAB"},
        "entries": [{"path": "C:\\s.exe", "sha256": hex(5),
            "identity": {"schema": "fileid.v1", "content_sha256": hex(5)}}],
    });
    let i = run(
        &upload(DiscoverySource::OfflineScan),
        scan.to_string().as_bytes(),
        &MappingSet::builtin().unwrap(),
        Limits::DEFAULT,
    )
    .unwrap();
    assert!(i.items[0].identity.is_some());
    let f = files(&i.items, &|_| false);
    assert!(f[0].identity_partial);
    assert!(!files(&i.items, &|s| *s == sha(5))[0].identity_partial);
}

/// The repository is asked once per file, and never for an Authenticode
/// digest.
#[test]
fn files_ask_the_repository_once_per_file_hash() {
    let mut items = import_csv(&csv(1, &["A", "B"], 3)).items;
    let mut auth = items[0].clone();
    auth.sha256 = None;
    auth.authenticode_sha256 = Some(sha(2));
    items.push(auth);
    let asked = std::cell::RefCell::new(Vec::new());
    let known = |s: &Sha256Hex| {
        asked.borrow_mut().push(*s);
        true
    };
    let f = files(&items, &known);
    assert_eq!(*asked.borrow(), [sha(1)]);
    let by = |s: Sha256Hex| f.iter().find(|x| x.sha256 == s).unwrap();
    assert!(!by(sha(1)).identity_partial);
    assert!(by(sha(2)).identity_partial);
}

#[test]
fn a_recommendation_with_unknown_provenance_fails_closed() {
    let i = import_csv(&csv(1, &["A", "B"], 3));
    let mut ev = Evidence::default();
    merge(&mut ev, tenant(), &i.items);
    let labelled = label(&recommend_all(&ev), &BTreeMap::new());
    assert!(labelled[0].imported_only);
    assert!(!labelled[0].auto_approvable);
    assert_eq!(labelled[0].confidence, 0);
}

#[test]
fn a_scan_identity_never_brings_a_trusted_signer() {
    let mut id = Rec::pe(sha(5), "exe")
        .signed("Vendor", "Suite")
        .map()
        .clone();
    for section in ["package", "installer"] {
        id.insert(
            section.into(),
            serde_json::json!({"status":"computed","value":{"signature_valid":true}}),
        );
    }
    let scan = serde_json::json!({
        "schema": "palisade.offline-scan.v1",
        "scanned_at": "2026-11-24T00:00:00Z",
        "device": {"name": "LAB"},
        "entries": [{"path": "C:\\s.exe", "sha256": hex(5), "identity": id}],
    });
    let i = run(
        &upload(DiscoverySource::OfflineScan),
        scan.to_string().as_bytes(),
        &MappingSet::builtin().unwrap(),
        Limits::DEFAULT,
    )
    .unwrap();
    let mut ev = Evidence::default();
    merge(&mut ev, tenant(), &i.items);
    let f = &ev.files[&sha(5)];
    assert_eq!(f.kind, Some(FileKind::Exe));
    assert_eq!(f.publisher, None);
    assert_eq!(f.signer_product, None);
    assert!(!f.package_verified && !f.installer_verified);
    // Observed only: a scan records no runs.
    assert!(ev.executions.is_empty());
}

#[test]
fn files_deduplicate_across_sources() {
    let a = import_csv(&csv(1, &["A"], 2));
    let mut osq = run(
        &upload(DiscoverySource::Osquery),
        format!(
            r#"[{{"path":"c:\\program files\\tool1\\TOOL1.EXE","sha256":"{}"}}]"#,
            hex(1)
        )
        .as_bytes(),
        &MappingSet::builtin().unwrap(),
        Limits::DEFAULT,
    )
    .unwrap();
    osq.items[0].device_name = Some("A".into());
    let all: Vec<_> = a.items.iter().chain(&osq.items).collect();
    let known = |s: &Sha256Hex| *s == sha(9);
    let f = files(all.iter().copied(), &known);
    assert_eq!(f.len(), 1);
    let f = &f[0];
    assert_eq!(f.sources[&DiscoverySource::Csv], 2);
    assert_eq!(f.sources[&DiscoverySource::Osquery], 1);
    assert_eq!(f.devices, ["A"]);
    assert_eq!(f.paths.len(), 1);
    assert_eq!(f.blocked, 2);
    assert_eq!(f.reported_publishers, ["Reported Vendor"]);
    assert!(f.identity_partial);
    assert!(f.first_seen < f.last_seen);
    assert!(!files(all.iter().copied(), &|_| true)[0].identity_partial);
}

#[tokio::test]
async fn the_memory_store_keeps_tenants_apart() {
    let store = MemoryImports::default();
    let i = import_csv(&csv(1, &["A"], 1));
    store.save(tenant(), &i).await.unwrap();
    assert!(store.save(tenant(), &i).await.is_err());
    let other = TenantId(uuid(0x7e02));
    assert_eq!(store.get(tenant(), i.id).await.unwrap().as_ref(), Some(&i));
    assert_eq!(store.get(other, i.id).await.unwrap(), None);
    assert_eq!(store.list(tenant(), 10).await.unwrap(), [i.summary()]);
    assert!(store.list(other, 10).await.unwrap().is_empty());
    assert_eq!(store.items(tenant()).await.unwrap(), i.items);
    assert!(store.items(other).await.unwrap().is_empty());
    let mut newer = i.clone();
    newer.id = uuid(0x1001);
    newer.uploaded_at = at(200);
    store.save(tenant(), &newer).await.unwrap();
    let l = store.list(tenant(), 1).await.unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].id, newer.id);
}

#[derive(Debug)]
struct Fixed;
impl Clock for Fixed {
    fn now(&self) -> Timestamp {
        at(1_764_000_000)
    }
}

fn dev() -> routes::DevDiscovery {
    routes::DevDiscovery {
        tenant: tenant(),
        imports: Arc::new(MemoryImports::default()),
        events: Arc::new(crate::enrol::MemoryEvents::default()),
        repo: Arc::new(crate::enrol::repo::MemoryRepository::default()),
        clock: Arc::new(Fixed),
        mappings: Arc::new(MappingSet::builtin().unwrap()),
        limits: Limits::DEFAULT,
    }
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 24)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn native_installer_log_upload_preserves_audit_hashes_and_reports_bad_companions() {
    let bytes = include_bytes!(
        "../../../palisade-proto/tests/fixtures/native-import/installer-client.evtx"
    );
    let app = dev().routes();
    let req =
        Request::post("/dev/v1/discovery/imports?source=evtx&file_name=installer-client.evtx")
            .body(Body::from(bytes.as_slice()))
            .unwrap();
    let (status, result) = call(&app, req).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let summary = &result["import"];
    assert_eq!(
        summary["sha256"],
        "b660241c91a31fc60ba22a8f8431c9f420c02eaf584a4025632166ebe0463fe6"
    );
    assert_eq!(summary["items"], 238);
    assert_eq!(summary["rejected"], 2);
    assert_eq!(summary["skipped"], 0);
    assert_eq!(summary["truncated"], false);
    let rejected = result["rejected"].as_array().unwrap();
    assert_eq!(
        rejected
            .iter()
            .map(|r| r["at"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [233, 242]
    );
    assert!(
        rejected
            .iter()
            .all(|r| r["reason"].as_str().unwrap().contains("count or index"))
    );

    let id = summary["id"].as_str().unwrap();
    let req = Request::get(format!("/dev/v1/discovery/imports/{id}"))
        .body(Body::empty())
        .unwrap();
    let (status, stored) = call(&app, req).await;
    assert_eq!(status, StatusCode::OK);
    let items = stored["items"].as_array().unwrap();
    assert_eq!(
        items.iter().filter(|i| i["action"] == "allowed").count(),
        234
    );
    let audited: Vec<_> = items.iter().filter(|i| i["action"] == "audited").collect();
    assert_eq!(audited.len(), 4);
    let audit = audited
        .iter()
        .find(|i| {
            i["path"] == r"C:\Windows\Installer\{6F11CAC3-D33D-4360-B139-73F3276A2B9A}\loc.en.mst"
        })
        .unwrap();
    assert_eq!(audit["source"], "evtx");
    assert_eq!(audit["identity_partial"], true);
    assert_eq!(audit["time"], "2023-11-06T00:54:55.214802Z");
    assert_eq!(audit["device_name"], "WinDev2310Eval");
    assert_eq!(
        audit["authenticode_sha1"],
        "c9fd8657fd8262ef19369b5fb6caa7cb7632fc87"
    );
    assert_eq!(
        audit["authenticode_sha256"],
        "3881bd701a2b9de71742065aadc110fbffd17f127785fda4e17570a77fc3fa84"
    );
    assert!(audit.get("sha256").is_none());
    assert!(audit.get("signer").is_none());
}

#[tokio::test]
async fn dev_routes_upload_list_and_recommend() {
    let app = dev().routes();
    let post = |q: &str, body: String| {
        Request::post(format!("/dev/v1/discovery/imports?{q}"))
            .header("x-palisade-uploader", "alice")
            .body(Body::from(body))
            .unwrap()
    };
    let (s, v) = call(
        &app,
        post(
            "source=csv&file_name=export%20one.csv",
            csv(1, &["A", "B"], 3),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["import"]["file_name"], "export one.csv");
    assert_eq!(v["import"]["uploaded_by"], "alice");
    assert_eq!(v["import"]["items"], 6);
    let id = v["import"]["id"].as_str().unwrap().to_owned();

    let (s, v) = call(
        &app,
        Request::get("/dev/v1/discovery/imports")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["imports"].as_array().unwrap().len(), 1);
    let (s, v) = call(
        &app,
        Request::get(format!("/dev/v1/discovery/imports/{id}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["items"].as_array().unwrap().len(), 6);
    let (s, _) = call(
        &app,
        Request::get(format!("/dev/v1/discovery/imports/{}", uuid(9)))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        Request::get("/dev/v1/discovery/imports/x")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, v) = call(
        &app,
        Request::get("/dev/v1/discovery/files")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["files"][0]["sources"]["csv"], 6);

    let (s, v) = call(
        &app,
        Request::get("/dev/v1/discovery/recommendations")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let r = &v["recommendations"][0];
    assert_eq!(r["auto_approvable"], false);
    assert_eq!(r["imported_only"], true);
    assert_eq!(r["sources"][0], "csv");
}

#[tokio::test]
async fn discovery_upload_requires_the_pinned_scan_key() {
    use palisade_proto::discovery::scan::archive;

    let app = dev().routes();
    let doc = br#"{"schema":"palisade.offline-scan.v1","scanned_at":"2026-11-30T00:00:00Z","device":{"name":"LAB"},"entries":[]}"#;
    let archive = archive::pack(doc, &Limits::DEFAULT).unwrap();
    let uri = format!(
        "/dev/v1/discovery/imports?source=offline_scan&file_name=scan.palscan&scan_key_sha256={}",
        archive.key_sha256
    );
    let post = |body| Request::post(&uri).body(Body::from(body)).unwrap();
    let other = archive::pack(doc, &Limits::DEFAULT).unwrap();
    assert_eq!(
        call(&app, post(other.bytes)).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        call(&app, post(doc.to_vec())).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let (status, body) = call(&app, post(archive.bytes)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["import"]["sha256"], archive.file_sha256.to_string());
}

#[tokio::test]
async fn dev_routes_refuse_bad_uploads() {
    let app = dev().routes();
    let post = |q: &str, body: &str| {
        Request::post(format!("/dev/v1/discovery/imports?{q}"))
            .body(Body::from(body.to_owned()))
            .unwrap()
    };
    for (q, body, status) in [
        ("file_name=a", "", StatusCode::BAD_REQUEST),
        ("source=pdf&file_name=a", "", StatusCode::BAD_REQUEST),
        ("source=csv", "", StatusCode::BAD_REQUEST),
        (
            "source=csv&file_name=a",
            "",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "source=evtx&file_name=a",
            "nope",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (s, v) = call(&app, post(q, body)).await;
        assert_eq!(s, status, "{q}: {v}");
    }
    // A profile on a non-CSV upload, and a bad profile.
    let req = |source: &str, profile: &str| {
        Request::post(format!(
            "/dev/v1/discovery/imports?source={source}&file_name=a"
        ))
        .header("x-palisade-csv-profile", profile)
        .body(Body::from("[]"))
        .unwrap()
    };
    assert_eq!(
        call(&app, req("osquery", "{}")).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(call(&app, req("csv", "{")).await.0, StatusCode::BAD_REQUEST);
    // A custom profile works.
    let body = format!("When,What,Hash\n2026-11-24T00:00:00Z,Observed,{}\n", hex(1));
    let res = call(
        &app,
        Request::post("/dev/v1/discovery/imports?source=csv&file_name=a")
            .header(
                "x-palisade-csv-profile",
                r#"{"columns":{"When":"timestamp","What":"action_type","Hash":"sha256"}}"#,
            )
            .body(Body::from(body))
            .unwrap(),
    )
    .await;
    assert_eq!(res.0, StatusCode::CREATED, "{}", res.1);
    // Over the limit (both unannounced streaming body and declared Content-Length).
    let mut small = dev();
    small.limits.max_bytes = 4;
    let small_app = small.routes();
    let (s, _) = call(&small_app, post("source=csv&file_name=a", "Timestamp")).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let declared_req = Request::post("/dev/v1/discovery/imports?source=csv&file_name=a")
        .header(axum::http::header::CONTENT_LENGTH, "1024")
        .body(Body::from("ab"))
        .unwrap();
    let (s, _) = call(&small_app, declared_req).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn forwarded_http_ingest_tags_source_forwarded_and_triggers_imported_only_guardrail() {
    use crate::recommend::guard::{self, Context, Destination, GuardId, Settings, Severity};

    let state = dev();
    let app = state.clone().routes();
    let hash = hex(11);
    let payload = format!(
        "<134>1 2026-11-30T12:00:00Z EDGE-A collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n\
         <134>1 2026-11-30T12:00:01Z EDGE-B collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n\
         <134>1 2026-11-30T12:00:02Z EDGE-A collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n\
         <134>1 2026-11-30T12:00:03Z EDGE-B collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n\
         <134>1 2026-11-30T12:00:04Z EDGE-A collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n\
         <134>1 2026-11-30T12:00:05Z EDGE-B collector - - - \
         CEF:0|Collector|Sensor|1.0|3076|AppBlock|7|filePath=C:\\\\Tools\\\\app.exe fileHashSha256={hash} act=block\n"
    );

    let req = Request::post("/dev/v1/ingest/forwarded")
        .header("x-palisade-uploader", "syslog-relay")
        .body(Body::from(payload))
        .unwrap();
    let (status, body) = call(&app, req).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["import"]["source"], "forwarded");
    assert_eq!(body["import"]["items"], 6);

    let (status, recs) = call(
        &app,
        Request::get("/dev/v1/discovery/recommendations")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{recs}");
    let rec = &recs["recommendations"][0];
    assert_eq!(rec["sources"], serde_json::json!(["forwarded"]));
    assert_eq!(rec["imported_only"], true);
    assert_eq!(rec["auto_approvable"], false);
    assert_eq!(rec["confidence"], confidence(DiscoverySource::Forwarded));

    // Verify guardrail G019 holds forwarded-only evidence.
    let items = state.imports.items(tenant()).await.unwrap();
    let mut ev = Evidence::default();
    let prov = merge(&mut ev, tenant(), &items);
    let report = recommend_all(&ev);
    let results = guard::check(
        &report.recommendations[0],
        &Context {
            evidence: &ev,
            current: None,
            destination: &Destination::default(),
            simulation: None,
            catalogue: None,
            malicious_files: None,
            provenance: Some(&prov),
            reference_baseline: None,
            reputation: None,
        },
        &Settings::default(),
    );
    assert!(
        results
            .iter()
            .any(|r| r.id == GuardId::ImportedOnlyEvidence && r.severity == Severity::Hold),
        "{results:?}"
    );
}
