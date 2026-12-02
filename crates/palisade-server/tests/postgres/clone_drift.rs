//! #77 clone-group acceptance. Native file identities, simulated Windows devices.
use super::baseline_http::call;
use super::{Database, Fixture, id, seed};
use axum::{
    Extension, Router,
    http::{Method, StatusCode},
};
use palisade_proto::{
    comms::{
        Base64, EnrolPayload, EnrolRequest, EnrolResponse, KeyProtection, PATH_ENROL,
        inventory::PATH_INVENTORY,
    },
    events::{HostId, Sha256Hex, TenantId, Text, Uuid7},
    pki::leaf_key::LeafKey,
};
use palisade_server::{
    apps::Evidence,
    baseline::{
        Baseline,
        drift::{Change, DeviceDrift, Options, Run, compare_checked},
        full_device_inventory,
    },
    enrol::dev::{DEV_GROUP, DEV_TENANT, DevServer},
    enrol::{DeviceInventoryStore, EnrolStore, FileRepository},
    http::{ClientCert, Peer},
    token::{CreateTokenRequest, TokenStore},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
    time::Instant,
};

// Each simulated client signs its enrolment and submits the issued certificate
// at the same request boundary where the TLS listener supplies it.
async fn enrol(dev: &DevServer, n: u8, arch: &str, code: &str) -> (HostId, Router) {
    let (key, _) = LeafKey::generate().unwrap();
    let payload = EnrolPayload {
        code: Text::new(code).unwrap(),
        public_key: Base64::new(key.public_key().spki_der().to_vec()).unwrap(),
        key_protection: KeyProtection::Software,
        nonce: Base64::new(vec![n; 32]).unwrap(),
        created_at: dev.clock.now(),
        facts: serde_json::from_value(json!({"hostname":format!("device-{n}"),
            "os":"Windows", "arch":arch, "agent_version":"0.1.0"}))
        .unwrap(),
        escrowed_secret: None,
    };
    let peer = Peer(([127, 0, 0, n + 1], 1234).into());
    let admin = dev.service.admin_routes().layer(Extension(peer));
    let request = EnrolRequest::sign(&payload, &key).unwrap();
    let (status, response) = call(&admin, Method::POST, PATH_ENROL, None, &json!(request)).await;
    assert_eq!(status, StatusCode::OK);
    let enrolled: EnrolResponse = serde_json::from_value(response).unwrap();
    let leaf = enrolled.chain.as_slice().first().unwrap();
    (
        enrolled.device_id,
        dev.service
            .agent_routes()
            .layer(Extension(ClientCert(Arc::from(leaf.as_bytes())))),
    )
}

fn present(path: &str, hash: &str) -> Value {
    json!({"op":"present", "path":path, "sha256":hash, "fixed_volume":true,
        "user_writable":false, "observed_at":"2026-11-30T12:00:00.000000Z"})
}

fn os_files(corpus: &str) -> Vec<Value> {
    let labels: Value = serde_json::from_str(include_str!(
        "../../../../testdata/os-corpus/trust-source-signers.json"
    ))
    .unwrap();
    corpus
        .lines()
        .filter_map(|line| {
            let row: Value = serde_json::from_str(line).unwrap();
            let name = row["name"].as_str().unwrap().to_ascii_lowercase();
            if row["product"] != labels["os_product_name"]
                || !matches!(name.rsplit_once('.'), Some((_, "exe" | "dll" | "sys")))
            {
                return None;
            }
            let hash = row["sha256"].as_str().unwrap();
            // The source records leaf names, not absolute paths. Isolate distinct versions
            // of the same DLL, as present in the ARM64 observations.
            let path = format!(r"C:\Windows\WinSxS\sample-{hash}\{name}");
            Some(present(&path, hash))
        })
        .collect()
}

async fn ingest(client: &Router, seq: u64, kind: Value, entries: &[Value]) {
    let batch = json!({"generation":1, "seq":seq, "kind":kind, "entries":entries});
    let (status, ack) = call(client, Method::POST, PATH_INVENTORY, None, &batch).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ack,
        json!({"generation":1,"acked_seq":seq,"complete":true,"resync_required":false})
    );
}

// Build a harmless application in a separate directory for each install, then
// enumerate and hash the disk contents. Two distinct paths contain identical bytes.
fn install(root: &Path) -> Vec<Value> {
    fs::create_dir(root).unwrap();
    fs::write(
        root.join("greet.ps1"),
        b". ./format.ps1\nFormat-Greeting 'World'\n",
    )
    .unwrap();
    fs::write(
        root.join("format.ps1"),
        b"function Format-Greeting($Name) { \"Hello, $Name\" }\n",
    )
    .unwrap();
    fs::copy(root.join("greet.ps1"), root.join("hello.ps1")).unwrap();
    fs::read_dir(root)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let hash = Sha256::digest(fs::read(entry.path()).unwrap());
            present(
                &format!(r"C:\Program Files\Greetings\{}", name.to_str().unwrap()),
                &Sha256Hex::from_bytes(hash.into()).to_string(),
            )
        })
        .collect()
}

fn assert_drift(d: &DeviceDrift, installed: bool) {
    // Package manifest pinned independently from the directory enumeration and
    // digest computation above. Check both paths for the byte-identical alias.
    let launcher = "01e9b767931c34904132bf6fe05af27e48df3529dd398edf69fdd5e5ea78cae0";
    let helper = "89344d129370a2d3daa66a525f37964661e7b51a8e366004ba41931b29af8c7a";
    let expected = if installed {
        vec![
            (r"%programfiles%\greetings\format.ps1", helper),
            (r"%programfiles%\greetings\greet.ps1", launcher),
            (r"%programfiles%\greetings\hello.ps1", launcher),
        ]
    } else {
        vec![]
    };
    assert!(!d.missing_unknown);
    assert!(d.exec_mismatch.is_empty());
    assert_eq!(
        (d.added, d.changed, d.missing, d.moved),
        (expected.len() as u64, 0, 0, 0)
    );
    assert_eq!(d.metrics.drift, d.added);
    let mut files: Vec<_> = d
        .findings
        .iter()
        .map(|finding| {
            assert_eq!(finding.change, Change::Added);
            assert!(finding.reference.is_none());
            let file = finding.current.as_ref().unwrap();
            (file.path.as_deref().unwrap(), file.sha256.to_string())
        })
        .collect();
    files.sort();
    assert_eq!(
        files,
        expected
            .into_iter()
            .map(|(path, hash)| (path, hash.to_string()))
            .collect::<Vec<_>>()
    );
}

// Independent oracle: read the committed inventory and compare every row again.
fn full(dev: &DevServer, device: HostId, baseline: &Baseline) -> DeviceDrift {
    let member = dev.store.device(device).unwrap();
    let mut evidence = Evidence::default();
    for event in dev
        .events
        .events()
        .iter()
        .filter(|e| e.tenant_id == member.tenant && e.host.id == device)
    {
        evidence.add_event(event);
    }
    let inventory = full_device_inventory(
        device,
        Some(member.hostname),
        Some(member.group),
        &dev.inventory.snapshot(member.tenant, device).unwrap(),
        &evidence,
        &|hash| {
            dev.repo
                .identity(member.tenant, hash)
                .map(|identity| identity.content)
        },
    );
    compare_checked(baseline, &inventory, &Options::default()).unwrap()
}

async fn exercise(arch: &str, corpus: &str, count: u64) {
    let Some(f) = Fixture::new(&format!("clone_{arch}")).await else {
        return;
    };
    f.migrate().await;
    let group: Uuid7 = DEV_GROUP.parse().unwrap();
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    seed(
        &f,
        id(1),
        DEV_TENANT.parse().unwrap(),
        DEV_GROUP.parse().unwrap(),
        "clones",
    )
    .await;
    let mut dev =
        DevServer::create(&f.dir, &["localhost".parse().unwrap()], Default::default()).unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();
    let app = dev
        .persistent_baseline_routes(db.clone())
        .merge(dev.baseline_routes());
    let token = dev
        .unlock_tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "test".into(),
                scopes: vec![
                    "enrol:write".into(),
                    format!("baseline:group_write:{group}"),
                    format!("baseline:group_read:{group}"),
                ],
                description: "clone drift".into(),
                created_by: "operator".into(),
                expires_at: None,
            },
            dev.clock.now(),
        )
        .unwrap();
    let auth = Some(token.token.expose().as_str());
    let start = Instant::now();
    let files = os_files(corpus);
    assert_eq!(files.len() as u64, count);
    let snapshot = json!({"type":"snapshot","final_batch":true});
    let operator = dev.service.operator_routes(dev.unlock_tokens.clone());
    let (status, code) = call(
        &operator,
        Method::POST,
        "/api/v1/enrol/codes",
        auth,
        &json!({"group":id(99).to_string(), "max_uses":1}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (template_id, template) = enrol(&dev, 0, arch, code["code"].as_str().unwrap()).await;
    ingest(&template, 1, snapshot.clone(), &files).await;
    let (status, capture) = call(&app, Method::POST, "/dev/v1/baselines/capture", None,
        &json!({"device":template_id, "template_image":true, "meta":{"name":"Golden image","arch":arch}})).await;
    assert_eq!(status, StatusCode::CREATED, "{capture}");
    let baseline = &capture["baseline"];
    assert_eq!(baseline["entries"], count);
    assert_eq!(baseline["source_ref"], json!(template_id));
    assert_eq!(baseline["source"], "template_image");
    assert_eq!(baseline["partial"], false);
    let stored = dev
        .baselines
        .get(tenant, baseline["id"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    let assignment = format!("/api/v1/groups/{group}/baseline");
    assert_eq!(
        call(
            &app,
            Method::PUT,
            &assignment,
            auth,
            &json!({"baseline_id":baseline["id"], "target_arch":arch})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, pin) = call(&app, Method::GET, &assignment, auth, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pin["baseline_id"], baseline["id"]);
    assert_eq!(pin["mode"], "reference_only");
    let mut clients = BTreeMap::new();
    for n in 1..=10 {
        let (device, client) = enrol(&dev, n, arch, dev.code.expose()).await;
        if n == 3 {
            let (status, partial) = call(
                &app,
                Method::GET,
                &format!("{assignment}/drift/{}", device.0),
                auth,
                &Value::Null,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(partial["drift"]["missing_unknown"], true);
        }
        ingest(&client, 1, snapshot.clone(), &files).await;
        clients.insert(n, (device, client));
    }
    let (status, report) = call(&app, Method::POST, "/dev/v1/drift/reports", None,
        &json!({"name":"Clone drift","target":{"kind":"group","group":group},
            "reference":{"kind":"baseline","id":pin["baseline_id"]},"thresholds":{"device":{"drift":2}}})).await;
    assert_eq!(status, StatusCode::CREATED, "{report}");
    let run_path = format!(
        "/dev/v1/drift/reports/{}/run",
        report["id"].as_str().unwrap()
    );
    let mut report_times = vec![];
    for after_install in [false, true] {
        if after_install {
            for n in [3, 8] {
                let (_, client) = clients.get(&n).unwrap();
                let entries = install(&f.dir.join(format!("installation-{n}")));
                ingest(client, 2, json!({"type":"delta"}), &entries).await;
            }
        }
        let run_start = Instant::now();
        let (status, body) = call(&app, Method::POST, &run_path, None, &Value::Null).await;
        report_times.push(run_start.elapsed());
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let run: Run = serde_json::from_value(body).unwrap();
        assert_eq!(run.reference_entries, count);
        assert!(!run.partial);
        assert_eq!(run.devices.len(), 10);
        assert_eq!(
            run.devices
                .iter()
                .map(|d| d.device)
                .collect::<BTreeSet<_>>(),
            clients.values().map(|(device, _)| *device).collect()
        );
        let modified = if after_install {
            [3, 8]
                .map(|n| clients.get(&n).unwrap().0)
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        assert_eq!(run.totals.drift, (modified.len() * 3) as u64);
        assert_eq!(run.alerts.len(), modified.len());
        assert_eq!(
            run.alerts
                .iter()
                .map(|a| {
                    assert_eq!(json!(a.metric), "drift");
                    assert_eq!((a.threshold, a.value), (2, 3));
                    a.device.unwrap()
                })
                .collect::<BTreeSet<_>>(),
            modified
        );
        for d in run.devices {
            assert_drift(&d, modified.contains(&d.device));
            assert_eq!(d, full(&dev, d.device, &stored));
            if after_install {
                let (status, assigned) = call(
                    &app,
                    Method::GET,
                    &format!("{assignment}/drift/{}", d.device.0),
                    auth,
                    &Value::Null,
                )
                .await;
                assert_eq!(status, StatusCode::OK);
                assert_eq!(assigned["baseline"]["id"], pin["baseline_id"]);
                assert_eq!(assigned["drift"], json!(d));
            }
        }
    }
    assert_eq!(
        call(
            &app,
            Method::GET,
            &format!("{assignment}/drift/{}", template_id.0),
            auth,
            &Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // Move one reference file. A conflicting retry of the same sequence must
    // never replace its committed payload in the cache or in inventory.
    let (device, client) = clients.get(&3).unwrap();
    let path = format!("{assignment}/drift/{}", device.0);
    let original = files.first().unwrap();
    let moved = present(
        r"C:\Renamed\component.dll",
        original["sha256"].as_str().unwrap(),
    );
    let remove = json!({"op":"removed", "path":original["path"], "observed_at":"2026-11-30T12:00:00.000000Z"});
    ingest(client, 3, json!({"type":"delta"}), &[moved.clone(), remove]).await;
    ingest(
        client,
        3,
        json!({"type":"delta"}),
        std::slice::from_ref(original),
    )
    .await;
    let changes = dev.inventory.changes_since(tenant, *device, 1, 2).unwrap();
    assert_eq!((changes.present.len(), changes.removed.len()), (1, 1));
    let expected = full(&dev, *device, &stored);
    assert_eq!(expected.moved, 1);
    for (generation, seq, kind, entries) in [
        // Gap is not applied. Staging leaves the previous generation visible.
        (1, 5, json!({"type":"delta"}), vec![original.clone()]),
        (
            2,
            1,
            json!({"type":"snapshot","final_batch":false}),
            vec![moved.clone()],
        ),
    ] {
        let (status, ack) = call(
            client,
            Method::POST,
            PATH_INVENTORY,
            None,
            &json!({"generation":generation, "seq":seq, "kind":kind, "entries":entries}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ack["acked_seq"], if generation == 1 { 3 } else { 1 });
        let (status, body) = call(&app, Method::GET, &path, auth, &Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["drift"], json!(expected));
    }
    let (status, ack) = call(
        client,
        Method::POST,
        PATH_INVENTORY,
        None,
        &json!({"generation":2,"seq":2,"kind":snapshot,"entries":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ack["complete"], true);
    let (status, body) = call(&app, Method::GET, &path, auth, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let replaced = full(&dev, *device, &stored);
    assert!(replaced.missing > 0);
    assert_eq!(body["drift"], json!(replaced));
    // Reassign the warm group to a capture of the replacement inventory.
    let (status, new) = call(
        &app,
        Method::POST,
        "/dev/v1/baselines/capture",
        None,
        &json!({"device":device,"meta":{"name":"Replacement","arch":arch}}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let new_id = &new["baseline"]["id"];
    assert_ne!(new_id, &pin["baseline_id"]);
    assert_eq!(
        call(
            &app,
            Method::PUT,
            &assignment,
            auth,
            &json!({"baseline_id":new_id,"target_arch":arch})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let (status, body) = call(&app, Method::GET, &path, auth, &Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body["baseline"]["id"], new_id);
    let new = dev
        .baselines
        .get(tenant, new_id.as_str().unwrap().parse().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body["drift"], json!(full(&dev, *device, &new)));
    assert_eq!(body["drift"]["findings"], json!([]));
    let mut member = dev.store.device(*device).unwrap();
    member.group = dev.store.device(template_id).unwrap().group;
    dev.store.add_device(member.clone());
    assert_eq!(
        call(&app, Method::GET, &path, auth, &Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    member.group = group;
    dev.store.add_device(member);
    assert_eq!(
        call(&app, Method::GET, &path, auth, &Value::Null).await.0,
        StatusCode::OK
    );
    let foreign = dev
        .unlock_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(group),
                env: "test".into(),
                scopes: vec![format!("baseline:group_read:{group}")],
                description: "other tenant".into(),
                created_by: "operator".into(),
                expires_at: None,
            },
            dev.clock.now(),
        )
        .unwrap();
    assert_eq!(
        call(
            &app,
            Method::GET,
            &path,
            Some(foreign.token.expose().as_str()),
            &Value::Null
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, Method::DELETE, &assignment, auth, &Value::Null)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&app, Method::GET, &path, auth, &Value::Null).await.0,
        StatusCode::NOT_FOUND
    );
    eprintln!(
        "{arch}: {count} template files, 10 simulated clones, 8 clean, 2 modified, 6 added, 2 alerts; group report times {report_times:?} (before/after), end to end {:?}",
        start.elapsed()
    );
    db.close().await;
}

#[tokio::test]
async fn x64_ten_clone_drift() {
    exercise(
        "x64",
        include_str!("../../../../testdata/os-corpus/windows-x64.jsonl"),
        331,
    )
    .await;
}

#[tokio::test]
async fn arm64_ten_clone_drift() {
    exercise(
        "arm64",
        include_str!("../../../../testdata/os-corpus/windows-arm64.jsonl"),
        340,
    )
    .await;
}
