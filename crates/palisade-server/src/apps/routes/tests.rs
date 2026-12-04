use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::events::{HostId, TenantId};
use palisade_proto::pki::FixedClock;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::*;
use crate::apps::capture::{CAPTURE_SCHEMA, CaptureFile, CaptureKind, CapturedFile};
use crate::apps::fixture::{Rec, at, device, event, sha, uuid};
use crate::enrol::EventStore as _;
use crate::enrol::repo::MemoryRepository;
use crate::token::{CreateTokenRequest, MemoryTokenStore};

fn build_state() -> (DevApps, TenantId, HostId) {
    let tenant = TenantId(uuid(0x0f00_0000));
    let host = device(1);
    let state = DevApps {
        tenant,
        applications: Arc::new(MemoryApplications::default()),
        aux: Arc::new(MemoryAppState::default()),
        sessions: Arc::new(MemoryCaptureSessions::default()),
        devices: Arc::new(MemoryStore::default()),
        inventory: Arc::new(MemoryDeviceInventory::default()),
        repo: Arc::new(MemoryRepository::default()),
        catalogues: Arc::default(),
        events: Arc::new(MemoryEvents::default()),
        clock: Arc::new(FixedClock(at(100))),
    };
    (state, tenant, host)
}

async fn send_json(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn json_req(method: &str, uri: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("x-palisade-actor", "alice")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap()
}

fn get_req(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn apps_crud_edit_dependencies_and_capture_rescan_routes() {
    let (state, tenant, host) = build_state();
    // Seed identities and executions for Alpha (v1 + v2), Beta, and a missing DLL.
    for (h, rec) in [
        (
            sha(1),
            Rec::pe(sha(1), "exe")
                .product("Org", "Alpha", "1.0.0.0")
                .name("alpha.exe"),
        ),
        (
            sha(2),
            Rec::pe(sha(2), "dll")
                .product("Org", "Alpha", "1.0.0.0")
                .name("alpha.dll"),
        ),
        (
            sha(3),
            Rec::pe(sha(3), "exe")
                .product("Org", "Alpha", "2.0.0.0")
                .name("alpha.exe"),
        ),
        (
            sha(4),
            Rec::pe(sha(4), "exe")
                .product("Org", "Beta", "1.0.0.0")
                .name("beta.exe"),
        ),
        (sha(5), Rec::pe(sha(5), "dll").name("missing_dep.dll")),
    ] {
        store_captured_identity(&state.repo, tenant, host, h, &rec.content(), at(0));
    }

    let add_exec = |seq: u64,
                    eid: u32,
                    etype: &str,
                    file_sha: Sha256Hex,
                    path: &str,
                    proc_sha: Option<Sha256Hex>| {
        let mut extra = json!({
            "event_id": uuid(eid).to_string(),
            "seq": seq,
            "ts": at(10 + i64::try_from(seq).unwrap()).to_string(),
            "file": {
                "path": path,
                "hashes": {"sha256": file_sha.to_string()},
                "user_writable_location": false,
                "device_type": "fixed",
            },
        });
        if seq > 0 {
            extra["prev_hash"] = json!("aa".repeat(32));
        }
        if let Some(p) = proc_sha {
            extra["process"] = json!({"hashes": {"sha256": p.to_string()}});
        }
        let mut e = event(etype, 1, extra);
        e.tenant_id = tenant;
        state.events.store(tenant, host, &e).unwrap();
    };

    add_exec(
        0,
        100,
        "exec.decision",
        sha(1),
        r"C:\Program Files\Alpha\alpha.exe",
        None,
    );
    add_exec(
        1,
        101,
        "exec.decision",
        sha(1),
        r"C:\Program Files\Alpha\alpha.exe",
        None,
    );
    add_exec(
        2,
        102,
        "library.decision",
        sha(2),
        r"C:\Program Files\Alpha\alpha.dll",
        Some(sha(1)),
    );
    add_exec(
        3,
        103,
        "exec.decision",
        sha(3),
        r"C:\Program Files\Alpha\v2\alpha.exe",
        None,
    );
    add_exec(
        4,
        104,
        "exec.decision",
        sha(4),
        r"C:\Program Files\Beta\beta.exe",
        None,
    );
    // Missing DLL loaded on 3/3 runs of Alpha exes (100% consistent), stored outside Program Files.
    add_exec(
        5,
        105,
        "library.decision",
        sha(5),
        r"C:\ProgramData\Custom\missing_dep.dll",
        Some(sha(1)),
    );
    add_exec(
        6,
        106,
        "library.decision",
        sha(5),
        r"C:\ProgramData\Custom\missing_dep.dll",
        Some(sha(1)),
    );
    add_exec(
        7,
        107,
        "library.decision",
        sha(5),
        r"C:\ProgramData\Custom\missing_dep.dll",
        Some(sha(3)),
    );
    // Wait: remove sha(5) from Alpha by placing it in a separate folder? No, sha(5) would be
    // auto-grouped by load ratio 100%, so let's add a 6th DLL loaded on 2/2 runs AFTER regrouping
    // or test remove + missing dependencies cleanly.

    let router = state.clone().routes();

    // 1. Regroup via POST /dev/v1/apps/regroup
    let (st, reg) = send_json(&router, json_req("POST", "/dev/v1/apps/regroup", json!({}))).await;
    assert_eq!(st, StatusCode::OK);
    let apps = reg["applications"].as_array().unwrap();
    assert_eq!(apps.len(), 2);

    // 2. List via GET /dev/v1/apps
    let (st, listed) = send_json(&router, get_req("/dev/v1/apps?category=uncategorised")).await;
    assert_eq!(st, StatusCode::OK);
    let list_arr = listed["applications"].as_array().unwrap();
    assert_eq!(list_arr.len(), 2);

    let alpha_id = list_arr.iter().find(|a| a["name"] == "Alpha").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let beta_id = list_arr.iter().find(|a| a["name"] == "Beta").unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 3. Remove sha(5) from Alpha so it shows up as a missing dependency, then add it back!
    let (st, _) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{alpha_id}/members/remove"),
            json!({"sha256": sha(5).to_string()}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, deps) = send_json(
        &router,
        get_req(&format!("/dev/v1/apps/{alpha_id}/dependencies")),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dep_arr = deps["dependencies"].as_array().unwrap();
    assert_eq!(dep_arr.len(), 1);
    assert_eq!(dep_arr[0]["sha256"], sha(5).to_string());
    assert_eq!(dep_arr[0]["consistent"], true);

    let (st, added) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{alpha_id}/dependencies/add"),
            json!({}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(added["added"], json!([sha(5).to_string()]));

    // 4. Rename Alpha
    let (st, renamed) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{alpha_id}/rename"),
            json!({"name": "Alpha Suite"}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(renamed["application"]["name"], "Alpha Suite");
    assert_eq!(renamed["audit"]["actor"], "alice");

    // 5. Split Alpha by version_prefix "2."
    let (st, split_res) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{alpha_id}/split"),
            json!({"name": "Alpha 2", "by": {"kind": "version_prefix", "prefix": "2."}}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let alpha2_id = split_res["created"]["id"].as_str().unwrap().to_owned();

    // 6. Move sha(2) from Alpha Suite to Beta
    let (st, moved) = send_json(
        &router,
        json_req(
            "POST",
            "/dev/v1/apps/move",
            json!({"from": alpha_id, "to": beta_id, "files": [sha(2).to_string()]}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(moved["audit"]["action"], "move");

    // 7. Merge Alpha 2 back into Alpha Suite
    let (st, merged) = send_json(
        &router,
        json_req(
            "POST",
            "/dev/v1/apps/merge",
            json!({"into": alpha_id, "from": alpha2_id}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(merged["removed"], alpha2_id);

    // 8. GET detail verifies versions and audit history
    let (st, detail) = send_json(&router, get_req(&format!("/dev/v1/apps/{alpha_id}"))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(detail["audit"].as_array().unwrap().len() >= 4);

    // 9. Import a capture file and rescan it (JSON + CSV + apply)
    let cap1 = CaptureFile {
        schema: CAPTURE_SCHEMA.into(),
        kind: CaptureKind::Folder,
        name: "LOB Capture".into(),
        captured_at: at(50),
        root: Some(r"C:\Lob".into()),
        files: vec![
            CapturedFile {
                sha256: sha(20),
                path: r"bin\lob.exe".into(),
                identity: Rec::pe(sha(20), "exe").name("lob.exe").content(),
                written: false,
            },
            CapturedFile {
                sha256: sha(21),
                path: r"bin\lob.dll".into(),
                identity: Rec::pe(sha(21), "dll").name("lob.dll").content(),
                written: false,
            },
        ],
    };
    let (st, imported) = send_json(
        &router,
        json_req(
            "POST",
            "/dev/v1/apps/captures/import",
            serde_json::to_value(&cap1).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cap_app_id = imported["application"]["id"].as_str().unwrap().to_owned();

    let cap2 = CaptureFile {
        captured_at: at(60),
        files: vec![
            CapturedFile {
                sha256: sha(22),
                path: r"bin\lob.exe".into(),
                identity: Rec::pe(sha(22), "exe").name("lob.exe").content(),
                written: false,
            },
            CapturedFile {
                sha256: sha(21),
                path: r"bin\lob.dll".into(),
                identity: Rec::pe(sha(21), "dll").name("lob.dll").content(),
                written: false,
            },
        ],
        ..cap1.clone()
    };
    let (st, rescanned) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{cap_app_id}/captures/rescan?apply=true"),
            serde_json::to_value(&cap2).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rescanned["summary"]["changed"], 1);
    assert_eq!(rescanned["summary"]["unchanged"], 1);
    assert!(rescanned["application"].is_object());

    // A later patch restores the original executable. Export it before and during apply.
    let cap3 = CaptureFile {
        captured_at: at(70),
        ..cap1
    };
    let changed_row = format!(r"changed,bin\lob.exe,{},{}", sha(22), sha(20));
    for query in ["format=csv", "format=csv&apply=true"] {
        let csv_resp = router
            .clone()
            .oneshot(json_req(
                "POST",
                &format!("/dev/v1/apps/{cap_app_id}/captures/rescan?{query}"),
                serde_json::to_value(&cap3).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        let csv_body = String::from_utf8(
            axum::body::to_bytes(csv_resp.into_body(), 1 << 20)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(csv_body.starts_with("status,path,before_sha256,after_sha256\r\n"));
        assert!(csv_body.lines().any(|line| line == changed_row));
    }
    let (st, preview) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/{cap_app_id}/captures/rescan"),
            serde_json::to_value(&cap3).unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(preview["summary"]["unchanged"], 2);

    // 10. Authenticated admin routes enforce bearer tokens & scopes
    let tokens = Arc::new(MemoryTokenStore::default());
    let read_token = tokens
        .issue(
            CreateTokenRequest {
                tenant,
                env: "dev".into(),
                scopes: vec![SCOPE_READ.into()],
                description: "reader".into(),
                created_by: "reader-admin".into(),
                expires_at: None,
            },
            at(100),
        )
        .unwrap();
    let admin_router = state.admin_routes(tokens);

    // Unauthenticated -> 401
    let (st, _) = send_json(&admin_router, get_req("/api/v1/apps")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Valid read token -> 200 on GET, 403 on write
    let auth_get = Request::builder()
        .method("GET")
        .uri("/api/v1/apps")
        .header(
            "authorization",
            format!("Bearer {}", read_token.token.expose()),
        )
        .body(Body::empty())
        .unwrap();
    let (st, _) = send_json(&admin_router, auth_get).await;
    assert_eq!(st, StatusCode::OK);

    let auth_write = Request::builder()
        .method("POST")
        .uri("/api/v1/apps/regroup")
        .header(
            "authorization",
            format!("Bearer {}", read_token.token.expose()),
        )
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (st, _) = send_json(&admin_router, auth_write).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn capture_station_and_session_routes_roundtrip() {
    let (state, tenant, host) = build_state();
    let router = state.clone().routes();

    // Mark device as capture_station
    let (st, res) = send_json(
        &router,
        json_req(
            "PUT",
            &format!("/dev/v1/apps/capture-stations/{}", host.0),
            json!({"enabled": true}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["capture_station"], true);

    // Start live capture session
    let (st, started) = send_json(
        &router,
        json_req(
            "POST",
            "/dev/v1/apps/capture-sessions",
            json!({
                "device": host.0.to_string(),
                "name": "Captured LOB",
                "root": r"C:\Program Files\CapturedLob",
                "installer_trigger": true,
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = started["session"]["id"].as_str().unwrap().to_owned();
    assert_eq!(started["session"]["target"], "new_application");
    assert_eq!(started["session"]["scope"]["kind"], "device");

    // Record a written exe identity & FIM event at t = 100
    store_captured_identity(
        &state.repo,
        tenant,
        host,
        sha(50),
        &Rec::pe(sha(50), "exe").name("lob.exe").content(),
        at(100),
    );
    let mut fim = event(
        "integrity.fim.changed",
        1,
        json!({
            "category": "integrity",
            "outcome": "info",
            "ts": at(100).to_string(),
            "file": {
                "path_normalised": r"C:\Program Files\CapturedLob\lob.exe",
                "hashes": {"sha256": sha(50).to_string()},
            },
            "fim": {"change": "created"},
        }),
    );
    fim.tenant_id = tenant;
    state.events.store(tenant, host, &fim).unwrap();

    // Complete session -> imports pinned application
    let (st, done) = send_json(
        &router,
        json_req(
            "POST",
            &format!("/dev/v1/apps/capture-sessions/{sid}/complete"),
            json!({}),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(done["session"]["status"], "completed");
    assert_eq!(done["application"]["name"], "Captured LOB");
    assert_eq!(done["application"]["source"], "capture");
    let app_id = done["application"]["id"].as_str().unwrap();

    // Imported app is persisted in ApplicationStore
    let (st, got) = send_json(&router, get_req(&format!("/dev/v1/apps/{app_id}"))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(got["application"]["members"].as_array().unwrap().len(), 1);
}
