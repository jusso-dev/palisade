//! End-to-end real Postgres integration tests for production `#70` learning,
//! `#72` apps/signed-capture, `#73` discovery imports, and `#78` catalogue
//! routes (`0045_learning_and_capture.sql`).

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_proto::discovery::Limits;
use palisade_proto::discovery::capture::SignedCapture;
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::mapping::MappingSet;
use palisade_proto::pki::{
    FixedClock, KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner,
};
use palisade_server::apps::capture::CAPTURE_SCHEMA;
use palisade_server::catalogue::signed::Release;
use palisade_server::catalogue::store::Store as CatalogueStore;
use palisade_server::catalogue::{self, Catalogue};
use palisade_server::db::Database;
use palisade_server::discovery::routes::ProductionDiscovery;
use palisade_server::discovery::store::PgImports;
use palisade_server::token::{CreateTokenRequest, MemoryTokenStore, TokenStore as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::{Fixture, id, seed};

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    body: Vec<u8>,
    content_type: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        req = req.header(header::CONTENT_TYPE, ct);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let problem_detail = resp
        .extensions()
        .get::<palisade_server::problem::Problem>()
        .map(|p| p.detail.clone());
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        Value::String(
            problem_detail.unwrap_or_else(|| String::from_utf8_lossy(&bytes).into_owned()),
        )
    });
    (status, json)
}

fn issue_token(
    store: &MemoryTokenStore,
    tenant: TenantId,
    scopes: &[&str],
    now: Timestamp,
) -> String {
    let issued = store
        .issue(
            CreateTokenRequest {
                env: "test".into(),
                tenant,
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "integration test".into(),
                created_by: "tester@example.test".into(),
                expires_at: None,
            },
            now,
        )
        .unwrap();
    issued.token.expose().to_owned()
}

fn sample_capture_json(name: &str, sha: Sha256Hex) -> String {
    json!({
        "schema": CAPTURE_SCHEMA,
        "kind": "folder",
        "name": name,
        "captured_at": "2026-12-01T00:00:00.000000Z",
        "root": "C:\\Program Files\\VendorApp",
        "files": [{
            "sha256": sha,
            "path": "bin\\app.exe",
            "written": true,
            "identity": {
                "schema": "fileid.v1",
                "library_version": "0.1.0",
                "content_sha256": sha,
                "hashes": { "status": "computed", "value": { "sha256": sha, "empty": false } },
                "kind": { "status": "computed", "value": { "content_kind": "pe", "pe_sub_kind": "exe" } },
                "pe": {
                    "status": "computed",
                    "value": {
                        "is_kernel_driver": false,
                        "version": {
                            "product_name": name,
                            "original_filename": "app.exe",
                            "file_version": "1.0.0.0"
                        }
                    }
                },
                "signing_state": { "status": "computed", "value": { "state": "unsigned", "signer": null } },
                "masquerade": { "score": 0 }
            }
        }]
    })
    .to_string()
}

#[tokio::test]
async fn production_learning_apps_discovery_and_catalogue_persist_under_rls() {
    let Some(f) = Fixture::new("prod_4b").await else {
        return;
    };
    f.migrate().await;
    let tenant_uuid = id(510);
    let other_tenant_uuid = id(511);
    let group_uuid = id(512);
    let other_group_uuid = id(513);
    seed(&f, id(1), tenant_uuid, group_uuid, "tenant-4b-a").await;
    seed(
        &f,
        id(1),
        other_tenant_uuid,
        other_group_uuid,
        "tenant-4b-b",
    )
    .await;

    let tenant = TenantId(tenant_uuid.to_string().parse().unwrap());
    let other_tenant = TenantId(other_tenant_uuid.to_string().parse().unwrap());
    let group: Uuid7 = group_uuid.to_string().parse().unwrap();
    let db = Database::connect_runtime(&f.settings).unwrap();

    let now = Timestamp::from_unix_micros(1_765_000_000_000_000).unwrap();
    let clock = Arc::new(FixedClock(now));
    let tokens = Arc::new(MemoryTokenStore::default());
    let scopes = &[
        "learning:tenant_read",
        "learning:tenant_write",
        "apps:read",
        "apps:write",
        "inbox:read",
        "inbox:write",
        "catalogue:read",
        "catalogue:write",
    ];
    let admin_tok = issue_token(&tokens, tenant, scopes, now);
    let other_tok = issue_token(&tokens, other_tenant, scopes, now);

    // Content signing key for #78 catalogue.
    let mut signer = SoftwareSigner::new();
    let kid = signer
        .generate(
            KeyPurpose::ContentSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let content_key = signer.public_key(&kid).unwrap();

    let app = Router::new()
        .merge(palisade_server::learning::production::routes(
            db.clone(),
            tokens.clone(),
            clock.clone(),
        ))
        .merge(palisade_server::apps::production::routes(
            db.clone(),
            tokens.clone(),
            clock.clone(),
        ))
        .merge(
            ProductionDiscovery {
                imports: Arc::new(PgImports::new(db.clone())),
                db: db.clone(),
                tokens: tokens.clone(),
                clock: clock.clone(),
                mappings: Arc::new(MappingSet::builtin().unwrap()),
                limits: Limits::DEFAULT,
            }
            .routes(),
        )
        .merge(
            catalogue::routes::Routes {
                store: Arc::new(CatalogueStore::postgres(db.clone())),
                content_keys: vec![content_key],
                tokens: tokens.clone(),
                clock: clock.clone(),
            }
            .router(),
        );

    // --- 1. #70 Scoped learning windows ---
    let (status, _) = send(&app, "GET", "/api/v1/learning/windows", None, vec![], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let create_win = serde_json::to_vec(&json!({
        "scope": { "kind": "group", "group_id": group },
        "target": { "kind": "new_application", "name": "ERP Client", "scope": "group" },
        "duration_secs": 3600,
        "reason": "Install ERP client on pilot group",
        "ticket_ref": "CHG-1001",
        "permit_user_end": false,
        "notify_user": false,
        "denied_location_exceptions": {}
    }))
    .unwrap();
    let (status, created) = send(
        &app,
        "POST",
        "/api/v1/learning/windows",
        Some(&admin_tok),
        create_win,
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let win_id = created["id"].as_str().unwrap();

    // Cross-tenant isolation via RLS.
    let (status, _) = send(
        &app,
        "GET",
        &format!("/api/v1/learning/windows/{win_id}"),
        Some(&other_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // End window and read persisted report.
    let (status, ended) = send(
        &app,
        "POST",
        &format!("/api/v1/learning/windows/{win_id}/end"),
        Some(&admin_tok),
        b"{}".to_vec(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ended}");
    assert_eq!(ended["window"]["status"], "ended");

    let (status, rep) = send(
        &app,
        "GET",
        &format!("/api/v1/learning/windows/{win_id}/report"),
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rep}");
    assert_eq!(rep["window_id"], win_id);

    // --- 2. #72 Signed capture import, rename & rescan ---
    let sha1 = Sha256Hex::from_bytes([0x11; 32]);
    let sha2 = Sha256Hex::from_bytes([0x22; 32]);
    let raw_cap1 = sample_capture_json("VendorApp", sha1);
    let signed_cap1 = SignedCapture::sign_ephemeral(raw_cap1).unwrap();
    let pin = signed_cap1.key_sha256;
    let wrong_pin = Sha256Hex::from_bytes([0x99; 32]);

    // Wrong key pin is rejected fail-closed.
    let (status, _) = send(
        &app,
        "POST",
        &format!("/api/v1/apps/captures/import?key_sha256={wrong_pin}"),
        Some(&admin_tok),
        serde_json::to_vec(&signed_cap1).unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Correct pin imports and persists application + capture baseline.
    let (status, imported_app) = send(
        &app,
        "POST",
        &format!("/api/v1/apps/captures/import?key_sha256={pin}"),
        Some(&admin_tok),
        serde_json::to_vec(&signed_cap1).unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_app}");
    assert_eq!(imported_app["signer_key_sha256"], pin.to_string());
    let app_id = imported_app["application"]["id"].as_str().unwrap();

    // Rename records persisted edit audit trail.
    let (status, renamed) = send(
        &app,
        "POST",
        &format!("/api/v1/apps/{app_id}/rename"),
        Some(&admin_tok),
        serde_json::to_vec(&json!({ "name": "VendorApp Enterprise" })).unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{renamed}");
    assert_eq!(renamed["application"]["name"], "VendorApp Enterprise");

    let (status, detail) = send(
        &app,
        "GET",
        &format!("/api/v1/apps/{app_id}"),
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["audit"].as_array().unwrap().len(), 1);

    // Rescan with updated signed capture detects change and applies update.
    let signed_cap2 =
        SignedCapture::sign_ephemeral(sample_capture_json("VendorApp", sha2)).unwrap();
    let (status, rescanned) = send(
        &app,
        "POST",
        &format!("/api/v1/apps/{app_id}/captures/rescan?apply=true"),
        Some(&admin_tok),
        serde_json::to_vec(&signed_cap2).unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rescanned}");
    assert_eq!(rescanned["summary"]["changed"], 1);
    assert_eq!(rescanned["application"]["name"], "VendorApp Enterprise");

    // --- 3. #73 Production discovery import (osquery) ---
    let osquery_body = serde_json::to_vec(&json!([{
        "path": "C:\\Program Files\\Tool\\tool.exe",
        "sha256": sha1.to_string(),
        "hostname": "host-01"
    }]))
    .unwrap();
    let (status, disc) = send(
        &app,
        "POST",
        &format!("/api/v1/groups/{group}/discovery/imports?source=osquery&file_name=osq.json"),
        Some(&admin_tok),
        osquery_body,
        Some("application/octet-stream"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{disc}");
    assert_eq!(disc["import"]["items"], 1);

    let (status, disc_list) = send(
        &app,
        "GET",
        &format!("/api/v1/groups/{group}/discovery/imports"),
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disc_list}");
    assert_eq!(disc_list["imports"].as_array().unwrap().len(), 1);

    let (status, disc_files) = send(
        &app,
        "GET",
        &format!("/api/v1/groups/{group}/discovery/files"),
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disc_files}");
    assert_eq!(disc_files["files"].as_array().unwrap().len(), 1);

    // --- 4. #78 Production catalogue stage & accept ---
    let (status, cat0) = send(
        &app,
        "GET",
        "/api/v1/catalogue",
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat0}");
    assert_eq!(cat0["revision"], 0);

    let cat_json = json!({
        "format": catalogue::FORMAT,
        "version": "1.0.0",
        "date": "2026-12-01",
        "entries": [{
            "id": "org.example.editor",
            "name": "Editor",
            "vendor": "Example Org",
            "category": "productivity",
            "identification": {
                "signers": [{"publisher": "Example Org"}],
                "products": ["Editor"],
                "main_executables": ["editor.exe"],
                "min_supported_version": "1.0.0.0"
            },
            "recommended_rules": ["publisher_product_version"],
            "risk": {"code_execution_surface": 1},
            "business_value": {"score": 6, "rationale": "used daily"},
            "cpe": ["cpe:2.3:a:example:editor:*:*:*:*:*:*:*:*"],
            "last_reviewed": "2026-12-01"
        }]
    });
    let cat_doc = Catalogue::from_json(&cat_json.to_string()).unwrap();
    let release = Release::sign(cat_doc, &signer, &kid).unwrap();
    let (status, staged) = send(
        &app,
        "POST",
        "/api/v1/catalogue/changes",
        Some(&admin_tok),
        serde_json::to_vec(&json!({
            "revision": 0,
            "action": { "type": "stage", "release": release }
        }))
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{staged}");
    assert_eq!(staged["revision"], 1);

    let (status, accepted) = send(
        &app,
        "POST",
        "/api/v1/catalogue/changes",
        Some(&admin_tok),
        serde_json::to_vec(&json!({
            "revision": 1,
            "action": { "type": "accept" }
        }))
        .unwrap(),
        Some("application/json"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["revision"], 2);

    let (status, cat2) = send(
        &app,
        "GET",
        "/api/v1/catalogue",
        Some(&admin_tok),
        vec![],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat2}");
    assert_eq!(cat2["revision"], 2);
    assert!(cat2["state"]["accepted"].is_object(), "{cat2}");
}
