//! Comprehensive unit and HTTP integration tests for issue #186 REST
//! resource coverage, destructive confirmation guard, sensitive audit helpers,
//! tenant isolation, OpenAPI cross-validation, and `docs/api-coverage.md` sync.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::api_catalogue::confirm::{
    ConfirmationSource, SensitiveEndpointKind, emit_sensitive_audit, has_prefer_confirm,
    has_query_confirm, require_destructive_confirm,
};
use crate::api_catalogue::inventory::{
    CONSOLE_ACTION_MAPPINGS, ResourceFamily, render_coverage_markdown, validate_catalogue,
};
use crate::api_catalogue::{
    BundleSignature, CertificateRecord, InventoryFileRecord, MAX_HASH_BATCH, PublisherRecord,
    TrustState, verify_bundle_signature,
};
use crate::config::{BindTarget, ListenerKind, ListenerSettings};
use crate::http::{AppState, apply_stack};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::AuditSeverity;
use crate::mgmt::routes::{ROUTE_SPECS, router};
use crate::token::CreateTokenRequest;
use palisade_proto::events::TenantId;

fn test_app(state: MgmtState) -> axum::Router {
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    let health = std::sync::Arc::new(crate::health::Health::new([ListenerKind::Admin]));
    let base = crate::http::routes(AppState {
        health,
        detailed_health: false,
    });
    apply_stack(base.merge(router(state)), &settings)
}

fn issue_token(state: &MgmtState, tenant_id: &str, scopes: &[&str]) -> String {
    let tid = tenant_id.parse().expect("valid uuid7");
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(tid),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "api-catalogue test token".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .expect("issue token");
    format!("Bearer {}", issued.token.expose())
}

async fn send_raw(app: &axum::Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let resp = app.clone().oneshot(req).await.expect("oneshot response");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

async fn send_json(app: &axum::Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let (status, headers, bytes) = send_raw(app, req).await;
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

fn json_req(method: &str, uri: &str, auth: &str, body: Value) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("build json request")
}

fn empty_req(method: &str, uri: &str, auth: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth)
        .body(Body::empty())
        .expect("build request")
}

fn sha(fill: char) -> String {
    std::iter::repeat_n(fill, 64).collect()
}

#[test]
fn catalogue_cross_validation_and_console_action_coverage() {
    let report = validate_catalogue().expect("catalogue cross-validation must succeed");
    assert_eq!(report.total_families, 12);
    assert_eq!(report.covered_families, 12);
    assert!(report.all_permissions_valid);
    assert_eq!(report.total_console_actions, CONSOLE_ACTION_MAPPINGS.len());
    assert_eq!(report.mapped_console_actions, report.total_console_actions);
    assert!((report.console_coverage_pct - 100.0).abs() < f64::EPSILON);
    assert_eq!(report.total_endpoints, ROUTE_SPECS.len());

    // Every canonical family must be represented.
    for family in ResourceFamily::ALL {
        assert!(
            report
                .families
                .iter()
                .any(|f| f.family == *family && f.endpoint_count > 0),
            "family {family:?} has no endpoints"
        );
    }
}

#[test]
fn docs_api_coverage_md_is_up_to_date() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let doc_path = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("docs/api-coverage.md");
    let expected = render_coverage_markdown();
    if std::env::var_os("PALISADE_UPDATE_API_COVERAGE").is_some() {
        std::fs::write(&doc_path, &expected).expect("write docs/api-coverage.md");
    }
    let actual = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", doc_path.display()))
        .replace("\r\n", "\n");
    assert_eq!(
        actual, expected,
        "docs/api-coverage.md is out of sync with render_coverage_markdown(); regenerate with PALISADE_UPDATE_API_COVERAGE=1"
    );
}

#[test]
fn destructive_confirm_guard_checks_prefer_header_and_query_param() {
    let empty = HeaderMap::new();
    assert!(!has_prefer_confirm(&empty));
    assert!(!has_query_confirm(None));
    assert!(!has_query_confirm(Some("confirm=false")));
    assert!(!has_query_confirm(Some("other=1")));

    let err = require_destructive_confirm(&empty, None, "delete category")
        .expect_err("unconfirmed must fail");
    assert_eq!(err.status(), StatusCode::PRECONDITION_REQUIRED);

    let mut hdr_prefer = HeaderMap::new();
    hdr_prefer.insert("prefer", HeaderValue::from_static("respond-async, confirm"));
    assert!(has_prefer_confirm(&hdr_prefer));
    assert_eq!(
        require_destructive_confirm(&hdr_prefer, None, "delete category").expect("confirmed"),
        ConfirmationSource::PreferHeader
    );

    let mut hdr_prefer_eq = HeaderMap::new();
    hdr_prefer_eq.insert("prefer", HeaderValue::from_static("confirm=true"));
    assert_eq!(
        require_destructive_confirm(&hdr_prefer_eq, None, "delete category").expect("confirmed"),
        ConfirmationSource::PreferHeader
    );

    let mut hdr_prefer_false = HeaderMap::new();
    hdr_prefer_false.insert("prefer", HeaderValue::from_static("confirm=false"));
    assert!(!has_prefer_confirm(&hdr_prefer_false));
    assert!(require_destructive_confirm(&hdr_prefer_false, None, "delete category").is_err());

    assert!(has_query_confirm(Some("foo=bar&confirm=true")));
    assert_eq!(
        require_destructive_confirm(&empty, Some("confirm=true"), "delete category")
            .expect("confirmed"),
        ConfirmationSource::QueryParam
    );
}

#[tokio::test]
async fn sensitive_audit_helper_emits_high_severity_entries() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let token = issue_token(&state, &root, &["api.use"]);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&token).expect("hdr"),
    );
    let principal = crate::mgmt::routes::resolve_principal(
        &state,
        &headers,
        "127.0.0.1",
        "test-agent",
        state.now_secs(),
    )
    .expect("principal");

    for (kind, expected_sev) in [
        (SensitiveEndpointKind::OverrideCode, AuditSeverity::Critical),
        (SensitiveEndpointKind::EnrolmentKey, AuditSeverity::Critical),
        (
            SensitiveEndpointKind::WebhookSecret,
            AuditSeverity::Critical,
        ),
        (SensitiveEndpointKind::FileDownload, AuditSeverity::Warning),
    ] {
        emit_sensitive_audit(
            &state,
            &principal,
            &headers,
            kind,
            &format!("test.{}", kind.as_str()),
            "resource",
            "res-1",
            "res-1",
            None,
            Some(json!({ "ok": true })),
            None,
            Some("test audit".to_owned()),
        )
        .await
        .expect("emit audit");

        let entries = state.audit.list(&root, None, 100);
        let last = entries.last().expect("audit entry");
        assert_eq!(last.severity, expected_sev.as_str());
    }
}

#[tokio::test]
async fn every_new_route_enforces_403_without_permission() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let no_perms = issue_token(&state, &root, &[]);
    let app = test_app(state);

    let routes_and_perms: &[(&str, &str, &str)] = &[
        ("GET", "/api/v1/catalogue/coverage", "api.use"),
        ("POST", "/api/v1/hashes/query", "file.view"),
        ("POST", "/api/v1/hashes/batch", "rule.manage_hash"),
        ("GET", "/api/v1/inventory/search", "file.view"),
        ("GET", "/api/v1/certificates", "certificate.view"),
        ("PATCH", "/api/v1/certificates/cert-1", "certificate.manage"),
        ("GET", "/api/v1/publishers", "rule.view"),
        ("PATCH", "/api/v1/publishers/pub-1", "rule.manage_publisher"),
        ("GET", "/api/v1/categories", "policy.view"),
        ("POST", "/api/v1/categories", "policy.edit_draft"),
        ("PATCH", "/api/v1/categories/cat-1", "policy.edit_draft"),
        ("DELETE", "/api/v1/categories/cat-1", "policy.edit_draft"),
        ("GET", "/api/v1/scheduled-tasks", "deploy.view"),
        ("POST", "/api/v1/scheduled-tasks", "deploy.execute"),
        (
            "POST",
            "/api/v1/scheduled-tasks/task-1/actions/abort",
            "deploy.pause_resume",
        ),
        (
            "POST",
            "/api/v1/scheduled-tasks/task-1/actions/run-now",
            "deploy.execute",
        ),
        ("GET", "/api/v1/settings/smtp", "instance.settings_view"),
        ("PUT", "/api/v1/settings/smtp", "instance.settings_manage"),
        ("POST", "/api/v1/imports", "policy.import"),
        ("GET", "/api/v1/imports/imp-1", "policy.view"),
        ("POST", "/api/v1/exports/bundles", "policy.export"),
        ("GET", "/api/v1/scim/v2/Users", "user.view"),
        ("GET", "/api/v1/scim/v2/Groups", "user.view"),
    ];

    for (method, path, expected_perm) in routes_and_perms {
        let (st, _, body) = send_json(&app, empty_req(method, path, &no_perms)).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{method} {path} must return 403 for unprivileged caller, got {body}"
        );
        assert_eq!(
            body["missing_permission"], *expected_perm,
            "{method} {path} must name exact missing_permission"
        );
    }
}

#[tokio::test]
async fn coverage_endpoint_returns_json_and_markdown() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let tok = issue_token(&state, &root, &["api.use"]);
    let app = test_app(state);

    let (st, _, body) = send_json(&app, empty_req("GET", "/api/v1/catalogue/coverage", &tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total_families"], 12);
    assert_eq!(body["covered_families"], 12);
    assert_eq!(body["all_permissions_valid"], true);

    let (st_md, hdrs_md, bytes_md) = send_raw(
        &app,
        empty_req("GET", "/api/v1/catalogue/coverage?format=markdown", &tok),
    )
    .await;
    assert_eq!(st_md, StatusCode::OK);
    assert!(
        hdrs_md[header::CONTENT_TYPE]
            .to_str()
            .expect("ct")
            .starts_with("text/markdown")
    );
    let md_text = String::from_utf8(bytes_md).expect("utf8");
    assert_eq!(md_text, render_coverage_markdown());
}

#[tokio::test]
async fn hashes_batch_and_query_with_confirm_and_limit() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let tok = issue_token(&state, &root, &["file.view", "rule.manage_hash"]);
    let app = test_app(state.clone());

    let h_allow = sha('a');
    let h_block = sha('b');
    let h_unknown = sha('c');

    // Batch add to allow list.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/batch",
            &tok,
            json!({
                "action": "add",
                "list": "allow",
                "hashes": [{ "sha256": h_allow.to_uppercase(), "note": "approved tool" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], 1);
    assert_eq!(body["total_in_list"], 1);

    // Batch add to block list.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/batch",
            &tok,
            json!({
                "action": "add",
                "list": "block",
                "hashes": [h_block]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], 1);

    // Batch query across allow, block, and unknown.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/query",
            &tok,
            json!({ "hashes": [h_allow, h_block, h_unknown] }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["summary"]["queried"], 3);
    assert_eq!(body["summary"]["allowed"], 1);
    assert_eq!(body["summary"]["blocked"], 1);
    assert_eq!(body["summary"]["unknown"], 1);

    // Enforce > 1000 limit.
    let too_many: Vec<String> = (0..=MAX_HASH_BATCH).map(|_| sha('d')).collect();
    let (st, _, _) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/query",
            &tok,
            json!({ "hashes": too_many }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Bulk remove without confirm -> 428 Precondition Required.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/batch",
            &tok,
            json!({
                "action": "remove",
                "list": "block",
                "hashes": [h_block]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{body}");
    assert_eq!(body["required_header"], "Prefer: confirm");

    // Bulk remove WITH Prefer: confirm -> 200 OK + Warning audit.
    let mut req = json_req(
        "POST",
        "/api/v1/hashes/batch",
        &tok,
        json!({
            "action": "remove",
            "list": "block",
            "hashes": [h_block],
            "reason": "false positive cleared"
        }),
    );
    req.headers_mut()
        .insert("prefer", HeaderValue::from_static("confirm"));
    let (st, _, body) = send_json(&app, req).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], 1);
    assert_eq!(body["total_in_list"], 0);

    // Bulk remove WITH ?confirm=true -> 200 OK.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/batch?confirm=true",
            &tok,
            json!({
                "action": "remove",
                "list": "allow",
                "hashes": [h_allow]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["applied"], 1);
    assert!(state.audit.list(&root, None, 100).iter().any(
        |e| e.action == "hashes.batch_remove" && e.severity == AuditSeverity::Warning.as_str()
    ));
}

#[tokio::test]
async fn inventory_certificates_and_publishers_happy_paths_and_isolation() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let child_id = state.next_id();
    let child = state
        .tenants
        .create_tenant(
            child_id,
            Some(root.clone()),
            crate::mgmt::tenants::TenantKind::Organisation,
            "child-org".to_owned(),
            "Child Org".to_owned(),
            crate::mgmt::tenants::TenantSettings::default(),
            None,
        )
        .expect("create child tenant");
    let now = state.now_rfc3339();

    state
        .api_catalogue
        .upsert_inventory_file(InventoryFileRecord {
            id: "inv-1".to_owned(),
            tenant_id: root.clone(),
            file_name: "palisade-tool.exe".to_owned(),
            path: "C:\\Program Files\\Tools\\palisade-tool.exe".to_owned(),
            sha256: sha('1'),
            publisher: Some("Internal Build Authority".to_owned()),
            computer_count: 12,
            first_seen: now.clone(),
            last_seen: now.clone(),
            trust_state: TrustState::Neutral,
        });
    state.api_catalogue.upsert_certificate(CertificateRecord {
        id: "cert-1".to_owned(),
        tenant_id: root.clone(),
        thumbprint: sha('2'),
        subject: "CN=Internal Build Authority".to_owned(),
        issuer: "CN=Internal Root CA".to_owned(),
        not_before: now.clone(),
        not_after: "2030-01-01T00:00:00Z".to_owned(),
        trust_state: TrustState::Neutral,
        reason: None,
        updated_by: None,
        updated_at: now.clone(),
        revision: 1,
    });
    state.api_catalogue.upsert_publisher(PublisherRecord {
        id: "pub-1".to_owned(),
        tenant_id: root.clone(),
        name: "Internal Build Authority".to_owned(),
        thumbprint: sha('2'),
        product_count: 4,
        trust_state: TrustState::Neutral,
        reason: None,
        updated_by: None,
        updated_at: now,
        revision: 1,
    });

    let tok_root = issue_token(
        &state,
        &root,
        &[
            "file.view",
            "certificate.view",
            "certificate.manage",
            "rule.view",
            "rule.manage_publisher",
        ],
    );
    let tok_child = issue_token(
        &state,
        &child.id,
        &[
            "file.view",
            "certificate.view",
            "certificate.manage",
            "rule.view",
            "rule.manage_publisher",
        ],
    );
    let app = test_app(state);

    // Search inventory in root tenant.
    let (st, _, body) = send_json(
        &app,
        empty_req(
            "GET",
            "/api/v1/inventory/search?name=palisade-tool",
            &tok_root,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["id"], "inv-1");

    // Child tenant sees 0 records (tenant isolation).
    let (st, _, body) = send_json(
        &app,
        empty_req(
            "GET",
            "/api/v1/inventory/search?name=palisade-tool",
            &tok_child,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 0);

    // Certificates list + patch.
    let (st, _, body) = send_json(&app, empty_req("GET", "/api/v1/certificates", &tok_root)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 1);

    let (st, _, body) = send_json(
        &app,
        json_req(
            "PATCH",
            "/api/v1/certificates/cert-1",
            &tok_root,
            json!({ "trust_state": "trusted", "reason": "verified signing CA" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["trust_state"], "trusted");
    assert_eq!(body["revision"], 2);

    // Cross-tenant patch -> 404.
    let (st, _, _) = send_json(
        &app,
        json_req(
            "PATCH",
            "/api/v1/certificates/cert-1",
            &tok_child,
            json!({ "trust_state": "blocked" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Publishers list + patch.
    let (st, _, body) = send_json(&app, empty_req("GET", "/api/v1/publishers", &tok_root)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 1);

    let (st, _, body) = send_json(
        &app,
        json_req(
            "PATCH",
            "/api/v1/publishers/pub-1",
            &tok_root,
            json!({ "trust_state": "blocked", "reason": "revoked publisher" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["trust_state"], "blocked");
    assert_eq!(body["revision"], 2);
}

#[tokio::test]
async fn categories_crud_and_destructive_delete_confirmation() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let tok = issue_token(&state, &root, &["policy.view", "policy.edit_draft"]);
    let app = test_app(state.clone());

    // Create category.
    let (st, _, cat) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/categories",
            &tok,
            json!({
                "name": "Engineering Tools",
                "description": "Approved compiler and build utilities",
                "colour": "#2563eb"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cat}");
    let cat_id = cat["id"].as_str().expect("id").to_owned();
    assert_eq!(cat["slug"], "engineering-tools");

    // Duplicate slug -> 409 Conflict.
    let (st, _, _) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/categories",
            &tok,
            json!({ "name": "Engineering Tools" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // List + Patch.
    let (st, _, body) = send_json(&app, empty_req("GET", "/api/v1/categories", &tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["total"], 1);

    let (st, _, updated) = send_json(
        &app,
        json_req(
            "PATCH",
            &format!("/api/v1/categories/{cat_id}"),
            &tok,
            json!({ "description": "Updated engineering category" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    assert_eq!(updated["revision"], 2);

    // DELETE without confirm -> 428.
    let (st, _, body) = send_json(
        &app,
        empty_req("DELETE", &format!("/api/v1/categories/{cat_id}"), &tok),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{body}");

    // DELETE with ?confirm=true -> 204.
    let (st, _, _) = send_json(
        &app,
        empty_req(
            "DELETE",
            &format!("/api/v1/categories/{cat_id}?confirm=true"),
            &tok,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Create another and delete with Prefer: confirm -> 204.
    let (st, _, cat2) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/categories",
            &tok,
            json!({ "name": "Temp Category" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cat2_id = cat2["id"].as_str().expect("id");
    let mut del_req = empty_req("DELETE", &format!("/api/v1/categories/{cat2_id}"), &tok);
    del_req
        .headers_mut()
        .insert("prefer", HeaderValue::from_static("confirm"));
    let (st, _, _) = send_json(&app, del_req).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(
        state.audit.list(&root, None, 100).iter().any(
            |e| e.action == "category.deleted" && e.severity == AuditSeverity::Warning.as_str()
        )
    );
}

#[tokio::test]
async fn scheduled_tasks_lifecycle_and_actions() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let tok = issue_token(
        &state,
        &root,
        &["deploy.view", "deploy.execute", "deploy.pause_resume"],
    );
    let app = test_app(state);

    let (st, _, created) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/scheduled-tasks",
            &tok,
            json!({
                "name": "Nightly Baseline Rescan",
                "task_type": "baseline_rescan",
                "schedule_cron": "0 2 * * *",
                "target_group_ids": [],
                "enabled": true
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let task_id = created["id"].as_str().expect("task id").to_owned();

    let (st, _, list) = send_json(&app, empty_req("GET", "/api/v1/scheduled-tasks", &tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["total"], 1);

    let (st, _, run) = send_json(
        &app,
        empty_req(
            "POST",
            &format!("/api/v1/scheduled-tasks/{task_id}/actions/run-now"),
            &tok,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{run}");
    assert_eq!(run["task"]["status"], "running");
    assert_eq!(run["task"]["run_count"], 1);

    let (st, _, aborted) = send_json(
        &app,
        json_req(
            "POST",
            &format!("/api/v1/scheduled-tasks/{task_id}/actions/abort"),
            &tok,
            json!({ "reason": "maintenance window overlap" }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{aborted}");
    assert_eq!(aborted["task"]["status"], "aborted");
}

#[tokio::test]
async fn typed_settings_sections_get_put_and_validation() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let tok = issue_token(
        &state,
        &root,
        &["instance.settings_view", "instance.settings_manage"],
    );
    let app = test_app(state);

    for section in ["smtp", "auth", "password_policy", "retention", "proxy"] {
        let (st, _, body) = send_json(
            &app,
            empty_req("GET", &format!("/api/v1/settings/{section}"), &tok),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "GET {section} failed: {body}");
        assert_eq!(body["section"], section);
    }

    // Unknown section -> 404.
    let (st, _, _) = send_json(&app, empty_req("GET", "/api/v1/settings/nonexistent", &tok)).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Valid PUT password_policy.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/password_policy",
            &tok,
            json!({
                "min_length": 16,
                "require_uppercase": true,
                "require_lowercase": true,
                "require_digit": true,
                "require_symbol": true,
                "history_depth": 10,
                "max_age_days": 90
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["min_length"], 16);
    assert_eq!(body["revision"], 2);

    // Invalid PUT password_policy (min_length < 12) -> 400.
    let (st, _, _) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/password_policy",
            &tok,
            json!({
                "min_length": 6,
                "require_uppercase": true,
                "require_lowercase": true,
                "require_digit": true,
                "require_symbol": false,
                "history_depth": 5,
                "max_age_days": 0
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid PUT retention syncs both events_days and audit_days to tenant settings.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/retention",
            &tok,
            json!({
                "events_days": 180,
                "audit_days": 2555,
                "approvals_days": 365,
                "inventory_days": 120,
                "immutable_archive": true
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["events_days"], 180);
    assert_eq!(body["settings"]["audit_days"], 2555);
    let (st, _, get_ret) =
        send_json(&app, empty_req("GET", "/api/v1/settings/retention", &tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(get_ret["settings"]["events_days"], 180);
    assert_eq!(get_ret["settings"]["audit_days"], 2555);

    // Invalid PUT retention (events_days below MIN_EVENT_RETENTION_DAYS) -> 400
    // and leaves stored retention unchanged.
    let (st, _, _) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/retention",
            &tok,
            json!({
                "events_days": 1,
                "audit_days": 9999,
                "approvals_days": 365,
                "inventory_days": 120,
                "immutable_archive": true
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _, get_ret2) =
        send_json(&app, empty_req("GET", "/api/v1/settings/retention", &tok)).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(get_ret2["settings"]["events_days"], 180);
    assert_eq!(get_ret2["settings"]["audit_days"], 2555);
}

#[tokio::test]
async fn imports_modes_fidelity_and_signed_bundle_export() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let pinned_pubkey = state
        .api_catalogue
        .bundle_public_key_b64()
        .expect("bundle signing public key")
        .to_owned();
    let tok = issue_token(
        &state,
        &root,
        &[
            "policy.import",
            "policy.view",
            "policy.export",
            "policy.edit_draft",
            "rule.manage_hash",
            "file.view",
            "instance.settings_view",
            "instance.settings_manage",
        ],
    );
    let tok_import_only = issue_token(&state, &root, &["policy.import"]);
    let tok_export_only = issue_token(&state, &root, &["policy.export"]);
    let app = test_app(state);

    // Store an SMTP secret_ref and proxy credentials to verify bundle export redacts both.
    let (st, _, _) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/smtp",
            &tok,
            json!({
                "enabled": true,
                "host": "mail.internal.example",
                "port": 587,
                "from_address": "alerts@internal.example",
                "use_starttls": true,
                "username": "mailer",
                "secret_ref": "vault://smtp-pass",
                "timeout_secs": 20
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/proxy",
            &tok,
            json!({
                "enabled": true,
                "https_proxy_url": "https://proxyuser:supersecret@proxy.internal.example:8443/egress",
                "no_proxy": ["localhost"],
                "verify_tls": true,
                "connect_timeout_secs": 15
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Dry-run OS XML import with lossy path construct.
    let (st, _, dry) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok,
            json!({
                "format": "os_native_xml",
                "mode": "dry_run",
                "source_name": "legacy-workstations.xml",
                "payload": "<Policy><FilePathCondition>*</FilePathCondition></Policy>",
                "hashes": [{ "sha256": sha('e'), "list": "allow", "note": "dry-run" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dry}");
    assert_eq!(dry["status"], "dry_run_complete");
    assert_eq!(dry["fidelity"]["lossy_items"], 1);
    let imp_id = dry["id"].as_str().expect("import id").to_owned();

    // Retrieve import by ID.
    let (st, _, fetched) = send_json(
        &app,
        empty_req("GET", &format!("/api/v1/imports/{imp_id}"), &tok),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fetched}");
    assert_eq!(fetched["id"], imp_id);

    // Dry-run must NOT have mutated tenant hashes.
    let (st, _, q) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/query",
            &tok,
            json!({ "hashes": [sha('e')] }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(q["summary"]["unknown"], 1);

    // Merge import mutates tenant state.
    let (st, _, merged) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok,
            json!({
                "format": "palisade_json",
                "mode": "merge",
                "source_name": "baseline.json",
                "hashes": [{ "sha256": sha('e'), "list": "allow", "note": "merged" }],
                "categories": [{ "name": "Imported Apps", "description": "from bundle" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{merged}");
    assert_eq!(merged["status"], "completed");
    assert_eq!(merged["fidelity"]["fidelity_score_pct"], 100.0);

    // policy.import alone cannot merge hashes or categories (privilege escalation guard).
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok_import_only,
            json!({
                "format": "csv_hashes",
                "mode": "merge",
                "source_name": "unauth-hashes.csv",
                "hashes": [{ "sha256": sha('e'), "list": "allow" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "rule.manage_hash");

    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok_import_only,
            json!({
                "format": "palisade_json",
                "mode": "merge",
                "source_name": "unauth-cats.json",
                "categories": [{ "name": "Unauthorised Cat" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.edit_draft");

    // Replace import without destructive confirmation -> 428 Precondition Required.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok,
            json!({
                "format": "csv_hashes",
                "mode": "replace",
                "source_name": "replacement.csv",
                "hashes": [{ "sha256": sha('f'), "list": "block", "note": "replaced" }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::PRECONDITION_REQUIRED, "{body}");

    // Replace import WITH Prefer: confirm succeeds.
    let mut replace_req = json_req(
        "POST",
        "/api/v1/imports",
        &tok,
        json!({
            "format": "csv_hashes",
            "mode": "replace",
            "source_name": "replacement.csv",
            "hashes": [{ "sha256": sha('f'), "list": "block", "note": "replaced" }]
        }),
    );
    replace_req
        .headers_mut()
        .insert("prefer", HeaderValue::from_static("confirm"));
    let (st, _, replaced) = send_json(&app, replace_req).await;
    assert_eq!(st, StatusCode::CREATED, "{replaced}");
    assert_eq!(replaced["status"], "completed");

    // Export bundle with include_settings=true without instance.settings_view -> 403.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/exports/bundles",
            &tok_export_only,
            json!({ "include_settings": true }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "instance.settings_view");

    // Export bundle with default options succeeds for policy.export-only caller and omits settings.
    let (st, _, no_settings_export) = send_json(
        &app,
        empty_req("POST", "/api/v1/exports/bundles", &tok_export_only),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{no_settings_export}");
    assert_eq!(no_settings_export["counts"]["settings_sections"], 0);
    assert!(no_settings_export["bundle"]["settings"].is_null());

    // Signed bundle export with instance.settings_view.
    let (st, _, exported) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/exports/bundles",
            &tok,
            json!({
                "include_policies": true,
                "include_categories": true,
                "include_hashes": true,
                "include_settings": true,
                "reason": "quarterly backup"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{exported}");
    let digest = exported["content_digest"].as_str().expect("digest");
    let sig: BundleSignature =
        serde_json::from_value(exported["signature"].clone()).expect("signature");
    assert!(verify_bundle_signature(digest, &sig, &pinned_pubkey));
    assert!(!verify_bundle_signature(
        "tampered-digest",
        &sig,
        &pinned_pubkey
    ));
    // Tampering with key_id or pinning a different public key must fail verification.
    let mut bad_kid = sig.clone();
    bad_kid.key_id = "0000000000000000".to_owned();
    assert!(!verify_bundle_signature(digest, &bad_kid, &pinned_pubkey));
    let other_store = crate::api_catalogue::ApiCatalogueStore::default();
    let attacker_sig = other_store.sign_bundle_digest(digest).expect("sign");
    assert!(
        !verify_bundle_signature(digest, &attacker_sig, &pinned_pubkey),
        "attacker self-signed bundle must fail verification against pinned server key"
    );
    assert_eq!(exported["counts"]["hashes"], 1);
    assert_eq!(exported["counts"]["categories"], 1);
    assert!(
        exported["bundle"]["settings"]["smtp"]
            .get("secret_ref")
            .is_none()
    );
    assert_eq!(
        exported["bundle"]["settings"]["proxy"]["https_proxy_url"],
        "https://proxy.internal.example:8443/egress"
    );
}

#[tokio::test]
async fn scim_v2_users_and_groups_list_and_filter() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let user = state
        .auth
        .create_user(
            state.next_id(),
            root.clone(),
            "alice".to_owned(),
            "alice@internal.example".to_owned(),
            "Alice Operator".to_owned(),
            "palisade-strong-test-passphrase",
            false,
            false,
        )
        .expect("create user");
    state
        .rbac
        .grant_binding(
            crate::mgmt::rbac::RoleBinding {
                id: state.next_id().to_string(),
                principal_id: user.id.clone(),
                role_id: "Super Admin".to_owned(),
                scope: crate::mgmt::rbac::RoleScope {
                    tenant_id: root.clone(),
                    scope_kind: crate::mgmt::rbac::ScopeKind::TenantOnly,
                    group_ids: Vec::new(),
                    policy_ids: Vec::new(),
                    rule_group_ids: Vec::new(),
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: crate::mgmt::rbac::BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .expect("grant binding");

    let tok = issue_token(&state, &root, &["user.view"]);
    let app = test_app(state);

    let (st, hdrs, body) = send_json(
        &app,
        empty_req(
            "GET",
            "/api/v1/scim/v2/Users?filter=userName%20eq%20%22alice%22",
            &tok,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        hdrs[header::CONTENT_TYPE]
            .to_str()
            .expect("ct")
            .starts_with("application/scim+json")
    );
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:ListResponse"
    );
    assert_eq!(body["totalResults"], 1);
    assert_eq!(body["Resources"][0]["userName"], "alice");

    // Invalid SCIM filter -> 400 SCIM error.
    let (st, _, err_body) = send_json(
        &app,
        empty_req("GET", "/api/v1/scim/v2/Users?filter=invalid_syntax", &tok),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err_body}");
    assert_eq!(
        err_body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:Error"
    );

    // SCIM Groups list returns RBAC roles with members.
    let (st, _, body) = send_json(
        &app,
        empty_req(
            "GET",
            "/api/v1/scim/v2/Groups?filter=displayName%20eq%20%22Super%20Admin%22",
            &tok,
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["totalResults"], 1);
    assert_eq!(body["Resources"][0]["displayName"], "Super Admin");
    assert_eq!(body["Resources"][0]["members"][0]["value"], user.id);

    // Verify HTTP method constants are used cleanly.
    assert_eq!(Method::GET.as_str(), "GET");
}

#[tokio::test]
async fn auth_settings_csv_interop_and_computer_metadata_patch() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let default_group = state
        .groups
        .list_groups(&root)
        .into_iter()
        .next()
        .expect("default group")
        .id;
    let comp_id = state.next_id().to_string();
    state
        .groups
        .upsert_computer(crate::mgmt::groups::ManagedComputer {
            id: comp_id.clone(),
            tenant_id: root.clone(),
            primary_group_id: default_group,
            additional_group_ids: Vec::new(),
            hostname: "WKSTN-META".to_owned(),
            domain: "corp.example".to_owned(),
            ou: String::new(),
            machine_type: "workstation".to_owned(),
            os_build: 26100,
            os_edition: "Windows 11".to_owned(),
            agent_version: "0.1.0".to_owned(),
            ip_address: "10.0.0.5".to_owned(),
            tags: Vec::new(),
            assignment_locked: false,
            assignment_reason: "manual".to_owned(),
            desired_revisions: std::collections::BTreeMap::new(),
            applied_revisions: std::collections::BTreeMap::new(),
            mode: crate::mgmt::groups::EnforcementMode::Audit,
            disabled: false,
            hardware_uuid: None,
            hardware_serial: Some("SN-999".to_owned()),
            device: None,
        });

    let tok = issue_token(
        &state,
        &root,
        &[
            "instance.settings_view",
            "instance.settings_manage",
            "policy.import",
            "rule.manage_hash",
            "file.view",
            "computer.view_details",
            "computer.update",
        ],
    );
    let tok_import_only = issue_token(&state, &root, &["policy.import"]);
    let app = test_app(state.clone());

    // 1. PUT /api/v1/settings/auth syncs live TenantSettings fields.
    let (st, _, body) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/auth",
            &tok,
            json!({
                "mfa_required": true,
                "session_idle_timeout_mins": 45,
                "session_max_lifetime_hours": 8,
                "allowed_methods": ["oidc"],
                "step_up_window_secs": 180,
                "lockout_threshold": 5
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let tenant = state.tenants.get(&root).expect("root tenant");
    assert!(tenant.settings.mfa_required);
    assert!(tenant.settings.sso_only);
    assert_eq!(tenant.settings.idle_timeout_mins, 45);
    assert_eq!(tenant.settings.absolute_timeout_mins, 480);

    // Invalid auth idle timeout (< 5) -> 400.
    let (st_bad, _, _) = send_json(
        &app,
        json_req(
            "PUT",
            "/api/v1/settings/auth",
            &tok,
            json!({
                "mfa_required": true,
                "session_idle_timeout_mins": 1,
                "session_max_lifetime_hours": 8,
                "allowed_methods": ["local"],
                "step_up_window_secs": 180,
                "lockout_threshold": 5
            }),
        ),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 2. Real CSV interop import extracts SHA-256 hashes and enforces rule.manage_hash.
    let csv_hash = sha('9');
    let csv_payload = format!("sha256,action,comment\n{csv_hash},deny,blocked malware\n");
    let (st_forbid, _, _) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok_import_only,
            json!({
                "format": "csv_hashes",
                "mode": "merge",
                "source_name": "ioc.csv",
                "payload": csv_payload
            }),
        ),
    )
    .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN);

    let (st_imp, _, imp_body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/imports",
            &tok,
            json!({
                "format": "csv_hashes",
                "mode": "merge",
                "source_name": "ioc.csv",
                "payload": csv_payload
            }),
        ),
    )
    .await;
    assert_eq!(st_imp, StatusCode::CREATED, "{imp_body}");
    assert_eq!(imp_body["fidelity"]["imported_items"], 1);
    let (st_q, _, q_body) = send_json(
        &app,
        json_req(
            "POST",
            "/api/v1/hashes/query",
            &tok,
            json!({ "hashes": [csv_hash] }),
        ),
    )
    .await;
    assert_eq!(st_q, StatusCode::OK, "{q_body}");
    assert_eq!(q_body["summary"]["blocked"], 1);

    // 3. PATCH /api/v1/computers/{id} updates OU and deduplicated tags.
    let (st_patch, _, patched) = send_json(
        &app,
        json_req(
            "PATCH",
            &format!("/api/v1/computers/{comp_id}"),
            &tok,
            json!({
                "ou": "OU=Finance,DC=corp,DC=example",
                "tags": ["finance", "pilot", "finance"]
            }),
        ),
    )
    .await;
    assert_eq!(st_patch, StatusCode::OK, "{patched}");
    assert_eq!(patched["ou"], "OU=Finance,DC=corp,DC=example");
    assert_eq!(patched["tags"], json!(["finance", "pilot"]));
}
