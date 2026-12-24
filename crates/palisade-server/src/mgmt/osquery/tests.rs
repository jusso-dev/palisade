//! Route and unit tests for the osquery companion (#370).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use axum::body::{Body, to_bytes};
use axum::http::{Request, header};
use palisade_proto::discovery::DiscoverySource;
use palisade_proto::events::TenantId;
use tower::ServiceExt;

use super::*;
use crate::mgmt::groups::EnforcementMode;
use crate::token::CreateTokenRequest;

const SECRET: &str = "osquery-tenant-secret-123456";
const UUID_A: &str = "4c4c4544-0042-3510-8051-b4c04f4a3132";
const UUID_B: &str = "4c4c4544-0042-3510-8051-b4c04f4a9999";

fn app(state: &MgmtState) -> Router {
    crate::mgmt::routes::router(state.clone())
}

fn token(state: &MgmtState, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "osquery test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 8 * 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

async fn post(app: &Router, uri: &str, auth: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    call(app, b.body(Body::from(body.to_string())).unwrap()).await
}

async fn get_json(app: &Router, uri: &str, auth: &str) -> (StatusCode, Value) {
    call(
        app,
        Request::get(uri)
            .header(header::AUTHORIZATION, auth)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

fn computer(state: &MgmtState, id: &str, group: &str, uuid: Option<&str>, serial: Option<&str>) {
    state.groups.upsert_computer(ManagedComputer {
        id: id.to_owned(),
        tenant_id: state.root_tenant_id.to_string(),
        primary_group_id: group.to_owned(),
        additional_group_ids: Vec::new(),
        hostname: "SAME-HOST".to_owned(),
        domain: "none".to_owned(),
        ou: String::new(),
        machine_type: "workstation".to_owned(),
        os_build: 26100,
        os_edition: String::new(),
        agent_version: "0.1.0".to_owned(),
        ip_address: "10.0.0.1".to_owned(),
        tags: Vec::new(),
        assignment_locked: false,
        assignment_reason: String::new(),
        desired_revisions: BTreeMap::new(),
        applied_revisions: BTreeMap::new(),
        mode: EnforcementMode::Audit,
        disabled: false,
        hardware_uuid: uuid.map(str::to_owned),
        hardware_serial: serial.map(str::to_owned),
        device: None,
    });
}

async fn enroll(app: &Router, uuid: &str, host: &str) -> (String, String) {
    let (st, body) = post(
        app,
        "/api/v1/osquery/enroll",
        None,
        json!({
            "enroll_secret": SECRET,
            "host_identifier": host,
            "host_details": { "system_info": { "uuid": uuid, "hostname": host, "hardware_serial": "SN-1" },
                              "osquery_info": { "version": "5.12.1" } }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    (
        body["node_key"].as_str().unwrap().to_owned(),
        body["node_id"].as_str().unwrap().to_owned(),
    )
}

fn setup() -> (MgmtState, Router, String) {
    let state = MgmtState::for_tests();
    state
        .osquery
        .register_enroll_secret(&state.root_tenant_id.to_string(), SECRET);
    let app = app(&state);
    let admin = token(&state, &["osquery.view", "osquery.query", "osquery.manage"]);
    (state, app, admin)
}

#[test]
fn device_mapping_uses_hardware_identity_never_host_names() {
    let state = MgmtState::for_tests();
    computer(
        &state,
        "c-a",
        "g1",
        Some(&UUID_A.to_uppercase()),
        Some("SN-A"),
    );
    computer(&state, "c-b", "g1", None, Some("SN-B"));
    computer(&state, "c-dup1", "g1", None, Some("SN-DUP"));
    computer(&state, "c-dup2", "g1", None, Some("SN-DUP"));
    let all = state
        .groups
        .list_computers(&state.root_tenant_id.to_string());

    assert_eq!(map_to_computer(UUID_A, None, &all).as_deref(), Some("c-a"));
    assert_eq!(
        map_to_computer(UUID_B, Some(" sn-b "), &all).as_deref(),
        Some("c-b"),
        "falls back to the serial"
    );
    assert_eq!(
        map_to_computer(UUID_B, Some("SN-DUP"), &all),
        None,
        "ties never map"
    );
    assert_eq!(map_to_computer(UUID_B, None, &all), None);
    assert_eq!(
        map_to_computer(
            "00000000-0000-0000-0000-000000000000",
            Some("To Be Filled By O.E.M."),
            &all
        ),
        None,
        "placeholders never map"
    );
    // Every computer is called SAME-HOST: a host name alone never maps.
    assert_eq!(map_to_computer("SAME-HOST", Some("SAME-HOST"), &all), None);
}

#[tokio::test]
async fn enrolment_requires_secret_and_real_hardware_identity_and_reuses_node_ids() {
    let (state, app, admin) = setup();
    computer(&state, "c-a", "g1", Some(UUID_A), None);

    let (st, body) = post(
        &app,
        "/api/v1/osquery/enroll",
        None,
        json!({ "enroll_secret": "wrong-secret-wrong-secret", "host_details": { "system_info": { "uuid": UUID_A } } }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["node_invalid"], true);

    for details in [
        json!({}),
        json!({ "system_info": { "uuid": "00000000-0000-0000-0000-000000000000" } }),
    ] {
        let (st, _) = post(
            &app,
            "/api/v1/osquery/enroll",
            None,
            json!({ "enroll_secret": SECRET, "host_details": details }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    let (key1, id1) = enroll(&app, UUID_A, "ws-1").await;
    let (key2, id2) = enroll(&app, UUID_A, "ws-1-renamed").await;
    assert_eq!(id1, id2, "same hardware keeps its node ID");
    assert_ne!(key1, key2);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/config",
        None,
        json!({ "node_key": key1 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "the old key is retired");
    let (st, cfg) = post(
        &app,
        "/api/v1/osquery/config",
        None,
        json!({ "node_key": key2 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        cfg["schedule"]["palisade_running_processes"]["query"]
            .as_str()
            .unwrap()
            .contains("FROM processes")
    );

    let (st, nodes) = get_json(&app, "/api/v1/osquery/nodes", &admin).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(nodes["total"], 1);
    let n = &nodes["items"][0];
    assert_eq!(n["computer_id"], "c-a");
    assert_eq!(n["hostname"], "ws-1-renamed");
    assert!(
        n.get("node_key_hash").is_none(),
        "key hashes are never returned"
    );
}

#[tokio::test]
async fn live_query_targets_groups_guards_sql_audits_and_feeds_discovery() {
    let (state, app, admin) = setup();
    let tid = state.root_tenant_id.to_string();
    computer(&state, "c-a", "grp-finance", Some(UUID_A), None);
    computer(&state, "c-b", "grp-other", Some(UUID_B), None);
    // The group must exist for group targeting.
    let finance = state.groups.list_groups(&tid)[0].id.clone();
    computer(&state, "c-a", &finance, Some(UUID_A), None);
    let (key_a, node_a) = enroll(&app, UUID_A, "ws-a").await;
    let (key_b, _) = enroll(&app, UUID_B, "ws-b").await;

    // Guardrails: writes, exfiltration tables and both-or-neither are refused.
    for bad in [
        json!({ "sql": "DELETE FROM processes" }),
        json!({ "sql": "SELECT * FROM carves" }),
        json!({ "sql": "SELECT 1; SELECT 2" }),
        json!({}),
        json!({ "sql": "SELECT 1", "saved_query_id": "builtin:running-processes" }),
        json!({ "sql": "SELECT 1", "node_ids": ["nope"] }),
        json!({ "sql": "SELECT 1", "group_ids": ["nope"] }),
    ] {
        let (st, _) = post(&app, "/api/v1/osquery/queries", Some(&admin), bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }

    // RBAC: view-only and manage-only callers cannot run live queries.
    for scopes in [&["osquery.view"][..], &["osquery.manage"][..]] {
        let t = token(&state, scopes);
        let (st, _) = post(
            &app,
            "/api/v1/osquery/queries",
            Some(&t),
            json!({ "saved_query_id": "builtin:running-processes" }),
        )
        .await;
        // The router-walk test checks the rendered `missing_permission`.
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // A built-in query, targeted at the finance group: only node A.
    let (st, q) = post(
        &app,
        "/api/v1/osquery/queries",
        Some(&admin),
        json!({ "saved_query_id": "builtin:process-signatures", "group_ids": [finance] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{q}");
    let qid = q["id"].as_str().unwrap().to_owned();
    assert_eq!(q["target_node_ids"], json!([node_a]));
    assert_eq!(q["evidence_source"], EVIDENCE_SOURCE);

    // Audit entry for the live query, with its SQL and targets.
    let audit = state.audit.list(&tid, None, 1000);
    let entry = audit
        .iter()
        .find(|e| e.action == "osquery.live_query_queued")
        .expect("live query audited");
    let after = serde_json::to_string(&entry).unwrap();
    assert!(after.contains("authenticode") && after.contains(&node_a));

    // Node B never sees it; node A does, once.
    let (_, read_b) = post(
        &app,
        "/api/v1/osquery/distributed/read",
        None,
        json!({ "node_key": key_b }),
    )
    .await;
    assert!(read_b["queries"].get(&qid).is_none());
    let (_, read_a) = post(
        &app,
        "/api/v1/osquery/distributed/read",
        None,
        json!({ "node_key": key_a }),
    )
    .await;
    assert!(read_a["queries"].get(&qid).is_some());

    // Node B cannot answer a query it was not sent.
    let (st, w) = post(
        &app,
        "/api/v1/osquery/distributed/write",
        None,
        json!({ "node_key": key_b, "queries": { &qid: [] }, "statuses": { &qid: 0 } }),
    )
    .await;
    assert_eq!((st, w["accepted"].as_u64()), (StatusCode::OK, Some(0)));

    let sha = "ab".repeat(32);
    let (st, w) = post(
        &app,
        "/api/v1/osquery/distributed/write",
        None,
        json!({
            "node_key": key_a,
            "queries": { &qid: [
                { "pid": "42", "path": "C:\\Users\\a\\Downloads\\tool.exe", "result": "trusted",
                  "subject_name": "Example Publisher", "issuer_name": "Example CA", "sha256": sha }
            ] },
            "statuses": { &qid: 0 }
        }),
    )
    .await;
    assert_eq!((st, w["accepted"].as_u64()), (StatusCode::OK, Some(1)));

    let (st, full) = get_json(&app, &format!("/api/v1/osquery/queries/{qid}"), &admin).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(full["status"], "completed");
    let r = &full["results"][&node_a];
    assert_eq!(r["rows"][0]["pid"], "42");
    assert_eq!(r["evidence_items"], 1);
    assert!(r["evidence_import_id"].is_string());

    // A second answer from the same node is ignored once final.
    let (_, w) = post(
        &app,
        "/api/v1/osquery/distributed/write",
        None,
        json!({ "node_key": key_a, "queries": { &qid: [] } }),
    )
    .await;
    assert_eq!(w["accepted"], 0);

    // Discovery: the rows are osquery evidence on the mapped computer, never a trusted signer.
    let items = state
        .osquery
        .import_store()
        .items(TenantId(state.root_tenant_id))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    let it = &items[0];
    assert_eq!(it.source, DiscoverySource::Osquery);
    assert_eq!(it.device_id.as_deref(), Some("c-a"));
    assert!(it.device_name.as_deref().unwrap().contains(UUID_A));
    assert_eq!(it.sha256.unwrap().to_string(), sha);
    let facts = crate::discovery::facts(it);
    assert!(facts.publisher.is_none() && facts.signer_tbs.is_none());
    assert!(
        crate::discovery::confidence(DiscoverySource::Osquery) < crate::discovery::AGENT_CONFIDENCE
    );

    // Cancel: a finished query conflicts; a queued one cancels and stops dispatching.
    let (st, _) = post(
        &app,
        &format!("/api/v1/osquery/queries/{qid}/cancel"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (_, q2) = post(
        &app,
        "/api/v1/osquery/queries",
        Some(&admin),
        json!({ "name": "All", "sql": "SELECT name FROM programs", "all_nodes": true }),
    )
    .await;
    let q2id = q2["id"].as_str().unwrap().to_owned();
    assert_eq!(q2["target_node_ids"].as_array().unwrap().len(), 2);
    let (st, _) = post(
        &app,
        &format!("/api/v1/osquery/queries/{q2id}/cancel"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, read) = post(
        &app,
        "/api/v1/osquery/distributed/read",
        None,
        json!({ "node_key": key_a }),
    )
    .await;
    assert!(read["queries"].get(&q2id).is_none());

    let (_, list) = get_json(&app, "/api/v1/osquery/queries", &admin).await;
    assert_eq!(list["total"], 2);
    assert!(list["items"][0].get("results").is_none(), "lists omit rows");
}

#[tokio::test]
async fn failed_answers_expiry_and_revocation() {
    let (state, app, admin) = setup();
    let (key, node) = enroll(&app, UUID_A, "ws-a").await;
    let (_, q) = post(
        &app,
        "/api/v1/osquery/queries",
        Some(&admin),
        json!({ "sql": "SELECT * FROM nope", "node_ids": [node] }),
    )
    .await;
    let qid = q["id"].as_str().unwrap().to_owned();
    post(
        &app,
        "/api/v1/osquery/distributed/read",
        None,
        json!({ "node_key": key }),
    )
    .await;
    post(
        &app,
        "/api/v1/osquery/distributed/write",
        None,
        json!({ "node_key": key, "queries": { &qid: "" }, "statuses": { &qid: 1 },
                "messages": { &qid: "no such table: nope" } }),
    )
    .await;
    let q = state
        .osquery
        .get_query(&state.root_tenant_id.to_string(), &qid)
        .unwrap();
    assert_eq!(q.status, DistributedQueryStatus::Failed);
    assert_eq!(
        q.results[&node].message.as_deref(),
        Some("no such table: nope")
    );

    // Expired queries are not dispatched.
    let (_, q) = post(
        &app,
        "/api/v1/osquery/queries",
        Some(&admin),
        json!({ "sql": "SELECT 1", "target_node_id": node }),
    )
    .await;
    let qid = q["id"].as_str().unwrap().to_owned();
    lock_tracked(&state.osquery.queries)
        .get_mut(&qid)
        .unwrap()
        .expires_at_unix_secs = 0;
    let (_, read) = post(
        &app,
        "/api/v1/osquery/distributed/read",
        None,
        json!({ "node_key": key }),
    )
    .await;
    assert!(read["queries"].as_object().unwrap().is_empty());

    // Revocation needs osquery.manage and locks the node out.
    let viewer = token(&state, &["osquery.view", "osquery.query"]);
    let (st, _) = post(
        &app,
        &format!("/api/v1/osquery/nodes/{node}/revoke"),
        Some(&viewer),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = post(
        &app,
        &format!("/api/v1/osquery/nodes/{node}/revoke"),
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/config",
        None,
        json!({ "node_key": key }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/queries",
        Some(&admin),
        json!({ "sql": "SELECT 1" }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "no active node left to target");
    let (st, _) = post(
        &app,
        "/api/v1/osquery/nodes/unknown/revoke",
        Some(&admin),
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn logger_results_feed_discovery_and_status_logs_do_not() {
    let (state, app, _) = setup();
    let (key, _) = enroll(&app, UUID_A, "ws-a").await;
    let sha = "cd".repeat(32);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/logger",
        None,
        json!({ "node_key": key, "log_type": "result", "data": [
            { "name": "palisade_running_processes", "hostIdentifier": "spoofed-host", "unixTime": 1_764_000_000,
              "snapshot": [ { "pid": "7", "path": "C:\\Tools\\a.exe", "sha256": sha } ] },
            "not a record"
        ] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/logger",
        None,
        json!({ "node_key": key, "log_type": "status", "data": [ { "severity": "0", "message": "ok" } ] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let tid = state.root_tenant_id.to_string();
    let logs = state.osquery.list_logs(&tid);
    assert_eq!(logs.len(), 2);
    assert_eq!((logs[0].records, logs[0].rejected), (1, 1));
    assert!(logs[0].evidence_import_id.is_some());
    assert!(logs[1].evidence_import_id.is_none());
    assert!(logs.iter().all(|l| l.evidence_source == EVIDENCE_SOURCE));

    let items = state
        .osquery
        .import_store()
        .items(TenantId(state.root_tenant_id))
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    let name = items[0].device_name.as_deref().unwrap();
    assert!(name.contains(UUID_A) && !name.contains("spoofed"), "{name}");
    assert_eq!(
        items[0].device_id.as_deref(),
        Some(&*format!("osquery:{UUID_A}"))
    );
}

#[tokio::test]
async fn remote_api_size_limits_and_malformed_payloads() {
    let (_, app, _) = setup();
    let (key, _) = enroll(&app, UUID_A, "ws-a").await;
    let huge = json!({ "node_key": key, "data": ["x".repeat(WireLimits::DEFAULT.max_bytes)] });
    let (st, _) = post(&app, "/api/v1/osquery/logger", None, huge).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    for (uri, body) in [
        (
            "/api/v1/osquery/distributed/write",
            json!({ "node_key": key, "queries": [] }),
        ),
        (
            "/api/v1/osquery/logger",
            json!({ "node_key": key, "data": {} }),
        ),
        ("/api/v1/osquery/config", json!({ "node_key": "" })),
        ("/api/v1/osquery/enroll", json!({ "host_details": {} })),
    ] {
        let (st, _) = post(&app, uri, None, body).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}");
    }
}

#[tokio::test]
async fn saved_queries_are_checked_tenant_scoped_and_builtins_are_permanent() {
    let (state, app, admin) = setup();
    let (st, list) = get_json(&app, "/api/v1/osquery/saved-queries", &admin).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        usize::try_from(list["total"].as_u64().unwrap()).unwrap(),
        builtin_queries().len()
    );

    let (st, _) = post(
        &app,
        "/api/v1/osquery/saved-queries",
        Some(&admin),
        json!({ "name": "bad", "sql": "SELECT * FROM curl WHERE url = 'https://x'" }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let runner = token(&state, &["osquery.view", "osquery.query"]);
    let (st, _) = post(
        &app,
        "/api/v1/osquery/saved-queries",
        Some(&runner),
        json!({ "name": "x", "sql": "SELECT 1" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, saved) = post(
        &app,
        "/api/v1/osquery/saved-queries",
        Some(&admin),
        json!({ "name": "Temp executables", "description": "temp", "sql": "SELECT path FROM file WHERE path LIKE 'C:\\Windows\\Temp\\%'" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = saved["id"].as_str().unwrap().to_owned();

    let (st, _) = call(
        &app,
        Request::delete("/api/v1/osquery/saved-queries/builtin:running-processes")
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(
        &app,
        Request::delete(format!("/api/v1/osquery/saved-queries/{sid}"))
            .header(header::AUTHORIZATION, &admin)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let actions: Vec<String> = state
        .audit
        .list(&state.root_tenant_id.to_string(), None, 1000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert!(actions.contains(&"osquery.saved_query_created".to_owned()));
    assert!(actions.contains(&"osquery.saved_query_deleted".to_owned()));
}

#[tokio::test]
async fn remote_api_is_rate_limited_per_node() {
    let (_, app, _) = setup();
    let (key, _) = enroll(&app, UUID_A, "ws-a").await;
    let mut limited = false;
    for _ in 0..=NODE_REQUESTS_PER_MINUTE {
        let (st, _) = post(
            &app,
            "/api/v1/osquery/config",
            None,
            json!({ "node_key": key }),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

#[test]
fn osquery_view_is_not_in_view_only_roles() {
    let roles = crate::mgmt::rbac::builtin_roles();
    let read_only = roles.iter().find(|r| r.name == "Read Only").unwrap();
    assert!(
        !read_only
            .permissions
            .iter()
            .any(|p| p.starts_with("osquery."))
    );
    let super_admin = roles.iter().find(|r| r.name == "Super Admin").unwrap();
    for p in ["osquery.view", "osquery.query", "osquery.manage"] {
        assert!(super_admin.permissions.iter().any(|x| x == p), "{p}");
    }
}
