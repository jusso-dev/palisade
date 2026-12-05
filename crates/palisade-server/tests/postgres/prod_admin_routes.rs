//! Production Postgres-backed authenticated `/api/v1` routes for lookback (#71),
//! recommendations (#74, #75), and application inbox (#79).

use super::{baseline_http::call, *};
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode},
};
use palisade_proto::{
    events::{TenantId, Uuid7},
    pki::{Clock, SystemClock},
};
use palisade_server::{
    enrol::{
        EnrolService, EnrolSettings, MemoryRepository,
        dev::{DEV_GROUP, DEV_TENANT, DevServer},
    },
    inbox::store::{InboxStore as _, PgInbox},
    lookback::{
        Report,
        store::{PgReports, ReportStore as _, StoredReport},
    },
    recommend::{
        self,
        profile::GroupProfile,
        review::store::{PgReview, ReviewStore as _, Step},
    },
    token::{CreateTokenRequest, MemoryTokenStore, TokenStore},
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt as _;

async fn raw_get(
    app: &axum::Router,
    path: &str,
    token: Option<&str>,
) -> (StatusCode, String, String) {
    let mut b = Request::builder().method(Method::GET).uri(path);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let res = app
        .clone()
        .oneshot(b.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let ct = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let bytes = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, ct, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn production_lookback_recommend_and_inbox_routes_enforce_auth_and_persist() {
    let Some(f) = Fixture::new("prodapi").await else {
        return;
    };
    f.migrate().await;

    let tenant_uuid: Uuid = DEV_TENANT.parse().unwrap();
    let group_uuid: Uuid = DEV_GROUP.parse().unwrap();
    let tenant = TenantId(Uuid7::from_bytes(*tenant_uuid.as_bytes()).unwrap());
    let group = Uuid7::from_bytes(*group_uuid.as_bytes()).unwrap();
    let foreign_uuid = id(0x99);
    let foreign = TenantId(Uuid7::from_bytes(*foreign_uuid.as_bytes()).unwrap());
    seed(&f, id(1), tenant_uuid, group_uuid, "pilot").await;
    seed(&f, id(1), foreign_uuid, id(0x9a), "foreign").await;

    let db = Database::connect_runtime(&f.settings).unwrap();
    let dev = DevServer::create(
        &f.dir,
        &["localhost".parse().unwrap()],
        EnrolSettings::default(),
    )
    .unwrap();
    let service = EnrolService::new_postgres(
        db.clone(),
        Arc::new(MemoryRepository::default()),
        dev.authority.clone(),
        palisade_proto::comms::code::Pepper::new(&[0x55; 32]),
        Arc::new(SystemClock),
        EnrolSettings::default(),
    );
    let tokens = Arc::new(MemoryTokenStore::default());
    let app = service
        .operator_routes(tokens.clone())
        .merge(recommend::production::routes(
            db.clone(),
            tokens.clone(),
            Arc::new(SystemClock),
        ));

    let issue = |owner: TenantId, scopes: &[&str], actor: &str| {
        tokens
            .issue(
                CreateTokenRequest {
                    tenant: owner,
                    env: "test".into(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "test".into(),
                    created_by: actor.into(),
                    expires_at: None,
                },
                SystemClock.now(),
            )
            .unwrap()
    };
    let admin = issue(
        tenant,
        &[
            "readiness:tenant_read",
            "recommend:read",
            "recommend:write",
            "inbox:tenant_read",
            "inbox:tenant_write",
        ],
        "operator",
    );
    let foreign_admin = issue(
        foreign,
        &[
            "readiness:tenant_read",
            "recommend:read",
            "inbox:tenant_read",
        ],
        "foreign-op",
    );
    let tok = Some(admin.token.expose().as_str());
    let ftok = Some(foreign_admin.token.expose().as_str());

    // --- #71 Lookback / Readiness Reports, Items, Export CSV, Events, Policy Test ---
    let rep_id = Uuid7::from_bytes(*id(0x41).as_bytes()).unwrap();
    let now_secs = SystemClock.now().unix_micros().div_euclid(1_000_000);
    let dummy_report = Report {
        policy: ("01950000-0000-7000-8000-000000000001".to_owned(), 1),
        window: (now_secs - 86_400, now_secs),
        params: palisade_server::lookback::ReadinessParams::default(),
        totals: Default::default(),
        by_day: Default::default(),
        by_class: Default::default(),
        devices: Vec::new(),
        devices_without_events: Vec::new(),
        devices_ready: 0,
        devices_insufficient_data: 0,
        ready_share: 0.0,
        top_items: Vec::new(),
        by_publisher: Vec::new(),
        by_directory: Vec::new(),
        candidate: None,
        replay_mismatches: 0,
        unreplayable: 0,
        unsimulatable_rules: Vec::new(),
        coverage: 0.0,
        inbox_coverage: None,
    };
    let stored = StoredReport::new(rep_id, Some(group), now_secs, &dummy_report).unwrap();
    PgReports::new(db.clone())
        .save(tenant, stored)
        .await
        .unwrap();

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/readiness/reports"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["reports"].as_array().unwrap().len(), 1);

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/readiness/{rep_id}"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["id"], rep_id.to_string());

    // Foreign tenant cannot see report (tenant RLS).
    let (st, _) = call(
        &app,
        Method::GET,
        &format!("/api/v1/readiness/{rep_id}"),
        ftok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/readiness/{rep_id}/items?simulated=true"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["items"].is_array());

    let (st, ct, csv) = raw_get(&app, &format!("/api/v1/readiness/{rep_id}/export.csv"), tok).await;
    assert_eq!(st, StatusCode::OK);
    assert!(ct.starts_with("text/csv"), "{ct}");
    assert!(csv.starts_with("section,key,field,value"), "{csv}");

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/events?simulated=any"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["events"].is_array());

    let draft_policy = json!({
        "schema_version": "1.0.0",
        "policy": {
            "id": "01950000-0000-7000-8000-000000000001",
            "name": "Draft",
            "revision": 1,
            "mode": "enforce",
            "rule_sets": ["01950000-0000-7000-8000-000000000010"]
        },
        "rule_sets": [{
            "id": "01950000-0000-7000-8000-000000000010",
            "name": "Allow",
            "kind": "allowlist",
            "rules": [{
                "id": "01950000-0000-7000-8000-000000000101",
                "name": "Known hash",
                "object_types": ["executable"],
                "action": {"type": "allow"},
                "match": {
                    "criterion": {
                        "field": "hash.sha256",
                        "operator": "equals",
                        "values": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
                    }
                }
            }]
        }]
    });
    let (st, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/groups/{group}/policy/test"),
        tok,
        &json!({
            "policy": draft_policy,
            "hashes": [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["results"].as_array().unwrap().len(), 2);

    // --- #74 / #75 Recommendations Profile, Run, List, Show, Act, Bulk Preview ---
    let mut profile = GroupProfile::default();
    profile.config.min_devices = 1;
    let (st, body) = call(
        &app,
        Method::PUT,
        &format!("/api/v1/groups/{group}/recommendations/profile"),
        tok,
        &serde_json::to_value(&profile).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["saved"], true);

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/recommendations/groups/{group}/profile"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["profile"]["config"]["min_devices"], 1);

    let (st, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/groups/{group}/recommendations/run"),
        tok,
        &json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["run_id"].is_string());

    let mut rec_item = review_item(0x55);
    rec_item.destination.group = Some(group);
    PgReview::new(db.clone())
        .commit(
            tenant,
            Step {
                items: vec![rec_item.clone()],
                ..Step::default()
            },
        )
        .await
        .unwrap();

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/recommendations"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/recommendations/{}", rec_item.id),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["item"]["id"], rec_item.id.to_string());

    let (st, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/groups/{group}/recommendations/bulk/preview"),
        tok,
        &json!({ "items": [rec_item.id] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["preview"].is_object());

    // --- #79 Inbox Detail, Actions (AddToApplication, StartLearningWindow), Trends ---
    let ib_item = inbox_item(0x61, Some(group_uuid), "file:prodtest");
    PgInbox::new(db.clone())
        .commit(tenant, vec![ib_item.clone()], vec![])
        .await
        .unwrap();

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/inbox/{}", ib_item.id),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["item"]["id"], ib_item.id.to_string());

    let target_app = Uuid7::from_bytes(*id(0x77).as_bytes()).unwrap();
    let (st, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/groups/{group}/inbox/actions"),
        tok,
        &json!({
            "items": [ib_item.id],
            "action": {
                "type": "add_to_application",
                "application_id": target_app,
                "application_name": "ERP Client"
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["ok"], true);
    assert_eq!(
        body["results"][0]["item"]["target_application"],
        target_app.to_string()
    );

    let (st, body) = call(
        &app,
        Method::POST,
        &format!("/api/v1/groups/{group}/inbox/actions"),
        tok,
        &json!({
            "items": [ib_item.id],
            "action": {
                "type": "start_learning_window",
                "duration_hours": 48
            }
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["results"][0]["ok"], true);
    assert!(body["results"][0]["item"]["learning_window_until"].is_string());

    let (st, body) = call(
        &app,
        Method::GET,
        &format!("/api/v1/groups/{group}/inbox/trend?days=30"),
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["points"].is_array());

    let (st, body) = call(
        &app,
        Method::GET,
        "/api/v1/inbox/tenant-coverage",
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["coverage"].is_object());

    let (st, body) = call(
        &app,
        Method::GET,
        "/api/v1/inbox/tenant-trend?days=30",
        tok,
        &Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["points"].is_array());
}
