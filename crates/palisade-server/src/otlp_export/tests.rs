//! Integration and unit tests for `palisade_server::otlp_export` (#200).

use std::collections::BTreeMap;
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::events::{
    CURRENT, Category, Description, Event, EventMode, EventType, Host, HostId, Name, Outcome,
    Severity, TenantId, Timestamp, Token, Uuid7,
};
use palisade_proto::otlp::metrics::{HistogramSnapshot, ServerMetricsSnapshot};
use palisade_proto::otlp::traces::{ApiRequestSpanInput, SpanId, TraceId, api_request_span};
use palisade_proto::otlp::{OtlpCompression, OtlpExportMode, OtlpExporterConfig, OtlpProtocol};
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::exporter::{
    MockOtlpTransport, OtlpExportError, OtlpExportService, OtlpSignal, OtlpTransportError,
};
use crate::mgmt::MgmtState;
use crate::siem_export::destination::gunzip;

fn sample_event(tenant: Uuid7, seq: u64) -> Event {
    let ts = Timestamp::parse_utc("2026-12-11T10:00:00.000000Z").unwrap();
    let event_id: Uuid7 = format!("01950000-0000-7000-8000-0000000000{:02x}", seq + 1)
        .parse()
        .unwrap();
    let host_id = HostId("01950000-0000-7000-8000-0000000000bb".parse().unwrap());
    Event {
        schema_version: CURRENT,
        event_id,
        event_type: EventType::ExecDecision,
        category: Category::Execution,
        action: Token::from_str("execute").unwrap(),
        outcome: Outcome::Blocked,
        severity: Severity::new(7).unwrap(),
        mode: Some(EventMode::Enforce),
        description: Description::new(format!("Blocked test binary #{seq}")).unwrap(),
        ts,
        ts_agent_monotonic: Some(seq * 1000),
        clock_synced: true,
        clock_skew_ms: Some(0),
        tenant_id: TenantId(tenant),
        host: Host {
            id: host_id,
            name: Some(Name::new("WS-OTLP-01").unwrap()),
            fqdn: None,
            domain: None,
            os: Some(Name::new("Windows 11 Enterprise").unwrap()),
            os_build: None,
            arch: Some(Name::new("x86_64").unwrap()),
            agent_version: Some(Name::new("0.1.0").unwrap()),
            ips: Default::default(),
            groups: Default::default(),
        },
        user: None,
        policy: None,
        seq: 0,
        prev_hash: None,
        labels: Default::default(),
        source: None,
        process: None,
        file: None,
        script: None,
        native: None,
        agent: None,
        network: None,
        device: None,
        registry: None,
        elevation: None,
        approval: None,
        admin: None,
        identity: None,
        audit_policy: None,
        restriction: None,
        probe: None,
        fim: None,
        aggregate: None,
        learning: None,
        mode_change: None,
        time_source: None,
        local_ts: None,
    }
}

fn bearer(state: &MgmtState, tenant: Uuid7, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            crate::token::CreateTokenRequest {
                tenant: TenantId(tenant),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "otlp-test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

fn app(state: &MgmtState) -> axum::Router {
    use crate::config::{BindTarget, ListenerKind, ListenerSettings};
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    let health = Arc::new(crate::health::Health::new([ListenerKind::Admin]));
    let base = crate::http::routes(crate::http::AppState {
        health,
        detailed_health: false,
    });
    crate::http::apply_stack(
        base.merge(crate::mgmt::routes::router(state.clone())),
        &settings,
    )
}

async fn send(
    router: &axum::Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        builder = builder.header("authorization", a);
    }
    let req = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 16 << 20)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn mock_collector_receives_batched_logs_metrics_and_traces_with_tenant_isolation() {
    let transport = Arc::new(MockOtlpTransport::new());
    let svc = OtlpExportService::new(Arc::clone(&transport) as Arc<dyn super::OtlpTransport>);

    let tenant_a: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant_b: Uuid7 = "01950000-0000-7000-8000-0000000000bb".parse().unwrap();
    let ta = tenant_a.to_string();
    let tb = tenant_b.to_string();

    // Tenant A uses HTTP/JSON with Gzip and batch_max_size = 2.
    let mut cfg_a = OtlpExporterConfig::new("https://collector-a.example.org:4318");
    cfg_a.protocol = OtlpProtocol::HttpJson;
    cfg_a.compression = OtlpCompression::Gzip;
    cfg_a.batch_max_size = 2;
    cfg_a
        .headers
        .insert("Authorization".to_owned(), "tenant-a-otlp-token".to_owned());
    svc.set_config(&ta, cfg_a).unwrap();

    // Tenant B uses gRPC (protobuf) without compression.
    let mut cfg_b = OtlpExporterConfig::new("https://collector-b.example.org:4317");
    cfg_b.protocol = OtlpProtocol::Grpc;
    cfg_b.compression = OtlpCompression::None;
    svc.set_config(&tb, cfg_b).unwrap();

    // Enqueue 3 events, 1 metrics snapshot, and 1 trace span for tenant A; 1 event for tenant B.
    for seq in 0..3 {
        assert!(svc.enqueue_event(&ta, sample_event(tenant_a, seq)));
    }
    assert!(svc.enqueue_event(&tb, sample_event(tenant_b, 9)));

    let mut qd = BTreeMap::new();
    qd.insert("syslog".to_owned(), 3);
    svc.record_metrics_snapshot(
        &ta,
        ServerMetricsSnapshot {
            ingest_events_per_sec: 120.0,
            ingest_events_total: 500,
            queue_depths: qd,
            api_latency_ms: HistogramSnapshot {
                explicit_bounds: vec![10.0, 50.0],
                bucket_counts: vec![8, 2, 0],
                count: 10,
                sum: 110.0,
                min: Some(2.0),
                max: Some(35.0),
            },
            db_pool_active: 2,
            db_pool_idle: 8,
            db_pool_max: 10,
            alert_rule_evaluations_total: 40,
            alert_rule_matches_total: 1,
        },
    );

    svc.enqueue_span(
        &ta,
        api_request_span(&ApiRequestSpanInput {
            trace_id: TraceId([0xaa; 16]),
            span_id: SpanId([0xbb; 8]),
            parent_span_id: None,
            method: "GET",
            route: "/api/v1/events",
            status_code: 200,
            tenant_id: &ta,
            request_id: "req-1",
            start_time_unix_nano: 1_000,
            end_time_unix_nano: 2_000,
        }),
    );

    // Flush tenant A only. Tenant B's queue must remain untouched!
    let report_a = svc.flush(&ta, 1_796_977_846_000_000).await.unwrap();
    assert_eq!(report_a.events_exported, 3);
    assert_eq!(report_a.log_batches_sent, 2); // 2 + 1
    assert!(report_a.metrics_exported);
    assert_eq!(report_a.spans_exported, 1);
    assert_eq!(report_a.remaining_queue_depth, 0);

    // Tenant B still has 1 queued event and 0 batches sent.
    let status_b = svc.status(&tb);
    assert_eq!(status_b.queue_depth, 1);
    assert_eq!(status_b.batches_sent, 0);

    // Inspect deliveries recorded by mock collector.
    let deliveries = transport.deliveries();
    assert_eq!(deliveries.len(), 4); // 2 log batches + 1 metrics + 1 trace
    assert_eq!(deliveries[0].tenant_id, ta);
    assert_eq!(deliveries[0].signal, OtlpSignal::Logs);
    assert_eq!(deliveries[0].content_encoding.as_deref(), Some("gzip"));
    assert_eq!(
        deliveries[0].endpoint,
        "https://collector-a.example.org:4318/v1/logs"
    );
    assert_eq!(
        deliveries[0]
            .header_refs
            .get("Authorization")
            .map(String::as_str),
        Some("tenant-a-otlp-token")
    );
    let raw_json = gunzip(&deliveries[0].payload).unwrap();
    let parsed: Value = serde_json::from_slice(&raw_json).unwrap();
    assert_eq!(
        parsed["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    assert_eq!(deliveries[2].signal, OtlpSignal::Metrics);
    assert_eq!(deliveries[3].signal, OtlpSignal::Traces);

    // Now flush tenant B and verify gRPC protobuf delivery.
    let report_b = svc.flush(&tb, 1_796_977_847_000_000).await.unwrap();
    assert_eq!(report_b.events_exported, 1);
    let all = transport.deliveries();
    let b_req = all.last().unwrap();
    assert_eq!(b_req.tenant_id, tb);
    assert_eq!(b_req.protocol, OtlpProtocol::Grpc);
    assert_eq!(b_req.content_type, "application/grpc");
    assert!(b_req.content_encoding.is_none());
    assert!(!b_req.payload.is_empty());
}

#[tokio::test]
async fn retryable_transport_failure_requeues_unsent_events() {
    let transport = Arc::new(MockOtlpTransport::new());
    let svc = OtlpExportService::new(Arc::clone(&transport) as Arc<dyn super::OtlpTransport>);

    let tenant: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tid = tenant.to_string();
    svc.set_config(
        &tid,
        OtlpExporterConfig::new("https://collector.example.org:4318"),
    )
    .unwrap();
    svc.enqueue_event(&tid, sample_event(tenant, 0));
    svc.enqueue_event(&tid, sample_event(tenant, 1));

    transport.fail_next(OtlpTransportError {
        detail: "collector 503 unavailable".to_owned(),
        retryable: true,
        status_code: Some(503),
    });

    let err = svc.flush(&tid, 1_796_977_846_000_000).await.unwrap_err();
    assert!(matches!(err, OtlpExportError::Transport(_)));
    let st = svc.status(&tid);
    assert_eq!(
        st.queue_depth, 2,
        "retryable failure must preserve queued events"
    );
    assert_eq!(st.batches_failed, 1);
    assert_eq!(st.last_error.as_deref(), Some("collector 503 unavailable"));

    // Subsequent flush succeeds.
    let rep = svc.flush(&tid, 1_796_977_850_000_000).await.unwrap();
    assert_eq!(rep.events_exported, 2);
    assert_eq!(svc.status(&tid).queue_depth, 0);
}

#[tokio::test]
async fn rest_api_enforces_rbac_validation_and_tenant_isolation() {
    let transport = Arc::new(MockOtlpTransport::new());
    let mut state = MgmtState::for_tests();
    state.otlp_export = Arc::new(OtlpExportService::new(
        Arc::clone(&transport) as Arc<dyn super::OtlpTransport>
    ));

    let root = state.root_tenant_id;
    let other = state.next_id();
    state
        .tenants
        .create_tenant(
            other,
            Some(root.to_string()),
            crate::mgmt::tenants::TenantKind::Organisation,
            "tenant-b".into(),
            "Tenant B".into(),
            crate::mgmt::tenants::TenantSettings::default(),
            None,
        )
        .unwrap();

    let view_tok = bearer(&state, root, &["integration.view"]);
    let manage_tok = bearer(&state, root, &["integration.view", "integration.manage"]);
    let other_tok = bearer(&state, other, &["integration.view", "integration.manage"]);
    let router = app(&state);

    // Unauthenticated -> 401.
    let (st, _) = send(
        &router,
        "GET",
        "/api/v1/integrations/otlp/config",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Viewer cannot PUT config -> 403.
    let valid_cfg = json!({
        "protocol": "http_json",
        "endpoint": "https://otel.example.org:4318",
        "headers": { "Authorization": "otlp-api-key-ref" },
        "compression": "gzip",
        "tls": { "ca_pem_ref": "otlp-ca-ref" },
        "timeout_secs": 15,
        "batch_max_size": 256,
        "batch_flush_secs": 5,
        "mode": "server"
    });
    let (st, _) = send(
        &router,
        "PUT",
        "/api/v1/integrations/otlp/config",
        Some(&view_tok),
        Some(valid_cfg.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Plaintext Bearer secret in header rejected with 400.
    let bad_secret_cfg = json!({
        "protocol": "http_json",
        "endpoint": "https://otel.example.org:4318",
        "headers": { "Authorization": "Bearer raw-plaintext-token" }
    });
    let (st, _) = send(
        &router,
        "PUT",
        "/api/v1/integrations/otlp/config",
        Some(&manage_tok),
        Some(bad_secret_cfg),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Non-HTTPS endpoint rejected with 400.
    let http_cfg = json!({
        "protocol": "http_json",
        "endpoint": "http://otel.example.org:4318"
    });
    let (st, _) = send(
        &router,
        "PUT",
        "/api/v1/integrations/otlp/config",
        Some(&manage_tok),
        Some(http_cfg),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Valid PUT config succeeds.
    let (st, body) = send(
        &router,
        "PUT",
        "/api/v1/integrations/otlp/config",
        Some(&manage_tok),
        Some(valid_cfg),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["configured"], true);

    // Viewer can GET config, status, and metrics.
    let (st, cfg_body) = send(
        &router,
        "GET",
        "/api/v1/integrations/otlp/config",
        Some(&view_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        cfg_body["config"]["endpoint"],
        "https://otel.example.org:4318"
    );

    // Other tenant does NOT see root tenant's config.
    let (st, other_cfg) = send(
        &router,
        "GET",
        "/api/v1/integrations/otlp/config",
        Some(&other_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(other_cfg["configured"], false);

    // POST /test sends probe through mock transport.
    let (st, test_body) = send(
        &router,
        "POST",
        "/api/v1/integrations/otlp/test",
        Some(&manage_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{test_body}");
    assert_eq!(test_body["ok"], true);
    assert_eq!(transport.deliveries().len(), 1);

    // Enqueue an event and POST /flush.
    state
        .otlp_export
        .enqueue_event(&root.to_string(), sample_event(root, 0));
    let (st, flush_body) = send(
        &router,
        "POST",
        "/api/v1/integrations/otlp/flush",
        Some(&manage_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{flush_body}");
    assert_eq!(flush_body["events_exported"], 1);

    // GET /status reflects exported batch.
    let (st, status_body) = send(
        &router,
        "GET",
        "/api/v1/integrations/otlp/status",
        Some(&view_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_body["configured"], true);
    assert_eq!(status_body["events_exported"], 1);
    assert_eq!(status_body["queue_depth"], 0);

    // GET /metrics returns OTLP metrics payload.
    let (st, metrics_body) = send(
        &router,
        "GET",
        "/api/v1/integrations/otlp/metrics",
        Some(&view_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(metrics_body["otlp"]["resourceMetrics"].is_array());

    // agent_direct mode rejects server-side flush with 409 Conflict.
    let agent_direct_cfg = json!({
        "protocol": "http_protobuf",
        "endpoint": "https://otel.example.org:4318",
        "mode": "agent_direct"
    });
    let (st, _) = send(
        &router,
        "PUT",
        "/api/v1/integrations/otlp/config",
        Some(&other_tok),
        Some(agent_direct_cfg),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send(
        &router,
        "POST",
        "/api/v1/integrations/otlp/flush",
        Some(&other_tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert!(!OtlpExportMode::AgentDirect.includes_server());
}
