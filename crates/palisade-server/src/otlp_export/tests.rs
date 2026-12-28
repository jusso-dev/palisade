//! Integration and unit tests for `palisade_server::otlp_export` (#200).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use palisade_proto::events::{
    CURRENT, Category, Description, DnsName, Event, EventMode, EventType, Host, HostId, Name,
    Outcome, Severity, TenantId, Timestamp, Token, Uuid7,
};
use palisade_proto::otlp::metrics::{HistogramSnapshot, ServerMetricsSnapshot};
use palisade_proto::otlp::traces::{ApiRequestSpanInput, SpanId, TraceId, api_request_span};
use palisade_proto::otlp::{OtlpCompression, OtlpExportMode, OtlpExporterConfig, OtlpProtocol};
use palisade_proto::pki::SystemClock;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

use super::exporter::{
    MockOtlpTransport, OtlpExportError, OtlpExportService, OtlpSignal, OtlpTransportError,
    run_flush_worker,
};
use super::transport::{
    HttpOtlpTransport, MAX_RESPONSE_BYTES, OTLP_USER_AGENT, OtlpEnvSecrets, scoped_secret_name,
};
use crate::mgmt::MgmtState;
use crate::notify::egress::tests::StaticResolver;
use crate::notify::{NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;
use crate::siem_export::destination::gunzip;
use crate::webhooks::ssrf::SsrfPolicy;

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

#[derive(Default)]
struct TenantMapSecrets(BTreeMap<(String, String), String>);

impl TenantMapSecrets {
    fn with(entries: &[(&str, &str, &str)]) -> Self {
        Self(
            entries
                .iter()
                .map(|(t, k, v)| (((*t).to_owned(), (*k).to_owned()), (*v).to_owned()))
                .collect(),
        )
    }
}

impl SecretResolver for TenantMapSecrets {
    fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
        Err(NotifyError::Secret(secret.name.clone()))
    }

    fn resolve_for_tenant(
        &self,
        tenant_id: &str,
        secret: &SecretRef,
    ) -> Result<Secret<String>, NotifyError> {
        self.0
            .get(&(tenant_id.to_owned(), secret.name.clone()))
            .map(|v| Secret::new(v.clone()))
            .ok_or_else(|| NotifyError::Secret(secret.name.clone()))
    }
}

#[derive(Clone, Debug)]
struct CapturedOtlpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedOtlpRequest {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
}

#[derive(Clone)]
struct ScriptedResponse {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
    delay: Duration,
}

impl ScriptedResponse {
    fn ok() -> Self {
        Self {
            status: 200,
            location: None,
            body: b"{}".to_vec(),
            delay: Duration::ZERO,
        }
    }

    fn status(status: u16) -> Self {
        Self {
            status,
            location: None,
            body: Vec::new(),
            delay: Duration::ZERO,
        }
    }
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

async fn start_local_otlp_listener(
    tls: Option<TlsAcceptor>,
    responses: Vec<ScriptedResponse>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedOtlpRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let queue = Arc::new(Mutex::new(responses));
    let captured_bg = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tls = tls.clone();
            let captured = Arc::clone(&captured_bg);
            let queue = Arc::clone(&queue);
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
                    let captured = Arc::clone(&captured);
                    let queue = Arc::clone(&queue);
                    async move {
                        let method = req.method().to_string();
                        let path = req.uri().to_string();
                        let headers = req
                            .headers()
                            .iter()
                            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                            .collect();
                        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        captured.lock().unwrap().push(CapturedOtlpRequest {
                            method,
                            path,
                            headers,
                            body,
                        });
                        let scripted = {
                            let mut q = queue.lock().unwrap();
                            if q.is_empty() {
                                ScriptedResponse::ok()
                            } else {
                                q.remove(0)
                            }
                        };
                        if !scripted.delay.is_zero() {
                            tokio::time::sleep(scripted.delay).await;
                        }
                        let mut builder = hyper::Response::builder().status(scripted.status);
                        if let Some(loc) = scripted.location {
                            builder = builder.header("location", loc);
                        }
                        Ok::<_, std::convert::Infallible>(
                            builder.body(Full::new(Bytes::from(scripted.body))).unwrap(),
                        )
                    }
                });
                if let Some(acceptor) = tls {
                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls_stream), service)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                }
            });
        }
    });
    (addr, captured, handle)
}

#[tokio::test]
async fn ssrf_rejects_loopback_rfc1918_cgnat_metadata_and_dns_rebinding() {
    let svc = OtlpExportService::production();
    let tenant = "01950000-0000-7000-8000-0000000000aa";

    for blocked in [
        "https://127.0.0.1:4318",
        "https://[::1]:4318",
        "https://localhost:4318",
        "https://10.0.0.5:4318",
        "https://172.16.0.1:4318",
        "https://192.168.1.10:4318",
        "https://100.64.0.1:4318",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]:4318",
        "https://[fd00::1]:4318",
        "https://[::ffff:127.0.0.1]:4318",
        "https://[::ffff:169.254.169.254]:4318",
        "https://collector.local:4318",
        "https://collector.internal:4318",
        "https://2130706433/",
        "https://127.1/",
        "https://0x7f.0.0.1/",
    ] {
        let err = svc
            .set_config(tenant, OtlpExporterConfig::new(blocked))
            .unwrap_err();
        assert!(
            matches!(err, OtlpExportError::InvalidEndpoint(_)),
            "expected SSRF save-time rejection for {blocked}, got {err:?}"
        );
    }

    // REST API also surfaces SSRF rejection as 400 Bad Request.
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id;
    let manage_tok = bearer(&state, root, &["integration.manage"]);
    let router = app(&state);
    for blocked in [
        "https://127.0.0.1:4318",
        "https://169.254.169.254:4318",
        "https://10.10.0.1:4318",
    ] {
        let (st, _) = send(
            &router,
            "PUT",
            "/api/v1/integrations/otlp/config",
            Some(&manage_tok),
            Some(json!({
                "protocol": "http_protobuf",
                "endpoint": blocked,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{blocked}");
    }

    // Send-time DNS rebinding protection rejects non-public resolved IPs even when
    // the hostname looked public at save time.
    let resolver = Arc::new(StaticResolver::with(&[
        ("rebind-loopback.example.org", "127.0.0.1"),
        ("rebind-meta.example.org", "169.254.169.254"),
        ("rebind-rfc1918.example.org", "10.0.0.9"),
        ("rebind-mixed.example.org", "93.184.216.34"),
        ("rebind-mixed.example.org", "127.0.0.1"),
    ]));
    let transport = Arc::new(HttpOtlpTransport::production().with_resolver(resolver));
    let svc = OtlpExportService::new(transport);
    let tenant_uuid: Uuid7 = tenant.parse().unwrap();

    for host in [
        "rebind-loopback.example.org",
        "rebind-meta.example.org",
        "rebind-rfc1918.example.org",
        "rebind-mixed.example.org",
    ] {
        let endpoint = format!("https://{host}:4318");
        svc.set_config(tenant, OtlpExporterConfig::new(&endpoint))
            .unwrap();
        let probe = svc
            .test_connection(tenant, 1_796_977_846_000_000)
            .await
            .unwrap();
        assert!(!probe.ok, "expected DNS rebinding block for {host}");
        assert!(probe.status_code.is_none());
        assert!(
            probe.detail.contains("non-public"),
            "unexpected detail for {host}: {}",
            probe.detail
        );
    }

    // Permanent SSRF failure increments batches_failed and does not requeue.
    svc.set_config(
        tenant,
        OtlpExporterConfig::new("https://rebind-meta.example.org:4318"),
    )
    .unwrap();
    svc.enqueue_event(tenant, sample_event(tenant_uuid, 1));
    let err = svc.flush(tenant, 1_796_977_846_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => assert!(!te.retryable),
        other => panic!("expected transport error, got {other:?}"),
    }
    let st = svc.status(tenant);
    assert_eq!(st.batches_failed, 1);
    assert_eq!(st.queue_depth, 0);
}

#[tokio::test]
async fn http_otlp_transport_delivers_protobuf_and_json_over_real_loopback_tls() {
    let now = Timestamp::from_str("2026-12-11T00:00:00.000000Z").unwrap();
    let names = [DnsName::from_str("otel.example.org").unwrap()];
    let pki = crate::enrol::Authority::generate(now, &names).unwrap();
    let server_chain: Vec<CertificateDer<'static>> = pki
        .server_chain
        .iter()
        .map(|d| CertificateDer::from(d.clone()))
        .collect();
    let server_key =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key.expose().to_vec()));
    let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(server_chain, server_key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let root_ca_pem = der_to_pem("CERTIFICATE", pki.authority.root_der());

    let (addr, captured, server_task) =
        start_local_otlp_listener(Some(acceptor), vec![ScriptedResponse::ok(); 8]).await;

    let tenant_uuid: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant = tenant_uuid.to_string();
    let secrets = Arc::new(TenantMapSecrets::with(&[
        (&tenant, "otlp-api-token", "Bearer secret-collector-token"),
        (&tenant, "otlp-org-id", "tenant-acme-01"),
        (&tenant, "otlp-ca-pem", &root_ca_pem),
    ]));
    let resolver = Arc::new(StaticResolver::with(&[("otel.example.org", "127.0.0.1")]));
    let ssrf = SsrfPolicy {
        allow_cidrs: vec!["127.0.0.1/32".to_owned()],
        allow_hosts: Vec::new(),
    };
    let transport = Arc::new(
        HttpOtlpTransport::production()
            .with_resolver(resolver)
            .with_secrets(secrets)
            .with_ssrf_policy(ssrf.clone())
            .with_os_roots(false),
    );
    let svc = OtlpExportService::with_ssrf_policy(transport, ssrf, false);

    // 1. OTLP HTTP/Protobuf + gzip + custom CA ref + auth headers.
    let endpoint = format!("https://otel.example.org:{}", addr.port());
    let mut proto_cfg = OtlpExporterConfig::new(&endpoint);
    proto_cfg.protocol = OtlpProtocol::HttpProtobuf;
    proto_cfg.compression = OtlpCompression::Gzip;
    proto_cfg.tls.ca_pem_ref = Some("otlp-ca-pem".to_owned());
    proto_cfg
        .headers
        .insert("Authorization".to_owned(), "otlp-api-token".to_owned());
    proto_cfg
        .headers
        .insert("X-Scope-OrgID".to_owned(), "otlp-org-id".to_owned());
    svc.set_config(&tenant, proto_cfg).unwrap();

    let probe = svc
        .test_connection(&tenant, 1_796_977_846_000_000)
        .await
        .unwrap();
    assert!(probe.ok, "TLS probe failed: {}", probe.detail);
    assert_eq!(probe.status_code, Some(200));

    assert!(svc.enqueue_event(&tenant, sample_event(tenant_uuid, 0)));
    assert!(svc.enqueue_event(&tenant, sample_event(tenant_uuid, 1)));
    let proto_report = svc.flush(&tenant, 1_796_977_847_000_000).await.unwrap();
    assert_eq!(proto_report.events_exported, 2);
    assert_eq!(proto_report.log_batches_sent, 1);

    // 2. OTLP HTTP/JSON uncompressed for logs, metrics, and traces.
    let mut json_cfg = OtlpExporterConfig::new(&endpoint);
    json_cfg.protocol = OtlpProtocol::HttpJson;
    json_cfg.compression = OtlpCompression::None;
    json_cfg.tls.ca_pem_ref = Some("otlp-ca-pem".to_owned());
    json_cfg
        .headers
        .insert("Authorization".to_owned(), "otlp-api-token".to_owned());
    svc.set_config(&tenant, json_cfg).unwrap();

    assert!(svc.enqueue_event(&tenant, sample_event(tenant_uuid, 2)));
    svc.record_metrics_snapshot(&tenant, ServerMetricsSnapshot::default());
    assert!(svc.enqueue_span(
        &tenant,
        api_request_span(&ApiRequestSpanInput {
            trace_id: TraceId([0x11; 16]),
            span_id: SpanId([0x22; 8]),
            parent_span_id: None,
            method: "POST",
            route: "/api/v1/integrations/otlp/flush",
            status_code: 200,
            tenant_id: &tenant,
            request_id: "req-tls-1",
            start_time_unix_nano: 1_000,
            end_time_unix_nano: 2_000,
        }),
    ));
    let json_report = svc.flush(&tenant, 1_796_977_848_000_000).await.unwrap();
    assert_eq!(json_report.events_exported, 1);
    assert!(json_report.metrics_exported);
    assert_eq!(json_report.spans_exported, 1);

    server_task.abort();

    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 5); // probe + protobuf logs + json logs + json metrics + json traces

    // Verify protobuf gzipped delivery.
    let pb_req = &reqs[1];
    assert_eq!(pb_req.method, "POST");
    assert_eq!(pb_req.path, "/v1/logs");
    assert_eq!(
        pb_req.header("content-type").as_deref(),
        Some("application/x-protobuf")
    );
    assert_eq!(pb_req.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(
        pb_req.header("authorization").as_deref(),
        Some("Bearer secret-collector-token")
    );
    assert_eq!(
        pb_req.header("x-scope-orgid").as_deref(),
        Some("tenant-acme-01")
    );
    assert_eq!(
        pb_req.header("user-agent").as_deref(),
        Some(OTLP_USER_AGENT)
    );
    let pb_bytes = gunzip(&pb_req.body).unwrap();
    assert!(!pb_bytes.is_empty());

    // Verify JSON logs, metrics, and traces deliveries.
    assert_eq!(reqs[2].path, "/v1/logs");
    assert_eq!(
        reqs[2].header("content-type").as_deref(),
        Some("application/json")
    );
    assert!(reqs[2].header("content-encoding").is_none());
    let logs_json: Value = serde_json::from_slice(&reqs[2].body).unwrap();
    assert_eq!(
        logs_json["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    assert_eq!(reqs[3].path, "/v1/metrics");
    let metrics_json: Value = serde_json::from_slice(&reqs[3].body).unwrap();
    assert!(metrics_json["resourceMetrics"].is_array());

    assert_eq!(reqs[4].path, "/v1/traces");
    let traces_json: Value = serde_json::from_slice(&reqs[4].body).unwrap();
    assert_eq!(
        traces_json["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let st = svc.status(&tenant);
    assert_eq!(st.batches_sent, 4);
    assert_eq!(st.batches_failed, 0);
    assert_eq!(st.events_exported, 3);
    assert_eq!(st.metrics_exported, 1);
    assert_eq!(st.spans_exported, 1);
}

#[tokio::test]
async fn http_otlp_transport_handles_statuses_redirects_bounded_reads_and_timeouts() {
    let responses = vec![
        ScriptedResponse::status(503),
        ScriptedResponse::status(429),
        ScriptedResponse::status(400),
        ScriptedResponse {
            status: 302,
            location: Some("https://169.254.169.254/latest/meta-data".to_owned()),
            body: Vec::new(),
            delay: Duration::ZERO,
        },
        ScriptedResponse {
            status: 200,
            location: None,
            body: vec![b'x'; MAX_RESPONSE_BYTES * 2],
            delay: Duration::ZERO,
        },
        ScriptedResponse {
            status: 200,
            location: None,
            body: Vec::new(),
            delay: Duration::from_secs(3),
        },
    ];
    let (addr, captured, server_task) = start_local_otlp_listener(None, responses).await;

    let ssrf = SsrfPolicy {
        allow_cidrs: vec!["127.0.0.1/32".to_owned()],
        allow_hosts: Vec::new(),
    };
    let transport = Arc::new(
        HttpOtlpTransport::production()
            .with_ssrf_policy(ssrf.clone())
            .with_allow_http(true),
    );
    let svc = OtlpExportService::with_ssrf_policy(transport, ssrf, true);

    let tenant_uuid: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant = tenant_uuid.to_string();
    let mut cfg = OtlpExporterConfig::new(format!("http://127.0.0.1:{}", addr.port()));
    cfg.protocol = OtlpProtocol::HttpJson;
    cfg.compression = OtlpCompression::None;
    cfg.timeout_secs = 1;
    svc.set_config(&tenant, cfg).unwrap();

    // 503 -> retryable, event requeued.
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 1));
    let err = svc.flush(&tenant, 1_796_977_846_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => {
            assert!(te.retryable);
            assert_eq!(te.status_code, Some(503));
        }
        other => panic!("expected 503 transport error, got {other:?}"),
    }
    assert_eq!(svc.status(&tenant).queue_depth, 1);
    assert_eq!(svc.status(&tenant).batches_failed, 1);

    // 429 -> retryable, event remains requeued.
    let err = svc.flush(&tenant, 1_796_977_847_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => {
            assert!(te.retryable);
            assert_eq!(te.status_code, Some(429));
        }
        other => panic!("expected 429 transport error, got {other:?}"),
    }
    assert_eq!(svc.status(&tenant).queue_depth, 1);

    // 400 -> permanent failure, event not requeued.
    let err = svc.flush(&tenant, 1_796_977_848_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => {
            assert!(!te.retryable);
            assert_eq!(te.status_code, Some(400));
        }
        other => panic!("expected 400 transport error, got {other:?}"),
    }
    assert_eq!(svc.status(&tenant).queue_depth, 0);

    // 302 redirect -> never followed, non-retryable.
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 2));
    let err = svc.flush(&tenant, 1_796_977_849_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => {
            assert!(!te.retryable);
            assert_eq!(te.status_code, Some(302));
            assert!(te.detail.contains("redirect"));
        }
        other => panic!("expected redirect error, got {other:?}"),
    }
    assert_eq!(svc.status(&tenant).queue_depth, 0);

    // Oversized 200 OK body -> bounded read completes cleanly.
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 3));
    let rep = svc.flush(&tenant, 1_796_977_850_000_000).await.unwrap();
    assert_eq!(rep.events_exported, 1);

    // Timeout (1s timeout vs 3s server delay) -> retryable timeout, event requeued.
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 4));
    let err = svc.flush(&tenant, 1_796_977_851_000_000).await.unwrap_err();
    match err {
        OtlpExportError::Transport(te) => {
            assert!(te.retryable);
            assert_eq!(te.status_code, None);
            assert!(te.detail.contains("timed out"));
        }
        other => panic!("expected timeout error, got {other:?}"),
    }
    assert_eq!(svc.status(&tenant).queue_depth, 1);
    assert_eq!(captured.lock().unwrap().len(), 6);

    server_task.abort();
}

#[test]
fn otlp_env_secrets_are_tenant_scoped_and_fail_closed() {
    assert_eq!(
        scoped_secret_name("tenant-a", "otlp.api-key").as_deref(),
        Some("OTLP_TENANTA_OTLP_API_KEY")
    );
    assert!(scoped_secret_name("bad_tenant", "otlp.key").is_none());
    assert!(scoped_secret_name("tenant-a", "Bearer plaintext").is_none());

    // Unscoped resolution must fail closed.
    assert!(OtlpEnvSecrets.resolve(&SecretRef::new("otlp.key")).is_err());

    let mut env = BTreeMap::new();
    env.insert(
        "PALISADE_OTLP_TENANTA_OTLP_KEY".to_owned(),
        "secret-for-a".to_owned(),
    );
    env.insert(
        "PALISADE_DATABASE__PASSWORD".to_owned(),
        "super-db-secret".to_owned(),
    );

    let resolved = OtlpEnvSecrets::resolve_with_env("tenant-a", &SecretRef::new("otlp.key"), |k| {
        env.get(k).cloned()
    })
    .unwrap();
    assert_eq!(resolved.expose(), "secret-for-a");

    // Tenant B cannot read Tenant A's secret.
    assert!(
        OtlpEnvSecrets::resolve_with_env("tenant-b", &SecretRef::new("otlp.key"), |k| {
            env.get(k).cloned()
        })
        .is_err()
    );
}

#[tokio::test]
async fn periodic_flush_worker_respects_intervals_batching_backoff_and_shutdown() {
    // Part 1: deterministic interval, batch_max_size, and error backoff rules via flush_due.
    let mock = Arc::new(MockOtlpTransport::new());
    let svc = Arc::new(OtlpExportService::new(
        Arc::clone(&mock) as Arc<dyn super::OtlpTransport>
    ));

    let tenant_uuid: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant = tenant_uuid.to_string();
    let mut cfg = OtlpExporterConfig::new("https://collector.example.org:4318");
    cfg.batch_max_size = 3;
    cfg.batch_flush_secs = 30;
    svc.set_config(&tenant, cfg).unwrap();

    let t0 = 1_796_977_800_000_000i64;
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 0));

    // Initial flush runs immediately because tenant has never flushed yet.
    let res = svc.flush_due(t0).await;
    assert_eq!(res.len(), 1);
    assert_eq!(res[&tenant].as_ref().unwrap().events_exported, 1);

    // Enqueue 1 event (< batch_max_size) after 5s (< 30s) -> not due yet.
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 1));
    assert!(svc.flush_due(t0 + 5_000_000).await.is_empty());

    // Enqueue 2 more events (total 3 == batch_max_size) -> flushes immediately at t0 + 6s!
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 2));
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 3));
    let res = svc.flush_due(t0 + 6_000_000).await;
    assert_eq!(res[&tenant].as_ref().unwrap().events_exported, 3);

    // Enqueue 1 event -> waits until 30s after last flush (t0 + 36s).
    svc.enqueue_event(&tenant, sample_event(tenant_uuid, 4));
    assert!(svc.flush_due(t0 + 25_000_000).await.is_empty());
    let res = svc.flush_due(t0 + 36_000_000).await;
    assert_eq!(res[&tenant].as_ref().unwrap().events_exported, 1);

    // Error backoff: when a retryable error occurs on a full batch, do not tight-loop
    // before batch_flush_secs elapses.
    for seq in 5..8 {
        svc.enqueue_event(&tenant, sample_event(tenant_uuid, seq));
    }
    mock.fail_next(OtlpTransportError {
        detail: "503 unavailable".to_owned(),
        retryable: true,
        status_code: Some(503),
    });
    let res = svc.flush_due(t0 + 37_000_000).await;
    assert!(res[&tenant].is_err());
    assert_eq!(svc.status(&tenant).queue_depth, 3);
    // 1 second later: still in error backoff despite queue_depth == batch_max_size.
    assert!(svc.flush_due(t0 + 38_000_000).await.is_empty());
    // 30 seconds later: retries and succeeds.
    let res = svc.flush_due(t0 + 67_000_000).await;
    assert_eq!(res[&tenant].as_ref().unwrap().events_exported, 3);
    assert_eq!(svc.status(&tenant).queue_depth, 0);

    // Part 2: live spawned run_flush_worker delivers to real loopback listener and
    // stops cleanly on shutdown cancellation.
    let (addr, captured, server_task) =
        start_local_otlp_listener(None, vec![ScriptedResponse::ok(); 4]).await;
    let ssrf = SsrfPolicy {
        allow_cidrs: vec!["127.0.0.1/32".to_owned()],
        allow_hosts: Vec::new(),
    };
    let transport = Arc::new(
        HttpOtlpTransport::production()
            .with_ssrf_policy(ssrf.clone())
            .with_allow_http(true),
    );
    let live_svc = Arc::new(OtlpExportService::with_ssrf_policy(transport, ssrf, true));
    let mut live_cfg = OtlpExporterConfig::new(format!("http://127.0.0.1:{}", addr.port()));
    live_cfg.protocol = OtlpProtocol::HttpProtobuf;
    live_cfg.batch_flush_secs = 1;
    live_svc.set_config(&tenant, live_cfg).unwrap();
    live_svc.enqueue_event(&tenant, sample_event(tenant_uuid, 99));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(run_flush_worker(
        Arc::clone(&live_svc),
        Arc::new(SystemClock),
        Duration::from_millis(25),
        shutdown_rx,
    ));

    // Wait up to 2 seconds for the worker to flush the queued event.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if live_svc.status(&tenant).events_exported == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "periodic OTLP flush worker did not flush queued event in time"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(live_svc.status(&tenant).queue_depth, 0);
    assert_eq!(captured.lock().unwrap().len(), 1);

    // Signal shutdown and verify the worker exits promptly.
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .expect("OTLP flush worker did not exit on shutdown signal")
        .expect("OTLP flush worker panicked");

    server_task.abort();
}

#[tokio::test]
async fn mgmt_state_production_uses_real_http_otlp_transport() {
    let state = MgmtState::production(
        Arc::new(crate::token::MemoryTokenStore::default()),
        None,
        None,
    );
    let tenant = state.root_tenant_id.to_string();
    state
        .otlp_export
        .set_config(
            &tenant,
            OtlpExporterConfig::new("https://nonexistent.invalid:4318"),
        )
        .unwrap();
    let probe = state
        .otlp_export
        .test_connection(&tenant, state.clock.now().unix_micros())
        .await
        .unwrap();
    assert!(
        !probe.ok,
        "production MgmtState must not use NoopOtlpTransport: {probe:?}"
    );
    assert!(
        !probe.detail.contains("noop"),
        "unexpected noop detail: {}",
        probe.detail
    );
}

struct GatedOtlpTransport {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    result: Mutex<Option<Result<super::OtlpDeliveryResponse, OtlpTransportError>>>,
}

impl GatedOtlpTransport {
    fn new(result: Result<super::OtlpDeliveryResponse, OtlpTransportError>) -> Self {
        Self {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            result: Mutex::new(Some(result)),
        }
    }
}

impl super::OtlpTransport for GatedOtlpTransport {
    fn send<'a>(
        &'a self,
        request: super::OtlpDeliveryRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<super::OtlpDeliveryResponse, OtlpTransportError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            self.entered.notify_waiters();
            self.release.notified().await;
            let next = self.result.lock().unwrap().take();
            match next {
                Some(r) => r,
                None => Ok(super::OtlpDeliveryResponse {
                    status_code: 200,
                    detail: format!("accepted {}", request.item_count),
                }),
            }
        })
    }
}

#[tokio::test]
async fn concurrent_flush_is_rejected_requeue_stays_bounded_and_other_signals_survive() {
    let gated = Arc::new(GatedOtlpTransport::new(Err(OtlpTransportError {
        detail: "collector 503".to_owned(),
        retryable: true,
        status_code: Some(503),
    })));
    let svc = Arc::new(OtlpExportService::new(
        Arc::clone(&gated) as Arc<dyn super::OtlpTransport>
    ));

    let tenant_uuid: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant = tenant_uuid.to_string();
    let mut cfg = OtlpExporterConfig::new("https://collector.example.org:4318");
    cfg.batch_max_size = 4;
    svc.set_config(&tenant, cfg).unwrap();

    for seq in 0..4 {
        svc.enqueue_event(&tenant, sample_event(tenant_uuid, seq));
    }

    let svc_bg = Arc::clone(&svc);
    let tenant_bg = tenant.clone();
    let entered = gated.entered.notified();
    let first_flush =
        tokio::spawn(async move { svc_bg.flush(&tenant_bg, 1_796_977_846_000_000).await });
    entered.await;

    // While first flush is in flight, a second manual flush returns FlushInProgress
    // and flush_due skips this tenant without overlapping.
    assert_eq!(
        svc.flush(&tenant, 1_796_977_846_500_000).await.unwrap_err(),
        OtlpExportError::FlushInProgress
    );
    assert!(svc.flush_due(1_796_977_846_500_000).await.is_empty());

    // Refill the queue to MAX_PENDING_EVENTS_PER_TENANT while the batch is in flight.
    let template_ev = sample_event(tenant_uuid, 100);
    for _ in 0..super::exporter::MAX_PENDING_EVENTS_PER_TENANT {
        assert!(svc.enqueue_event(&tenant, template_ev.clone()));
    }
    assert_eq!(
        svc.status(&tenant).queue_depth,
        super::exporter::MAX_PENDING_EVENTS_PER_TENANT
    );

    // Release first flush with retryable 503: requeue must stay strictly <= cap.
    gated.release.notify_one();
    assert!(matches!(
        first_flush.await.unwrap(),
        Err(OtlpExportError::Transport(_))
    ));
    let st = svc.status(&tenant);
    assert_eq!(
        st.queue_depth,
        super::exporter::MAX_PENDING_EVENTS_PER_TENANT
    );
    assert!(
        st.events_dropped >= 4,
        "expected overflow drops on bounded requeue, got {}",
        st.events_dropped
    );

    // Permanent 400 failure on /v1/logs must NOT drop queued metrics or spans.
    let mock = Arc::new(MockOtlpTransport::new());
    let svc2 = OtlpExportService::new(Arc::clone(&mock) as Arc<dyn super::OtlpTransport>);
    svc2.set_config(
        &tenant,
        OtlpExporterConfig::new("https://collector.example.org:4318"),
    )
    .unwrap();
    svc2.enqueue_event(&tenant, sample_event(tenant_uuid, 1));
    svc2.record_metrics_snapshot(&tenant, ServerMetricsSnapshot::default());
    svc2.enqueue_span(
        &tenant,
        api_request_span(&ApiRequestSpanInput {
            trace_id: TraceId([0xaa; 16]),
            span_id: SpanId([0xbb; 8]),
            parent_span_id: None,
            method: "GET",
            route: "/api/v1/health",
            status_code: 200,
            tenant_id: &tenant,
            request_id: "req-survive",
            start_time_unix_nano: 1_000,
            end_time_unix_nano: 2_000,
        }),
    );
    mock.fail_next(OtlpTransportError {
        detail: "bad log batch 400".to_owned(),
        retryable: false,
        status_code: Some(400),
    });
    assert!(matches!(
        svc2.flush(&tenant, 1_796_977_847_000_000).await,
        Err(OtlpExportError::Transport(_))
    ));
    // Metrics and spans are still intact and flush cleanly on the next pass.
    let rep = svc2.flush(&tenant, 1_796_977_848_000_000).await.unwrap();
    assert_eq!(rep.events_exported, 0);
    assert!(rep.metrics_exported);
    assert_eq!(rep.spans_exported, 1);
}

#[tokio::test]
async fn flush_due_avoids_head_of_line_blocking_and_worker_cancels_mid_flush() {
    // Slow listener for tenant A (delays 10s), fast listener for tenant B (answers immediately).
    let (slow_addr, _, slow_task) = start_local_otlp_listener(
        None,
        vec![ScriptedResponse {
            status: 200,
            location: None,
            body: Vec::new(),
            delay: Duration::from_secs(10),
        }],
    )
    .await;
    let (fast_addr, fast_captured, fast_task) =
        start_local_otlp_listener(None, vec![ScriptedResponse::ok(); 4]).await;

    let ssrf = SsrfPolicy {
        allow_cidrs: vec!["127.0.0.1/32".to_owned()],
        allow_hosts: Vec::new(),
    };
    let transport = Arc::new(
        HttpOtlpTransport::production()
            .with_ssrf_policy(ssrf.clone())
            .with_allow_http(true),
    );
    let svc = Arc::new(OtlpExportService::with_ssrf_policy(transport, ssrf, true));

    let tenant_slow: Uuid7 = "01950000-0000-7000-8000-0000000000aa".parse().unwrap();
    let tenant_fast: Uuid7 = "01950000-0000-7000-8000-0000000000bb".parse().unwrap();
    let ts = tenant_slow.to_string();
    let tf = tenant_fast.to_string();

    let mut slow_cfg = OtlpExporterConfig::new(format!("http://127.0.0.1:{}", slow_addr.port()));
    slow_cfg.timeout_secs = 10;
    svc.set_config(&ts, slow_cfg).unwrap();

    let fast_cfg = OtlpExporterConfig::new(format!("http://127.0.0.1:{}", fast_addr.port()));
    svc.set_config(&tf, fast_cfg).unwrap();

    svc.enqueue_event(&ts, sample_event(tenant_slow, 1));
    svc.enqueue_event(&tf, sample_event(tenant_fast, 2));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = tokio::spawn(run_flush_worker(
        Arc::clone(&svc),
        Arc::new(SystemClock),
        Duration::from_millis(20),
        shutdown_rx,
    ));

    // Tenant B must finish flushing promptly (< 1s) even while Tenant A is stalled for 10s.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        if svc.status(&tf).events_exported == 1 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "fast tenant was head-of-line blocked by slow tenant"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(fast_captured.lock().unwrap().len(), 1);

    // Signalling shutdown while Tenant A is still stalled mid-flush must cancel promptly.
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(1), worker)
        .await
        .expect("worker did not cancel promptly during stalled mid-flush")
        .expect("worker panicked");
    // Allow JoinSet's aborted task to finish running OwnedFlushGuard::drop on multi-threaded executors.
    tokio::task::yield_now().await;

    // OwnedFlushGuard must have cleared Tenant A's flushing flag on cancellation.
    // Re-point Tenant A at the fast listener and verify manual flush is NOT stuck in FlushInProgress.
    svc.set_config(
        &ts,
        OtlpExporterConfig::new(format!("http://127.0.0.1:{}", fast_addr.port())),
    )
    .unwrap();
    svc.enqueue_event(&ts, sample_event(tenant_slow, 3));
    let rep = svc.flush(&ts, 1_796_977_850_000_000).await.unwrap();
    assert_eq!(rep.events_exported, 1);

    slow_task.abort();
    fast_task.abort();
}

#[tokio::test]
async fn forbidden_headers_rejected_at_rest_config_save_time() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id;
    let manage_tok = bearer(&state, root, &["integration.manage"]);
    let router = app(&state);

    for bad_header in [
        "User-Agent",
        "Connection",
        "Host",
        "Transfer-Encoding",
        "Expect",
    ] {
        let (st, _) = send(
            &router,
            "PUT",
            "/api/v1/integrations/otlp/config",
            Some(&manage_tok),
            Some(json!({
                "protocol": "http_json",
                "endpoint": "https://otel.example.org:4318",
                "headers": { bad_header: "some-secret-ref" }
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for forbidden header {bad_header}"
        );
    }
}

#[test]
fn os_root_store_skips_malformed_certs_without_poisoning_tls_init() {
    let now = Timestamp::from_str("2026-12-11T00:00:00.000000Z").unwrap();
    let names = [DnsName::from_str("otel.example.org").unwrap()];
    let pki = crate::enrol::Authority::generate(now, &names).unwrap();
    let valid_root = CertificateDer::from(pki.authority.root_der().to_vec());
    let corrupt_root = CertificateDer::from(b"not-a-valid-der-certificate".to_vec());

    // A malformed OS trust-store cert must be skipped so valid certs still initialize TLS.
    let roots = super::transport::root_store_from_os_certs([corrupt_root.clone(), valid_root]);
    assert_eq!(roots.len(), 1);
    assert!(super::transport::client_config_from_roots(roots).is_ok());

    // If no usable cert remains, client_config_from_roots returns an error cleanly.
    let empty_roots = super::transport::root_store_from_os_certs([corrupt_root]);
    assert!(empty_roots.is_empty());
    assert!(super::transport::client_config_from_roots(empty_roots).is_err());
}
