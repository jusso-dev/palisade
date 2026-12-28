//! SIEM export tests (#199): mock collector, mock IdP and ingestion
//! endpoint, object storage signing, checkpoint security and the
//! exactly-once pagination property, bulk export jobs and the routes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use palisade_proto::events::{TenantId, Timestamp};
use palisade_proto::pki::Clock;
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use super::bulk_export::{ExportFormat, ExportJobError, ExportJobStatus, ExportJobStore, render};
use super::checkpoint::{
    CheckpointCodec, CheckpointError, ExportRecord, MAX_PULL_LIMIT, PullFilter, SiemStream,
};
use super::dcr::{
    ClientCredential, DcrConfig, DcrSink, OAuth2Settings, flatten, snake_case, table_schema,
};
use super::destination::{
    DestinationMetrics, ErrorClass, ExportDestination, ExportError, ExportEvent, Failure,
    RetryPolicy, chunk_items, classify_status_or_transport, gunzip, gzip,
};
use super::hec::{AckMode, HecConfig, HecSink, HostField, epoch_ms_time};
use super::https_sink::{HttpsAuth, HttpsConfig, HttpsSink, PayloadFormat, render_template};
use super::object_store::{
    HttpObjectUploader, ObjectStoreConfig, ObjectStoreSink, ObjectUploader, ServerSideEncryption,
    SigningInput, encode_objects, object_key, partition, signing_key, sigv4_authorization,
};
use super::{SiemExportStore, checkpoint};
use crate::mgmt::MgmtState;
use crate::notify::channels::{HttpRequest, HttpResponse, HttpTransport};
use crate::notify::egress::EgressPolicy;
use crate::notify::egress::tests::StaticResolver;
use crate::notify::test_support::MapSecrets;
use crate::notify::{BoxFuture, NotifyError, SecretRef};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// A scripted HTTP endpoint: records requests and answers from a handler.
type Handler = dyn Fn(&HttpRequest) -> Result<HttpResponse, NotifyError> + Send + Sync;

struct MockHttp {
    requests: Mutex<Vec<HttpRequest>>,
    handler: Box<Handler>,
}

impl MockHttp {
    fn new(
        handler: impl Fn(&HttpRequest) -> Result<HttpResponse, NotifyError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            requests: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        })
    }

    fn ok() -> Arc<Self> {
        Self::new(|_| Ok(resp(200, None, b"{}")))
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpTransport for MockHttp {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, NotifyError>> {
        let r = (self.handler)(&req);
        self.requests.lock().unwrap().push(req);
        Box::pin(async move { r })
    }
}

fn resp(status: u16, retry_after_secs: Option<u64>, body: &[u8]) -> HttpResponse {
    HttpResponse {
        status,
        retry_after_secs,
        body: body.to_vec(),
    }
}

fn header<'a>(r: &'a HttpRequest, name: &str) -> Option<&'a str> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn resolver() -> Arc<StaticResolver> {
    Arc::new(StaticResolver::with(&[
        ("collector.example.com", "93.184.216.34"),
        ("login.example.com", "93.184.216.35"),
        ("ingest.example.com", "93.184.216.36"),
        ("store.example.com", "93.184.216.37"),
        ("intranet.example.com", "10.0.0.5"),
    ]))
}

fn secrets() -> Arc<MapSecrets> {
    Arc::new(MapSecrets::with(&[
        ("hec.token", "hec-token-value"),
        ("idp.secret", "client-secret-value"),
        ("https.token", "bearer-value"),
        ("https.password", "pw"),
        // TEST-ONLY: the documented example key, not a credential.
        ("store.secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"), // TEST-ONLY
    ]))
}

fn fast_retry() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 50,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
    }
}

fn event(seq: u64, category: &str) -> ExportEvent {
    ExportEvent {
        tenant_id: "t-1".into(),
        seq,
        time_ms: 1_700_000_000_123 + i64::try_from(seq).unwrap(),
        category: category.into(),
        host: Some("ws-01".into()),
        body: json!({
            "seq": seq,
            "decision": "block",
            "process": { "imagePath": "C:\\tools\\a.exe", "pid": 42 },
        }),
    }
}

struct TestClock(Mutex<i64>);

impl TestClock {
    fn at(secs: i64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(secs)))
    }
    fn advance(&self, secs: i64) {
        *self.0.lock().unwrap() += secs;
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(*self.0.lock().unwrap() * 1_000_000).unwrap()
    }
}

/// Splits concatenated JSON objects (collector batch body).
fn json_stream(body: &[u8]) -> Vec<Value> {
    serde_json::Deserializer::from_slice(body)
        .into_iter::<Value>()
        .map(Result::unwrap)
        .collect()
}

// ---------------------------------------------------------------------------
// Shared destination helpers
// ---------------------------------------------------------------------------

#[test]
fn gzip_round_trips_and_has_a_valid_crc() {
    let data = b"{\"a\":1}\n{\"a\":2}\n".repeat(100);
    let z = gzip(&data);
    assert_eq!(&z[..3], &[0x1f, 0x8b, 8]);
    assert!(z.len() < data.len());
    assert_eq!(gunzip(&z).unwrap(), data);
    let mut bad = z.clone();
    let n = bad.len();
    bad[n - 6] ^= 0xff;
    assert!(gunzip(&bad).is_err());
}

#[test]
fn chunking_respects_event_and_byte_limits() {
    let items: Vec<Vec<u8>> = (0..10).map(|_| vec![b'x'; 10]).collect();
    let by_count = chunk_items(items.clone(), 3, 1_000, 1, 0);
    assert_eq!(
        by_count.iter().map(Vec::len).collect::<Vec<_>>(),
        [3, 3, 3, 1]
    );
    // 10 + 1 + 10 = 21 bytes fits in 25; a third item would not.
    let by_bytes = chunk_items(items, 100, 25, 1, 0);
    assert!(by_bytes.iter().all(|c| c.len() == 2));
    // An oversized item travels alone.
    let big = chunk_items(vec![vec![0; 50], vec![0; 1]], 100, 10, 1, 0);
    assert_eq!(big.len(), 2);
}

#[test]
fn classification_separates_retryable_split_and_permanent() {
    let st = |s, r| Failure::Status {
        status: s,
        retry_after_secs: r,
    };
    assert_eq!(
        classify_status_or_transport(&st(429, Some(7))),
        ErrorClass::Retryable {
            retry_after_secs: Some(7)
        }
    );
    assert!(matches!(
        classify_status_or_transport(&st(503, None)),
        ErrorClass::Retryable { .. }
    ));
    assert_eq!(
        classify_status_or_transport(&st(413, None)),
        ErrorClass::SplitAndRetry
    );
    assert_eq!(
        classify_status_or_transport(&st(400, None)),
        ErrorClass::Permanent
    );
    assert_eq!(
        classify_status_or_transport(&st(403, None)),
        ErrorClass::Permanent
    );
    assert!(matches!(
        classify_status_or_transport(&Failure::Transport(NotifyError::retryable("reset"))),
        ErrorClass::Retryable { .. }
    ));
    assert_eq!(
        classify_status_or_transport(&Failure::Transport(NotifyError::Egress("no".into()))),
        ErrorClass::Permanent
    );
}

#[test]
fn retry_delay_backs_off_and_honours_retry_after_within_cap() {
    let p = RetryPolicy {
        max_attempts: 5,
        base_delay: Duration::from_millis(100),
        max_delay: Duration::from_secs(10),
    };
    assert_eq!(p.delay(1, None), Duration::from_millis(100));
    assert_eq!(p.delay(3, None), Duration::from_millis(400));
    assert_eq!(p.delay(1, Some(3)), Duration::from_secs(3));
    assert_eq!(p.delay(1, Some(3600)), Duration::from_secs(10));
    assert_eq!(p.delay(40, None), Duration::from_secs(10));
}

#[test]
fn metrics_snapshot_reports_sent_failed_latency_and_backlog() {
    let m = DestinationMetrics::default();
    m.add_sent(10);
    m.record_latency(20);
    m.record_latency(40);
    m.record_failed(2);
    m.set_backlog(5);
    let s = m.snapshot();
    assert_eq!((s.sent, s.failed, s.backlog), (10, 2, 5));
    assert_eq!((s.latency_ms, s.latency_ms_avg), (40, 30));
}

// ---------------------------------------------------------------------------
// HTTP event collector
// ---------------------------------------------------------------------------

fn hec_sink(t: Arc<MockHttp>, cfg: HecConfig) -> HecSink {
    let mut s = HecSink::new(cfg, t, resolver(), EgressPolicy::default(), secrets());
    s.retry = fast_retry();
    s.ack_poll = (5, Duration::from_millis(1));
    s
}

fn hec_cfg() -> HecConfig {
    let mut c = HecConfig::new(
        "collector",
        "https://collector.example.com:8088/services/collector/event",
        SecretRef::new("hec.token"),
    );
    c.index = Some("palisade".into());
    c.source = Some("palisade-server".into());
    c.sourcetype = Some("palisade:event".into());
    c.sourcetype_by_category
        .insert("admin_audit".into(), "palisade:audit".into());
    c
}

#[test]
fn hec_envelope_has_time_host_source_sourcetype_index_and_event() {
    let cfg = hec_cfg();
    let ev = event(1, "execution");
    let env = super::hec::envelope(&cfg, &ev);
    assert_eq!(env["time"], epoch_ms_time(1_700_000_000_124));
    assert_eq!(env["time"].to_string(), "1700000000.124");
    assert_eq!(env["host"], "ws-01");
    assert_eq!(env["source"], "palisade-server");
    assert_eq!(env["sourcetype"], "palisade:event");
    assert_eq!(env["index"], "palisade");
    assert_eq!(env["event"], ev.body);
    let audit = super::hec::envelope(&cfg, &event(2, "admin_audit"));
    assert_eq!(audit["sourcetype"], "palisade:audit");

    let mut by_path = hec_cfg();
    by_path.host_field = HostField::Path("process.pid".into());
    assert_eq!(super::hec::envelope(&by_path, &ev)["host"], "42");
    assert_eq!(epoch_ms_time(-1).to_string(), "-1.999");
}

#[tokio::test]
async fn hec_batches_by_limits_with_gzip_and_token() {
    let t = MockHttp::ok();
    let mut cfg = hec_cfg();
    cfg.batch_max_events = 2;
    cfg.gzip = true;
    let sink = hec_sink(t.clone(), cfg);
    let events: Vec<_> = (1..=5).map(|i| event(i, "execution")).collect();
    assert_eq!(sink.send(&events).await.unwrap(), 5);
    let reqs = t.requests();
    assert_eq!(reqs.len(), 3);
    let mut seen = Vec::new();
    for r in &reqs {
        assert_eq!(r.method, hyper::Method::POST);
        assert_eq!(r.url.path_and_query, "/services/collector/event");
        assert_eq!(r.target.addrs, vec!["93.184.216.34:8088".parse().unwrap()]);
        assert_eq!(header(r, "Content-Encoding"), Some("gzip"));
        assert_eq!(header(r, "Authorization"), Some("Bearer hec-token-value"));
        for env in json_stream(&gunzip(&r.body).unwrap()) {
            assert_eq!(env["index"], "palisade");
            seen.push(env["event"]["seq"].as_u64().unwrap());
        }
    }
    assert_eq!(seen, [1, 2, 3, 4, 5]);
    let m = sink.metrics.snapshot();
    assert_eq!((m.sent, m.failed, m.backlog), (5, 0, 0));
}

#[tokio::test]
async fn hec_503_storm_is_retried_without_loss() {
    let calls = Arc::new(Mutex::new(0_u32));
    let c = calls.clone();
    let t = MockHttp::new(move |_| {
        let mut n = c.lock().unwrap();
        *n += 1;
        if (*n).is_multiple_of(4) {
            Ok(resp(200, None, b"{}"))
        } else {
            Ok(resp(503, Some(0), b""))
        }
    });
    let mut cfg = hec_cfg();
    cfg.batch_max_events = 10;
    let sink = hec_sink(t.clone(), cfg);
    let events: Vec<_> = (1..=50).map(|i| event(i, "execution")).collect();
    assert_eq!(sink.send(&events).await.unwrap(), 50);
    // Every delivered (200) request carries a distinct set of events and
    // together they cover all 50 exactly once.
    let reqs = t.requests();
    let mut delivered = Vec::new();
    for (i, r) in reqs.iter().enumerate() {
        if (i + 1).is_multiple_of(4) {
            delivered.extend(
                json_stream(&r.body)
                    .iter()
                    .map(|e| e["event"]["seq"].as_u64().unwrap()),
            );
        }
    }
    assert_eq!(delivered, (1..=50).collect::<Vec<_>>());
    let m = sink.metrics.snapshot();
    assert_eq!(m.sent, 50);
    assert_eq!(m.retried, 15);
}

#[tokio::test]
async fn hec_permanent_error_counts_failed_events() {
    let t = MockHttp::new(|_| Ok(resp(403, None, b"")));
    let sink = hec_sink(t, hec_cfg());
    let err = sink
        .send(&[event(1, "x"), event(2, "x")])
        .await
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Permanent);
    assert_eq!(err.status, Some(403));
    assert!(!err.message.contains("hec-token-value"));
    assert_eq!(sink.metrics.snapshot().failed, 2);
}

#[tokio::test]
async fn hec_indexer_ack_sends_channel_and_polls_until_confirmed() {
    let polls = Arc::new(Mutex::new(0_u32));
    let p = polls.clone();
    let t = MockHttp::new(move |r| {
        if r.url.path_and_query == "/services/collector/ack" {
            let mut n = p.lock().unwrap();
            *n += 1;
            let confirmed = *n >= 3;
            return Ok(resp(
                200,
                None,
                json!({ "acks": { "7": confirmed } }).to_string().as_bytes(),
            ));
        }
        Ok(resp(200, None, br#"{"text":"Success","code":0,"ackId":7}"#))
    });
    let mut cfg = hec_cfg();
    cfg.ack_mode = AckMode::IndexerAck;
    cfg.ack_channel = Some("0f9a6c1e-2d7b-4c8e-9a51-3b2f4e6d8c10".into());
    let sink = hec_sink(t.clone(), cfg);
    assert_eq!(sink.send(&[event(1, "x")]).await.unwrap(), 1);
    let reqs = t.requests();
    assert_eq!(
        header(&reqs[0], "X-Request-Channel"),
        Some("0f9a6c1e-2d7b-4c8e-9a51-3b2f4e6d8c10")
    );
    assert_eq!(*polls.lock().unwrap(), 3);
    let poll: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert_eq!(poll["acks"], json!([7]));
    assert_eq!(
        header(&reqs[1], "X-Request-Channel"),
        Some("0f9a6c1e-2d7b-4c8e-9a51-3b2f4e6d8c10")
    );

    // Without a channel GUID the sink refuses to start.
    let mut no_channel = hec_cfg();
    no_channel.ack_mode = AckMode::IndexerAck;
    let err = hec_sink(MockHttp::ok(), no_channel)
        .send(&[event(1, "x")])
        .await
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Permanent);
}

#[tokio::test]
async fn hec_refuses_internal_destinations() {
    let mut cfg = hec_cfg();
    cfg.url = "https://intranet.example.com/services/collector/event".into();
    let t = MockHttp::ok();
    let err = hec_sink(t.clone(), cfg)
        .send(&[event(1, "x")])
        .await
        .unwrap_err();
    assert_eq!(err.class, ErrorClass::Permanent);
    assert!(t.requests().is_empty());
}

// ---------------------------------------------------------------------------
// Cloud SIEM data-collection API
// ---------------------------------------------------------------------------

fn dcr_cfg() -> DcrConfig {
    DcrConfig {
        name: "cloud-siem".into(),
        oauth2: OAuth2Settings {
            token_url: "https://login.example.com/tenant/oauth2/token".into(),
            client_id: "palisade-client".into(),
            credential: ClientCredential::ClientSecret(SecretRef::new("idp.secret")),
            scope: Some("https://ingest.example.com/.default".into()),
        },
        ingestion_endpoint: "https://ingest.example.com/".into(),
        rule_or_stream_id: "rule-0001".into(),
        stream_name: "Custom-PalisadeEvents".into(),
        stream_by_category: BTreeMap::from([(
            "admin_audit".to_owned(),
            "Custom-PalisadeAudit".to_owned(),
        )]),
        stream_path_template: "/dataCollectionRules/{rule}/streams/{stream}?api-version=2023-01-01"
            .into(),
        flatten: true,
        batch_max_events: 500,
        batch_max_bytes: 1024 * 1024,
    }
}

/// A mock IdP and ingestion endpoint. Tokens are `tok-<n>`, valid for
/// `ttl` seconds; ingestion accepts only the newest token.
struct DcrWorld {
    http: Arc<MockHttp>,
    tokens_issued: Arc<Mutex<u32>>,
    ingested: Arc<Mutex<Vec<(String, Value)>>>,
}

fn dcr_world(
    ttl: i64,
    ingest: impl Fn(&HttpRequest) -> Option<HttpResponse> + Send + Sync + 'static,
) -> DcrWorld {
    let tokens_issued = Arc::new(Mutex::new(0_u32));
    let ingested = Arc::new(Mutex::new(Vec::new()));
    let (ti, ing) = (tokens_issued.clone(), ingested.clone());
    let http = MockHttp::new(move |r| {
        if r.target.host == "login.example.com" {
            let body = String::from_utf8(r.body.clone()).unwrap();
            assert!(body.contains("grant_type=client_credentials"), "{body}");
            assert!(body.contains("client_id=palisade-client"));
            assert!(body.contains("client_secret=client-secret-value"));
            assert!(body.contains("scope="));
            let mut n = ti.lock().unwrap();
            *n += 1;
            return Ok(resp(
                200,
                None,
                json!({ "access_token": format!("tok-{n}"), "expires_in": ttl, "token_type": "Bearer" })
                    .to_string()
                    .as_bytes(),
            ));
        }
        let current = format!("Bearer tok-{}", ti.lock().unwrap());
        if header(r, "Authorization") != Some(current.as_str()) {
            return Ok(resp(401, None, b""));
        }
        if let Some(over) = ingest(r) {
            return Ok(over);
        }
        let rows: Vec<Value> = serde_json::from_slice(&r.body).unwrap();
        let stream = r
            .url
            .path_and_query
            .split("/streams/")
            .nth(1)
            .unwrap()
            .split('?')
            .next()
            .unwrap()
            .to_owned();
        let mut g = ing.lock().unwrap();
        for row in rows {
            g.push((stream.clone(), row));
        }
        Ok(resp(204, None, b""))
    });
    DcrWorld {
        http,
        tokens_issued,
        ingested,
    }
}

fn dcr_sink(w: &DcrWorld, cfg: DcrConfig, clock: Arc<TestClock>) -> DcrSink {
    let mut s = DcrSink::new(
        cfg,
        w.http.clone(),
        resolver(),
        EgressPolicy::default(),
        secrets(),
        clock,
    );
    s.retry = fast_retry();
    s
}

#[tokio::test]
async fn dcr_oauth_obtains_caches_and_refreshes_tokens_and_routes_streams() {
    let w = dcr_world(3600, |_| None);
    let clock = TestClock::at(1_700_000_000);
    let sink = dcr_sink(&w, dcr_cfg(), clock.clone());
    let batch = vec![
        event(1, "execution"),
        event(2, "admin_audit"),
        event(3, "execution"),
    ];
    assert_eq!(sink.send(&batch).await.unwrap(), 3);
    assert_eq!(sink.send(&batch).await.unwrap(), 3);
    // Cached: one token for both sends.
    assert_eq!(*w.tokens_issued.lock().unwrap(), 1);
    // Close to expiry, the token is refreshed before use.
    clock.advance(3600 - 30);
    assert_eq!(sink.send(&batch).await.unwrap(), 3);
    assert_eq!(*w.tokens_issued.lock().unwrap(), 2);

    let ingested = w.ingested.lock().unwrap();
    let streams: BTreeMap<String, usize> =
        ingested.iter().fold(BTreeMap::new(), |mut m, (s, _)| {
            *m.entry(s.clone()).or_default() += 1;
            m
        });
    assert_eq!(streams["Custom-PalisadeEvents"], 6);
    assert_eq!(streams["Custom-PalisadeAudit"], 3);
    // Flattened, snake_case columns.
    let row = &ingested[0].1;
    assert_eq!(row["process_image_path"], "C:\\tools\\a.exe");
    assert_eq!(row["process_pid"], 42);
    assert!(
        row["time_generated"]
            .as_str()
            .unwrap()
            .starts_with("2023-11-14T")
    );
    let path = &w
        .http
        .requests()
        .into_iter()
        .find(|r| r.target.host == "ingest.example.com")
        .unwrap()
        .url
        .path_and_query;
    assert!(
        path.starts_with("/dataCollectionRules/rule-0001/streams/Custom-Palisade"),
        "{path}"
    );
}

#[tokio::test]
async fn dcr_refreshes_the_token_after_a_401() {
    let w = dcr_world(3600, |_| None);
    let clock = TestClock::at(1_700_000_000);
    let sink = dcr_sink(&w, dcr_cfg(), clock);
    sink.send(&[event(1, "execution")]).await.unwrap();
    // The IdP rotates (a new token is minted elsewhere); the cached one is
    // now refused with 401 and must be replaced once.
    *w.tokens_issued.lock().unwrap() += 1;
    sink.send(&[event(2, "execution")]).await.unwrap();
    assert_eq!(*w.tokens_issued.lock().unwrap(), 3);
    assert_eq!(w.ingested.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn dcr_honours_retry_after_on_429_and_503() {
    let n = Arc::new(Mutex::new(0_u32));
    let c = n.clone();
    let w = dcr_world(3600, move |_| {
        let mut k = c.lock().unwrap();
        *k += 1;
        match *k {
            1 => Some(resp(429, Some(0), b"")),
            2 => Some(resp(503, Some(0), b"")),
            _ => None,
        }
    });
    let sink = dcr_sink(&w, dcr_cfg(), TestClock::at(1_700_000_000));
    assert_eq!(sink.send(&[event(1, "execution")]).await.unwrap(), 1);
    assert_eq!(sink.metrics.snapshot().retried, 2);
}

#[tokio::test]
async fn dcr_splits_batches_over_the_payload_limit() {
    // The endpoint refuses bodies over 3 rows with 413.
    let w = dcr_world(3600, |r| {
        let rows: Vec<Value> = serde_json::from_slice(&r.body).unwrap();
        (rows.len() > 3).then(|| resp(413, None, b""))
    });
    let sink = dcr_sink(&w, dcr_cfg(), TestClock::at(1_700_000_000));
    let events: Vec<_> = (1..=10).map(|i| event(i, "execution")).collect();
    assert_eq!(sink.send(&events).await.unwrap(), 10);
    let got: Vec<u64> = w
        .ingested
        .lock()
        .unwrap()
        .iter()
        .map(|(_, r)| r["ingest_seq"].as_u64().unwrap())
        .collect();
    assert_eq!(got, (1..=10).collect::<Vec<_>>());
}

#[test]
fn dcr_encode_respects_byte_limit_per_stream() {
    let mut cfg = dcr_cfg();
    cfg.batch_max_bytes = 600;
    let w = dcr_world(3600, |_| None);
    let sink = dcr_sink(&w, cfg, TestClock::at(0));
    let events: Vec<_> = (1..=6).map(|i| event(i, "execution")).collect();
    let batches = sink.encode_batch(&events).unwrap();
    assert!(batches.len() > 1);
    assert!(
        batches
            .iter()
            .all(|b| b.body.len() <= 600 || b.event_count == 1)
    );
    assert_eq!(batches.iter().map(|b| b.event_count).sum::<usize>(), 6);
}

#[test]
fn snake_case_and_flatten_produce_column_names() {
    assert_eq!(snake_case("processImage"), "process_image");
    assert_eq!(snake_case("Process-Image Path"), "process_image_path");
    assert_eq!(snake_case("sha256"), "sha256");
    assert_eq!(snake_case("HTTPStatus"), "httpstatus");
    let flat = flatten(&json!({ "a": { "bC": 1, "d": [1, 2] }, "e": null }));
    assert_eq!(flat["a_b_c"], 1);
    assert_eq!(flat["a_d"], json!([1, 2]));
    assert!(flat["e"].is_null());
}

#[test]
fn table_schema_document_lists_columns_per_stream() {
    let cfg = dcr_cfg();
    let schema = table_schema(&cfg, &[event(1, "execution"), event(2, "admin_audit")]);
    let cols = schema["streams"]["Custom-PalisadeEvents"]["columns"]
        .as_array()
        .unwrap();
    let ty = |name: &str| {
        cols.iter()
            .find(|c| c["name"] == name)
            .map(|c| c["type"].as_str().unwrap().to_owned())
    };
    assert_eq!(ty("time_generated").as_deref(), Some("datetime"));
    assert_eq!(ty("process_pid").as_deref(), Some("long"));
    assert_eq!(ty("process_image_path").as_deref(), Some("string"));
    assert_eq!(ty("ingest_seq").as_deref(), Some("long"));
    assert!(schema["streams"]["Custom-PalisadeAudit"].is_object());
}

// ---------------------------------------------------------------------------
// Generic HTTPS
// ---------------------------------------------------------------------------

fn https_sink(t: Arc<MockHttp>, auth: HttpsAuth, payload: PayloadFormat) -> HttpsSink {
    let mut s = HttpsSink::new(
        HttpsConfig {
            name: "generic".into(),
            url: "https://collector.example.com/ingest".into(),
            auth,
            payload,
            body_template: None,
            gzip: false,
            batch_max_events: 500,
            batch_max_bytes: 1024 * 1024,
        },
        t,
        resolver(),
        EgressPolicy::default(),
        secrets(),
        TestClock::at(1_700_000_000),
    );
    s.retry = fast_retry();
    s
}

#[tokio::test]
async fn https_sink_auth_modes_set_the_right_headers() {
    let cases = [
        (HttpsAuth::None, None),
        (
            HttpsAuth::Bearer {
                token: SecretRef::new("https.token"),
            },
            Some(("Authorization", "Bearer bearer-value".to_owned())),
        ),
        (
            HttpsAuth::Basic {
                username: "svc".into(),
                password: SecretRef::new("https.password"),
            },
            Some(("Authorization", "Basic c3ZjOnB3".to_owned())),
        ),
        (
            HttpsAuth::Header {
                name: "X-Api-Key".into(),
                value: SecretRef::new("https.token"),
            },
            Some(("X-Api-Key", "bearer-value".to_owned())),
        ),
        (HttpsAuth::Mtls, None),
    ];
    for (auth, expect) in cases {
        let t = MockHttp::ok();
        https_sink(t.clone(), auth.clone(), PayloadFormat::JsonArray)
            .send(&[event(1, "x")])
            .await
            .unwrap();
        let r = &t.requests()[0];
        match &expect {
            Some((h, v)) => assert_eq!(header(r, h), Some(v.as_str()), "{auth:?}"),
            None => assert!(header(r, "Authorization").is_none(), "{auth:?}"),
        }
    }
}

#[tokio::test]
async fn https_sink_oauth2_mode_uses_a_bearer_token() {
    let t = MockHttp::new(|r| {
        if r.target.host == "login.example.com" {
            return Ok(resp(
                200,
                None,
                br#"{"access_token":"cc-token","expires_in":600}"#,
            ));
        }
        Ok(resp(200, None, b""))
    });
    let settings = dcr_cfg().oauth2;
    https_sink(
        t.clone(),
        HttpsAuth::Oauth2Cc(settings),
        PayloadFormat::Ndjson,
    )
    .send(&[event(1, "x"), event(2, "x")])
    .await
    .unwrap();
    let r = t
        .requests()
        .into_iter()
        .find(|r| r.target.host == "collector.example.com")
        .unwrap();
    assert_eq!(header(&r, "Authorization"), Some("Bearer cc-token"));
    assert_eq!(r.content_type, "application/x-ndjson");
    let lines: Vec<&str> = std::str::from_utf8(&r.body).unwrap().lines().collect();
    assert_eq!(lines.len(), 2);
}

#[test]
fn https_sink_payloads_and_body_template() {
    let t = MockHttp::ok();
    let s = https_sink(t, HttpsAuth::None, PayloadFormat::JsonArray);
    let b = s.encode_batch(&[event(1, "x"), event(2, "x")]).unwrap();
    let arr: Vec<Value> = serde_json::from_slice(&b[0].body).unwrap();
    assert_eq!(arr.len(), 2);

    let body = render_template(
        r#"{"source":{{destination}},"count":{{count}},"records":{{events}},"x":"{{unknown}}"}"#,
        "generic \"dest\"",
        b"[1,2]",
        2,
    );
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["source"], "generic \"dest\"");
    assert_eq!(v["count"], 2);
    assert_eq!(v["records"], json!([1, 2]));
    assert_eq!(v["x"], "{{unknown}}");
}

// ---------------------------------------------------------------------------
// Object storage
// ---------------------------------------------------------------------------

fn store_cfg() -> ObjectStoreConfig {
    ObjectStoreConfig {
        name: "archive".into(),
        endpoint: "https://store.example.com".into(),
        region: "us-east-1".into(),
        bucket: "siem-archive".into(),
        prefix: "palisade/events".into(),
        path_style: true,
        access_key_id: "AKIDEXAMPLE".into(),
        secret_access_key: SecretRef::new("store.secret"),
        sse: ServerSideEncryption::Kms {
            key_id: Some("key-1".into()),
        },
        flush_interval_secs: 60,
        max_bytes: 1024,
    }
}

#[test]
fn partition_and_key_layout() {
    // 2023-11-14T22:13:20.123Z
    assert_eq!(partition("t-1", 1_700_000_000_123), "t-1/2023/11/14/22");
    assert_eq!(
        object_key("/palisade/events/", "t-1/2023/11/14/22", 1, 20),
        "palisade/events/t-1/2023/11/14/22/00000000000000000001-00000000000000000020.ndjson.gz"
    );
    let objs = encode_objects(&store_cfg(), &[event(1, "x"), event(2, "x")]).unwrap();
    assert_eq!(objs.len(), 1);
    let lines = gunzip(&objs[0].body).unwrap();
    assert_eq!(std::str::from_utf8(&lines).unwrap().lines().count(), 2);
}

#[test]
fn sigv4_signing_key_and_signature_match_the_published_vector() {
    // The signing-key example from the public Signature Version 4 docs.
    let key = signing_key(
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", // TEST-ONLY
        "20120215",
        "us-east-1",
        "iam",
    );
    assert_eq!(
        super::destination::hex(&key),
        "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
    );
    // The published GET example's scope and signed-header layout.
    let auth = sigv4_authorization(
        &SigningInput {
            method: "GET",
            host: "example.com",
            path: "/",
            query: "",
            headers: &[],
            payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            amz_date: "20150830T123600Z",
            region: "us-east-1",
            service: "service",
            access_key_id: "AKIDEXAMPLE",
        },
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", // TEST-ONLY
    );
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
    ));
}

#[tokio::test]
async fn object_store_uploader_puts_signed_gzip_objects_with_sse() {
    let t = MockHttp::ok();
    let uploader = Arc::new(HttpObjectUploader {
        config: store_cfg(),
        transport: t.clone(),
        resolver: resolver(),
        egress: EgressPolicy::default(),
        secrets: secrets(),
        amz_date: Arc::new(|| "20231114T221320Z".to_owned()),
        retry: fast_retry(),
        metrics: Arc::new(DestinationMetrics::default()),
    });
    let sink = ObjectStoreSink::new(store_cfg(), uploader);
    sink.offer(vec![event(1, "x"), event(2, "x")], 1000);
    // Not due yet: under the byte limit and the interval.
    assert!(sink.flush_due(1010, false).await.unwrap().is_empty());
    assert_eq!(sink.metrics.snapshot().backlog, 2);
    let keys = sink.flush_due(1061, false).await.unwrap();
    assert_eq!(keys.len(), 1);
    let r = &t.requests()[0];
    assert_eq!(r.method, hyper::Method::PUT);
    assert_eq!(r.url.path_and_query, format!("/siem-archive/{}", keys[0]));
    assert_eq!(header(r, "x-amz-server-side-encryption"), Some("aws:kms"));
    assert_eq!(
        header(r, "x-amz-server-side-encryption-aws-kms-key-id"),
        Some("key-1")
    );
    assert_eq!(header(r, "content-encoding"), Some("gzip"));
    let auth = header(r, "Authorization").unwrap();
    assert!(auth.contains("Credential=AKIDEXAMPLE/20231114/us-east-1/s3/aws4_request"));
    assert!(auth.contains("x-amz-server-side-encryption"));
    assert!(!auth.contains("wJalr"));
    assert_eq!(
        std::str::from_utf8(&gunzip(&r.body).unwrap())
            .unwrap()
            .lines()
            .count(),
        2
    );
    assert_eq!(sink.metrics.snapshot().backlog, 0);
}

struct FlakyUploader {
    fail: Mutex<bool>,
    puts: Mutex<Vec<String>>,
}

impl ObjectUploader for FlakyUploader {
    fn put<'a>(
        &'a self,
        key: &'a str,
        _body: Vec<u8>,
        _content_type: &'a str,
        _content_encoding: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), ExportError>> {
        Box::pin(async move {
            if std::mem::replace(&mut *self.fail.lock().unwrap(), false) {
                return Err(ExportError::retryable("store unavailable", None));
            }
            self.puts.lock().unwrap().push(key.to_owned());
            Ok(())
        })
    }
}

#[tokio::test]
async fn object_store_size_flush_and_failed_upload_requeues() {
    let up = Arc::new(FlakyUploader {
        fail: Mutex::new(true),
        puts: Mutex::new(Vec::new()),
    });
    let sink = ObjectStoreSink::new(store_cfg(), up.clone());
    let events: Vec<_> = (1..=20).map(|i| event(i, "x")).collect();
    sink.offer(events, 0);
    // Over `max_bytes`: due at once, but the first upload fails.
    assert!(sink.flush_due(1, false).await.is_err());
    assert_eq!(sink.metrics.snapshot().backlog, 20);
    let keys = sink.flush_due(2, false).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert!(keys[0].ends_with("00000000000000000001-00000000000000000020.ndjson.gz"));
    assert_eq!(sink.metrics.snapshot().sent, 20);
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

fn codec() -> CheckpointCodec {
    CheckpointCodec::new(&[7; 32]).unwrap()
}

#[test]
fn checkpoints_are_opaque_and_bound_to_tenant_and_stream() {
    let c = codec();
    let tok = c.seal("tenant-a", SiemStream::Events, 42);
    // Opaque: sealing the same position twice gives unrelated tokens, and
    // the length says nothing about the sequence. (Looking for "42" in
    // random base64 fails about once in a hundred runs.)
    assert_ne!(tok, c.seal("tenant-a", SiemStream::Events, 42));
    assert_eq!(
        tok.len(),
        c.seal("tenant-a", SiemStream::Events, u64::MAX).len()
    );
    assert_eq!(c.open("tenant-a", SiemStream::Events, &tok), Ok(42));
    // Another tenant or stream cannot use it.
    assert_eq!(
        c.open("tenant-b", SiemStream::Events, &tok),
        Err(CheckpointError::Invalid)
    );
    assert_eq!(
        c.open("tenant-a", SiemStream::AdminAudit, &tok),
        Err(CheckpointError::Invalid)
    );
    // A different server key cannot open it.
    let other = CheckpointCodec::new(&[8; 32]).unwrap();
    assert_eq!(
        other.open("tenant-a", SiemStream::Events, &tok),
        Err(CheckpointError::Invalid)
    );
    // Tampering is detected.
    let mut raw = tok.into_bytes();
    let last = raw.len() - 1;
    raw[last] = if raw[last] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(raw).unwrap();
    assert_eq!(
        c.open("tenant-a", SiemStream::Events, &tampered),
        Err(CheckpointError::Invalid)
    );
    assert_eq!(
        c.open("tenant-a", SiemStream::Events, "garbage"),
        Err(CheckpointError::Invalid)
    );
    // Two seals of the same position differ (random nonce) but both open.
    let (a, b) = (
        c.seal("tenant-a", SiemStream::Events, 1),
        c.seal("tenant-a", SiemStream::Events, 1),
    );
    assert_ne!(a, b);
    assert_eq!(c.open("tenant-a", SiemStream::Events, &b), Ok(1));
}

fn store_with_codec() -> SiemExportStore {
    SiemExportStore::new(codec(), 1_000_000, ExportJobStore::default())
}

fn evt(i: u64, outcome: &str, group: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), json!(format!("e-{i}")));
    m.insert(
        "event_type".into(),
        json!(if i.is_multiple_of(3) {
            "execution.allowed"
        } else {
            "execution.blocked"
        }),
    );
    m.insert(
        "category".into(),
        json!(if i.is_multiple_of(2) {
            "execution"
        } else {
            "script"
        }),
    );
    m.insert("outcome".into(), json!(outcome));
    m.insert("host_group".into(), json!(group));
    m
}

#[test]
fn pull_pages_filters_and_has_more() {
    let s = store_with_codec();
    for i in 1..=10 {
        s.ingest_event(
            "t",
            1_000,
            evt(
                i,
                if i.is_multiple_of(2) {
                    "block"
                } else {
                    "allow"
                },
                "g1",
            ),
        );
    }
    let p1 = s
        .pull(
            "t",
            SiemStream::Events,
            None,
            4,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert_eq!(
        p1.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 2, 3, 4]
    );
    assert!(p1.has_more);
    let p2 = s
        .pull(
            "t",
            SiemStream::Events,
            Some(&p1.next_checkpoint),
            100,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert_eq!(p2.events.len(), 6);
    assert!(!p2.has_more);
    // At the end, the checkpoint stays put and returns nothing new.
    let p3 = s
        .pull(
            "t",
            SiemStream::Events,
            Some(&p2.next_checkpoint),
            100,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert!(p3.events.is_empty());
    s.ingest_event("t", 1_500, evt(11, "block", "g2"));
    let p4 = s
        .pull(
            "t",
            SiemStream::Events,
            Some(&p3.next_checkpoint),
            100,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert_eq!(p4.events.iter().map(|e| e.seq).collect::<Vec<_>>(), [11]);

    let q = BTreeMap::from([
        ("outcome".to_owned(), "block".to_owned()),
        ("categories".to_owned(), "execution".to_owned()),
        ("types".to_owned(), "execution.blocked".to_owned()),
        ("host_group".to_owned(), "g1".to_owned()),
    ]);
    let f = PullFilter::from_query(&q);
    let got = s
        .pull("t", SiemStream::Events, None, 100, &f, 2_000)
        .unwrap();
    assert_eq!(
        got.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [2, 4, 8, 10]
    );
}

#[test]
fn expired_checkpoint_reports_the_oldest_available() {
    let s = SiemExportStore::new(codec(), 1_000, ExportJobStore::default());
    for i in 1..=5 {
        s.ingest_event("t", i64::try_from(i).unwrap() * 100, evt(i, "allow", "g"));
    }
    let first = s
        .pull(
            "t",
            SiemStream::Events,
            None,
            1,
            &PullFilter::default(),
            600,
        )
        .unwrap();
    assert_eq!(first.events[0].seq, 1);
    // At t=1350 records with time < 350 (seq 1..=3) are gone.
    let err = s
        .pull(
            "t",
            SiemStream::Events,
            Some(&first.next_checkpoint),
            10,
            &PullFilter::default(),
            1_350,
        )
        .unwrap_err();
    let CheckpointError::Expired { oldest_checkpoint } = err else {
        panic!("expected expiry");
    };
    let resumed = s
        .pull(
            "t",
            SiemStream::Events,
            Some(&oldest_checkpoint),
            10,
            &PullFilter::default(),
            1_350,
        )
        .unwrap();
    assert_eq!(
        resumed.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [4, 5]
    );
}

/// A small deterministic PRNG (SplitMix64) for the property tests.
struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Property: for random datasets, random page sizes, random filters and
/// interleaved appends, paging from checkpoint to checkpoint returns every
/// matching record exactly once and in sequence order.
#[test]
fn pagination_returns_every_event_exactly_once_property() {
    for seed in 0..64_u64 {
        let mut rng = SplitMix(seed);
        let s = store_with_codec();
        let mut appended = 0_u64;
        let initial = rng.below(3_000);
        for _ in 0..initial {
            appended += 1;
            let o = if rng.below(2) == 0 { "allow" } else { "block" };
            s.ingest_event("t", 10, evt(appended, o, "g"));
        }
        let filter = match rng.below(3) {
            0 => PullFilter::default(),
            1 => PullFilter {
                outcome: Some("block".into()),
                ..PullFilter::default()
            },
            _ => PullFilter {
                categories: BTreeSet::from(["execution".to_owned()]),
                ..PullFilter::default()
            },
        };
        let mut seen = Vec::new();
        let mut checkpoint: Option<String> = None;
        loop {
            let limit = usize::try_from(1 + rng.below(700)).unwrap();
            let page = s
                .pull(
                    "t",
                    SiemStream::Events,
                    checkpoint.as_deref(),
                    limit,
                    &filter,
                    20,
                )
                .unwrap();
            assert!(page.events.len() <= limit);
            seen.extend(page.events.iter().map(|e| e.seq));
            checkpoint = Some(page.next_checkpoint);
            // Interleave new arrivals with paging.
            let mut arrived = 0;
            if appended < initial + 500 && rng.below(4) == 0 {
                arrived = rng.below(50);
                for _ in 0..arrived {
                    appended += 1;
                    s.ingest_event("t", 10, evt(appended, "block", "g"));
                }
            }
            if !page.has_more && arrived == 0 {
                break;
            }
        }
        // Exactly once: no duplicates, strictly increasing, and equal to
        // a full scan filtered locally.
        assert!(seen.windows(2).all(|w| w[0] < w[1]), "seed {seed}");
        let all = s
            .pull(
                "t",
                SiemStream::Events,
                None,
                MAX_PULL_LIMIT,
                &PullFilter::default(),
                20,
            )
            .unwrap();
        assert!(!all.has_more);
        assert_eq!(all.events.len(), usize::try_from(appended).unwrap());
        let want: Vec<u64> = all
            .events
            .iter()
            .filter(|r| filter.matches(r))
            .map(|r| r.seq)
            .collect();
        assert_eq!(seen, want, "seed {seed}");
    }
}

/// The acceptance scale: one million events pulled with the maximum page
/// size are each returned exactly once.
#[test]
fn pagination_over_one_million_events_is_exactly_once() {
    let s = store_with_codec();
    for i in 1..=1_000_000_u64 {
        let mut m = Map::new();
        m.insert("n".into(), json!(i));
        s.ingest_event("t", 10, m);
    }
    let mut checkpoint: Option<String> = None;
    let mut count = 0_u64;
    let mut last = 0_u64;
    loop {
        let page = s
            .pull(
                "t",
                SiemStream::Events,
                checkpoint.as_deref(),
                MAX_PULL_LIMIT,
                &PullFilter::default(),
                20,
            )
            .unwrap();
        for e in &page.events {
            assert_eq!(e.seq, last + 1);
            last = e.seq;
            count += 1;
        }
        checkpoint = Some(page.next_checkpoint);
        if !page.has_more {
            break;
        }
    }
    assert_eq!(count, 1_000_000);
}

#[test]
fn audit_entries_feed_admin_audit_and_policy_change_streams() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let mut entry = state.audit.list(&tenant, None, 1).pop();
    if entry.is_none() {
        // Build one through the public append path.
        let rec = crate::mgmt::audit::NewAuditRecord {
            tenant_id: state.root_tenant_id,
            on_behalf_of_tenant: None,
            actor_id: "u-1".into(),
            actor_kind: crate::mgmt::audit::ActorKind::User,
            actor_display: "Ada".into(),
            auth_method: crate::mgmt::audit::AuthMethod::Password,
            session_id: None,
            source_ip: "192.0.2.1".into(),
            user_agent: "test".into(),
            channel: crate::mgmt::audit::AuditChannel::Api,
            action: "policy.published".into(),
            category: crate::mgmt::audit::AuditCategory::Policy,
            outcome: crate::mgmt::audit::AuditOutcome::Success,
            severity: crate::mgmt::audit::AuditSeverity::Notice,
            target_type: "policy".into(),
            target_id: "p-1".into(),
            target_display: "Baseline".into(),
            before: Some(json!({ "rules": 1 })),
            after: Some(json!({ "rules": 2 })),
            reason: None,
            ticket_ref: None,
            request_id: "r-1".into(),
            correlation_id: None,
        };
        entry = Some(
            state
                .audit
                .append(rec, state.next_id(), state.now_rfc3339()),
        );
    }
    let entry = entry.unwrap();
    state.siem_export.ingest_audit(&entry, 1_000);
    let audit = state
        .siem_export
        .pull(
            &tenant,
            SiemStream::AdminAudit,
            None,
            10,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert_eq!(audit.events.len(), 1);
    assert_eq!(audit.events[0].event_type, entry.action);
    let changes = state
        .siem_export
        .pull(
            &tenant,
            SiemStream::PolicyChanges,
            None,
            10,
            &PullFilter::default(),
            2_000,
        )
        .unwrap();
    assert_eq!(changes.events.len(), 1);
    assert!(changes.events[0].body["diff"].is_array());
    assert_eq!(changes.events[0].body["target_id"], "p-1");
}

// ---------------------------------------------------------------------------
// Bulk export
// ---------------------------------------------------------------------------

fn rec(i: u64) -> ExportRecord {
    let mut m = Map::new();
    m.insert("file".into(), json!(format!("tool,{i}.exe")));
    m.insert("note".into(), json!("=cmd|' /c calc'!A0"));
    m.insert("path".into(), json!("<a & \"b\">"));
    ExportRecord::from_event(i, 1_000, m)
}

#[test]
fn renders_csv_ndjson_and_xml_safely() {
    let records = vec![rec(1), rec(2)];
    let csv = String::from_utf8(render(ExportFormat::Csv, &records)).unwrap();
    let mut lines = csv.lines();
    assert!(
        lines
            .next()
            .unwrap()
            .starts_with("seq,time_ms,type,category")
    );
    let row = lines.next().unwrap();
    assert!(row.contains("\"tool,1.exe\""), "{row}");
    // Formula injection is neutralised.
    assert!(row.contains("'=cmd"), "{row}");

    let ndjson = String::from_utf8(render(ExportFormat::Ndjson, &records)).unwrap();
    assert_eq!(ndjson.lines().count(), 2);
    let first: Value = serde_json::from_str(ndjson.lines().next().unwrap()).unwrap();
    assert_eq!(first["seq"], 1);

    let xml = String::from_utf8(render(ExportFormat::Xml, &records)).unwrap();
    assert!(xml.starts_with("<?xml"));
    assert!(
        xml.contains("<path>&lt;a &amp; &quot;b&quot;&gt;</path>"),
        "{xml}"
    );
    assert_eq!(xml.matches("<record>").count(), 2);
}

/// A job whose server went away is started again by another, and only the
/// server that holds it now may finish it.
#[test]
fn an_abandoned_export_job_is_taken_over() {
    let jobs = ExportJobStore::new(&[1; 32], 1);
    for (id, at) in [("j1", 0), ("j2", 1)] {
        jobs.enqueue(id.into(), "t", "u", ExportFormat::Csv, "q", at);
    }
    let one = |id: &str| vec![("t".to_owned(), id.to_owned())];
    assert_eq!(jobs.claim_ready("run-a", 10), one("j1"), "one at a time");
    assert!(!jobs.has_ready(10));
    assert!(jobs.claim_ready("run-b", 10).is_empty());
    let later = 10 + 3600;
    assert!(jobs.has_ready(later));
    assert_eq!(jobs.claim_ready("run-b", later), one("j1"));
    assert!(jobs.finish_run("j1", "run-a", Ok((5, 1)), later).is_none());
    let done = jobs.finish_run("j1", "run-b", Ok((5, 1)), later).unwrap();
    assert_eq!((done.status, done.bytes), (ExportJobStatus::Succeeded, 5));
    // Cancelled while it ran: there is no file.
    assert_eq!(jobs.claim_ready("run-b", later), one("j2"));
    jobs.cancel("t", "j2", later).unwrap();
    let done = jobs.finish_run("j2", "run-b", Ok((5, 1)), later).unwrap();
    assert_eq!(done.status, ExportJobStatus::Cancelled);
    assert!(!done.has_result());
    // Finished jobs are not kept for ever.
    jobs.enqueue("j3".into(), "t", "u", ExportFormat::Csv, "q", later * 1000);
    assert_eq!(jobs.list("t").len(), 1);
}

/// A checkpoint of this server that is ahead of the log, as after a restart,
/// must not wait silently until the log catches up.
#[test]
fn a_checkpoint_ahead_of_the_log_is_expired() {
    let store = SiemExportStore::with_key(&[7; 32]).unwrap();
    let ahead = store.codec().seal("t", SiemStream::Events, 500);
    let pull = |c: &str| {
        let filter = PullFilter::default();
        store.pull("t", SiemStream::Events, Some(c), 10, &filter, 0)
    };
    let Err(CheckpointError::Expired { oldest_checkpoint }) = pull(&ahead) else {
        panic!("expected an expired checkpoint");
    };
    assert!(pull(&oldest_checkpoint).unwrap().events.is_empty());
}

#[test]
fn export_jobs_queue_with_per_tenant_concurrency_limit_and_cancel() {
    let jobs = ExportJobStore::new(&[1; 32], 2);
    for i in 0..4 {
        jobs.enqueue(format!("a{i}"), "ta", "u", ExportFormat::Csv, "q", i);
    }
    jobs.enqueue("b0".into(), "tb", "u", ExportFormat::Csv, "q", 0);
    let started = jobs.start_ready();
    // Oldest first across tenants; tenant `ta` is capped at two.
    assert_eq!(started, ["a0", "b0", "a1"]);
    assert_eq!(
        jobs.get("ta", "a2").unwrap().status,
        ExportJobStatus::Queued
    );
    // A queued job cancels at once; a running one at its next step.
    assert_eq!(
        jobs.cancel("ta", "a3", 5).unwrap().status,
        ExportJobStatus::Cancelled
    );
    jobs.cancel("ta", "a1", 5).unwrap();
    let done = jobs.run("a1", &[rec(1)], 6).unwrap();
    assert_eq!(done.status, ExportJobStatus::Cancelled);
    assert_eq!(
        jobs.cancel("ta", "a1", 7),
        Err(ExportJobError::Conflict("the job has already finished"))
    );
    // Another tenant cannot see or cancel it.
    assert!(jobs.get("tb", "a0").is_none());
    assert_eq!(jobs.cancel("tb", "a0", 7), Err(ExportJobError::NotFound));
    // Finishing a0 frees a slot for a2.
    let a0 = jobs
        .run("a0", &(1..=2500).map(rec).collect::<Vec<_>>(), 8)
        .unwrap();
    assert_eq!(a0.status, ExportJobStatus::Succeeded);
    assert_eq!((a0.progress, a0.records), (100, 2500));
    assert_eq!(jobs.start_ready(), ["a2"]);
}

#[test]
fn download_tokens_are_signed_time_limited_and_tenant_bound() {
    let jobs = ExportJobStore::new(&[2; 32], 2);
    jobs.enqueue("j".into(), "ta", "u", ExportFormat::Ndjson, "q", 0);
    assert!(matches!(
        jobs.download_token("ta", "j", 0, 60),
        Err(ExportJobError::Conflict(_))
    ));
    jobs.start_ready();
    jobs.run("j", &[rec(1)], 1);
    let (tok, exp) = jobs.download_token("ta", "j", 100, 60).unwrap();
    assert_eq!(exp, 160);
    let (job, body) = jobs.download("ta", "j", &tok, 150).unwrap();
    assert_eq!(job.records, 1);
    assert!(!body.is_empty());
    assert_eq!(
        jobs.download("ta", "j", &tok, 161),
        Err(ExportJobError::BadToken)
    );
    assert_eq!(
        jobs.download("tb", "j", &tok, 150),
        Err(ExportJobError::BadToken)
    );
    let forged = tok.replacen("160", "999999", 1);
    assert_eq!(
        jobs.download("ta", "j", &forged, 150),
        Err(ExportJobError::BadToken)
    );
    let other = ExportJobStore::new(&[3; 32], 2);
    assert!(other.download("ta", "j", &tok, 150).is_err());
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

fn bearer(state: &MgmtState, tenant: palisade_proto::events::Uuid7, scopes: &[&str]) -> String {
    let issued = state
        .api_tokens
        .issue(
            crate::token::CreateTokenRequest {
                tenant: TenantId(tenant),
                env: "test".to_owned(),
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                description: "siem".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
    gzip_ok: bool,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", auth);
    if gzip_ok {
        b = b.header("accept-encoding", "gzip");
    }
    let req = match body {
        Some(v) => b
            .header("content-type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), 64 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

/// The management router behind the production HTTP stack, which renders
/// problem documents.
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

fn js(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap()
}

#[tokio::test]
async fn pull_routes_page_gzip_validate_and_isolate_tenants() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id;
    let other = state.next_id();
    state
        .tenants
        .create_tenant(
            other,
            Some(root.to_string()),
            crate::mgmt::tenants::TenantKind::Organisation,
            "other".into(),
            "Other".into(),
            crate::mgmt::tenants::TenantSettings::default(),
            None,
        )
        .unwrap();
    for i in 1..=5_u64 {
        let mut m = evt(i, "block", "g1");
        m.insert("command_line".into(), json!("tool.exe --secret"));
        state.ingest_event(&root.to_string(), m);
    }
    let token = bearer(&state, root, &["event.view"]);
    let other_token = bearer(&state, other, &["event.view"]);
    let app = app(&state);

    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/pull/events?limit=2",
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let page = js(&body);
    assert_eq!(page["events"].as_array().unwrap().len(), 2);
    assert_eq!(page["has_more"], true);
    // Redaction applies: no command-line permission.
    assert_eq!(page["events"][0]["body"]["command_line"], "[redacted]");
    let cp = page["next_checkpoint"].as_str().unwrap().to_owned();

    let (st, hdrs, body) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/pull/events?limit=10&checkpoint={cp}"),
        &token,
        None,
        true,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs["content-encoding"], "gzip");
    let page = js(&gunzip(&body).unwrap());
    let seqs: Vec<u64> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["seq"].as_u64().unwrap())
        .collect();
    assert_eq!(seqs, [3, 4, 5]);
    assert_eq!(page["has_more"], false);

    // Another tenant cannot use the checkpoint and sees none of the events.
    let (st, _, body) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/pull/events?checkpoint={cp}"),
        &other_token,
        None,
        false,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/pull/events",
        &other_token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(js(&body)["events"].as_array().unwrap().is_empty());

    // The checkpoint is per stream.
    let audit_token = bearer(&state, root, &["audit.view"]);
    let (st, _, _) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/pull/admin-audit?checkpoint={cp}"),
        &audit_token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    for bad in ["0", "10001", "x"] {
        let (st, _, _) = call(
            &app,
            "GET",
            &format!("/api/v1/siem/pull/events?limit={bad}"),
            &token,
            None,
            false,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "limit={bad}");
    }
    let (st, _, _) = call(
        &app,
        "GET",
        "/api/v1/siem/pull/events?limit=10000",
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Permission per stream.
    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/pull/policy-changes",
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(js(&body)["missing_permission"], "policy.view");
}

#[tokio::test]
async fn pull_route_answers_410_with_oldest_checkpoint() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id.to_string();
    let now_ms = state.clock.now().unix_micros() / 1000;
    let store = &state.siem_export;
    // Two records far in the past, one recent.
    store.ingest_event(
        &root,
        now_ms - super::DEFAULT_RETENTION_MS - 10_000,
        evt(1, "x", "g"),
    );
    let stale = store.codec().seal(&root, SiemStream::Events, 0);
    store.ingest_event(
        &root,
        now_ms - super::DEFAULT_RETENTION_MS - 5_000,
        evt(2, "x", "g"),
    );
    store.ingest_event(&root, now_ms, evt(3, "x", "g"));
    let token = bearer(&state, state.root_tenant_id, &["event.view"]);
    let app = app(&state);
    let (st, _, body) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/pull/events?checkpoint={stale}"),
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::GONE);
    let b = js(&body);
    let oldest = b["oldest_checkpoint"].as_str().unwrap();
    let (st, _, body) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/pull/events?checkpoint={oldest}"),
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(js(&body)["events"][0]["seq"], 3);
}

#[tokio::test]
async fn bulk_export_routes_queue_progress_download_and_audit() {
    let state = MgmtState::for_tests();
    let root = state.root_tenant_id;
    for i in 1..=3 {
        let mut m = evt(i, "block", "g");
        m.insert("occurred_at".into(), json!(state.now_rfc3339()));
        m.insert("decision".into(), json!("block"));
        state.ingest_event(&root.to_string(), m);
    }
    let token = bearer(&state, root, &["event.export", "event.view"]);
    let app = app(&state);

    let (st, _, body) = call(
        &app,
        "POST",
        "/api/v1/siem/exports",
        &token,
        Some(json!({ "format": "csv", "query": "decision = \"block\"" })),
        false,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let id = js(&body)["id"].as_str().unwrap().to_owned();

    let mut job = Value::Null;
    for _ in 0..200 {
        let (_, _, b) = call(
            &app,
            "GET",
            &format!("/api/v1/siem/exports/{id}"),
            &token,
            None,
            false,
        )
        .await;
        job = js(&b);
        if job["status"] == "succeeded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(job["status"], "succeeded", "{job}");
    assert_eq!(job["records"], 3);

    let (st, _, body) = call(
        &app,
        "POST",
        &format!("/api/v1/siem/exports/{id}/download-url"),
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let url = js(&body)["url"].as_str().unwrap().to_owned();
    let (st, hdrs, body) = call(&app, "GET", &url, &token, None, false).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        hdrs["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    assert_eq!(String::from_utf8(body).unwrap().lines().count(), 4);

    let (st, _, _) = call(
        &app,
        "GET",
        &format!("/api/v1/siem/exports/{id}/download?token=1.AAAA"),
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Cancelling a finished job conflicts.
    let (st, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/siem/exports/{id}/cancel"),
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let actions: Vec<String> = state
        .audit
        .all_for_tenant(&root.to_string())
        .into_iter()
        .map(|e| e.action)
        .collect();
    for a in [
        "siem.export.queued",
        "siem.export.download_issued",
        "siem.export.downloaded",
    ] {
        assert!(actions.iter().any(|x| x == a), "missing {a}: {actions:?}");
    }
    // The audit records are themselves pullable.
    let audit_token = bearer(&state, root, &["audit.view"]);
    let (_, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/pull/admin-audit",
        &audit_token,
        None,
        false,
    )
    .await;
    assert!(
        js(&body)["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "siem.export.queued")
    );

    let (st, _, body) = call(&app, "GET", "/api/v1/siem/exports", &token, None, false).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(js(&body)["total"], 1);
}

#[tokio::test]
async fn destinations_route_lists_metrics() {
    let state = MgmtState::for_tests();
    let m = Arc::new(DestinationMetrics::default());
    m.add_sent(3);
    state.siem_export.register_destination(
        "collector",
        super::destination::DestinationKind::HttpEventCollector,
        m,
    );
    let app = app(&state);

    // Root-tenant principal with only `integration.view` (no `instance.settings_view`)
    // must NOT see instance-wide (`tenant_id == None`) destinations.
    let view_only_token = bearer(&state, state.root_tenant_id, &["integration.view"]);
    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/destinations",
        &view_only_token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let b = js(&body);
    assert_eq!(
        b["total"], 0,
        "instance-wide destination must require instance.settings_view: {b}"
    );

    // Root-tenant principal with both `integration.view` and `instance.settings_view`
    // sees instance-wide destinations.
    let root_instance_token = bearer(
        &state,
        state.root_tenant_id,
        &["integration.view", "instance.settings_view"],
    );
    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/destinations",
        &root_instance_token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let b = js(&body);
    assert_eq!(b["total"], 1);
    assert_eq!(b["items"][0]["kind"], "http_event_collector");
    assert_eq!(b["items"][0]["sent"], 3);
    assert!(b["items"][0].get("backlog").is_some());

    // Child tenants must not see instance-wide (root) or sibling destinations,
    // even if their token carries `instance.settings_view`.
    let child_id = state.next_id();
    let child = state
        .tenants
        .create_tenant(
            child_id,
            Some(state.root_tenant_id.to_string()),
            crate::mgmt::tenants::TenantKind::Organisation,
            "child-siem".to_owned(),
            "Child SIEM".to_owned(),
            crate::mgmt::tenants::TenantSettings::default(),
            None,
        )
        .unwrap();
    let m_child = Arc::new(DestinationMetrics::default());
    m_child.add_sent(7);
    state.siem_export.register_tenant_destination(
        &child.id,
        "child-hec",
        super::destination::DestinationKind::HttpEventCollector,
        m_child,
    );
    let child_tok = bearer(
        &state,
        child_id,
        &["integration.view", "instance.settings_view"],
    );
    let (st, _, body) = call(
        &app,
        "GET",
        "/api/v1/siem/destinations",
        &child_tok,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cb = js(&body);
    assert_eq!(cb["total"], 1);
    assert_eq!(cb["items"][0]["name"], "child-hec");
    assert_eq!(cb["items"][0]["sent"], 7);
}

#[test]
fn checkpoint_module_constants() {
    assert_eq!(checkpoint::MAX_PULL_LIMIT, 10_000);
}

#[test]
fn records_past_retention_are_dropped_without_a_pull() {
    let s = SiemExportStore::new(codec(), 1_000, ExportJobStore::default());
    for t in 0..100 {
        s.ingest_event("t1", t * 1_000, serde_json::Map::new());
    }
    let logs = s.logs();
    let log = &logs[&("t1".to_owned(), SiemStream::Events)];
    assert_eq!(log.len(), 2);
    assert_eq!((log.pruned_through(), log.high_water()), (98, 100));
}

#[test]
fn export_jobs_cap_active_and_retained_per_tenant_isolated() {
    use super::bulk_export::{MAX_ACTIVE_JOBS_PER_TENANT, MAX_JOBS_PER_TENANT};

    let jobs = ExportJobStore::new(&[9; 32], 2);

    // Fill Tenant A's active queue up to MAX_ACTIVE_JOBS_PER_TENANT.
    for i in 0..MAX_ACTIVE_JOBS_PER_TENANT {
        let ts = i64::try_from(i).unwrap();
        jobs.try_enqueue(format!("a-act-{i}"), "ta", "u", ExportFormat::Csv, "q", ts)
            .unwrap();
    }
    assert!(!jobs.has_active_capacity("ta"));
    assert!(matches!(
        jobs.try_enqueue("a-over".into(), "ta", "u", ExportFormat::Csv, "q", 100),
        Err(ExportJobError::Conflict(_))
    ));

    // Tenant B is unaffected by Tenant A hitting its active cap.
    jobs.try_enqueue("b-keep".into(), "tb", "u", ExportFormat::Ndjson, "q", 1)
        .unwrap();
    assert_eq!(jobs.list("tb").len(), 1);

    // Cancel Tenant A's active jobs to free slots, then finish more than MAX_JOBS_PER_TENANT jobs.
    for i in 0..MAX_ACTIVE_JOBS_PER_TENANT {
        jobs.cancel("ta", &format!("a-act-{i}"), 200).unwrap();
    }
    assert!(jobs.has_active_capacity("ta"));

    for i in 0..(MAX_JOBS_PER_TENANT + 20) {
        let id = format!("a-fin-{i:04}");
        let ts = 300 + i64::try_from(i).unwrap();
        jobs.try_enqueue(id.clone(), "ta", "u", ExportFormat::Csv, "q", ts)
            .unwrap();
        jobs.cancel("ta", &id, ts).unwrap();
    }
    let ta_jobs = jobs.list("ta");
    assert_eq!(ta_jobs.len(), MAX_JOBS_PER_TENANT);
    // Newest finished job is kept; oldest jobs were evicted; Tenant B untouched.
    assert!(
        jobs.get("ta", &format!("a-fin-{:04}", MAX_JOBS_PER_TENANT + 19))
            .is_some()
    );
    assert!(jobs.get("ta", "a-act-0").is_none());
    assert!(jobs.get("tb", "b-keep").is_some());
}

#[tokio::test]
async fn exports_cancel_clears_stashed_input_and_enforces_active_cap_over_http() {
    use super::bulk_export::MAX_ACTIVE_JOBS_PER_TENANT;

    let state = MgmtState::for_tests();
    let tid = state.root_tenant_id.to_string();
    let token = bearer(
        &state,
        state.root_tenant_id,
        &["event.export", "event.view"],
    );
    let app = app(&state);

    // Seed MAX_ACTIVE_JOBS_PER_TENANT queued jobs with stashed inputs.
    for i in 0..MAX_ACTIVE_JOBS_PER_TENANT {
        let id = format!("job-queued-{i}");
        let ts = i64::try_from(i).unwrap();
        state
            .siem_export
            .jobs
            .try_enqueue(id.clone(), &tid, "u", ExportFormat::Csv, "*", ts)
            .unwrap();
        state
            .siem_export
            .stash_export_input(&id, vec![rec(1), rec(2)]);
    }

    // Creating another export over HTTP returns 409 Conflict at active cap.
    let (st, _, _) = call(
        &app,
        "POST",
        "/api/v1/siem/exports",
        &token,
        Some(json!({ "format": "csv", "query": "*" })),
        false,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Cancelling a queued job over HTTP drops its stashed input immediately.
    assert!(
        state
            .siem_export
            .pending_exports
            .lock()
            .unwrap()
            .contains_key("job-queued-0")
    );
    let (st, _, body) = call(
        &app,
        "POST",
        "/api/v1/siem/exports/job-queued-0/cancel",
        &token,
        None,
        false,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(js(&body)["status"], "cancelled");
    assert!(
        !state
            .siem_export
            .pending_exports
            .lock()
            .unwrap()
            .contains_key("job-queued-0"),
        "cancelling a queued job must release its stashed input"
    );
}
