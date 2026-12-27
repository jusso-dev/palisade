//! ITSM tests (#203): JSONPath, connector validation and the shipped
//! examples, state maps, the scope non-widening invariant, idempotent
//! ticket creation, polling and signed callbacks against a scripted mock
//! ITSM, comment sync, reference validation, the post-request URL and the
//! REST API.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_proto::approvals::governance::RecordedApproval;
use palisade_proto::approvals::{
    ActorType, DecidedVia, DualControlTrigger, RequestStatus, TransitionActor, TransitionPermission,
};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::connector::*;
use super::engine::*;
use super::examples::*;
use super::jsonpath::*;
use super::validation::*;
use crate::mgmt::MgmtState;
use crate::notify::channels::{HttpRequest, HttpResponse, HttpTransport};
use crate::notify::egress::Resolver;
use crate::notify::{BoxFuture, NotifyError, SecretRef, SecretResolver};
use crate::secret::Secret;
use crate::token::CreateTokenRequest;

const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z
const TENANT: &str = "tenant-a";

// ---------------------------------------------------------------- fixtures

struct MapResolver(BTreeMap<String, Vec<IpAddr>>);

impl Resolver for MapResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        let r = self
            .0
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no such host"));
        Box::pin(async move { r })
    }
}

fn resolver() -> Arc<MapResolver> {
    let mut m = BTreeMap::new();
    for h in ["itsm.example.com", "tracker.example.com", "psa.example.com"] {
        m.insert(h.to_owned(), vec!["93.184.216.34".parse().unwrap()]);
    }
    m.insert(
        "evil.example.com".to_owned(),
        vec!["127.0.0.1".parse().unwrap()],
    );
    Arc::new(MapResolver(m))
}

struct Secrets(BTreeMap<String, String>);

impl SecretResolver for Secrets {
    fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
        self.0
            .get(&secret.name)
            .map(|v| Secret::new(v.clone()))
            .ok_or_else(|| NotifyError::Secret(secret.name.clone()))
    }
}

fn secrets() -> Arc<Secrets> {
    Arc::new(Secrets(
        [
            ("itsm.table.password", "pw-table"),
            ("itsm.table.inbound", "inbound-secret"),
            ("itsm.tracker.token", "tok-tracker"),
            ("itsm.tracker.inbound", "tracker-secret"),
            ("itsm.psa.client_secret", "psa-secret"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    ))
}

/// A mock table-style ITSM: it keeps tickets in memory and answers the
/// `table-api` example's requests. Scripted failures can be queued.
#[derive(Default)]
struct MockItsm {
    sent: Mutex<Vec<HttpRequest>>,
    tickets: Mutex<BTreeMap<String, Value>>,
    failures: Mutex<VecDeque<Result<HttpResponse, NotifyError>>>,
    /// When set, a create reaches the ticket store but the answer is lost.
    lose_create_response: Mutex<bool>,
}

fn json_resp(status: u16, v: &Value) -> HttpResponse {
    HttpResponse {
        status,
        retry_after_secs: None,
        body: v.to_string().into_bytes(),
    }
}

impl MockItsm {
    fn sent(&self) -> Vec<HttpRequest> {
        self.sent.lock().unwrap().clone()
    }

    fn sent_ops(&self) -> Vec<String> {
        self.sent()
            .iter()
            .map(|r| format!("{} {}", r.method, r.url.path_and_query))
            .collect()
    }

    fn set_ticket(&self, id: &str, f: impl FnOnce(&mut Value)) {
        let mut t = self.tickets.lock().unwrap();
        f(t.get_mut(id).unwrap());
    }

    fn handle(&self, req: &HttpRequest) -> HttpResponse {
        let path = req.url.path_and_query.clone();
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let mut tickets = self.tickets.lock().unwrap();
        let method = req.method.as_str();
        if method == "POST" && path == "/api/table/requested_item" {
            let id = format!("sys{}", tickets.len() + 1);
            let mut rec = body;
            rec["id"] = json!(id);
            rec["number"] = json!(format!("RITM{:04}", tickets.len() + 1));
            rec["link"] = json!(format!("https://itsm.example.com/ritm/{id}"));
            rec["approval"] = json!("requested");
            rec["created_on"] = json!("2026-01-01 00:00:00");
            rec["comment_list"] = json!([]);
            tickets.insert(id, rec.clone());
            return json_resp(201, &json!({ "result": rec }));
        }
        if method == "GET" && path.starts_with("/api/table/requested_item?correlation_id=") {
            let cid = path
                .split("correlation_id=")
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap();
            let found: Vec<&Value> = tickets
                .values()
                .filter(|t| t["correlation_id"] == cid)
                .collect();
            return json_resp(200, &json!({ "result": found }));
        }
        if let Some(id) = path.strip_prefix("/api/table/requested_item/") {
            let Some(t) = tickets.get_mut(id) else {
                return json_resp(404, &json!({"error": "no record"}));
            };
            match method {
                "GET" => return json_resp(200, &json!({ "result": t })),
                "PATCH" => {
                    if let Some(c) = body.get("comments") {
                        let list = t["comment_list"].as_array_mut().unwrap();
                        let id = format!("c-out-{}", list.len());
                        list.push(json!({"id": id, "value": c}));
                    }
                    for (k, v) in body.as_object().cloned().unwrap_or_default() {
                        if k != "comments" {
                            t[k] = v;
                        }
                    }
                    return json_resp(200, &json!({ "result": t }));
                }
                _ => {}
            }
        }
        json_resp(400, &json!({"error": "unexpected"}))
    }
}

impl HttpTransport for MockItsm {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, NotifyError>> {
        self.sent.lock().unwrap().push(req.clone());
        let scripted = self.failures.lock().unwrap().pop_front();
        let r = match scripted {
            Some(r) => r,
            None => {
                let resp = self.handle(&req);
                let mut lose = self.lose_create_response.lock().unwrap();
                if *lose && req.method == hyper::Method::POST {
                    *lose = false;
                    Err(NotifyError::retryable("connection reset"))
                } else {
                    Ok(resp)
                }
            }
        };
        Box::pin(async move { r })
    }
}

fn service(mock: &Arc<MockItsm>) -> ItsmService {
    let svc = ItsmService::new();
    assert!(svc.attach_network(mock.clone(), resolver(), secrets(), None));
    svc
}

fn table_api() -> ItsmConnector {
    example("table-api").unwrap().parse().unwrap()
}

fn approval_ctx(id: &str) -> TicketContext {
    let mut c = TicketContext {
        object_kind: "approval".to_owned(),
        object_id: id.to_owned(),
        request_id: Some(id.to_owned()),
        justification: Some("Quarterly close \"report\" tool".to_owned()),
        action_type: Some("execute".to_owned()),
        console_url: Some(format!("https://palisade.example.com/approvals/{id}")),
        ..TicketContext::default()
    };
    c.requestor.email = Some("alex@example.com".to_owned());
    c.computer.hostname = Some("WS-0042".to_owned());
    c.file.name = Some("report-tool.exe".to_owned());
    c.file.sha256 = Some("ab".repeat(32));
    c.requested.scope = Some(GrantScope::ComputerGroup);
    c.requested.duration_secs = Some(86_400);
    c
}

fn header<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

// ---------------------------------------------------------------- JSONPath

#[test]
fn jsonpath_reads_members_indices_and_quoted_names() {
    let v = json!({
        "result": {"sys_id": "abc", "n": 7, "ok": true},
        "fields": {"status": {"name": "Done"}},
        "items": [{"id": 1}, {"id": 2}, {"id": 3}],
        "odd key": {"a.b": "x"}
    });
    let sel = |p: &str| JsonPath::parse(p).unwrap().select_text(&v);
    assert_eq!(sel("$.result.sys_id").as_deref(), Some("abc"));
    assert_eq!(sel("$.fields.status.name").as_deref(), Some("Done"));
    assert_eq!(sel("$.items[1].id").as_deref(), Some("2"));
    assert_eq!(sel("$.items[-1].id").as_deref(), Some("3"));
    assert_eq!(sel("$['odd key'][\"a.b\"]").as_deref(), Some("x"));
    assert_eq!(sel("$.result.n").as_deref(), Some("7"));
    assert_eq!(sel("$.result.ok").as_deref(), Some("true"));
    assert_eq!(sel("$.items[9].id"), None);
    assert_eq!(sel("$.items[-9].id"), None);
    assert_eq!(sel("$.result"), None, "objects are not text");
    assert_eq!(sel("$.result.sys_id.deeper"), None);
}

#[test]
fn jsonpath_refuses_unbounded_syntax() {
    for bad in [
        "",
        "result.id",
        "$..id",
        "$.items[*]",
        "$.items[?(@.id)]",
        "$.items[0:2]",
        "$.",
        "$[",
        "$['unterminated",
        "$.a b",
        "$.items[1234567890]",
    ] {
        assert!(JsonPath::parse(bad).is_err(), "{bad} should be refused");
    }
    let long = format!("${}", ".a".repeat(MAX_SEGMENTS + 1));
    assert!(JsonPath::parse(&long).is_err());
    let huge = format!("$.{}", "a".repeat(MAX_PATH_BYTES));
    assert!(JsonPath::parse(&huge).is_err());
}

// ---------------------------------------------------- definitions & examples

#[test]
fn every_shipped_example_parses_validates_and_dry_runs() {
    assert_eq!(EXAMPLES.len(), 3);
    for ex in EXAMPLES {
        let def = ex.parse().unwrap_or_else(|e| panic!("{}: {e:?}", ex.id));
        assert_eq!(def.id, ex.id);
        let compiled = def
            .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
            .unwrap_or_else(|e| panic!("{}: {e:?}", ex.id));
        let mut ctx = approval_ctx("req-1");
        ctx.ticket.id = Some("T-1".to_owned());
        ctx.comment = Some("hello".to_owned());
        ctx.decision = Some(Decision {
            outcome: "approved".to_owned(),
            ..Decision::default()
        });
        let report = compiled.dry_run(TENANT, &ctx, None);
        assert!(report.errors.is_empty(), "{}: {:?}", ex.id, report.errors);
        assert!(report.requests.len() >= 3, "{}", ex.id);
        for r in &report.requests {
            assert!(r.request.url.starts_with("https://"), "{}", ex.id);
            if let Some(b) = &r.request.body {
                serde_json::from_str::<Value>(b)
                    .unwrap_or_else(|e| panic!("{} {:?}: {e}", ex.id, r.operation));
            }
            // Dry runs never expose credentials.
            let text = serde_json::to_string(&r.request).unwrap();
            for secret in ["pw-table", "tok-tracker", "psa-secret"] {
                assert!(!text.contains(secret));
            }
        }
    }
}

#[test]
fn examples_and_definitions_are_vendor_neutral_and_secret_free() {
    for ex in EXAMPLES {
        assert!(ex.yaml.contains("example.com"), "{}", ex.id);
        for line in ex.yaml.lines() {
            let l = line.to_ascii_lowercase();
            assert!(
                !l.contains("password:") && !l.contains("token:"),
                "{}: secrets must be refs: {line}",
                ex.id
            );
        }
    }
}

#[test]
fn dry_run_renders_escaped_body_redacted_auth_and_extracts_sample() {
    let conn = table_api()
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap();
    let mut ctx = approval_ctx("req-1");
    ctx.correlation_id = "pal-123".to_owned();
    let sample = json!({"result": {"id": "s1", "number": "RITM1", "link": "https://x", "approval": "Approved",
        "approver": {"name": "pat"}, "u_approved_duration": "2h", "u_approved_scope": "computer",
        "created_on": "2026-02-01T00:00:00Z"}});
    let report = conn.dry_run(TENANT, &ctx, Some(&sample));
    let create = &report.requests[0];
    assert_eq!(create.operation, Operation::Create);
    assert_eq!(
        create.request.url,
        "https://itsm.example.com/api/table/requested_item"
    );
    let body: Value = serde_json::from_str(create.request.body.as_deref().unwrap()).unwrap();
    assert_eq!(body["description"], "Quarterly close \"report\" tool");
    assert_eq!(body["correlation_id"], "pal-123");
    assert!(
        create
            .request
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Basic [REDACTED]")
    );
    let x = report.extracted.unwrap();
    assert_eq!(x.id.as_deref(), Some("s1"));
    assert_eq!(x.mapped_state, Some(MappedState::Approved));
    assert_eq!(x.approver.as_deref(), Some("pat"));
    assert_eq!(x.duration_secs, Some(7_200));
    assert_eq!(x.scope, Some(GrantScope::Computer));
    assert_eq!(x.created_at_secs, Some(1_769_904_000));
}

#[test]
fn validation_reports_every_problem() {
    let mut d = table_api();
    d.id = "Bad Id".to_owned();
    d.base_url = "http://itsm.example.com".to_owned();
    d.state_map.clear();
    d.poll_interval_secs = 1;
    d.get.method = HttpMethod::Post;
    d.create
        .headers
        .insert("Authorization".to_owned(), "x".to_owned());
    d.create.body = Some("{{nope.field}}".to_owned());
    d.auth = ConnectorAuth::Bearer {
        token_ref: "bad secret!".to_owned(),
    };
    d.representative_service_user = None;
    d.cutoff_created_at = Some("yesterday".to_owned());
    let issues = d
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap_err();
    let paths: Vec<&str> = issues.iter().map(|i| i.path.as_str()).collect();
    for want in [
        "id",
        "base_url",
        "state_map",
        "poll_interval_secs",
        "get.method",
        "create.headers.Authorization",
        "create.body",
        "auth",
        "representative_service_user",
        "cutoff_created_at",
    ] {
        assert!(paths.contains(&want), "missing {want} in {paths:?}");
    }
}

#[test]
fn validation_blocks_internal_destinations_and_unknown_fields() {
    let mut d = table_api();
    d.base_url = "https://127.0.0.1/api".to_owned();
    assert!(
        d.compile(&crate::webhooks::ssrf::SsrfPolicy::default())
            .is_err()
    );
    d.base_url = "https://itsm.internal/api".to_owned();
    assert!(
        d.compile(&crate::webhooks::ssrf::SsrfPolicy::default())
            .is_err()
    );
    let yaml = format!("{}\nsurprise: true\n", example("table-api").unwrap().yaml);
    assert!(parse_definition(&yaml).is_err());
}

#[test]
fn every_auth_method_parses() {
    for auth in [
        json!({"type": "basic", "username": "u", "password_ref": "a.b"}),
        json!({"type": "bearer", "token_ref": "a.b"}),
        json!({"type": "oauth2_cc", "token_url": "https://itsm.example.com/t", "client_id": "c", "client_secret_ref": "a.b"}),
        json!({"type": "oauth2_auth_code", "token_url": "https://itsm.example.com/t", "client_id": "c",
               "client_secret_ref": "a.b", "refresh_token_ref": "a.c", "service_user": "svc"}),
        json!({"type": "api_key_header", "header": "X-Api-Key", "key_ref": "a.b"}),
        json!({"type": "mtls", "cert_ref": "a.b", "private_key_ref": "a.c"}),
    ] {
        let mut v = serde_json::to_value(table_api()).unwrap();
        v["auth"] = auth.clone();
        let def: ItsmConnector = serde_json::from_value(v).unwrap();
        def.compile(&crate::webhooks::ssrf::SsrfPolicy::default())
            .unwrap_or_else(|e| panic!("{auth}: {e:?}"));
    }
}

// --------------------------------------------------------------- state map

#[test]
fn state_map_property_every_state_maps_to_a_known_value() {
    let conn = table_api()
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap();
    // Every mapped key maps the same way in any case or padding.
    for (k, v) in &conn.definition().state_map {
        for variant in [
            k.clone(),
            k.to_uppercase(),
            format!("  {k}  "),
            k.chars()
                .enumerate()
                .map(|(i, c)| {
                    if i % 2 == 0 {
                        c.to_ascii_uppercase()
                    } else {
                        c
                    }
                })
                .collect(),
        ] {
            assert_eq!(conn.map_state(&variant), *v, "{variant}");
        }
    }
    // Arbitrary unmapped states are never a decision.
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..2_000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let len = usize::try_from(seed % 12).unwrap();
        let s: String = (0..len)
            .map(|i| char::from(b'a' + u8::try_from((seed >> (i * 5)) % 26).unwrap()))
            .collect();
        let mapped = conn.map_state(&s);
        let known = conn
            .definition()
            .state_map
            .iter()
            .find(|(k, _)| k.to_lowercase() == s.trim().to_lowercase());
        match known {
            Some((_, v)) => assert_eq!(mapped, *v),
            None => assert_eq!(mapped, MappedState::Pending, "{s}"),
        }
    }
}

#[test]
fn duplicate_states_differing_only_in_case_are_refused() {
    let mut d = table_api();
    d.state_map
        .insert("Approved".to_owned(), MappedState::Denied);
    let issues = d
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap_err();
    assert!(issues.iter().any(|i| i.message.contains("duplicate")));
}

// --------------------------------------------------------- non-widening

fn snap(scope: Option<GrantScope>, duration: Option<u64>) -> TicketSnapshot {
    TicketSnapshot {
        scope,
        duration_secs: duration,
        ..TicketSnapshot::default()
    }
}

#[test]
fn ticket_may_narrow_or_match_but_never_widen() {
    let req = GrantBounds {
        scope: Some(GrantScope::ComputerGroup),
        duration_secs: Some(3_600),
    };
    // Match.
    let g = narrow_grant(req, &snap(None, None)).unwrap();
    assert_eq!(g.scope, GrantScope::ComputerGroup);
    assert_eq!(g.duration_secs, Some(3_600));
    // Narrow.
    let g = narrow_grant(req, &snap(Some(GrantScope::Computer), Some(600))).unwrap();
    assert_eq!(g.scope, GrantScope::Computer);
    assert_eq!(g.duration_secs, Some(600));
    // Widen scope.
    assert!(narrow_grant(req, &snap(Some(GrantScope::Tenant), None)).is_err());
    assert!(narrow_grant(req, &snap(Some(GrantScope::Global), None)).is_err());
    // Widen duration.
    assert!(narrow_grant(req, &snap(None, Some(3_601))).is_err());
    // Unreadable values are refused, not ignored.
    let mut bad = snap(None, None);
    bad.scope_raw = Some("everything".to_owned());
    assert!(narrow_grant(req, &bad).is_err());
    let mut bad = snap(None, None);
    bad.duration_raw = Some("\"forever\"".to_owned());
    assert!(narrow_grant(req, &bad).is_err());
    // A permanent request may become time-boxed, never the reverse.
    let perm = GrantBounds {
        scope: None,
        duration_secs: None,
    };
    assert_eq!(
        narrow_grant(perm, &snap(None, Some(60)))
            .unwrap()
            .duration_secs,
        Some(60)
    );
    assert!(narrow_grant(perm, &snap(Some(GrantScope::Computers), None)).is_err());
}

#[test]
fn non_widening_property_over_all_scope_and_duration_pairs() {
    let scopes = [
        GrantScope::Computer,
        GrantScope::Computers,
        GrantScope::ComputerGroup,
        GrantScope::Tenant,
        GrantScope::Global,
    ];
    let durations = [None, Some(1), Some(60), Some(3_600), Some(86_400)];
    for rs in scopes {
        for rd in durations {
            for ts in scopes.iter().copied().map(Some).chain([None]) {
                for td in durations {
                    let req = GrantBounds {
                        scope: Some(rs),
                        duration_secs: rd,
                    };
                    if let Ok(g) = narrow_grant(req, &snap(ts, td)) {
                        assert!(g.scope <= rs, "scope widened");
                        if let Some(r) = rd {
                            assert!(
                                g.duration_secs.is_some_and(|d| d <= r),
                                "duration widened: {rd:?} -> {:?}",
                                g.duration_secs
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn durations_parse_with_units() {
    assert_eq!(parse_duration_secs(&json!(90)), Some(90));
    assert_eq!(parse_duration_secs(&json!("90")), Some(90));
    assert_eq!(parse_duration_secs(&json!("15m")), Some(900));
    assert_eq!(parse_duration_secs(&json!("2 hours")), Some(7_200));
    assert_eq!(parse_duration_secs(&json!("1d")), Some(86_400));
    assert_eq!(parse_duration_secs(&json!("-5")), None);
    assert_eq!(parse_duration_secs(&json!("1y")), None);
    assert_eq!(parse_duration_secs(&json!(1.5)), None);
    assert_eq!(parse_duration_secs(&json!("99999999999d")), None);
}

// ------------------------------------------------------------- idempotency

#[tokio::test]
async fn approval_creates_one_ticket_and_retries_never_duplicate() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let ctx = approval_ctx("req-1");

    let link = svc
        .dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
        .await
        .unwrap();
    assert_eq!(link.external_id.as_deref(), Some("sys1"));
    assert_eq!(link.number.as_deref(), Some("RITM0001"));
    assert_eq!(link.status, LinkStatus::Open);
    let sent = mock.sent();
    assert_eq!(sent.len(), 1);
    // `palisade-integration:pw-table`, resolved at send time.
    assert_eq!(
        header(&sent[0], "Authorization"),
        Some("Basic cGFsaXNhZGUtaW50ZWdyYXRpb246cHctdGFibGU=")
    );
    assert!(header(&sent[0], "Idempotency-Key").is_none());

    // Re-running the trigger (a retried event) does not create again.
    for _ in 0..3 {
        let again = svc
            .dispatch(
                TENANT,
                "table-api",
                TriggerKind::ApprovalCreated,
                &ctx,
                NOW + 5,
            )
            .await
            .unwrap();
        assert_eq!(again.external_id.as_deref(), Some("sys1"));
    }
    assert_eq!(mock.tickets.lock().unwrap().len(), 1);
    assert_eq!(mock.sent().len(), 1);
}

#[tokio::test]
async fn lost_create_response_is_recovered_by_correlation_search() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let ctx = approval_ctx("req-2");
    *mock.lose_create_response.lock().unwrap() = true;

    let err = svc
        .dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
        .await
        .unwrap_err();
    assert!(err.is_retryable());
    // The ticket was made, but Palisade does not know its id.
    assert_eq!(mock.tickets.lock().unwrap().len(), 1);
    let link = svc
        .link(TENANT, "table-api", ObjectKind::Approval, "req-2")
        .unwrap();
    assert_eq!(link.status, LinkStatus::Creating);
    assert!(
        link.sync_error.is_some(),
        "the error surfaces on the object"
    );
    assert_eq!(link.next_retry_at, Some(NOW + RETRY_BACKOFF_SECS[0]));

    // The retry searches by correlation id and adopts the ticket.
    let link = svc
        .dispatch(
            TENANT,
            "table-api",
            TriggerKind::ApprovalCreated,
            &ctx,
            NOW + 60,
        )
        .await
        .unwrap();
    assert_eq!(link.external_id.as_deref(), Some("sys1"));
    assert!(link.sync_error.is_none());
    assert_eq!(mock.tickets.lock().unwrap().len(), 1, "no duplicate ticket");
    let ops = mock.sent_ops();
    assert!(ops[1].starts_with("GET /api/table/requested_item?correlation_id=pal-"));
    assert_eq!(
        ops.iter().filter(|o| o.starts_with("POST")).count(),
        1,
        "{ops:?}"
    );
}

#[tokio::test]
async fn idempotency_header_is_stable_across_retries() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    let mut def = table_api();
    def.idempotency_header = Some("Idempotency-Key".to_owned());
    svc.create_connector(TENANT, def).unwrap();
    mock.failures
        .lock()
        .unwrap()
        .push_back(Err(NotifyError::retryable("503")));
    let ctx = approval_ctx("req-3");
    assert!(
        svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
            .await
            .is_err()
    );
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &ctx,
        NOW + 60,
    )
    .await
    .unwrap();
    let sent = mock.sent();
    assert_eq!(sent.len(), 2, "with a key header, no search is needed");
    let k1 = header(&sent[0], "Idempotency-Key").unwrap();
    let k2 = header(&sent[1], "Idempotency-Key").unwrap();
    assert_eq!(k1, k2);
    assert_eq!(
        k1,
        correlation_id(TENANT, "table-api", ObjectKind::Approval, "req-3")
    );
}

#[tokio::test]
async fn poll_retries_a_failed_create_after_backoff() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    mock.failures
        .lock()
        .unwrap()
        .push_back(Err(NotifyError::retryable("timeout")));
    let ctx = approval_ctx("req-4");
    assert!(
        svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
            .await
            .is_err()
    );
    let failed = svc.links(TENANT, true);
    assert_eq!(failed.len(), 1);
    // Not yet due.
    let r = svc.poll(TENANT, "table-api", NOW + 1, false).await.unwrap();
    assert_eq!(r.polled, 0);
    // Due: search (nothing found) then create.
    let r = svc
        .poll(TENANT, "table-api", NOW + RETRY_BACKOFF_SECS[0], false)
        .await
        .unwrap();
    assert_eq!(r.failed, 0, "{r:?}");
    assert_eq!(mock.tickets.lock().unwrap().len(), 1);
    assert!(svc.links(TENANT, true).is_empty());
}

// ----------------------------------------------- ticket-driven approvals

#[tokio::test]
async fn moving_ticket_to_approved_decides_within_one_poll_with_narrowed_grant() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let ctx = approval_ctx("req-5");
    svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
        .await
        .unwrap();

    // Still pending: no decision.
    let r = svc
        .poll(TENANT, "table-api", NOW + 60, false)
        .await
        .unwrap();
    assert_eq!(r.polled, 1);
    assert!(r.decisions.is_empty());
    // Not due again until the interval passes.
    let r = svc
        .poll(TENANT, "table-api", NOW + 61, false)
        .await
        .unwrap();
    assert_eq!(r.polled, 0);

    mock.set_ticket("sys1", |t| {
        t["approval"] = json!("Approved");
        t["approver"] = json!({"name": "pat.approver"});
        t["u_approved_duration"] = json!("1h");
        t["u_approved_scope"] = json!("computer");
    });
    let r = svc
        .poll(TENANT, "table-api", NOW + 120, false)
        .await
        .unwrap();
    assert_eq!(r.decisions.len(), 1);
    let d = &r.decisions[0];
    assert_eq!(d.outcome, MappedState::Approved);
    assert_eq!(d.request_id, "req-5");
    assert_eq!(d.ticket_approver.as_deref(), Some("pat.approver"));
    assert_eq!(d.approver_of_record, "palisade-integration");
    let g = d.grant.unwrap();
    assert_eq!(g.scope, GrantScope::Computer);
    assert_eq!(g.duration_secs, Some(3_600));
    assert_eq!(svc.take_decisions(TENANT).len(), 1);

    // Decided once: further polls do not decide again.
    let r = svc
        .poll(TENANT, "table-api", NOW + 1_000, true)
        .await
        .unwrap();
    assert!(r.decisions.is_empty());
}

#[tokio::test]
async fn a_refused_decision_is_tried_again_with_backoff_until_it_applies() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let ctx = approval_ctx("req-8");
    svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
        .await
        .unwrap();
    mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });

    let mut news = Vec::new();
    for at in [NOW + 60, NOW + 120, NOW + 180] {
        let r = svc.poll(TENANT, "table-api", at, false).await.unwrap();
        assert_eq!(r.decisions.len(), 1, "{at}");
        assert_eq!(svc.take_decisions(TENANT), r.decisions);
        news.push(svc.refuse_decision(TENANT, &r.decisions[0], "expired", at));
        assert!(!svc.has_decisions(TENANT));
    }
    assert_eq!(news, [true, false, false], "the same refusal is no news");
    let link = svc
        .link(TENANT, "table-api", ObjectKind::Approval, "req-8")
        .unwrap();
    assert_eq!(link.decision_applied, None);
    assert_eq!(link.decision_blocked.as_deref(), Some("expired"));

    // The third refusal waits five minutes, unless somebody asks.
    assert!(!svc.poll_due(TENANT, "table-api", NOW + 479));
    assert!(svc.poll_due(TENANT, "table-api", NOW + 480));
    let r = svc
        .poll(TENANT, "table-api", NOW + 200, true)
        .await
        .unwrap();
    assert_eq!(r.decisions.len(), 1);
    assert!(svc.refuse_decision(TENANT, &r.decisions[0], "no permission", NOW + 200));

    let r = svc
        .poll(TENANT, "table-api", NOW + 260, false)
        .await
        .unwrap();
    assert_eq!(r.decisions.len(), 1);
    svc.mark_decision_applied(TENANT, "table-api", "req-8", None, NOW + 260);
    let r = svc
        .poll(TENANT, "table-api", NOW + 90_000, true)
        .await
        .unwrap();
    assert!(r.decisions.is_empty());
}

#[tokio::test]
async fn widening_ticket_is_refused_and_flagged() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &approval_ctx("req-6"),
        NOW,
    )
    .await
    .unwrap();
    mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
        t["u_approved_scope"] = json!("global");
    });
    let r = svc
        .poll(TENANT, "table-api", NOW + 60, false)
        .await
        .unwrap();
    assert!(r.decisions.is_empty());
    let link = svc
        .link(TENANT, "table-api", ObjectKind::Approval, "req-6")
        .unwrap();
    assert!(
        link.decision_blocked
            .as_deref()
            .is_some_and(|m| m.contains("wider")),
        "{link:?}"
    );
    assert_eq!(link.decision_applied, None);
    mock.set_ticket("sys1", |t| {
        t["u_approved_duration"] = json!("30d");
        t["u_approved_scope"] = json!("computer");
    });
    let r = svc
        .poll(TENANT, "table-api", NOW + 200, false)
        .await
        .unwrap();
    assert!(r.decisions.is_empty(), "30 days exceeds the requested day");
}

#[tokio::test]
async fn tickets_created_before_the_cutoff_never_decide() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    let mut def = table_api();
    def.cutoff_created_at = Some("2026-06-01T00:00:00Z".to_owned());
    svc.create_connector(TENANT, def).unwrap();
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &approval_ctx("req-7"),
        NOW,
    )
    .await
    .unwrap();
    mock.set_ticket("sys1", |t| t["approval"] = json!("approved"));
    let r = svc
        .poll(TENANT, "table-api", NOW + 60, false)
        .await
        .unwrap();
    assert!(r.decisions.is_empty());
    let link = svc
        .link(TENANT, "table-api", ObjectKind::Approval, "req-7")
        .unwrap();
    assert!(link.decision_blocked.unwrap().contains("cutoff"));
}

#[tokio::test]
async fn denied_and_cancelled_states_decide_without_a_grant() {
    for (state, want) in [
        ("rejected", MappedState::Denied),
        ("Withdrawn", MappedState::Cancelled),
    ] {
        let mock = Arc::new(MockItsm::default());
        let svc = service(&mock);
        svc.create_connector(TENANT, table_api()).unwrap();
        svc.dispatch(
            TENANT,
            "table-api",
            TriggerKind::ApprovalCreated,
            &approval_ctx("r"),
            NOW,
        )
        .await
        .unwrap();
        mock.set_ticket("sys1", |t| t["approval"] = json!(state));
        let r = svc
            .poll(TENANT, "table-api", NOW + 60, false)
            .await
            .unwrap();
        assert_eq!(r.decisions.len(), 1);
        assert_eq!(r.decisions[0].outcome, want);
        assert_eq!(r.decisions[0].grant, None);
    }
}

#[tokio::test]
async fn decision_in_palisade_is_written_back_to_the_ticket() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let mut ctx = approval_ctx("req-8");
    svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
        .await
        .unwrap();
    ctx.decision = Some(decision_context(
        "approved",
        Some("lee@example.com".to_owned()),
        Some("2026-01-02T00:00:00Z".to_owned()),
        Some("ok".to_owned()),
        None,
    ));
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalDecided,
        &ctx,
        NOW + 5,
    )
    .await
    .unwrap();
    let t = mock.tickets.lock().unwrap()["sys1"].clone();
    assert_eq!(t["u_palisade_decision"], "approved");
    assert_eq!(t["u_palisade_approver"], "lee@example.com");
    assert_eq!(t["u_palisade_expires_at"], "2026-01-02T00:00:00Z");
    assert_eq!(mock.tickets.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn triggers_fan_out_only_to_subscribed_enabled_connectors() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let mut off = table_api();
    off.id = "table-off".to_owned();
    off.enabled = false;
    svc.create_connector(TENANT, off).unwrap();
    let out = svc
        .on_trigger(
            TENANT,
            TriggerKind::OtpWindowOpened,
            &approval_ctx("w"),
            NOW,
        )
        .await;
    assert!(
        out.is_empty(),
        "table-api does not subscribe to OTP windows"
    );
    let mut ctx = approval_ctx("alert-1");
    ctx.object_kind = "alert".to_owned();
    let out = svc
        .on_trigger(TENANT, TriggerKind::AlertCreated, &ctx, NOW)
        .await;
    assert_eq!(out.len(), 1);
    assert!(out[0].is_ok());
}

// --------------------------------------------------------------- inbound

fn palisade_sig(secret: &str, id: &str, ts: i64, body: &[u8]) -> Vec<(String, String)> {
    vec![
        (
            "X-Palisade-Signature".to_owned(),
            crate::webhooks::signer::signature_header(&[secret.as_bytes()], id, ts, body),
        ),
        ("Palisade-Webhook-Id".to_owned(), id.to_owned()),
    ]
}

#[tokio::test]
async fn signed_callback_syncs_state_and_bad_signatures_are_refused() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &approval_ctx("req-9"),
        NOW,
    )
    .await
    .unwrap();
    mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let body = json!({"record": {"id": "sys1", "approval": "approved"}})
        .to_string()
        .into_bytes();

    // Wrong secret.
    let e = svc
        .inbound(
            TENANT,
            "table-api",
            &palisade_sig("wrong", "cb-1", NOW, &body),
            &body,
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, ItsmError::Signature(_)));
    // Tampered body.
    let mut tampered = body.clone();
    tampered.push(b' ');
    let e = svc
        .inbound(
            TENANT,
            "table-api",
            &palisade_sig("inbound-secret", "cb-1", NOW, &body),
            &tampered,
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, ItsmError::Signature(_)));
    // Stale timestamp.
    let e = svc
        .inbound(
            TENANT,
            "table-api",
            &palisade_sig("inbound-secret", "cb-1", NOW - 3_600, &body),
            &body,
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, ItsmError::Signature(_)));
    // Missing header.
    assert!(
        svc.inbound(TENANT, "table-api", &[], &body, NOW)
            .await
            .is_err()
    );
    assert!(svc.take_decisions(TENANT).is_empty());

    // Good.
    let ok = svc
        .inbound(
            TENANT,
            "table-api",
            &palisade_sig("inbound-secret", "cb-1", NOW, &body),
            &body,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(
        ok.decision.as_ref().map(|d| d.outcome),
        Some(MappedState::Approved)
    );
    // Replay of the same callback.
    let e = svc
        .inbound(
            TENANT,
            "table-api",
            &palisade_sig("inbound-secret", "cb-1", NOW, &body),
            &body,
            NOW + 1,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, ItsmError::Signature(_)));
}

#[tokio::test]
async fn hex_body_signatures_verify_and_callbacks_for_unknown_tickets_fail() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    let mut def = example("issue-tracker").unwrap().parse().unwrap();
    // Point it at the mock's shape for this test only.
    def.ticket_driven_approvals = false;
    def.comment_sync = false;
    svc.create_connector(TENANT, def).unwrap();
    let body = br#"{"issue":{"key":"SEC-1","fields":{"status":{"name":"Done"}}}}"#;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"tracker-secret");
    let sig: String = ring::hmac::sign(&key, body)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let headers = vec![("X-Hub-Signature".to_owned(), format!("sha256={sig}"))];
    let e = svc
        .inbound(TENANT, "issue-tracker", &headers, body, NOW)
        .await
        .unwrap_err();
    assert!(
        matches!(e, ItsmError::NotFound(_)),
        "a valid signature for an unknown ticket is not found, got {e:?}"
    );
    let bad = vec![(
        "X-Hub-Signature".to_owned(),
        format!("sha256={}", "0".repeat(64)),
    )];
    let e = svc
        .inbound(TENANT, "issue-tracker", &bad, body, NOW)
        .await
        .unwrap_err();
    assert!(matches!(e, ItsmError::Signature(_)));
}

// ---------------------------------------------------------------- comments

#[tokio::test]
async fn comments_sync_both_ways_exactly_once() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &approval_ctx("req-10"),
        NOW,
    )
    .await
    .unwrap();
    mock.set_ticket("sys1", |t| {
        t["comment_list"] = json!([{"id": "c1", "value": "Please attach the vendor quote"}]);
    });
    svc.add_local_comment(
        TENANT,
        ObjectKind::Approval,
        "req-10",
        "note-1",
        "Quote attached",
    );
    svc.add_local_comment(
        TENANT,
        ObjectKind::Approval,
        "req-10",
        "note-1",
        "Quote attached",
    );
    svc.poll(TENANT, "table-api", NOW + 60, false)
        .await
        .unwrap();
    svc.poll(TENANT, "table-api", NOW + 200, false)
        .await
        .unwrap();

    let link = svc
        .link(TENANT, "table-api", ObjectKind::Approval, "req-10")
        .unwrap();
    assert_eq!(
        link.imported_comments,
        vec![("c1".to_owned(), "Please attach the vendor quote".to_owned())]
    );
    let t = mock.tickets.lock().unwrap()["sys1"].clone();
    let posted = t["comment_list"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["value"] == "Quote attached")
        .count();
    assert_eq!(posted, 1, "the Palisade note is posted once: {t}");
    assert!(link.synced_local_comments.contains("note-1"));
}

// --------------------------------------------------------------- references

fn settings(fallback: bool) -> ItsmSettings {
    ItsmSettings {
        require_ticket: [ReferenceTarget::MaintenanceWindow].into_iter().collect(),
        reference_connector: Some("table-api".to_owned()),
        offline_fallback: fallback,
        post_request_url: None,
    }
}

#[tokio::test]
async fn maintenance_window_with_invalid_reference_is_rejected() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    svc.dispatch(
        TENANT,
        "table-api",
        TriggerKind::ApprovalCreated,
        &approval_ctx("req-11"),
        NOW,
    )
    .await
    .unwrap();
    let conn = svc.connector(TENANT, "table-api").unwrap();
    let s = settings(true);
    let check = |lookup| {
        validate_reference(
            &s,
            ReferenceTarget::MaintenanceWindow,
            Some("sys1"),
            Some(&conn),
            Some(lookup),
        )
    };

    // Missing reference.
    let c = validate_reference(
        &s,
        ReferenceTarget::MaintenanceWindow,
        None,
        Some(&conn),
        None,
    );
    assert!(!c.accepted && c.required);
    // Not required for other targets.
    let c = validate_reference(&s, ReferenceTarget::PolicyPublish, None, Some(&conn), None);
    assert!(c.accepted && !c.required);

    // Unknown ticket.
    let missing = svc.lookup_reference(TENANT, "table-api", "nope", NOW).await;
    assert!(matches!(missing, Ok(None)));
    let c = check(missing);
    assert!(!c.accepted, "{c:?}");

    // Exists but in a disallowed state ("requested").
    let found = svc.lookup_reference(TENANT, "table-api", "sys1", NOW).await;
    let c = check(found);
    assert!(!c.accepted, "{c:?}");
    assert!(c.reason.unwrap().contains("requested"));

    // Allowed state.
    mock.set_ticket("sys1", |t| t["approval"] = json!("fulfilled"));
    let c = check(svc.lookup_reference(TENANT, "table-api", "sys1", NOW).await);
    assert!(c.accepted && c.verified && !c.ticket_unverified, "{c:?}");
}

#[tokio::test]
async fn unreachable_itsm_falls_back_to_unverified_only_when_allowed() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    let conn = svc.connector(TENANT, "table-api").unwrap();
    mock.failures.lock().unwrap().extend([
        Err(NotifyError::retryable("down")),
        Err(NotifyError::retryable("down")),
    ]);
    let l1 = svc.lookup_reference(TENANT, "table-api", "CHG1", NOW).await;
    let c = validate_reference(
        &settings(true),
        ReferenceTarget::MaintenanceWindow,
        Some("CHG1"),
        Some(&conn),
        Some(l1),
    );
    assert!(c.accepted && c.ticket_unverified && !c.verified);
    let l2 = svc.lookup_reference(TENANT, "table-api", "CHG1", NOW).await;
    let c = validate_reference(
        &settings(false),
        ReferenceTarget::MaintenanceWindow,
        Some("CHG1"),
        Some(&conn),
        Some(l2),
    );
    assert!(!c.accepted);
    // No connector configured: accepted but flagged.
    let c = validate_reference(
        &settings(false),
        ReferenceTarget::MaintenanceWindow,
        Some("CHG1"),
        None,
        None,
    );
    assert!(c.accepted && c.ticket_unverified);
    // Bad input.
    let c = validate_reference(
        &settings(true),
        ReferenceTarget::MaintenanceWindow,
        Some("bad\nref"),
        Some(&conn),
        None,
    );
    assert!(!c.accepted);
}

// ------------------------------------------------------- post-request URL

#[test]
fn post_request_url_substitutes_and_encodes_every_value() {
    let t = PostRequestUrl::compile(
        "https://portal.example.com/new?host={hostname}&file={filename}&sha={sha256}&req={request_id}&email={requestor_email}&user={username}&type={action_type}",
    )
    .unwrap();
    let url = t
        .render(&PostRequestValues {
            hostname: "WS-1".to_owned(),
            filename: "a b&c=d/../e#f.exe".to_owned(),
            sha256: "ab".repeat(32),
            request_id: "REQ-1".to_owned(),
            requestor_email: "alex+it@example.com".to_owned(),
            username: "CORP\\alex".to_owned(),
            action_type: "execute".to_owned(),
        })
        .unwrap();
    assert!(url.starts_with(
        "https://portal.example.com/new?host=WS-1&file=a%20b%26c%3Dd%2F..%2Fe%23f.exe&"
    ));
    assert!(url.contains("&email=alex%2Bit%40example.com&"));
    assert!(url.contains("&user=CORP%5Calex&"));
    assert!(url.ends_with("&type=execute"));
}

#[test]
fn post_request_url_refuses_unsafe_templates() {
    for bad in [
        "http://portal.example.com/?h={hostname}",
        "https://{hostname}/x",
        "https://portal.example.com{hostname}",
        "https://portal.example.com/?h={nope}",
        "https://portal.example.com/?h={hostname",
        "https://portal.example.com/?h=}",
        "https://portal.example.com/a b",
        "javascript:alert(1)",
    ] {
        assert!(PostRequestUrl::compile(bad).is_err(), "{bad}");
    }
}

// ------------------------------------------------------------- REST API

struct Api {
    state: MgmtState,
    app: Router,
    mock: Arc<MockItsm>,
}

impl Api {
    fn new() -> Self {
        let state = MgmtState::for_tests();
        let mock = Arc::new(MockItsm::default());
        assert!(
            state
                .itsm
                .attach_network(mock.clone(), resolver(), secrets(), None)
        );
        let settings = crate::config::ListenerSettings {
            kind: crate::config::ListenerKind::Admin,
            bind: crate::config::BindTarget::Ip([127, 0, 0, 1].into()),
            port: 8443,
            public_url: None,
            body_limit: 16 * 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(30),
            max_connections: 16,
            client_ca_file: None,
        };
        let health = Arc::new(crate::health::Health::new([
            crate::config::ListenerKind::Admin,
        ]));
        let base = crate::http::routes(crate::http::AppState {
            health,
            detailed_health: false,
        });
        let app = crate::http::apply_stack(
            base.merge(crate::mgmt::routes::router(state.clone())),
            &settings,
        );
        Self { state, app, mock }
    }

    fn tenant(&self) -> String {
        self.state.root_tenant_id.to_string()
    }

    fn add_user(&self, username: &str, role_id: &str, break_glass: bool) -> String {
        let tenant = self.tenant();
        let u = self
            .state
            .auth
            .create_user(
                self.state.next_id(),
                tenant.clone(),
                username.to_owned(),
                format!("{username}@example.com"),
                username.to_owned(),
                "palisade-test-service-passphrase",
                break_glass,
                false,
            )
            .unwrap();
        self.state
            .rbac
            .grant_binding(
                crate::mgmt::rbac::RoleBinding {
                    id: self.state.next_id().to_string(),
                    principal_id: u.id.clone(),
                    role_id: role_id.to_owned(),
                    scope: crate::mgmt::rbac::RoleScope {
                        tenant_id: tenant,
                        scope_kind: crate::mgmt::rbac::ScopeKind::TenantAndDescendants,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: crate::mgmt::rbac::BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();
        u.id
    }

    fn integration_admin_token(&self) -> String {
        let mut scopes = vec![
            "integration.manage".to_owned(),
            "integration.view".to_owned(),
        ];
        if let Some(role) = self.state.rbac.resolve_enabled_role(
            "Request Manager",
            &self.tenant(),
            &std::collections::BTreeSet::new(),
        ) {
            scopes.extend(role.permissions.iter().cloned());
        }
        let refs: Vec<&str> = scopes.iter().map(String::as_str).collect();
        self.token(&refs)
    }

    fn token(&self, scopes: &[&str]) -> String {
        let issued = self
            .state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(self.state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "itsm test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                self.state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
    }

    async fn raw(&self, req: Request<Body>) -> (StatusCode, Value) {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, v)
    }

    async fn call(
        &self,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, token);
        let body = match body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        self.raw(req.body(body).unwrap()).await
    }

    /// Makes a request from a computer in `group` and its ticket.
    async fn ticketed_request(&self, admin: &str, group: &str) -> String {
        let req = self.state.approvals.create_request(
            &self.tenant(),
            self.state.next_id(),
            serde_json::from_value(json!({
                "computer_id": "c1", "computer_group_id": group, "hostname": "WS-0042",
                "requester_sid": "S-1-5-21-1", "requester_email": "alex@example.com",
                "file_name": "report-tool.exe", "file_path": "C:\\report-tool.exe",
                "reason": "quarterly close"
            }))
            .unwrap(),
            self.state.now_secs(),
        );
        let mut ctx = approval_ctx(&req.id);
        ctx.requested.scope = Some(GrantScope::Computer);
        let (st, link) = self
            .call(
                "POST",
                "/api/v1/integrations/itsm/connectors/table-api/tickets",
                admin,
                Some(json!({ "trigger": "approval_created", "context": ctx })),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{link}");
        req.id
    }

    /// Polls the tickets now, and returns the decisions.
    async fn decisions(&self, admin: &str) -> Vec<Value> {
        let (st, polled) = self
            .call(
                "POST",
                "/api/v1/integrations/itsm/connectors/table-api/poll",
                admin,
                Some(json!({ "force": true })),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{polled}");
        polled["decisions"].as_array().unwrap().clone()
    }

    fn status(&self, request: &str) -> RequestStatus {
        let found = self.state.approvals.get_request(&self.tenant(), request);
        found.unwrap().0.status
    }

    /// How many ticket decisions the audit log has.
    fn audited(&self) -> usize {
        let entries = self.state.audit.all_for_tenant(&self.tenant());
        entries
            .iter()
            .filter(|e| e.action == "approval.itsm_decided")
            .count()
    }

    /// Moves a request on as a person in the console does.
    fn move_to(&self, request: &str, to: RequestStatus, permission: TransitionPermission) {
        self.state
            .approvals
            .apply_transition(
                &self.tenant(),
                request,
                &Default::default(),
                &TransitionActor {
                    actor_type: ActorType::User,
                    actor_id: "alice".to_owned(),
                    channel: DecidedVia::Console,
                    permissions: [permission].into_iter().collect(),
                },
                to,
                None,
                None,
                None,
                Some("in the console".to_owned()),
                self.state.next_id().to_string(),
                self.state.now_secs(),
                false,
            )
            .unwrap();
    }
}

#[tokio::test]
async fn api_crud_validate_test_and_examples() {
    let api = Api::new();
    api.add_user("palisade-integration", "Request Manager", false);
    let admin = api.integration_admin_token();
    let viewer = api.token(&["integration.view"]);
    let yaml = example("table-api").unwrap().yaml;

    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &viewer,
            Some(json!({ "yaml": yaml })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, created) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &admin,
            Some(json!({ "yaml": yaml })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    assert_eq!(created["auth_type"], "basic");
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &admin,
            Some(json!({ "yaml": yaml })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, list) = api
        .call("GET", "/api/v1/integrations/itsm/connectors", &viewer, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["total"], 1);
    assert!(!list.to_string().contains("pw-table"));

    let (st, ex) = api
        .call("GET", "/api/v1/integrations/itsm/examples", &viewer, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ex["total"], 3);

    let mut bad = serde_json::to_value(table_api()).unwrap();
    bad["base_url"] = json!("https://127.0.0.1");
    let (st, v) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/validate",
            &admin,
            Some(bad.clone()),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(v["valid"], false);
    let (st, _) = api
        .call(
            "PUT",
            "/api/v1/integrations/itsm/connectors/table-api",
            &admin,
            Some(bad),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    let (st, report) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/test",
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{report}");
    assert_eq!(report["dry_run"], true);
    assert!(api.mock.sent().is_empty(), "a dry run sends nothing");

    let (st, _) = api
        .call(
            "DELETE",
            "/api/v1/integrations/itsm/connectors/table-api",
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = api
        .call(
            "GET",
            "/api/v1/integrations/itsm/connectors/table-api",
            &viewer,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

/// Acceptance: an approval request creates a ticket; moving the ticket to
/// the mapped approved state grants the request within one poll and the
/// decision is recorded with the ticket evidence.
#[tokio::test]
async fn api_ticket_driven_approval_end_to_end() {
    let api = Api::new();
    api.add_user("palisade-integration", "Request Manager", false);
    let admin = api.integration_admin_token();
    let tenant = api.tenant();
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &admin,
            Some(serde_json::to_value(table_api()).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let req = api.state.approvals.create_request(
        &tenant,
        api.state.next_id(),
        serde_json::from_value(json!({
            "computer_id": "c1", "hostname": "WS-0042", "requester_sid": "S-1-5-21-1",
            "requester_email": "alex@example.com", "file_name": "report-tool.exe",
            "file_path": "C:\\report-tool.exe", "reason": "quarterly close"
        }))
        .unwrap(),
        api.state.now_secs(),
    );
    let mut ctx = approval_ctx(&req.id);
    ctx.requested.scope = Some(GrantScope::Computer);
    let (st, link) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": ctx })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{link}");
    assert_eq!(link["external_id"], "sys1");
    // Retried trigger: same ticket.
    let (_, again) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": ctx })),
        )
        .await;
    assert_eq!(again["external_id"], "sys1");
    assert_eq!(api.mock.tickets.lock().unwrap().len(), 1);

    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let (st, polled) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/poll",
            &admin,
            Some(json!({ "force": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{polled}");
    assert_eq!(polled["decisions"][0]["applied"], true, "{polled}");
    let (updated, events) = api.state.approvals.get_request(&tenant, &req.id).unwrap();
    assert_eq!(
        updated.status,
        palisade_proto::approvals::RequestStatus::Approved
    );
    assert_eq!(
        updated.decided_via,
        Some(palisade_proto::approvals::DecidedVia::Itsm)
    );
    assert_eq!(updated.decided_by.as_deref(), Some("palisade-integration"));
    let last = events.last().unwrap();
    let note = last.comment.as_deref().unwrap();
    assert!(
        note.contains("RITM0001") && note.contains("pat.approver"),
        "{note}"
    );

    let (st, links) = api
        .call("GET", "/api/v1/integrations/itsm/links", &admin, None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        links["items"][0]["approver_of_record"],
        "palisade-integration"
    );
    assert_eq!(links["items"][0]["ticket_approver"], "pat.approver");
}

#[tokio::test]
async fn api_ticket_approved_by_the_requester_is_refused() {
    let api = Api::new();
    api.add_user("palisade-integration", "Request Manager", false);
    let admin = api.integration_admin_token();
    let tenant = api.tenant();
    api.state
        .itsm
        .create_connector(&tenant, table_api())
        .unwrap();
    let req = api.state.approvals.create_request(
        &tenant,
        api.state.next_id(),
        serde_json::from_value(json!({
            "computer_id": "c1", "hostname": "h", "requester_sid": "S-1",
            "requester_upn": "alex@example.com", "file_name": "f.exe",
            "file_path": "C:\\f.exe", "reason": "r"
        }))
        .unwrap(),
        api.state.now_secs(),
    );
    let mut ctx = approval_ctx(&req.id);
    ctx.requested.scope = Some(GrantScope::Computer);
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": ctx })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "alex@example.com"});
    });
    let (_, polled) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/poll",
            &admin,
            Some(json!({ "force": true })),
        )
        .await;
    assert_eq!(polled["decisions"][0]["applied"], false, "{polled}");
    let error = polled["decisions"][0]["error"].as_str().unwrap();
    assert!(error.contains("SeparationOfDuties"), "{error}");
    let (r, _) = api.state.approvals.get_request(&tenant, &req.id).unwrap();
    assert_eq!(r.status, palisade_proto::approvals::RequestStatus::Pending);
}

#[tokio::test]
async fn api_inbound_requires_a_valid_signature() {
    let api = Api::new();
    let tenant = api.tenant();
    api.state
        .itsm
        .create_connector(&tenant, table_api())
        .unwrap();
    let body = r#"{"record":{"id":"sys9","approval":"approved"}}"#;
    let uri = format!("/api/v1/integrations/itsm/connectors/table-api/inbound?tenant={tenant}");
    let (st, _) = api
        .raw(
            Request::post(&uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Without a tenant.
    let (st, _) = api
        .raw(
            Request::post("/api/v1/integrations/itsm/connectors/table-api/inbound")
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Valid signature, unknown ticket: still a uniform 401.
    let now = api.state.now_secs();
    let mut req = Request::post(&uri).header(header::CONTENT_TYPE, "application/json");
    for (k, v) in palisade_sig("inbound-secret", "cb-9", now, body.as_bytes()) {
        req = req.header(k, v);
    }
    let (st, _) = api.raw(req.body(Body::from(body)).unwrap()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_settings_references_and_post_request_url() {
    let api = Api::new();
    let admin = api.token(&["integration.manage", "integration.view"]);
    let viewer = api.token(&["integration.view"]);
    let tenant = api.tenant();
    api.state
        .itsm
        .create_connector(&tenant, table_api())
        .unwrap();

    let (st, _) = api
        .call(
            "PUT",
            "/api/v1/integrations/itsm/settings",
            &admin,
            Some(json!({ "post_request_url": "https://{hostname}/x" })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let (st, saved) = api
        .call(
            "PUT",
            "/api/v1/integrations/itsm/settings",
            &admin,
            Some(json!({
                "require_ticket": ["maintenance_window"],
                "reference_connector": "table-api",
                "offline_fallback": true,
                "post_request_url": "https://portal.example.com/new?h={hostname}&f={filename}"
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{saved}");

    let (st, check) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/references/validate",
            &viewer,
            Some(json!({ "target": "maintenance_window", "reference": "missing" })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{check}");
    assert_eq!(check["check"]["accepted"], false, "{check}");
    let (st, check) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/references/validate",
            &viewer,
            Some(json!({ "target": "maintenance_window" })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(check["check"]["required"], true);

    let (st, url) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/post-request-url",
            &viewer,
            Some(json!({ "hostname": "WS 1", "filename": "a&b.exe", "request_id": "REQ-1" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{url}");
    assert_eq!(
        url["url"],
        "https://portal.example.com/new?h=WS%201&f=a%26b.exe"
    );
}

#[tokio::test]
async fn background_retry_sends_the_original_ticket_body() {
    let mock = Arc::new(MockItsm::default());
    let svc = service(&mock);
    svc.create_connector(TENANT, table_api()).unwrap();
    mock.failures
        .lock()
        .unwrap()
        .push_back(Err(NotifyError::retryable("timeout")));
    let ctx = approval_ctx("req-12");
    assert!(
        svc.dispatch(TENANT, "table-api", TriggerKind::ApprovalCreated, &ctx, NOW)
            .await
            .is_err()
    );
    svc.poll(TENANT, "table-api", NOW + 600, false)
        .await
        .unwrap();
    let posts: Vec<Value> = mock
        .sent()
        .iter()
        .filter(|r| r.method == hyper::Method::POST)
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(posts.len(), 2);
    assert_eq!(posts[0], posts[1]);
    assert_eq!(posts[1]["requested_for"], "alex@example.com");
}

#[test]
fn a_connector_must_be_able_to_deduplicate_creates() {
    let mut d = table_api();
    d.search = None;
    d.response.search_id = None;
    let issues = d
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap_err();
    assert!(issues.iter().any(|i| i.path == "search"), "{issues:?}");
    d.idempotency_header = Some("Idempotency-Key".to_owned());
    assert!(
        d.compile(&crate::webhooks::ssrf::SsrfPolicy::default())
            .is_ok()
    );
}

#[tokio::test]
async fn api_approval_trigger_requires_an_existing_request() {
    let api = Api::new();
    let admin = api.token(&["integration.manage", "integration.view"]);
    api.state
        .itsm
        .create_connector(&api.tenant(), table_api())
        .unwrap();
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(
                json!({ "trigger": "approval_created", "context": approval_ctx("not-a-request") }),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(api.mock.sent().is_empty());
}

#[test]
fn env_secrets_scopes_to_tenant_and_itsm_namespace() {
    let env: BTreeMap<String, String> = [
        ("PALISADE_ITSM_TENANTA_ITSM_TABLE_PASSWORD", "tenant-a-pw"),
        ("PALISADE_ITSM_TENANTB_ITSM_TABLE_PASSWORD", "tenant-b-pw"),
        ("PALISADE_ITSM_AB_SECRET", "tenant-ab-secret"),
        ("PALISADE_ITSM_A_B_SECRET", "tenant-a-b-secret"),
        ("PALISADE_DATABASE__PASSWORD", "db-root-secret"),
        ("PALISADE_MANAGEMENT__KEK", "kek-secret"),
        ("PALISADE_TLS__KEY", "tls-private-key"),
        ("PALISADE_ENROL__POLICY_KEY", "policy-signing-key"),
        ("PALISADE_IDP_TENANTA_OIDC_CLIENT_SECRET", "idp-secret"),
        ("PALISADE_ITSM_TABLE_PASSWORD", "legacy-unscoped-secret"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();

    // Owning tenant resolves its own ITSM-namespaced variable.
    let got =
        EnvSecrets::resolve_with_env("tenant-a", &SecretRef::new("itsm.table.password"), |k| {
            env.get(k).cloned()
        })
        .expect("owning tenant ITSM secret resolves");
    assert_eq!(got.expose(), "tenant-a-pw");

    // Unscoped `resolve` always fails closed.
    assert!(
        EnvSecrets
            .resolve(&SecretRef::new("itsm.table.password"))
            .is_err()
    );

    // Server config, IdP, legacy unscoped, and cross-tenant secrets cannot be read.
    for attempted in [
        "database__password",
        "management__kek",
        "tls__key",
        "enrol__policy_key",
        "idp_tenanta_oidc_client_secret",
        "itsm_tenantb_itsm_table_password",
        "tenantb.itsm.table.password",
    ] {
        assert!(
            EnvSecrets::resolve_with_env("tenant-a", &SecretRef::new(attempted), |k| env
                .get(k)
                .cloned())
            .is_err(),
            "tenant-a must not resolve {attempted}"
        );
    }

    // Tenant boundary cannot be spoofed by embedding another tenant's suffix in the secret name.
    assert_eq!(
        scoped_secret_name("a", "b.secret").as_deref(),
        Some("ITSM_A_B_SECRET")
    );
    assert_eq!(
        scoped_secret_name("a-b", "secret").as_deref(),
        Some("ITSM_AB_SECRET")
    );
    let from_a =
        EnvSecrets::resolve_with_env("a", &SecretRef::new("b.secret"), |k| env.get(k).cloned())
            .unwrap();
    let from_ab =
        EnvSecrets::resolve_with_env("a-b", &SecretRef::new("secret"), |k| env.get(k).cloned())
            .unwrap();
    assert_eq!(from_a.expose(), "tenant-a-b-secret");
    assert_eq!(from_ab.expose(), "tenant-ab-secret");

    // Malformed tenant IDs (empty, underscore, overlong) and invalid secret names fail closed.
    assert!(scoped_secret_name("", "a").is_none());
    assert!(scoped_secret_name("tenant_a", "a").is_none());
    assert!(scoped_secret_name(&"a".repeat(65), "a").is_none());
    assert!(scoped_secret_name("tenant-a", "bad secret!").is_none());
}

#[tokio::test]
async fn engine_resolves_outbound_and_inbound_secrets_per_tenant() {
    struct MapEnvSecrets(BTreeMap<String, String>);

    impl SecretResolver for MapEnvSecrets {
        fn resolve(&self, secret: &SecretRef) -> Result<Secret<String>, NotifyError> {
            Err(NotifyError::Secret(secret.name.clone()))
        }

        fn resolve_for_tenant(
            &self,
            tenant_id: &str,
            secret: &SecretRef,
        ) -> Result<Secret<String>, NotifyError> {
            EnvSecrets::resolve_with_env(tenant_id, secret, |k| self.0.get(k).cloned())
        }
    }

    let env: BTreeMap<String, String> = [
        ("PALISADE_ITSM_TENANTA_ITSM_TABLE_PASSWORD", "pw-a"),
        ("PALISADE_ITSM_TENANTA_ITSM_TABLE_INBOUND", "in-a"),
        ("PALISADE_DATABASE__PASSWORD", "do-not-leak"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();

    let mock = Arc::new(MockItsm::default());
    let svc = ItsmService::new();
    assert!(svc.attach_network(mock.clone(), resolver(), Arc::new(MapEnvSecrets(env)), None));

    // Tenant A can dispatch outbound tickets using its own scoped password.
    svc.create_connector("tenant-a", table_api()).unwrap();
    let ctx = approval_ctx("req-tenant-a");
    let link = svc
        .dispatch(
            "tenant-a",
            "table-api",
            TriggerKind::ApprovalCreated,
            &ctx,
            NOW,
        )
        .await
        .expect("tenant-a uses its own ITSM secret");

    // Tenant B cannot exfiltrate server secrets or read Tenant A's ITSM secret.
    let mut attacker = table_api();
    attacker.auth = ConnectorAuth::Basic {
        username: "attacker".to_owned(),
        password_ref: "database__password".to_owned(),
    };
    svc.create_connector("tenant-b", attacker).unwrap();
    let err = svc
        .dispatch(
            "tenant-b",
            "table-api",
            TriggerKind::ApprovalCreated,
            &approval_ctx("req-tenant-b"),
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ItsmError::Remote { .. }), "{err:?}");

    // Inbound callback verification also scopes secrets to the owning tenant.
    let mut attacker_inbound = table_api();
    attacker_inbound.id = "stolen-inbound".to_owned();
    svc.create_connector("tenant-b", attacker_inbound).unwrap();
    let external_id = link.external_id.as_deref().expect("external_id");
    mock.set_ticket(external_id, |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "alice@example.com"});
    });
    let payload = json!({
        "record": {
            "id": external_id,
            "approval": "approved"
        }
    })
    .to_string();
    let headers = palisade_sig("in-a", "evt-scoped-1", NOW, payload.as_bytes());
    let err = svc
        .inbound(
            "tenant-b",
            "stolen-inbound",
            &headers,
            payload.as_bytes(),
            NOW,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, ItsmError::Signature(_)), "{err:?}");
    let ok = svc
        .inbound("tenant-a", "table-api", &headers, payload.as_bytes(), NOW)
        .await
        .expect("tenant-a verifies with its own inbound secret");
    assert_eq!(
        ok.decision.as_ref().map(|d| d.outcome),
        Some(MappedState::Approved)
    );
}

#[tokio::test]
async fn api_connector_enforces_grant_ceiling_and_valid_service_user() {
    let api = Api::new();
    api.add_user("palisade-integration", "Request Manager", false);
    api.add_user("bg-admin", "Request Manager", true);
    let expired_id = api.add_user("expired-svc", "Request Manager", false);
    let mut expired = api.state.auth.get_user(&expired_id).unwrap();
    expired.expires_at_secs = Some(api.state.now_secs() - 1);
    api.state.auth.upsert_hydrated_user(expired);

    // Caller with only integration.manage cannot bind a service user holding approval permissions.
    let low_priv = api.token(&["integration.manage", "integration.view"]);
    let (st, body) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &low_priv,
            Some(serde_json::to_value(table_api()).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Even a fully privileged caller cannot bind nonexistent, break-glass, or expired users.
    let admin = api.integration_admin_token();
    for bad_user in ["does-not-exist", "bg-admin", "expired-svc"] {
        let mut def = table_api();
        def.representative_service_user = Some(bad_user.to_owned());
        let (st, body) = api
            .call(
                "POST",
                "/api/v1/integrations/itsm/connectors",
                &admin,
                Some(serde_json::to_value(def).unwrap()),
            )
            .await;
        assert_eq!(
            st,
            StatusCode::UNPROCESSABLE_ENTITY,
            "expected 422 for {bad_user}, got {st}: {body}"
        );
    }

    // Non-approval connectors (ticket_driven_approvals = false) still work with integration.manage alone.
    let psa = example("psa-generic").unwrap().parse().unwrap();
    let (st, body) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &low_priv,
            Some(serde_json::to_value(psa).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn api_ticket_decision_enforces_real_rbac_and_account_expiry() {
    let api = Api::new();
    // Request Manager has computer/group approval, NOT tenant approval or elevation approval.
    let svc_id = api.add_user("palisade-integration", "Request Manager", false);
    let admin = api.integration_admin_token();
    let tenant = api.tenant();
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors",
            &admin,
            Some(serde_json::to_value(table_api()).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 1. Elevation request cannot be approved by a service user lacking approval.approve_with_elevation.
    let mut elev_input: crate::mgmt::approvals::CreateApprovalInput =
        serde_json::from_value(json!({
            "computer_id": "c1", "hostname": "WS-0042", "requester_sid": "S-1-5-21-1",
            "requester_email": "alex@example.com", "file_name": "admin-tool.exe",
            "file_path": "C:\\admin-tool.exe", "reason": "elevate"
        }))
        .unwrap();
    elev_input.request_type = palisade_proto::approvals::RequestType::Elevate;
    let elev_req = api.state.approvals.create_request(
        &tenant,
        api.state.next_id(),
        elev_input,
        api.state.now_secs(),
    );
    let mut ctx = approval_ctx(&elev_req.id);
    ctx.requested.scope = Some(GrantScope::Computer);
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": ctx })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let (st, polled) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/poll",
            &admin,
            Some(json!({ "force": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{polled}");
    assert_eq!(polled["decisions"][0]["applied"], false, "{polled}");
    assert!(
        polled["decisions"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("approval.approve_with_elevation"),
        "{polled}"
    );
    let (r, _) = api
        .state
        .approvals
        .get_request(&tenant, &elev_req.id)
        .unwrap();
    assert_eq!(r.status, palisade_proto::approvals::RequestStatus::Pending);

    // 2. Expiring the representative service user blocks subsequent approvals.
    let mut svc_user = api.state.auth.get_user(&svc_id).unwrap();
    svc_user.expires_at_secs = Some(api.state.now_secs() - 1);
    api.state.auth.upsert_hydrated_user(svc_user);

    let exec_req = api.state.approvals.create_request(
        &tenant,
        api.state.next_id(),
        serde_json::from_value(json!({
            "computer_id": "c1", "hostname": "WS-0042", "requester_sid": "S-1-5-21-1",
            "requester_email": "alex@example.com", "file_name": "report.exe",
            "file_path": "C:\\report.exe", "reason": "run"
        }))
        .unwrap(),
        api.state.now_secs(),
    );
    let mut ctx2 = approval_ctx(&exec_req.id);
    ctx2.requested.scope = Some(GrantScope::Computer);
    let (st, _) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": ctx2 })),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    api.mock.set_ticket("sys2", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let (st, polled2) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/poll",
            &admin,
            Some(json!({ "force": true })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{polled2}");
    assert_eq!(polled2["decisions"][0]["applied"], false, "{polled2}");
    let (r2, _) = api
        .state
        .approvals
        .get_request(&tenant, &exec_req.id)
        .unwrap();
    assert_eq!(r2.status, palisade_proto::approvals::RequestStatus::Pending);
}

#[tokio::test]
async fn api_refused_decision_applies_once_the_service_user_is_repaired() {
    let api = Api::new();
    let user_id = api.add_user("palisade-integration", "Request Manager", false);
    let admin = api.integration_admin_token();
    api.state
        .itsm
        .create_connector(&api.tenant(), table_api())
        .unwrap();
    let id = api.ticketed_request(&admin, "default").await;
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let mut user = api.state.auth.get_user(&user_id).unwrap();
    user.expires_at_secs = Some(api.state.now_secs() - 1);
    api.state.auth.upsert_hydrated_user(user.clone());

    for _ in 0..3 {
        let refused = api.decisions(&admin).await;
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["applied"], false, "{refused:?}");
        assert_eq!(api.status(&id), RequestStatus::Pending);
    }
    assert_eq!(api.audited(), 1, "one refusal, however often it is tried");
    let links = api.state.itsm.links(&api.tenant(), false);
    let blocked = links[0].decision_blocked.as_deref().unwrap();
    assert!(blocked.contains("palisade-integration"), "{blocked}");
    assert!(links[0].next_retry_at.is_some());

    user.expires_at_secs = None;
    api.state.auth.upsert_hydrated_user(user);
    let applied = api.decisions(&admin).await;
    assert_eq!(applied[0]["applied"], true, "{applied:?}");
    assert_eq!(api.status(&id), RequestStatus::Approved);
    assert!(api.decisions(&admin).await.is_empty(), "applied once");
    assert_eq!(api.audited(), 2);
}

#[tokio::test]
async fn api_decision_on_a_decided_request_is_refused_for_good() {
    let api = Api::new();
    // No service user: that could be repaired, the decided request cannot.
    let admin = api.integration_admin_token();
    api.state
        .itsm
        .create_connector(&api.tenant(), table_api())
        .unwrap();
    let id = api.ticketed_request(&admin, "default").await;
    api.move_to(&id, RequestStatus::Approved, TransitionPermission::Approve);
    api.mock
        .set_ticket("sys1", |t| t["approval"] = json!("rejected"));
    let refused = api.decisions(&admin).await;
    let error = refused[0]["error"].as_str().unwrap();
    assert!(error.contains("already decided"), "{error}");
    assert!(api.decisions(&admin).await.is_empty());
    assert_eq!(api.status(&id), RequestStatus::Approved);
    assert_eq!(api.audited(), 1);
}

#[tokio::test]
async fn api_ticket_cannot_replace_a_second_approver() {
    let api = Api::new();
    // Holds every approval permission, the one for escalations included.
    api.add_user("palisade-integration", "Super Admin", false);
    let admin = api.integration_admin_token();
    let tenant = api.tenant();
    api.state
        .itsm
        .create_connector(&tenant, table_api())
        .unwrap();
    let cfg = crate::approval_channels::ChannelConfig {
        sensitive_group_ids: ["grp-sensitive".to_owned()].into_iter().collect(),
        ..Default::default()
    };
    api.state
        .approval_channels
        .set_config(&tenant, cfg)
        .unwrap();
    let id = api.ticketed_request(&admin, "grp-sensitive").await;
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
    });
    let refused = async |status: RequestStatus| {
        let decisions = api.decisions(&admin).await;
        assert_eq!(decisions.len(), 1);
        let error = decisions[0]["error"].as_str().unwrap();
        assert!(error.contains("two-person approval"), "{error}");
        assert_eq!(decisions[0]["applied"], false);
        assert_eq!(api.status(&id), status);
    };
    refused(RequestStatus::Pending).await;
    api.move_to(
        &id,
        RequestStatus::Escalated,
        TransitionPermission::Escalate,
    );
    refused(RequestStatus::Escalated).await;
    assert_eq!(api.audited(), 1);

    // Outside the group, a first approval still waits for a person.
    api.state
        .approval_channels
        .set_config(&tenant, Default::default())
        .unwrap();
    api.state.approval_channels.dual_control.record_first(
        &id,
        vec![DualControlTrigger::ScopeThreshold],
        RecordedApproval {
            actor_id: "alice".to_owned(),
            actor_type: ActorType::User,
            user_sid: None,
            user_upn: None,
            email: None,
            channel: DecidedVia::Console,
            at_unix_secs: api.state.now_secs(),
            comment: None,
        },
    );
    refused(RequestStatus::Escalated).await;

    // One person is enough to say no.
    api.mock
        .set_ticket("sys1", |t| t["approval"] = json!("rejected"));
    let denied = api.decisions(&admin).await;
    assert_eq!(denied[0]["applied"], true, "{denied:?}");
    assert_eq!(api.status(&id), RequestStatus::Rejected);
}

#[tokio::test]
async fn itsm_hardening_authoritative_requested_bounds_approver_required_and_inbound_rate_limit() {
    // 1. Connector with ticket_driven_approvals=true MUST declare field_map.approver.
    let mut no_approver = table_api();
    no_approver.field_map.approver = None;
    let issues = no_approver
        .compile(&crate::webhooks::ssrf::SsrfPolicy::default())
        .unwrap_err();
    assert!(
        issues.iter().any(|i| i.path == "field_map.approver"),
        "{issues:?}"
    );

    // 2. fill_from_approval authoritatively populates requested scope & duration so caller cannot widen to Global/permanent.
    let api = Api::new();
    api.add_user("palisade-integration", "Super Admin", false);
    let admin = api.integration_admin_token();
    let tenant = api.tenant();
    api.state
        .itsm
        .create_connector(&tenant, table_api())
        .unwrap();
    let req = api.state.approvals.create_request(
        &tenant,
        api.state.next_id(),
        serde_json::from_value(json!({
            "computer_id": "c1", "hostname": "WS-0042", "requester_sid": "S-1-5-21-1",
            "requester_email": "alex@example.com", "file_name": "tool.exe",
            "file_path": "C:\\tool.exe", "reason": "run tool"
        }))
        .unwrap(),
        api.state.now_secs(),
    );
    let mut widened = approval_ctx(&req.id);
    widened.requested.scope = Some(GrantScope::Global);
    widened.requested.duration_secs = None;
    let (st, link) = api
        .call(
            "POST",
            "/api/v1/integrations/itsm/connectors/table-api/tickets",
            &admin,
            Some(json!({ "trigger": "approval_created", "context": widened })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{link}");
    assert_eq!(link["requested"]["scope"], "computer");
    assert!(
        link["requested"]["duration_secs"].as_u64().is_some(),
        "caller must not widen approval request to permanent: {link}"
    );

    // Ticket approving wider scope (global) is refused by narrow_grant.
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({"name": "pat.approver"});
        t["u_approved_scope"] = json!("global");
    });
    let decisions = api.decisions(&admin).await;
    assert!(decisions.is_empty(), "{decisions:?}");
    let links = api.state.itsm.links(&tenant, false);
    assert!(
        links[0]
            .decision_blocked
            .as_deref()
            .is_some_and(|m| m.contains("wider")),
        "{:?}",
        links[0].decision_blocked
    );
    assert_eq!(api.status(&req.id), RequestStatus::Pending);

    // 3. Missing approver identity on an approved ticket fails closed (SoD cannot be bypassed).
    api.mock.set_ticket("sys1", |t| {
        t["approval"] = json!("approved");
        t["approver"] = json!({});
        t["u_approved_scope"] = json!("computer");
    });
    let decisions = api.decisions(&admin).await;
    assert!(decisions.is_empty(), "{decisions:?}");
    let links = api.state.itsm.links(&tenant, false);
    assert!(
        links[0]
            .decision_blocked
            .as_deref()
            .is_some_and(|m| m.contains("approver identity is missing")),
        "{:?}",
        links[0].decision_blocked
    );
    assert_eq!(api.status(&req.id), RequestStatus::Pending);

    // 4. Inbound webhook is rate-limited (429 + Retry-After).
    let uri = format!("/api/v1/integrations/itsm/connectors/table-api/inbound?tenant={tenant}");
    let mut last_status = StatusCode::OK;
    let mut saw_retry_after = false;
    for _ in 0..(super::routes::INBOUND_RATE_LIMIT_PER_MIN + 5) {
        let resp = api
            .app
            .clone()
            .oneshot(
                Request::post(&uri)
                    .body(Body::from(r#"{"record":{"id":"sys1"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        last_status = resp.status();
        if last_status == StatusCode::TOO_MANY_REQUESTS {
            saw_retry_after = resp.headers().contains_key(axum::http::header::RETRY_AFTER);
            break;
        }
    }
    assert_eq!(last_status, StatusCode::TOO_MANY_REQUESTS);
    assert!(saw_retry_after);
}
