//! The queues, logs, files and keys of management state (ADR 0023), with two
//! servers on one database.
use crate::mgmt_state::{Node, World, pg, uuid7};
use crate::pg_fixture::*;
use axum::http::StatusCode;
use palisade_proto::elevation_events::{AuditLevel, ElevationEvent, EventKind};
use palisade_proto::secrets::envelope::{KekId, SoftwareKekProvider};
use palisade_server::api_auth::{CredentialBinding, NewApiClient, oauth};
use palisade_server::elevation_audit::{self, EventRange};
use palisade_server::mgmt::rbac::ScopeKind;
use palisade_server::notify::BoxFuture;
use palisade_server::notify::egress::Resolver;
use palisade_server::webhooks::WebhookEvent;
use palisade_server::webhooks::delivery::{
    OutboundRequest, OutboundResponse, TransportError, WebhookTransport, run_worker,
};
use serde_json::{Value, json};
use sqlx::Connection as _;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A receiver that counts what arrives, by event ID.
#[derive(Default)]
struct Receiver {
    got: Mutex<BTreeMap<String, usize>>,
    /// Never answers while set.
    hang: AtomicBool,
}

impl Receiver {
    fn total(&self) -> usize {
        self.got.lock().unwrap().values().sum()
    }

    async fn wait_for(&self, n: usize) {
        for _ in 0..400 {
            if self.total() >= n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("{} of {n} deliveries arrived", self.total());
    }
}

impl WebhookTransport for Receiver {
    fn post(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, TransportError>> {
        Box::pin(async move {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let id = body["id"].as_str().unwrap().to_owned();
            *self.got.lock().unwrap().entry(id).or_default() += 1;
            if self.hang.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            Ok(OutboundResponse {
                status: 200,
                ..OutboundResponse::default()
            })
        })
    }
}

struct Public;

impl Resolver for Public {
    fn lookup<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<IpAddr>>> {
        Box::pin(async { Ok(vec!["93.184.216.34".parse().unwrap()]) })
    }
}

fn event(w: &World, n: usize) -> WebhookEvent {
    WebhookEvent {
        event_type: "policy.deployed".to_owned(),
        tenant_id: w.tenant.to_string(),
        occurred_at: 1_800_000_000,
        data: json!({ "n": n, "note": "confidential-payload" }),
        ..WebhookEvent::default()
    }
}

fn now_ms(node: &Node) -> i64 {
    node.state.now_secs() * 1000
}

/// All text of the tables that hold management state, bytes as hex.
async fn dump(w: &World) -> String {
    let mut conn = admin(&db_url(&w.f.admin_url, &w.f.database)).await;
    let mut out = String::new();
    for table in [
        "mgmt_object",
        "mgmt_blob",
        "webhook_delivery",
        "elevation_log",
        "elevation_event",
    ] {
        let rows: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT t::text FROM palisade.{table} t"
        )))
        .fetch_all(&mut conn)
        .await
        .unwrap();
        assert!(!rows.is_empty(), "{table} is empty");
        out.extend(rows.into_iter().map(|(r,)| r + "\n"));
    }
    out
}

async fn count(w: &World, sql: &str) -> i64 {
    let mut conn = admin(&db_url(&w.f.admin_url, &w.f.database)).await;
    let (n,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    n
}

async fn webhook(node: &Node) -> String {
    let body = json!({
        "name": "ops", "url": "https://hooks.example.com/x",
        "event_types": ["policy.deployed"], "max_rps": 100,
    });
    let (st, hook) = node.call("POST", "/api/v1/webhooks", body).await;
    assert_eq!(st, StatusCode::CREATED, "{hook}");
    let id = hook["webhook"]["id"].as_str().or(hook["id"].as_str());
    id.unwrap_or_else(|| panic!("{hook}")).to_owned()
}

#[tokio::test]
async fn each_webhook_delivery_is_sent_by_one_server() {
    let Some(w) = World::new("stores_webhook").await else {
        return;
    };
    let (a, b) = (w.start().await, w.start().await);
    let hook = webhook(&a).await;
    // `b` has not looked at the database since, so it does not know the
    // webhook when it claims its first delivery.
    for n in 0..40 {
        let queued = a.state.webhooks.publish(&event(&w, n), now_ms(&a));
        assert_eq!(queued.len(), 1);
    }
    // A save that fails keeps them for the next one.
    w.sql(
        "CREATE FUNCTION palisade.refuse() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
         CREATE TRIGGER refuse BEFORE INSERT ON palisade.webhook_delivery
         FOR EACH ROW EXECUTE FUNCTION palisade.refuse()"
            .to_owned(),
    )
    .await;
    assert!(a.state.save_now().await.is_err());
    w.sql("DROP TRIGGER refuse ON palisade.webhook_delivery".to_owned())
        .await;
    a.state.save_now().await.unwrap();
    let receiver = Arc::new(Receiver::default());
    let workers: Vec<_> = [&b, &a]
        .map(|node| {
            let transport = Arc::clone(&receiver) as Arc<dyn WebhookTransport>;
            node.state
                .webhooks
                .attach_network(transport, Arc::new(Public));
            tokio::spawn(run_worker(node.state.clone(), Duration::from_millis(20)))
        })
        .into();
    receiver.wait_for(40).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(receiver.got.lock().unwrap().values().all(|n| *n == 1));
    assert_eq!(receiver.total(), 40);

    // Either server shows the log, and it outlives both.
    let log = format!("/api/v1/webhooks/{hook}/deliveries?limit=500");
    for node in [&a, &b, &w.start().await] {
        let (st, body) = node.call("GET", &log, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 40);
        assert!(items.iter().all(|d| d["status"] == "succeeded"), "{body}");
    }

    // A server that stops while it sends leaves its claim behind. Once that
    // runs out, the other one sends the event again under the same ID.
    receiver.got.lock().unwrap().clear();
    receiver.hang.store(true, Ordering::SeqCst);
    let ids = a.state.webhooks.publish(&event(&w, 99), now_ms(&a));
    a.state.save_now().await.unwrap();
    receiver.wait_for(1).await;
    for worker in &workers {
        worker.abort();
    }
    receiver.hang.store(false, Ordering::SeqCst);
    let c = w.start().await;
    let transport = Arc::clone(&receiver) as Arc<dyn WebhookTransport>;
    c.state.webhooks.attach_network(transport, Arc::new(Public));
    let worker = tokio::spawn(run_worker(c.state.clone(), Duration::from_millis(20)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(receiver.total(), 1, "still claimed");
    w.sql(format!(
        "UPDATE palisade.webhook_delivery SET leased_until = now() WHERE id = '{}'",
        ids[0]
    ))
    .await;
    receiver.wait_for(2).await;
    worker.abort();
    assert_eq!(receiver.got.lock().unwrap().len(), 1, "the same event ID");
}

fn elevation(n: i64, anonymous: bool) -> ElevationEvent {
    let ts = format!("2026-12-01T00:00:{:02}Z", n % 60);
    let mut e = ElevationEvent::new(EventKind::ProcessAdminToken, ts, "device-1");
    e.user.sid = Some("S-1-5-21-77-1001".to_owned());
    e.user.name = Some("confidential-user".to_owned());
    e.session.session_type = Some("console".to_owned());
    if anonymous {
        e.audit_level = AuditLevel::Anonymous;
    }
    e
}

#[tokio::test]
async fn the_elevation_log_is_one_chain_across_servers() {
    let Some(w) = World::new("stores_elevation").await else {
        return;
    };
    let (a, b) = (w.start().await, w.start().await);
    let tenant = w.tenant.to_string();
    // A long time ago, for retention, and then now.
    let now = a.state.now_secs();
    let old = now - 800 * 86_400;
    for (n, at) in [(1, old), (2, old + 1), (3, old + 40 * 86_400)] {
        elevation_audit::append(&a.state, &tenant, elevation(n, false), at)
            .await
            .unwrap()
            .unwrap();
    }
    let mut appends = tokio::task::JoinSet::new();
    for n in 0..40 {
        let node = if n % 2 == 0 { a.clone() } else { b.clone() };
        let tenant = tenant.clone();
        appends.spawn(async move {
            elevation_audit::append(&node.state, &tenant, elevation(n, n % 4 < 2), now).await
        });
    }
    let mut pseudonyms = std::collections::BTreeSet::new();
    while let Some(done) = appends.join_next().await {
        let e = done.unwrap().unwrap().unwrap().event;
        if e.audit_level == AuditLevel::Anonymous {
            pseudonyms.insert(e.user.sid);
        }
    }
    assert_eq!(pseudonyms.len(), 1, "one pseudonym key for all servers");

    let c = w.start().await;
    for node in [&a, &b, &c] {
        let report = elevation_audit::verify(&node.state, &tenant).await.unwrap();
        assert!(report.valid, "{report:?}");
        assert_eq!(report.checked, 43);
    }
    let page = "/api/v1/elevation/audit/events?limit=10&after_seq=20";
    let (st, body) = c.call("GET", page, Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["items"][0]["seq"], 21);
    assert_eq!(body["next_after_seq"], 30);

    // Nothing but retention removes events, and the chain goes on from there.
    let mut conn = w.f.runtime_conn().await;
    for statement in [
        "DELETE FROM palisade.elevation_event",
        "UPDATE palisade.elevation_event SET ts = 0",
    ] {
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('palisade.tenant_ids', $1, true)")
            .bind(format!("{{{tenant}}}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        let refused = sqlx::query(statement).execute(&mut *tx).await;
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("append-only"), "{error}");
    }
    let run = "/api/v1/elevation/audit/retention/run";
    let (st, body) = b.call("POST", run, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["drops"][0]["events_dropped"], 3, "{body}");
    let left = elevation_audit::events(&a.state, &tenant, EventRange::default())
        .await
        .unwrap();
    assert_eq!((left.len(), left[0].seq), (40, 4));
    let report = elevation_audit::verify(&a.state, &tenant).await.unwrap();
    assert!(report.valid, "{report:?}");
    assert_eq!(report.anchor.seq, 3);

    // Someone with full access to the database is noticed.
    w.sql(
        "ALTER TABLE palisade.elevation_event DISABLE TRIGGER USER;
         DELETE FROM palisade.elevation_event WHERE seq = 10"
            .to_owned(),
    )
    .await;
    let report = elevation_audit::verify(&a.state, &tenant).await.unwrap();
    assert_eq!((report.valid, report.first_broken_seq), (false, Some(10)));
}

async fn access_token(node: &Node, id: &str, secret: &str) -> (StatusCode, Value) {
    use axum::body::Body;
    use axum::http::{Request, header};
    use tower::ServiceExt as _;
    let form = format!("grant_type=client_credentials&client_id={id}&client_secret={secret}");
    let req = Request::post("/api/v1/oauth/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let app = palisade_server::mgmt::routes::router(node.state.clone());
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

#[tokio::test]
async fn keys_are_made_once_for_every_server() {
    let Some(w) = World::new("stores_keys").await else {
        return;
    };
    // Two servers start at once on a new installation.
    let (a, b) = tokio::join!(w.start(), w.start());
    let kid = a.state.api_auth.signer.active_kid();
    assert_eq!(b.state.api_auth.signer.active_kid(), kid);
    let (client, secret, _) = a
        .state
        .api_auth
        .create_client(
            &w.tenant.to_string(),
            true,
            NewApiClient {
                name: "pipeline".to_owned(),
                aup_accepted: true,
                bindings: vec![CredentialBinding {
                    tenant_id: w.tenant.to_string(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec!["event.view".to_owned()],
                }],
                expires_in_days: Some(30),
                ..NewApiClient::default()
            },
            "tester",
            a.state.now_secs(),
        )
        .unwrap();
    a.state.save_now().await.unwrap();
    b.state.save_now().await.unwrap();
    // The secret works on the other server, and after a restart. A token from
    // one is accepted by the others.
    let c = w.start().await;
    for issuer in [&a, &b, &c] {
        let (st, body) = access_token(issuer, &client.id, secret.expose()).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let token = body["access_token"].as_str().unwrap();
        assert!(oauth::looks_like_jwt(token));
        for node in [&a, &b, &c] {
            let claims = node
                .state
                .api_auth
                .signer
                .verify(token, node.state.now_secs());
            assert_eq!(claims.unwrap().sub, client.id);
        }
    }

    // A SIEM reads the audit log on from its checkpoint, on any server.
    let mut seen = Vec::new();
    let mut checkpoint = String::new();
    for (i, node) in [&a, &b, &c, &a].into_iter().enumerate() {
        let name = json!({ "name": format!("Group {i}") });
        let (st, body) = node.call("POST", "/api/v1/groups", name).await;
        assert_eq!(st, StatusCode::CREATED, "{body}");
        let path = format!("/api/v1/siem/pull/admin-audit?limit=100&checkpoint={checkpoint}");
        let (st, body) = node.call("GET", &path, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let page = body["events"].as_array().unwrap();
        seen.extend(page.iter().map(|e| e["seq"].as_u64().unwrap()));
        checkpoint = body["next_checkpoint"].as_str().unwrap().to_owned();
    }
    // The first record is the setup's, from 2023: too old for the stream.
    let every: Vec<u64> = (2..).take(seen.len()).collect();
    assert!(seen.len() >= 4);
    assert_eq!(seen, every, "each record once, in order");
}

#[tokio::test]
async fn files_and_logs_are_shared_encrypted_and_follow_a_key_rotation() {
    let Some(w) = World::new("stores_files").await else {
        return;
    };
    let (a, b) = (w.start().await, w.start().await);
    let tenant = w.tenant.to_string();

    // An evidence pack made on one server, downloaded from the other.
    let packs = "/api/v1/compliance/evidence-packs";
    let (st, job) = a.call("POST", packs, json!({})).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job}");
    let mut info = Value::Null;
    for _ in 0..400 {
        let (st, body) = b.call("GET", packs, Value::Null).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        info = body["items"][0].clone();
        if info.is_object() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let id = info["id"].as_str().expect("the pack is listed");
    let zip = download(&b, &format!("{packs}/{id}/download")).await;
    assert_eq!(zip.len() as u64, info["size"].as_u64().unwrap());
    assert!(zip.starts_with(b"PK"));

    // An export queued on one server, downloaded from the other.
    let export = json!({ "format": "ndjson", "query": "outcome = \"blocked\"" });
    let (st, job) = a.call("POST", "/api/v1/siem/exports", export).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{job}");
    let path = format!("/api/v1/siem/exports/{}", job["id"].as_str().unwrap());
    for _ in 0..400 {
        let (_, body) = b.call("GET", &path, Value::Null).await;
        if body["status"] == "succeeded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (st, link) = b
        .call("POST", &format!("{path}/download-url"), json!({}))
        .await;
    assert_eq!(st, StatusCode::OK, "{link}");
    download(&a, link["url"].as_str().unwrap()).await;

    webhook(&a).await;
    a.state.webhooks.publish(&event(&w, 1), now_ms(&a));
    a.state.save_now().await.unwrap();
    for anonymous in [false, true] {
        let e = elevation(1, anonymous);
        let done = elevation_audit::append(&a.state, &tenant, e, a.state.now_secs()).await;
        done.unwrap().unwrap();
    }
    let ca = json!({
        "organisation": "Example Org", "algorithm": "ecdsa_p256",
        "offline_root_passphrase": "offline-root-ceremony-passphrase-2026",
        "owner": "security@example.org", "issue_tsa_cert": true,
    });
    let ca = serde_json::from_value(ca).unwrap();
    let signing = &a.state.signing_ca;
    signing
        .create_managed_ca(&tenant, ca, a.state.now_secs())
        .unwrap();
    a.state.save_now().await.unwrap();

    // No key and no content can be read in the database.
    let text = dump(&w).await;
    for hidden in [
        "confidential-payload",
        "confidential-user",
        "S-1-5-21-77-1001",
    ] {
        assert!(!text.contains(hidden), "{hidden}");
        assert!(!text.contains(&hex(hidden.as_bytes())), "{hidden}");
    }
    assert!(!text.contains(&hex(&zip[..64])));
    let mut secrets = 0;
    for ((kind, _), body) in a.state.stored_objects().unwrap() {
        if ["installation_key", "oauth_signing_key", "signing_key"].contains(&kind.as_str()) {
            secrets += 1;
            assert!(
                !text.contains(std::str::from_utf8(&body).unwrap()),
                "{kind}"
            );
            assert!(!text.contains(&hex(&body)), "{kind}");
        }
    }
    assert!(secrets >= 5, "{secrets}");
    // Nor in an answer.
    for path in ["/.well-known/jwks.json", "/api/v1/signing/ca"] {
        let (_, body) = b.call("GET", path, Value::Null).await;
        let body = body.to_string();
        assert!(
            !body.contains("pkcs8") && !body.contains("material"),
            "{body}"
        );
    }

    // A new key encrypts every table again, and then does without the old one.
    let tables = [
        "mgmt_blob",
        "webhook_delivery",
        "elevation_log",
        "elevation_event",
    ];
    let mut both = SoftwareKekProvider::new(KekId::new("test-1").unwrap(), &[7; 32]).unwrap();
    both.rotate(KekId::new("test-2").unwrap(), &[9; 32])
        .unwrap();
    let w = World {
        keys: Arc::new(both),
        ..w
    };
    w.start().await;
    for table in tables {
        let sql = format!("SELECT count(*) FROM palisade.{table} WHERE kek <> 'test-2'");
        assert_eq!(count(&w, &sql).await, 0, "{table}");
    }
    let new = SoftwareKekProvider::new(KekId::new("test-2").unwrap(), &[9; 32]).unwrap();
    let w = World {
        keys: Arc::new(new),
        ..w
    };
    let c = w.start().await;
    assert_eq!(download(&c, &format!("{packs}/{id}/download")).await, zip);
    let report = elevation_audit::verify(&c.state, &tenant).await.unwrap();
    assert!(report.valid && report.checked == 2, "{report:?}");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn download(node: &Node, path: &str) -> Vec<u8> {
    let (st, body) = node.raw("GET", path).await;
    assert_eq!(st, StatusCode::OK, "{path}");
    body
}

/// A change to a store that only grows writes the entries that changed, and
/// two servers agree on the result.
#[tokio::test]
async fn alerts_are_saved_one_by_one_and_shared() {
    let Some(w) = World::new("stores_alerts").await else {
        return;
    };
    let (a, b) = (w.start().await, w.start().await);
    let now = a.state.now_secs();
    let rule = json!({
        "id": "blocked", "name": "Blocked", "mode": "active", "severity": "high",
        "match": "outcome = \"blocked\"",
    });
    let (st, body) = a.call("POST", "/api/v1/alert-rules", rule).await;
    assert!(st.is_success(), "{st} {body}");
    let evaluate = |node: Node, hosts: std::ops::Range<usize>| async move {
        let events: Vec<Value> = hosts
            .map(|h| {
                json!({ "event_id": format!("e{h}-{}", uuid7(1)), "ts": now, "outcome": "blocked",
                        "host": { "id": format!("h{h}") } })
            })
            .collect();
        let body = json!({ "events": events });
        let (st, body) = node.call("POST", "/api/v1/alerts/evaluate", body).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        body
    };
    evaluate(a.clone(), 0..200).await;
    // An event field of any length does not get in the way of saving.
    let host = json!({ "id": "x".repeat(9000) });
    let long = json!({ "event_id": "long", "ts": now, "outcome": "blocked", "host": host });
    let body = json!({ "events": [long] });
    let (st, body) = a.call("POST", "/api/v1/alerts/evaluate", body).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    // The same hosts on the other server: no new alerts.
    let again = evaluate(b.clone(), 0..1).await;
    assert_eq!(again["alerts_created"], json!([]), "{again}");
    assert_eq!(again["alerts_updated"].as_array().unwrap().len(), 1);
    let last = "SELECT count(*) FROM palisade.mgmt_object o, palisade.mgmt_head h
                WHERE o.version = h.version AND o.kind = 'alert'";
    assert_eq!(count(&w, last).await, 1, "only the alert that changed");
    let all = format!(
        "SELECT count(*) FROM palisade.mgmt_object WHERE kind = 'alert' AND tenant_id = '{}'",
        pg(w.tenant)
    );
    assert_eq!(count(&w, &all).await, 201);

    a.state.save_now().await.unwrap();
    let c = w.start().await;
    let state = |n: &Node| n.state.stored_objects().unwrap();
    assert_eq!(state(&a), state(&b));
    assert_eq!(state(&a), state(&c));
}
