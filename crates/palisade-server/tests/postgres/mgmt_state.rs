//! Durable management state (ADR 0023): restarts, two servers, failures.
use crate::pg_fixture::*;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::{TenantId, Uuid7};
use palisade_proto::secrets::envelope::{KekId, KekProvider, SoftwareKekProvider};
use palisade_server::db::Database;
use palisade_server::mgmt::{MgmtState, pg_create_break_glass_admin, routes};
use palisade_server::token::{CreateTokenRequest, MemoryTokenStore, TokenStore};
use serde_json::{Value, json};
use sqlx::types::Uuid;
use sqlx::{Connection as _, Executor as _};
use std::sync::Arc;
use tower::ServiceExt as _;

const PASSWORD: &str = "strong-palisade-bootstrap-pass";

pub(super) struct World {
    pub(super) f: Fixture,
    pub(super) tenant: Uuid7,
    pub(super) keys: Arc<dyn KekProvider>,
    pub(super) tokens: Arc<MemoryTokenStore>,
    pub(super) bearer: String,
}

#[derive(Clone)]
pub(super) struct Node {
    pub(super) state: MgmtState,
    app: Router,
    pub(super) bearer: String,
}

impl World {
    /// A database with the tenant and first administrator that the setup
    /// commands make.
    pub(super) async fn new(tag: &str) -> Option<Self> {
        let f = Fixture::new(tag).await?;
        f.migrate().await;
        let tenant = uuid7(0xa);
        seed(&f, pg(uuid7(1)), pg(tenant), id(0xa1), "org-a").await;
        let db = Database::connect_runtime(&f.settings).unwrap();
        pg_create_break_glass_admin(
            &db,
            tenant,
            "breakglass",
            "bg@example.test",
            "Break Glass",
            PASSWORD,
            1_700_000_000,
        )
        .await
        .unwrap();
        db.close().await;
        // `create-admin` without `--tenant` finds the root.
        let db = Database::connect_runtime(&f.settings).unwrap();
        let root = palisade_server::mgmt::pg_root_tenant(&db).await.unwrap();
        assert_eq!(root, Some(uuid7(1)));
        db.close().await;
        let keys = SoftwareKekProvider::new(KekId::new("test-1").unwrap(), &[7; 32]).unwrap();
        let tokens = Arc::new(MemoryTokenStore::default());
        let token = tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(tenant),
                    env: "test".to_owned(),
                    scopes: vec!["*".to_owned()],
                    description: "test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                palisade_proto::pki::Clock::now(&palisade_proto::pki::SystemClock),
            )
            .unwrap();
        Some(Self {
            f,
            tenant,
            keys: Arc::new(keys),
            tokens,
            bearer: format!("Bearer {}", token.token.expose()),
        })
    }

    pub(super) async fn try_start(&self) -> Result<Node, palisade_server::db::DbError> {
        let db = Database::connect_runtime(&self.f.settings).unwrap();
        let tokens = Arc::clone(&self.tokens) as Arc<dyn TokenStore>;
        let mut state = MgmtState::production(tokens, Some(db), None);
        state.attach_persistence(Arc::clone(&self.keys)).await?;
        Ok(Node {
            app: routes::router(state.clone()),
            state,
            bearer: self.bearer.clone(),
        })
    }

    pub(super) async fn start(&self) -> Node {
        self.try_start().await.unwrap()
    }

    /// Runs SQL as the owner of the server's database cluster.
    pub(super) async fn sql(&self, statement: String) {
        let mut conn = admin(&db_url(&self.f.admin_url, &self.f.database)).await;
        conn.execute(sqlx::AssertSqlSafe(statement)).await.unwrap();
        conn.close().await.unwrap();
    }
}

pub(super) fn pg(id: Uuid7) -> Uuid {
    Uuid::from_bytes(*id.as_bytes())
}

/// A valid UUIDv7 ending in `n`.
pub(super) fn uuid7(n: u8) -> Uuid7 {
    format!("01890a5d-ac96-774b-bcce-b302099a80{n:02x}")
        .parse()
        .unwrap()
}

impl Node {
    async fn send(&self, req: Request<Body>) -> (StatusCode, Vec<String>, Value) {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let cookies = res
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 24)
            .await
            .unwrap();
        (
            status,
            cookies,
            serde_json::from_slice(&bytes).unwrap_or_default(),
        )
    }

    pub(super) async fn call(&self, method: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, &self.bearer)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, _, body) = self.send(req).await;
        (status, body)
    }

    pub(super) async fn raw(&self, method: &str, path: &str) -> (StatusCode, Vec<u8>) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, &self.bearer)
            .body(Body::empty())
            .unwrap();
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), 1 << 26)
            .await
            .unwrap();
        (status, body.to_vec())
    }

    /// Signs in and returns the cookie header and the CSRF token.
    async fn login(&self, tenant: Uuid7, extra: Value) -> (StatusCode, String, String) {
        let mut body = json!({
            "tenant_id": tenant.to_string(), "username": "breakglass", "password": PASSWORD,
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let req = Request::post("/api/v1/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, cookies, body) = self.send(req).await;
        let csrf = body["csrf_token"].as_str().unwrap_or_default().to_owned();
        (status, cookies.join("; "), csrf)
    }

    async fn with_session(
        &self,
        method: &str,
        path: &str,
        (cookies, csrf): (&str, &str),
        body: Value,
    ) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookies)
            .header("x-palisade-csrf", csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, _, body) = self.send(req).await;
        (status, body)
    }

    async fn group_names(&self) -> Vec<String> {
        let (status, body) = self
            .call("GET", "/api/v1/groups?limit=500", Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let items = body["items"].as_array().or(body.as_array()).unwrap();
        items
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn a_restart_keeps_every_change() {
    let Some(w) = World::new("state_restart").await else {
        return;
    };
    let a = w.start().await;
    let (st, cookies, csrf) = a.login(w.tenant, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let session = (cookies.as_str(), csrf.as_str());
    let (st, group) = a
        .call("POST", "/api/v1/groups", json!({"name": "Kept"}))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{group}");
    let (st, policy) = a
        .call("POST", "/api/v1/policies", json!({"name": "Kept policy"}))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{policy}");
    // Turn MFA on for the only account.
    let (st, enrol) = a
        .with_session(
            "POST",
            "/api/v1/auth/mfa/enrol",
            session,
            json!({"label": "phone"}),
        )
        .await;
    assert!(st.is_success(), "{st} {enrol}");
    a.state.save_now().await.unwrap();
    let before = a.state.stored_objects().unwrap();

    // No clean shutdown: `a` is simply not used again.
    let b = w.start().await;
    let after = b.state.stored_objects().unwrap();
    let missing: Vec<_> = before
        .iter()
        .filter(|(k, v)| after.get(k) != Some(v))
        .collect();
    assert!(
        missing.is_empty(),
        "{:?}",
        missing.iter().map(|m| m.0).collect::<Vec<_>>()
    );
    assert!(b.group_names().await.contains(&"Kept".to_owned()));
    let (st, me) = b
        .with_session("GET", "/api/v1/auth/sessions", session, Value::Null)
        .await;
    assert_eq!(st, StatusCode::OK, "the session survives: {me}");

    // The TOTP secret is encrypted, so a database dump does not hold it.
    let secret = enrol["secret_base32"]
        .as_str()
        .expect("the enrolment shows the secret once")
        .to_owned();
    let mut conn = admin(&db_url(&w.f.admin_url, &w.f.database)).await;
    let dump: Vec<(String,)> = sqlx::query_as("SELECT o::text FROM palisade.mgmt_object o")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert!(dump.len() > 5);
    assert!(dump.iter().all(|(row,)| !row.contains(&secret)));
    let (readable,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM palisade.mgmt_object
         WHERE kind IN ('user', 'mfa_factor', 'session', 'override_key') AND doc IS NOT NULL",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(readable, 0);
}

#[tokio::test]
async fn a_second_server_applies_changes_from_the_next_request() {
    let Some(w) = World::new("state_two").await else {
        return;
    };
    let (a, b) = (w.start().await, w.start().await);
    let (st, cookies, csrf) = a.login(w.tenant, json!({})).await;
    assert_eq!(st, StatusCode::OK);
    let session = (cookies.as_str(), csrf.as_str());
    let whoami = "/api/v1/auth/sessions";
    let (st, _) = b.with_session("GET", whoami, session, Value::Null).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "signed in on one server, known to the other"
    );
    let (st, body) = a
        .with_session("POST", "/api/v1/auth/logout", session, json!({}))
        .await;
    assert!(st.is_success(), "{st} {body}");
    let (st, _) = b.with_session("GET", whoami, session, Value::Null).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "signed out everywhere at once"
    );

    // Both servers change the same tenant at the same time.
    let mut creates = tokio::task::JoinSet::new();
    for i in 0..20 {
        let node = if i % 2 == 0 { a.clone() } else { b.clone() };
        creates.spawn(async move {
            let body = json!({"name": format!("Group {i}")});
            node.call("POST", "/api/v1/groups", body).await
        });
    }
    while let Some(done) = creates.join_next().await {
        let (st, body) = done.unwrap();
        assert_eq!(st, StatusCode::CREATED, "{body}");
    }
    for node in [&a, &b] {
        let names = node.group_names().await;
        for i in 0..20 {
            assert!(names.contains(&format!("Group {i}")), "{i} in {names:?}");
        }
    }
    assert_eq!(
        a.state.stored_objects().unwrap(),
        b.state.stored_objects().unwrap()
    );
}

#[tokio::test]
async fn a_change_and_its_audit_record_are_kept_together_or_not_at_all() {
    let Some(w) = World::new("state_atomic").await else {
        return;
    };
    let a = w.start().await;
    w.sql(
        "CREATE FUNCTION palisade.refuse() RETURNS trigger LANGUAGE plpgsql AS
         $$ BEGIN RAISE EXCEPTION 'refused'; END $$"
            .to_owned(),
    )
    .await;
    for table in ["admin_audit", "mgmt_object"] {
        w.sql(format!(
            "CREATE TRIGGER refuse BEFORE INSERT ON palisade.{table}
             FOR EACH ROW EXECUTE FUNCTION palisade.refuse()"
        ))
        .await;
        let (st, body) = a
            .call("POST", "/api/v1/groups", json!({"name": "Half made"}))
            .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{table}: {body}");
        w.sql(format!("DROP TRIGGER refuse ON palisade.{table}"))
            .await;
        assert!(!a.group_names().await.contains(&"Half made".to_owned()));
        let (_, audit) = a.call("GET", "/api/v1/audit", Value::Null).await;
        assert!(!audit.to_string().contains("Half made"), "{audit}");
    }
    let (st, _) = a
        .call("POST", "/api/v1/groups", json!({"name": "Whole"}))
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(a.group_names().await.contains(&"Whole".to_owned()));
    let (_, audit) = a.call("GET", "/api/v1/audit", Value::Null).await;
    assert!(audit.to_string().contains("Whole"), "{audit}");
}

#[tokio::test]
async fn without_the_database_nothing_is_served_from_memory() {
    let Some(w) = World::new("state_down").await else {
        return;
    };
    let a = w.start().await;
    a.state.database.as_ref().unwrap().close().await;
    for method in ["GET", "POST"] {
        let (st, body) = a
            .call(method, "/api/v1/groups", json!({"name": "Offline"}))
            .await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{method}: {body}");
    }
}

#[tokio::test]
async fn damaged_or_moved_state_stops_the_server_from_starting() {
    let Some(w) = World::new("state_damaged").await else {
        return;
    };
    let a = w.start().await;
    a.call("POST", "/api/v1/groups", json!({"name": "Fine"}))
        .await;
    w.sql("UPDATE palisade.mgmt_object SET doc = '{}' WHERE kind = 'group'".to_owned())
        .await;
    let error = w.try_start().await.err().unwrap().to_string();
    assert!(error.contains("kind `group`"), "{error}");

    w.sql("DELETE FROM palisade.mgmt_object WHERE kind = 'group'".to_owned())
        .await;

    // A new key with the old one beside it encrypts everything again...
    let mut both = SoftwareKekProvider::new(KekId::new("test-1").unwrap(), &[7; 32]).unwrap();
    both.rotate(KekId::new("test-2").unwrap(), &[9; 32])
        .unwrap();
    let w = World {
        keys: Arc::new(both),
        ..w
    };
    w.start().await;
    // ...so afterwards the new key is enough.
    let new = SoftwareKekProvider::new(KekId::new("test-2").unwrap(), &[9; 32]).unwrap();
    let w = World {
        keys: Arc::new(new),
        ..w
    };
    w.start().await;

    // A wrong key is an error, not an empty account list.
    let wrong = SoftwareKekProvider::new(KekId::new("test-2").unwrap(), &[8; 32]).unwrap();
    let w = World {
        keys: Arc::new(wrong),
        ..w
    };
    let error = w.try_start().await.err().unwrap().to_string();
    assert!(error.contains("management.kek_file"), "{error}");
}

/// The documented first setup: migrate, `create-admin` with a new tenant ID,
/// start, sign in.
#[tokio::test]
async fn the_first_administrator_brings_the_first_tenant() {
    let Some(f) = Fixture::new("state_first").await else {
        return;
    };
    f.migrate().await;
    let db = Database::connect_runtime(&f.settings).unwrap();
    let create = |tenant, name: &'static str| {
        pg_create_break_glass_admin(
            &db,
            tenant,
            name,
            "bg@example.test",
            "First",
            PASSWORD,
            1_700_000_000,
        )
    };
    create(uuid7(1), "breakglass").await.unwrap();
    let error = create(uuid7(2), "second").await.unwrap_err().to_string();
    assert!(error.contains("does not exist"), "{error}");

    let mut state = MgmtState::production(Arc::new(MemoryTokenStore::default()), Some(db), None);
    let keys = SoftwareKekProvider::generate(KekId::new("test-1").unwrap()).unwrap();
    state.attach_persistence(Arc::new(keys)).await.unwrap();
    assert_eq!(state.root_tenant_id, uuid7(1));
    let node = Node {
        app: routes::router(state.clone()),
        state,
        bearer: String::new(),
    };
    let (st, ..) = node.login(uuid7(1), json!({})).await;
    assert_eq!(st, StatusCode::OK);
}
