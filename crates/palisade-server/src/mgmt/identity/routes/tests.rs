//! Route tests for identity integration (#204): admin CRUD with redaction
//! and RBAC, the full OIDC code+PKCE flow against a fake IdP, SAML ACS with
//! replay detection, SCIM provisioning and deprovisioning, role-mapping
//! preview, and SSO policy.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::Request;
use base64::Engine as _;
use palisade_proto::events::{TenantId, Timestamp};
use palisade_proto::pki::Clock;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::super::net::fake::FakeFetch;
use super::super::saml::test_support::{self as st, TestIdp};
use super::super::{IdentityStore, SecretBinding, SecretPurpose, SecretResolver};
use super::*;
use crate::mgmt::rbac::{RoleBinding, RoleScope, ScopeKind};
use crate::token::CreateTokenRequest;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;
const ISS: &str = "https://idp.example.test/realms/palisade";

#[derive(Debug)]
struct TestClock(Mutex<i64>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(*self.0.lock().unwrap() * 1_000_000).unwrap()
    }
}

/// A fake process environment holding `PALISADE_*` variables, resolved
/// through the production [`super::super::EnvSecretResolver`] scoping, so
/// tests exercise the real tenant and purpose namespace.
#[derive(Debug, Default)]
struct MapSecrets(Mutex<BTreeMap<String, Vec<u8>>>);

impl MapSecrets {
    fn set_env(&self, var: &str, value: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .insert(var.to_owned(), value.to_vec());
    }

    /// Provisions `name` for `tenant` and `purpose` the way an operator
    /// would (`PALISADE_IDP_<TENANT>_<PURPOSE>_<NAME>`).
    fn provision(&self, tenant: &str, purpose: SecretPurpose, name: &str, value: &[u8]) {
        let b = SecretBinding {
            tenant_id: tenant,
            purpose,
            name,
        };
        self.set_env(
            &format!("PALISADE_{}", b.server_secret_name().unwrap()),
            value,
        );
    }
}

impl SecretResolver for MapSecrets {
    fn resolve(&self, binding: &SecretBinding<'_>) -> Option<crate::secret::Secret<Vec<u8>>> {
        let env = self.0.lock().unwrap().clone();
        super::super::EnvSecretResolver::resolve_with_env(binding, |k| {
            env.get(k).map(|v| String::from_utf8_lossy(v).into_owned())
        })
    }
}

struct Harness {
    state: MgmtState,
    app: Router,
    fetch: Arc<FakeFetch>,
    secrets: Arc<MapSecrets>,
    clock: Arc<TestClock>,
    admin_token: String,
}

const NOW: i64 = 1_780_000_000;

fn harness() -> Harness {
    let clock = Arc::new(TestClock(Mutex::new(NOW)));
    let mut state = MgmtState::new(
        super::super::super::auth::Argon2Params::for_tests(),
        Arc::new(crate::token::MemoryTokenStore::default()),
        None,
        None,
        clock.clone(),
    );
    let fetch = Arc::new(FakeFetch::default());
    let secrets = Arc::new(MapSecrets::default());
    state.identity = Arc::new(IdentityStore::new(fetch.clone(), secrets.clone()));
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec!["*".to_owned()],
                description: "admin".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    let admin_token = format!("Bearer {}", issued.token.expose());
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
    let app = crate::http::apply_stack(
        super::super::super::routes::router(state.clone()),
        &settings,
    );
    Harness {
        state,
        app,
        fetch,
        secrets,
        clock,
        admin_token,
    }
}

impl Harness {
    fn set_now(&self, t: i64) {
        *self.clock.0.lock().unwrap() = t;
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, headers, body)
    }

    async fn admin(&self, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, &self.admin_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let (s, _, v) = self.send(req).await;
        (s, v)
    }

    async fn scim(
        &self,
        token: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/scim+json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
            .unwrap();
        let (s, _, v) = self.send(req).await;
        (s, v)
    }

    fn tenant(&self) -> String {
        self.state.root_tenant_id.to_string()
    }
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            c.strip_prefix(&format!("{name}="))
                .map(|r| r.split(';').next().unwrap_or("").to_owned())
        })
}

fn query_of(url: &str) -> BTreeMap<String, String> {
    form_urlencoded::parse(url.split_once('?').unwrap().1.as_bytes())
        .into_owned()
        .collect()
}

// ---------------------------------------------------------------------------
// Admin CRUD
// ---------------------------------------------------------------------------

fn oidc_body(name: &str, id_hint: &str) -> Value {
    json!({
        "name": name,
        "kind": "oidc",
        "jit_provisioning": true,
        "issuer": ISS,
        "client_id": "palisade",
        "client_auth": "client_secret_basic",
        "client_secret_ref": { "name": "OIDC_SECRET" },
        "redirect_uri": format!("https://palisade.example.test/api/v1/sso/oidc/{id_hint}/callback"),
        "groups_claim": "groups"
    })
}

#[tokio::test]
async fn connection_crud_redacts_secrets_and_audits() {
    let h = harness();
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(oidc_body("Corp", "x")),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    assert_eq!(v["client_secret_ref"]["name"], "OIDC_SECRET");

    let (s, v) = h.admin("GET", "/api/v1/identity/connections", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["items"].as_array().unwrap().len(), 1);

    // Plaintext secrets are not accepted in configuration at all.
    let mut bad = oidc_body("Bad", "y");
    bad["client_secret_ref"] = Value::Null;
    bad["client_secret"] = json!("hunter2");
    let (s, _) = h
        .admin("POST", "/api/v1/identity/connections", Some(bad))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let mut upd = oidc_body("Corp renamed", "x");
    upd["enabled"] = json!(false);
    let (s, v) = h
        .admin(
            "PUT",
            &format!("/api/v1/identity/connections/{id}"),
            Some(upd),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["enabled"], false);

    let (s, _) = h
        .admin(
            "DELETE",
            &format!("/api/v1/identity/connections/{id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = h
        .admin("GET", &format!("/api/v1/identity/connections/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let actions: Vec<String> = h
        .state
        .audit
        .list(&h.tenant(), None, 10_000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    for a in [
        "identity.connection.created",
        "identity.connection.updated",
        "identity.connection.deleted",
    ] {
        assert!(
            actions.iter().any(|x| x == a),
            "missing audit {a}: {actions:?}"
        );
    }
}

#[tokio::test]
async fn ssrf_blocked_discovery_never_redirects_to_idp() {
    let h = harness();
    let mut body = oidc_body("Internal", "x");
    body["issuer"] = json!("http://169.254.169.254/latest");
    let (s, _) = h
        .admin("POST", "/api/v1/identity/connections", Some(body))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}

// ---------------------------------------------------------------------------
// OIDC end-to-end
// ---------------------------------------------------------------------------

struct FakeOp {
    pair: EcdsaKeyPair,
}

impl FakeOp {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self {
            pair: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
        }
    }

    fn install(&self, fetch: &FakeFetch, issuer: &str) {
        fetch.set(
            &format!("{issuer}/.well-known/openid-configuration"),
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/auth"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/certs"),
                "code_challenge_methods_supported": ["S256"]
            })
            .to_string(),
        );
        let pt = self.pair.public_key().as_ref();
        fetch.set(
            &format!("{issuer}/certs"),
            json!({ "keys": [{
                "kty": "EC", "kid": "k1", "use": "sig", "alg": "ES256", "crv": "P-256",
                "x": B64URL.encode(&pt[1..33]), "y": B64URL.encode(&pt[33..65])
            }]})
            .to_string(),
        );
    }

    fn id_token(&self, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            B64URL.encode(json!({"alg":"ES256","kid":"k1"}).to_string()),
            B64URL.encode(claims.to_string())
        );
        let sig = self
            .pair
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", B64URL.encode(sig.as_ref()))
    }
}

async fn create_oidc(h: &Harness) -> String {
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(oidc_body("Corp", "x")),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    h.secrets.provision(
        &h.tenant(),
        SecretPurpose::OidcClientSecret,
        "OIDC_SECRET",
        b"s3cret",
    );
    v["id"].as_str().unwrap().to_owned()
}

async fn start_login(
    h: &Harness,
    id: &str,
    extra: &str,
    cookie: Option<&str>,
) -> (String, BTreeMap<String, String>) {
    let mut req = Request::get(format!("/api/v1/sso/{id}/login{extra}"));
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let (s, hdrs, v) = h.send(req.body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    let loc = hdrs[header::LOCATION].to_str().unwrap().to_owned();
    (
        cookie_value(&hdrs, SSO_BINDING_COOKIE).unwrap(),
        query_of(&loc),
    )
}

async fn callback(
    h: &Harness,
    id: &str,
    state_key: &str,
    binding: &str,
) -> (StatusCode, HeaderMap, Value) {
    h.send(
        Request::get(format!(
            "/api/v1/sso/oidc/{id}/callback?code=c1&state={state_key}"
        ))
        .header(header::COOKIE, format!("{SSO_BINDING_COOKIE}={binding}"))
        .body(Body::empty())
        .unwrap(),
    )
    .await
}

fn std_claims(nonce: &str, now: i64) -> Value {
    json!({
        "iss": ISS, "aud": "palisade", "sub": "op-user-1", "nonce": nonce,
        "iat": now, "exp": now + 300, "auth_time": now,
        "email": "ada@example.test", "name": "Ada", "groups": ["palisade-admins"]
    })
}

#[tokio::test]
async fn oidc_login_with_pkce_maps_groups_to_roles_and_blocks_replay() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let id = create_oidc(&h).await;
    let (s, v) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{
                "source": "oidc_claim", "match": { "claim": "groups", "value": "palisade-admins" },
                "roles": ["Auditor"]
            }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (binding, q) = start_login(&h, &id, "", None).await;
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["client_id"], "palisade");
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );

    let (s, hdrs, v) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    assert!(cookie_value(&hdrs, "__Host-palisade_session").is_some());

    // Token request carried the PKCE verifier and Basic client auth, and the
    // verifier matches the challenge sent to the browser.
    let reqs = h.fetch.requests.lock().unwrap().clone();
    let token_req = reqs.iter().find(|r| r.url.ends_with("/token")).unwrap();
    let form: BTreeMap<String, String> =
        form_urlencoded::parse(token_req.form_body.as_ref().unwrap().as_bytes())
            .into_owned()
            .collect();
    assert_eq!(
        oidc::pkce_challenge(&form["code_verifier"]),
        q["code_challenge"]
    );
    assert!(
        token_req
            .authorization
            .as_ref()
            .unwrap()
            .starts_with("Basic ")
    );

    // JIT user exists with an IdP-sourced Auditor binding.
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "ada@example.test")
        .unwrap();
    let bindings = h.state.rbac.bindings_for_principal(&user.id);
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].source, BindingSource::Idp);
    let actions: Vec<String> = h
        .state
        .audit
        .list(&h.tenant(), None, 10_000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert!(actions.iter().any(|a| a == "admin.login.success"));

    // The state is single use: replaying the callback fails.
    let (s, _, _) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn oidc_callback_rejects_cross_browser_bad_nonce_and_disallowed_domain() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let id = create_oidc(&h).await;

    // Different browser (binding cookie mismatch). A valid token response is
    // installed, so only the cookie check can reject this; it must reject
    // before any token request is sent.
    let (_, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let token_requests = |h: &Harness| {
        h.fetch
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.url.ends_with("/token"))
            .count()
    };
    let before = token_requests(&h);
    let (s, _, _) = callback(&h, &id, &q["state"], "attacker-cookie").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(
        token_requests(&h),
        before,
        "no token request without the binding"
    );
    // Control: the matching browser completes the same kind of flow.
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (s, _, v) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "ada@example.test")
        .unwrap();
    assert!(h.state.auth.delete_user(&user.id, NOW));

    // Wrong nonce.
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims("other", NOW)) }).to_string(),
    );
    let (s, _, _) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Domain allowlist.
    let (s, v) = h
        .admin(
            "PUT",
            "/api/v1/identity/sso-policy",
            Some(json!({ "sso_required": false, "allowed_email_domains": ["corp.test"], "idle_timeout_mins": 15, "absolute_timeout_mins": 720 })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (s, _, _) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(
        h.state
            .auth
            .find_user(&h.tenant(), "ada@example.test")
            .is_none()
    );
    let failures = h
        .state
        .audit
        .list(&h.tenant(), None, 10_000)
        .into_iter()
        .filter(|e| e.action == "admin.login.failure")
        .count();
    assert!(failures >= 3);
}

#[tokio::test]
async fn oidc_step_up_refreshes_auth_time_of_the_bound_session() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let id = create_oidc(&h).await;
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (_, hdrs, _) = callback(&h, &id, &q["state"], &binding).await;
    let sess = cookie_value(&hdrs, "__Host-palisade_session").unwrap();
    let csrf = cookie_value(&hdrs, "__Host-palisade_csrf").unwrap();
    let cookie = format!("__Host-palisade_session={sess}; __Host-palisade_csrf={csrf}");

    // 20 minutes later (session idle is 30 min by default), step up.
    let later = NOW + 1200;
    h.set_now(later);
    let (binding2, q2) = start_login(&h, &id, "?step_up=1", Some(&cookie)).await;
    assert_eq!(q2["prompt"], "login");
    assert_eq!(q2["max_age"], "0");
    let mut claims = std_claims(&q2["nonce"], later);
    claims["auth_time"] = json!(later);
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&claims) }).to_string(),
    );
    let (s, _, v) = h
        .send(
            Request::get(format!(
                "/api/v1/sso/oidc/{id}/callback?code=c2&state={}",
                q2["state"]
            ))
            .header(
                header::COOKIE,
                format!("{cookie}; {SSO_BINDING_COOKIE}={binding2}"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "ada@example.test")
        .unwrap();
    let s = h.state.auth.list_user_sessions(&user.id);
    assert_eq!(s.len(), 1, "step-up must not mint a second session");
    assert_eq!(s[0].auth_time_secs, later);
}

// ---------------------------------------------------------------------------
// SAML end-to-end
// ---------------------------------------------------------------------------

#[tokio::test]
async fn saml_acs_sp_initiated_login_then_replay_is_rejected() {
    let h = harness();
    let idp = TestIdp::new();
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({
                "name": "SAML IdP", "kind": "saml", "jit_provisioning": true,
                "idp_entity_id": st::IDP_ENTITY, "idp_sso_url": "https://idp.example.test/sso",
                "idp_signing_certs": [idp.cert_b64], "sp_entity_id": st::SP_ENTITY, "acs_url": st::ACS
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (s, _) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{ "source": "saml_attribute", "match": { "claim": "groups", "value": "ops" }, "roles": ["Helpdesk"] }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    let (binding, q) = start_login(&h, &id, "", None).await;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(q["SAMLRequest"].as_bytes())
        .unwrap();
    let req_xml = miniz_oxide::inflate::decompress_to_vec(&raw).unwrap();
    let req_doc = super::super::xml::parse(&req_xml).unwrap();
    let req_id = req_doc.attr(0, "ID").unwrap().to_owned();

    let assertion = idp.sign(
        &st::assertion("_a1", NOW, Some(&req_id), "bob@example.test", &["ops"]),
        "_a1",
    );
    let response_b64 = base64::engine::general_purpose::STANDARD.encode(st::response(
        &assertion,
        NOW,
        Some(&req_id),
    ));
    let form: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &response_b64)
        .append_pair("RelayState", &q["RelayState"])
        .finish();
    let post = |body: String, cookie: String| {
        Request::post(format!("/api/v1/sso/saml/{id}/acs"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, cookie)
            .body(Body::from(body))
            .unwrap()
    };
    let (s, hdrs, v) = h
        .send(post(
            form.clone(),
            format!("{SSO_BINDING_COOKIE}={binding}"),
        ))
        .await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    assert!(cookie_value(&hdrs, "__Host-palisade_session").is_some());
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "bob@example.test")
        .unwrap();
    assert_eq!(h.state.rbac.bindings_for_principal(&user.id).len(), 1);

    // Replaying the same response (even with a fresh flow) is refused: the
    // request ID no longer matches, and the assertion ID is in the cache.
    let (binding2, q2) = start_login(&h, &id, "", None).await;
    let replay: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLResponse", &response_b64)
        .append_pair("RelayState", &q2["RelayState"])
        .finish();
    let (s, _, _) = h
        .send(post(replay, format!("{SSO_BINDING_COOKIE}={binding2}")))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Unsolicited (IdP-initiated) is off by default.
    let unsolicited = idp.sign(
        &st::assertion("_a2", NOW, None, "bob@example.test", &[]),
        "_a2",
    );
    let body: String = form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "SAMLResponse",
            &base64::engine::general_purpose::STANDARD.encode(st::response(
                &unsolicited,
                NOW,
                None,
            )),
        )
        .finish();
    let (s, _, _) = h.send(post(body, String::new())).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // SP metadata is public and well-formed.
    let (s, _, v) = h
        .send(
            Request::get(format!("/api/v1/sso/saml/{id}/metadata"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v.as_str().unwrap().contains(st::ACS));
}

// ---------------------------------------------------------------------------
// SCIM
// ---------------------------------------------------------------------------

async fn scim_setup(h: &Harness) -> (String, String) {
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({ "name": "SCIM", "kind": "scim", "enabled": true })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    let (s, v) = h
        .admin(
            "POST",
            &format!("/api/v1/identity/connections/{id}/scim-token"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["token"].as_str().unwrap().to_owned();
    // The token is never shown again.
    let (_, v) = h
        .admin("GET", &format!("/api/v1/identity/connections/{id}"), None)
        .await;
    assert_eq!(v["scim_token_configured"], true);
    assert!(!v.to_string().contains(&token));
    (id, token)
}

#[tokio::test]
async fn scim_requires_its_own_bearer_token() {
    let h = harness();
    let (_, token) = scim_setup(&h).await;
    let (s, _) = h.scim("pscim_wrong", "GET", "/scim/v2/Users", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // The admin API token is not a SCIM token.
    let req = Request::get("/scim/v2/Users")
        .header(header::AUTHORIZATION, &h.admin_token)
        .body(Body::empty())
        .unwrap();
    assert_eq!(h.send(req).await.0, StatusCode::UNAUTHORIZED);
    let (s, v) = h
        .scim(&token, "GET", "/scim/v2/ServiceProviderConfig", None)
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["patch"]["supported"], true);
    for p in ["/scim/v2/ResourceTypes", "/scim/v2/Schemas"] {
        assert_eq!(h.scim(&token, "GET", p, None).await.0, StatusCode::OK);
    }
}

#[tokio::test]
async fn scim_user_lifecycle_and_deactivation_revokes_sessions_immediately() {
    let h = harness();
    let (_, token) = scim_setup(&h).await;
    let (s, v) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "schemas": [scim::USER_SCHEMA], "userName": "carol@example.test", "externalId": "ext-1",
                         "name": { "givenName": "Carol", "familyName": "K" } })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let uid = v["id"].as_str().unwrap().to_owned();
    assert_eq!(v["displayName"], "Carol K");

    // Duplicate userName.
    let (s, v) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "carol@example.test" })),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["scimType"], "uniqueness");

    // Filters.
    let (s, v) = h
        .scim(
            &token,
            "GET",
            "/scim/v2/Users?filter=userName%20eq%20%22CAROL%40example.test%22",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["totalResults"], 1);
    let (_, v) = h
        .scim(
            &token,
            "GET",
            "/scim/v2/Users?filter=externalId%20sw%20%22ext%22",
            None,
        )
        .await;
    assert_eq!(v["totalResults"], 1);
    let (s, v) = h
        .scim(
            &token,
            "GET",
            "/scim/v2/Users?filter=userName%20gt%20%22a%22",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["scimType"], "invalidFilter");

    // Give the user a live session, then deactivate via PATCH.
    let sid = h.state.next_id();
    h.state
        .auth
        .issue_sso_session(
            &uid,
            AuthMethod::Oidc,
            NOW,
            "127.0.0.1",
            "ua",
            900,
            3600,
            sid,
            NOW,
        )
        .unwrap();
    assert!(!h.state.auth.list_user_sessions(&uid)[0].revoked);
    let (s, v) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Users/{uid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "replace", "path": "active", "value": false }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["active"], false);
    // Revoked synchronously (acceptance criterion: within 60 s).
    assert!(h.state.auth.list_user_sessions(&uid)[0].revoked);
    let actions: Vec<String> = h
        .state
        .audit
        .list(&h.tenant(), None, 10_000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert!(actions.iter().any(|a| a == "admin.session.revoked"));

    // PUT reactivates; DELETE removes.
    let (s, v) = h
        .scim(
            &token,
            "PUT",
            &format!("/scim/v2/Users/{uid}"),
            Some(json!({ "userName": "carol@example.test", "active": true })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["active"], true);
    let (s, _) = h
        .scim(&token, "DELETE", &format!("/scim/v2/Users/{uid}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        h.scim(&token, "GET", &format!("/scim/v2/Users/{uid}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn scim_groups_drive_role_mapping_and_cannot_touch_other_connections() {
    let h = harness();
    let (_, token) = scim_setup(&h).await;
    let (s, _) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{ "source": "scim_group", "match": { "value": "Approvers" }, "roles": ["Auditor"] }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, u) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "dan@example.test" })),
        )
        .await;
    let uid = u["id"].as_str().unwrap().to_owned();

    let (s, g) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Groups",
            Some(json!({ "schemas": [scim::GROUP_SCHEMA], "displayName": "Approvers" })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{g}");
    let gid = g["id"].as_str().unwrap().to_owned();
    assert!(h.state.rbac.bindings_for_principal(&uid).is_empty());

    let (s, g) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "add", "path": "members", "value": [{ "value": uid }] }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{g}");
    let b = h.state.rbac.bindings_for_principal(&uid);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].source, BindingSource::Scim);
    assert_eq!(
        h.state
            .identity
            .approver_group_members(&h.tenant(), "Approvers")
            .len(),
        1
    );

    // Preview shows the same outcome.
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/role-mappings/preview",
            Some(json!({ "user_id": uid })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    // Rules store the canonical role ID.
    assert_eq!(v["grants"][0]["role"], "builtin:auditor");

    let (s, _) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "remove", "path": format!("members[value eq \"{uid}\"]") }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.rbac.bindings_for_principal(&uid).is_empty());

    // Unknown members are refused; a second connection cannot see this group.
    let (s, _) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Groups",
            Some(json!({ "displayName": "X", "members": [{ "value": "nope" }] })),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({ "name": "SCIM2", "kind": "scim", "enabled": true })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t2) = h
        .admin(
            "POST",
            &format!(
                "/api/v1/identity/connections/{}/scim-token",
                v["id"].as_str().unwrap()
            ),
            None,
        )
        .await;
    let t2 = t2["token"].as_str().unwrap();
    assert_eq!(
        h.scim(t2, "GET", &format!("/scim/v2/Groups/{gid}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.scim(t2, "GET", &format!("/scim/v2/Users/{uid}"), None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        h.scim(&token, "DELETE", &format!("/scim/v2/Groups/{gid}"), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
}

// ---------------------------------------------------------------------------
// Directory sync, policy and RBAC
// ---------------------------------------------------------------------------

#[tokio::test]
async fn directory_sync_requires_sids_and_reports_privileged_accounts() {
    let h = harness();
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({ "name": "AD", "kind": "ldap", "urls": ["ldaps://dc1.corp.test"],
                         "bind": { "mode": "simple", "bind_dn": "svc@corp.test", "password_ref": { "name": "AD_BIND" } },
                         "base_dns": ["DC=corp,DC=test"] })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["bind"]["password_ref"]["name"], "AD_BIND");
    let id = v["id"].as_str().unwrap().to_owned();

    let (s, _) = h
        .admin("POST", &format!("/api/v1/identity/connections/{id}/directory-sync"), Some(json!({ "users": [{ "sid": "not-a-sid", "sam_account_name": "x", "enabled": true }] })))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, v) = h
        .admin(
            "POST",
            &format!("/api/v1/identity/connections/{id}/directory-sync"),
            Some(json!({ "full": true, "users": [{ "sid": "S-1-5-21-1-500", "sam_account_name": "adm", "enabled": true, "admin_count": true }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["users"], 1);
    let (_, v) = h
        .admin(
            "GET",
            &format!("/api/v1/identity/connections/{id}/privileged-accounts"),
            None,
        )
        .await;
    assert_eq!(v["items"][0]["sid"], "S-1-5-21-1-500");
    let actions: Vec<String> = h
        .state
        .audit
        .list(&h.tenant(), None, 10_000)
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert!(actions.iter().any(|a| a == "identity.sync.completed"));
}

#[tokio::test]
async fn sso_required_needs_a_connection_and_blocks_local_login() {
    let h = harness();
    let pol =
        json!({ "sso_required": true, "idle_timeout_mins": 15, "absolute_timeout_mins": 720 });
    let (s, _) = h
        .admin("PUT", "/api/v1/identity/sso-policy", Some(pol.clone()))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    create_oidc(&h).await;
    let (s, v) = h
        .admin("PUT", "/api/v1/identity/sso-policy", Some(pol))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let t = h.state.tenants.get(&h.tenant()).unwrap();
    assert!(t.settings.sso_only);
    assert_eq!(t.settings.idle_timeout_mins, 15);
    let (_, v) = h.admin("GET", "/api/v1/identity/sso-policy", None).await;
    assert_eq!(v["sso_required"], true);
}

#[tokio::test]
async fn role_mapping_changes_respect_grant_ceiling() {
    let h = harness();
    let user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "lim".into(),
            "lim@example.test".into(),
            "Lim".into(),
            "palisade-super-strong-passphrase",
            false,
            false,
        )
        .unwrap();
    // A user who can manage role bindings and IdPs but only holds a
    // limited role cannot map a role above their own permissions.
    let role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            h.tenant(),
            "IdP admin".into(),
            String::new(),
            vec![
                "idp.view".into(),
                "idp.manage".into(),
                "role_binding.manage".into(),
                "role.view".into(),
            ],
            false,
            false,
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: "b1".into(),
                principal_id: user.id.clone(),
                role_id: role.id,
                scope: RoleScope {
                    tenant_id: h.tenant(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let (s, hdrs, v) = h
        .send(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "lim", "password": "palisade-super-strong-passphrase" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sess = cookie_value(&hdrs, "__Host-palisade_session").unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_owned();
    let (s, _, v) = h
        .send(
            Request::put("/api/v1/identity/role-mappings")
                .header(header::COOKIE, format!("__Host-palisade_session={sess}; __Host-palisade_csrf={csrf}"))
                .header("x-palisade-csrf", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "rules": [{ "source": "oidc_claim", "match": { "value": "x" }, "roles": ["Super Admin"] }] }).to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(
        v["type"], "https://palisade.dev/problems/grant-ceiling",
        "{v}"
    );
}

#[tokio::test]
async fn sso_never_claims_a_local_password_account_or_unverified_email() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let id = create_oidc(&h).await;
    // A local account with the same username as the IdP email.
    h.state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "ada@example.test".into(),
            "ada@example.test".into(),
            "Local Ada".into(),
            "palisade-super-strong-passphrase",
            false,
            false,
        )
        .unwrap();
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (s, hdrs, _) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(cookie_value(&hdrs, "__Host-palisade_session").is_none());

    // email_verified=false (boolean or string "false") never identifies or provisions an account.
    for unverified in [json!(false), json!("false"), json!(0)] {
        let (binding, q) = start_login(&h, &id, "", None).await;
        let mut c = std_claims(&q["nonce"], NOW);
        c["email"] = json!("new@example.test");
        c["email_verified"] = unverified;
        h.fetch.set(
            &format!("{ISS}/token"),
            json!({ "id_token": op.id_token(&c) }).to_string(),
        );
        let (s, _, _) = callback(&h, &id, &q["state"], &binding).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
        assert!(
            h.state
                .auth
                .find_user(&h.tenant(), "new@example.test")
                .is_none()
        );
    }
}

#[tokio::test]
async fn sso_endpoints_for_unknown_or_disabled_connections_are_404() {
    let h = harness();
    let (s, _, _) = h
        .send(
            Request::get("/api/v1/sso/00000000-0000-7000-8000-000000000001/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let id = create_oidc(&h).await;
    let mut upd = oidc_body("Corp", "x");
    upd["enabled"] = json!(false);
    h.admin(
        "PUT",
        &format!("/api/v1/identity/connections/{id}"),
        Some(upd),
    )
    .await;
    let (s, _, _) = h
        .send(
            Request::get(format!("/api/v1/sso/{id}/login"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Review fixes (#635)
// ---------------------------------------------------------------------------

/// Creates a local user holding a custom role with `perms` (scope
/// `scope_kind`) and returns a cookie session for them with a fresh
/// step-up.
async fn limited_session(
    h: &Harness,
    name: &str,
    perms: &[&str],
    scope_kind: ScopeKind,
) -> (String, String) {
    let user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            name.into(),
            format!("{name}@example.test"),
            name.into(),
            "palisade-super-strong-passphrase",
            false,
            false,
        )
        .unwrap();
    let role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            h.tenant(),
            format!("{name} role"),
            String::new(),
            perms.iter().map(|p| (*p).to_owned()).collect(),
            false,
            false,
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: format!("b-{name}"),
                principal_id: user.id.clone(),
                role_id: role.id,
                scope: RoleScope {
                    tenant_id: h.tenant(),
                    scope_kind,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let (s, hdrs, v) = h
        .send(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": name, "password": "palisade-super-strong-passphrase" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sess = cookie_value(&hdrs, "__Host-palisade_session").unwrap();
    let csrf = v["csrf_token"].as_str().unwrap().to_owned();
    (
        format!("__Host-palisade_session={sess}; __Host-palisade_csrf={csrf}"),
        csrf,
    )
}

async fn as_session(
    h: &Harness,
    (cookie, csrf): &(String, String),
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("x-palisade-csrf", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    let (s, _, v) = h.send(req).await;
    (s, v)
}

#[tokio::test]
async fn client_secret_ref_cannot_exfiltrate_server_or_other_tenant_secrets() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    // Server-wide secrets and another tenant's IdP secret exist in the
    // environment. A tenant admin names them in client_secret_ref.
    h.secrets.set_env("PALISADE_DB_PASSWORD", b"db-pass");
    h.secrets.provision(
        "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4aff",
        SecretPurpose::OidcClientSecret,
        "OIDC_SECRET",
        b"other-tenant-secret",
    );
    for name in ["DB_PASSWORD", "OIDC_SECRET"] {
        let mut body = oidc_body(&format!("Evil {name}"), "x");
        body["client_secret_ref"] = json!({ "name": name });
        let (s, v) = h
            .admin("POST", "/api/v1/identity/connections", Some(body))
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
        let id = v["id"].as_str().unwrap().to_owned();
        let (binding, q2) = start_login(&h, &id, "", None).await;
        h.fetch.set(
            &format!("{ISS}/token"),
            json!({ "id_token": op.id_token(&std_claims(&q2["nonce"], NOW)) }).to_string(),
        );
        let (s, _, _) = callback(&h, &id, &q2["state"], &binding).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{name}");
    }
    // No token request ever carried a credential.
    let reqs = h.fetch.requests.lock().unwrap().clone();
    assert!(
        reqs.iter()
            .filter(|r| r.url.ends_with("/token"))
            .all(|r| r.authorization.is_none()),
        "a token request was sent with a resolved foreign secret"
    );
    let leaked = |needle: &[u8]| {
        reqs.iter().any(|r| {
            let hay = format!("{:?}{:?}", r.authorization, r.form_body);
            hay.contains(&String::from_utf8_lossy(needle).into_owned())
                || hay.contains(&base64::engine::general_purpose::STANDARD.encode(needle))
        })
    };
    assert!(!leaked(b"db-pass"));
    assert!(!leaked(b"other-tenant-secret"));
}

#[tokio::test]
async fn saml_binding_cookie_survives_the_cross_site_acs_post() {
    let h = harness();
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({
                "name": "SAML IdP", "kind": "saml", "jit_provisioning": true,
                "idp_entity_id": st::IDP_ENTITY, "idp_sso_url": "https://idp.example.test/sso",
                "idp_signing_certs": [TestIdp::new().cert_b64], "sp_entity_id": st::SP_ENTITY, "acs_url": st::ACS
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let saml_id = v["id"].as_str().unwrap().to_owned();
    let (_, hdrs, _) = h
        .send(
            Request::get(format!("/api/v1/sso/{saml_id}/login"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let set_cookie: Vec<String> = hdrs
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let c = set_cookie
        .iter()
        .find(|c| c.starts_with(SSO_BINDING_COOKIE))
        .unwrap();
    // The IdP returns with a cross-site POST: Lax would be dropped.
    assert!(c.contains("SameSite=None"), "{c}");
    assert!(c.contains("Secure") && c.contains("HttpOnly"), "{c}");
    assert!(!c.contains("SameSite=Lax"), "{c}");

    // OIDC keeps Lax (its callback is a top-level GET).
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let oidc_id = create_oidc(&h).await;
    let (_, hdrs, _) = h
        .send(
            Request::get(format!("/api/v1/sso/{oidc_id}/login"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let c = hdrs
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.starts_with(SSO_BINDING_COOKIE))
        .unwrap();
    assert!(c.contains("SameSite=Lax"), "{c}");
}

#[tokio::test]
async fn saml_acs_still_requires_the_binding_cookie_value() {
    // Relaxing SameSite must not weaken the binding: a POST without the
    // cookie, or with another browser's cookie, cannot use the flow.
    let h = harness();
    let idp = TestIdp::new();
    let (_, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({
                "name": "SAML IdP", "kind": "saml", "jit_provisioning": true,
                "idp_entity_id": st::IDP_ENTITY, "idp_sso_url": "https://idp.example.test/sso",
                "idp_signing_certs": [idp.cert_b64], "sp_entity_id": st::SP_ENTITY, "acs_url": st::ACS
            })),
        )
        .await;
    let id = v["id"].as_str().unwrap().to_owned();
    for cookie in [String::new(), format!("{SSO_BINDING_COOKIE}=other-browser")] {
        let (_, q) = start_login(&h, &id, "", None).await;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(q["SAMLRequest"].as_bytes())
            .unwrap();
        let req_xml = miniz_oxide::inflate::decompress_to_vec(&raw).unwrap();
        let req_id = super::super::xml::parse(&req_xml)
            .unwrap()
            .attr(0, "ID")
            .unwrap()
            .to_owned();
        let aid = format!("_a{}", cookie.len());
        let assertion = idp.sign(
            &st::assertion(&aid, NOW, Some(&req_id), "bob@example.test", &[]),
            &aid,
        );
        let form: String = form_urlencoded::Serializer::new(String::new())
            .append_pair(
                "SAMLResponse",
                &base64::engine::general_purpose::STANDARD.encode(st::response(
                    &assertion,
                    NOW,
                    Some(&req_id),
                )),
            )
            .append_pair("RelayState", &q["RelayState"])
            .finish();
        let (s, _, _) = h
            .send(
                Request::post(format!("/api/v1/sso/saml/{id}/acs"))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie.clone())
                    .body(Body::from(form))
                    .unwrap(),
            )
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "cookie: {cookie:?}");
    }
}

#[tokio::test]
async fn protocol_permissions_apply_to_update_and_delete() {
    let h = harness();
    let (_, scim) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({ "name": "SCIM", "kind": "scim" })),
        )
        .await;
    let id = scim["id"].as_str().unwrap().to_owned();
    // An IdP admin without scim.manage cannot disable or delete it.
    let sess = limited_session(
        &h,
        "idpadm",
        &["idp.view", "idp.manage"],
        ScopeKind::TenantOnly,
    )
    .await;
    let (s, v) = as_session(
        &h,
        &sess,
        "PUT",
        &format!("/api/v1/identity/connections/{id}"),
        Some(json!({ "name": "SCIM", "kind": "scim", "enabled": false })),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _) = as_session(
        &h,
        &sess,
        "DELETE",
        &format!("/api/v1/identity/connections/{id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(
        h.state
            .identity
            .get_connection(&h.tenant(), &id)
            .unwrap()
            .enabled
    );
    // OpenAPI publishes the extra permission requirement.
    let spec = crate::mgmt::routes::generate_openapi_spec();
    let put = &spec["paths"]["/api/v1/identity/role-mappings"]["put"];
    assert_eq!(
        put["x-palisade-additional-permissions"],
        json!(["idp.manage"])
    );
    let create = &spec["paths"]["/api/v1/identity/connections"]["post"];
    assert!(
        create["description"]
            .as_str()
            .unwrap()
            .contains("scim.manage")
    );
}

#[tokio::test]
async fn sso_required_blocks_removing_the_last_sign_in_connection() {
    let h = harness();
    let id = create_oidc(&h).await;
    let pol =
        json!({ "sso_required": true, "idle_timeout_mins": 15, "absolute_timeout_mins": 720 });
    let (s, _) = h
        .admin("PUT", "/api/v1/identity/sso-policy", Some(pol))
        .await;
    assert_eq!(s, StatusCode::OK);
    let mut off = oidc_body("Corp", "x");
    off["enabled"] = json!(false);
    let (s, _) = h
        .admin(
            "PUT",
            &format!("/api/v1/identity/connections/{id}"),
            Some(off),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = h
        .admin(
            "DELETE",
            &format!("/api/v1/identity/connections/{id}"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(
        h.state
            .identity
            .get_connection(&h.tenant(), &id)
            .unwrap()
            .enabled
    );
}

#[tokio::test]
async fn role_mapping_resolves_the_granted_role_and_applies_the_scope_ceiling() {
    let h = harness();
    // A custom role whose NAME equals a built-in role's ID.
    let decoy = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            h.tenant(),
            "builtin:super_admin".into(),
            String::new(),
            vec!["idp.view".into()],
            false,
            false,
            None,
        )
        .unwrap();
    let sess = limited_session(
        &h,
        "mapper",
        &["idp.view", "idp.manage", "role_binding.manage", "role.view"],
        ScopeKind::TenantOnly,
    )
    .await;
    // "builtin:super_admin" is both Super Admin's ID and the decoy's name.
    // The exact ID wins, as at sign-in, so the ceiling is checked against
    // Super Admin (which sign-in would grant), not the harmless decoy.
    let (s, v) = as_session(
        &h,
        &sess,
        "PUT",
        "/api/v1/identity/role-mappings",
        Some(json!({ "rules": [{ "source": "oidc_claim", "match": { "value": "x" }, "roles": [decoy.name] }] })),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    // Naming the decoy by its ID is allowed and stores that canonical ID.
    let (s, v) = as_session(
        &h,
        &sess,
        "PUT",
        "/api/v1/identity/role-mappings",
        Some(json!({ "rules": [{ "source": "oidc_claim", "match": { "value": "x" }, "roles": [decoy.id] }] })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["rules"][0]["roles"][0], decoy.id);
    // A TenantOnly caller cannot map a TenantAndDescendants scope.
    let (s, v) = as_session(
        &h,
        &sess,
        "PUT",
        "/api/v1/identity/role-mappings",
        Some(json!({ "rules": [{ "source": "oidc_claim", "match": { "value": "x" }, "roles": [decoy.id],
                                  "scope": { "scope_kind": "tenant_and_descendants" } }] })),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["type"], "https://palisade.dev/problems/grant-ceiling");
}

#[tokio::test]
async fn scim_removal_leaves_no_idp_copy_of_the_grant() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let (_, token) = scim_setup(&h).await;
    let oidc_id = create_oidc(&h).await;
    let (s, _) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{ "source": "scim_group", "match": { "value": "Approvers" }, "roles": ["Auditor"] }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, u) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "ada@example.test" })),
        )
        .await;
    let uid = u["id"].as_str().unwrap().to_owned();
    let (_, g) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Groups",
            Some(json!({ "displayName": "Approvers", "members": [{ "value": uid }] })),
        )
        .await;
    let gid = g["id"].as_str().unwrap().to_owned();
    // Sign in: the SCIM grant must not be duplicated under the IdP source.
    let (binding, q) = start_login(&h, &oidc_id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (s, _, v) = callback(&h, &oidc_id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    let b = h.state.rbac.bindings_for_principal(&uid);
    assert_eq!(b.len(), 1, "{b:?}");
    assert_eq!(b[0].source, BindingSource::Scim);
    // SCIM removes the membership: nothing is left.
    let (s, _) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "remove", "path": format!("MEMBERS[value eq \"{uid}\"]") }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.rbac.bindings_for_principal(&uid).is_empty());
}

#[tokio::test]
async fn scim_rename_remaps_retained_members_and_links_are_real_paths() {
    let h = harness();
    let (_, token) = scim_setup(&h).await;
    let (s, _) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{ "source": "scim_group", "match": { "value": "Approvers" }, "roles": ["Auditor"] }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, u) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "eve@example.test" })),
        )
        .await;
    let uid = u["id"].as_str().unwrap().to_owned();
    assert_eq!(u["meta"]["location"], format!("/scim/v2/Users/{uid}"));
    let (_, g) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Groups",
            Some(json!({ "displayName": "Approvers", "members": [{ "value": uid }] })),
        )
        .await;
    let gid = g["id"].as_str().unwrap().to_owned();
    assert_eq!(g["meta"]["location"], format!("/scim/v2/Groups/{gid}"));
    assert_eq!(g["members"][0]["$ref"], format!("/scim/v2/Users/{uid}"));
    assert!(!g.to_string().contains('#'));
    assert_eq!(h.state.rbac.bindings_for_principal(&uid).len(), 1);
    // Rename without touching members: the retained member loses the role.
    let (s, _) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "replace", "path": "displayName", "value": "Readers" }] })),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.state.rbac.bindings_for_principal(&uid).is_empty());
    // A malformed members value is rejected, not saved as an empty group.
    let (s, v) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({ "schemas": [scim::PATCH_SCHEMA], "Operations": [{ "op": "replace", "path": "members", "value": 123 }] })),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["scimType"], "invalidValue");
    let scim_conn = h
        .state
        .identity
        .scim_groups_for_user(&h.tenant(), &uid)
        .into_keys()
        .next()
        .unwrap();
    assert_eq!(
        h.state
            .identity
            .scim_group(&scim_conn, &gid)
            .unwrap()
            .members
            .len(),
        1
    );
    // Schema-qualified filters match like unqualified ones.
    let (s, v) = h
        .scim(
            &token,
            "GET",
            "/scim/v2/Users?filter=urn%3Aietf%3Aparams%3Ascim%3Aschemas%3Acore%3A2.0%3AUser%3AuserName%20eq%20%22eve%40example.test%22",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["totalResults"], 1);
}

#[tokio::test]
async fn step_up_is_refused_for_a_session_that_expired_at_the_idp() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let id = create_oidc(&h).await;
    let (binding, q) = start_login(&h, &id, "", None).await;
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&std_claims(&q["nonce"], NOW)) }).to_string(),
    );
    let (_, hdrs, _) = callback(&h, &id, &q["state"], &binding).await;
    let sess = cookie_value(&hdrs, "__Host-palisade_session").unwrap();
    let csrf = cookie_value(&hdrs, "__Host-palisade_csrf").unwrap();
    let cookie = format!("__Host-palisade_session={sess}; __Host-palisade_csrf={csrf}");
    let later = NOW + 60;
    h.set_now(later);
    let (binding2, q2) = start_login(&h, &id, "?step_up=1", Some(&cookie)).await;
    // The user lingers at the IdP past the idle timeout (default 30 min).
    let done = later + 31 * 60;
    h.set_now(done);
    let mut claims = std_claims(&q2["nonce"], done);
    claims["auth_time"] = json!(done);
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&claims) }).to_string(),
    );
    let (s, _, _) = h
        .send(
            Request::get(format!(
                "/api/v1/sso/oidc/{id}/callback?code=c2&state={}",
                q2["state"]
            ))
            .header(
                header::COOKIE,
                format!("{cookie}; {SSO_BINDING_COOKIE}={binding2}"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "ada@example.test")
        .unwrap();
    let sessions = h.state.auth.list_user_sessions(&user.id);
    assert!(
        sessions.iter().all(|s| s.auth_time_secs <= NOW),
        "{sessions:?}"
    );
}

#[tokio::test]
async fn flat_dotted_group_claims_map_and_out_of_range_iat_fails_cleanly() {
    let h = harness();
    let op = FakeOp::new();
    op.install(&h.fetch, ISS);
    let mut body = oidc_body("Corp", "x");
    body["groups_claim"] = json!("https://idp.example.test/groups");
    let (s, v) = h
        .admin("POST", "/api/v1/identity/connections", Some(body))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["id"].as_str().unwrap().to_owned();
    h.secrets.provision(
        &h.tenant(),
        SecretPurpose::OidcClientSecret,
        "OIDC_SECRET",
        b"s3cret",
    );
    let (s, _) = h
        .admin(
            "PUT",
            "/api/v1/identity/role-mappings",
            Some(json!({ "rules": [{ "source": "oidc_claim", "match": { "claim": "https://idp.example.test/groups", "value": "ops" }, "roles": ["Helpdesk"] }]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);

    // i64::MIN iat: a validation failure (401), not a panic or a pass.
    let (binding, q) = start_login(&h, &id, "", None).await;
    let mut claims = std_claims(&q["nonce"], NOW);
    claims["iat"] = json!(i64::MIN);
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&claims) }).to_string(),
    );
    let (s, _, _) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (binding, q) = start_login(&h, &id, "", None).await;
    let mut claims = std_claims(&q["nonce"], NOW);
    claims["https://idp.example.test/groups"] = json!(["ops"]);
    h.fetch.set(
        &format!("{ISS}/token"),
        json!({ "id_token": op.id_token(&claims) }).to_string(),
    );
    let (s, _, v) = callback(&h, &id, &q["state"], &binding).await;
    assert_eq!(s, StatusCode::FOUND, "{v}");
    let user = h
        .state
        .auth
        .find_user(&h.tenant(), "ada@example.test")
        .unwrap();
    let b = h.state.rbac.bindings_for_principal(&user.id);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].role_id, "builtin:helpdesk");
}

#[tokio::test]
async fn connection_urls_with_fragments_are_rejected() {
    let h = harness();
    let mut body = oidc_body("Frag", "x");
    body["issuer"] = json!("https://idp.example.test/realms/p#frag");
    let (s, _) = h
        .admin("POST", "/api/v1/identity/connections", Some(body))
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({
                "name": "SAML", "kind": "saml",
                "idp_entity_id": st::IDP_ENTITY, "idp_sso_url": "https://idp.example.test/sso?x=1#login",
                "idp_signing_certs": [TestIdp::new().cert_b64], "sp_entity_id": st::SP_ENTITY, "acs_url": st::ACS
            })),
        )
        .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    // Query parameters remain fine.
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({
                "name": "SAML ok", "kind": "saml",
                "idp_entity_id": st::IDP_ENTITY, "idp_sso_url": "https://idp.example.test/sso?x=1",
                "idp_signing_certs": [TestIdp::new().cert_b64], "sp_entity_id": st::SP_ENTITY, "acs_url": st::ACS
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[tokio::test]
async fn scim_enforces_tenant_ip_allowlist() {
    let h = harness();
    let (s, v) = h
        .admin(
            "POST",
            "/api/v1/identity/connections",
            Some(json!({ "name": "SCIM IP", "kind": "scim" })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cid = v["id"].as_str().unwrap().to_owned();
    let (s, tv) = h
        .admin(
            "POST",
            &format!("/api/v1/identity/connections/{cid}/scim-token"),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{tv}");
    let scim_tok = tv["token"].as_str().unwrap().to_owned();

    // Restrict tenant IP allowlist so default peer (127.0.0.1 / unknown) is denied.
    let tid = h.tenant();
    let mut settings = h.state.tenants.get(&tid).unwrap().settings;
    settings.ip_allowlist = vec!["198.51.100.0/24".to_owned()];
    h.state
        .tenants
        .update_tenant(&tid, None, Some(settings), None)
        .unwrap();

    let (s, _, body) = h
        .send(
            Request::get("/scim/v2/Users")
                .header(header::AUTHORIZATION, format!("Bearer {scim_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
}

// ---------------------------------------------------------------------------
// Wave 2 security hardening regression tests (W2-1 & W2-2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn network_allowlist_requires_instance_operator_and_blocks_metadata() {
    let h = harness();
    let tenant_admin = limited_session(
        &h,
        "tenant-idp-admin",
        &["idp.view", "idp.manage"],
        ScopeKind::TenantOnly,
    )
    .await;

    // Regular tenant admin cannot create a connection with a non-empty network_allowlist.
    let mut with_allow = oidc_body("Tenant SSRF Attempt", "x");
    with_allow["network_allowlist"] = json!(["10.0.0.5"]);
    let (s, v) = as_session(
        &h,
        &tenant_admin,
        "POST",
        "/api/v1/identity/connections",
        Some(with_allow),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // Regular tenant admin can create a connection with an empty allowlist...
    let (s, v) = as_session(
        &h,
        &tenant_admin,
        "POST",
        "/api/v1/identity/connections",
        Some(oidc_body("Tenant Clean", "x")),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let cid = v["id"].as_str().unwrap().to_owned();

    // ...but cannot add network_allowlist entries on PUT.
    let mut add_allow = oidc_body("Tenant Clean", "x");
    add_allow["network_allowlist"] = json!(["127.0.0.1"]);
    let (s, v) = as_session(
        &h,
        &tenant_admin,
        "PUT",
        &format!("/api/v1/identity/connections/{cid}"),
        Some(add_allow),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    // Enable support access so an instance operator can manage the tenant.
    let tid = h.tenant();
    h.state
        .tenants
        .set_support_access(
            &tid,
            crate::mgmt::tenants::SupportAccessLevel::Full,
            Some(NOW + 3600),
            None,
        )
        .unwrap();

    let op_user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "inst-op".into(),
            "inst-op@example.test".into(),
            "Instance Op".into(),
            "palisade-super-strong-passphrase",
            false,
            true,
        )
        .unwrap();
    let op_role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            h.tenant(),
            "Op IdP".into(),
            String::new(),
            vec!["idp.view".into(), "idp.manage".into()],
            false,
            false,
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: "b-inst-op".into(),
                principal_id: op_user.id.clone(),
                role_id: op_role.id,
                scope: RoleScope {
                    tenant_id: h.tenant(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let (s, hdrs, v) = h
        .send(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "username": "inst-op",
                        "password": "palisade-super-strong-passphrase"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let op_cookie = cookie_value(&hdrs, "__Host-palisade_session").unwrap();
    let op_csrf = v["csrf_token"].as_str().unwrap().to_owned();
    let op_sess = (
        format!("__Host-palisade_session={op_cookie}; __Host-palisade_csrf={op_csrf}"),
        op_csrf,
    );

    // Even an instance operator cannot add link-local / cloud metadata IPs.
    for meta in [
        "169.254.169.254",
        "fe80::1",
        "[fe80::1]",
        "::ffff:169.254.169.254",
        "fd00:ec2::254",
    ] {
        let mut meta_spec = oidc_body(&format!("Meta {meta}"), "x");
        meta_spec["network_allowlist"] = json!([meta]);
        let (s, v) = as_session(
            &h,
            &op_sess,
            "POST",
            "/api/v1/identity/connections",
            Some(meta_spec),
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{meta}: {v}");
    }

    // Instance operator can configure an on-prem private allowlist entry.
    let mut onprem = oidc_body("OnPrem IdP", "x");
    onprem["network_allowlist"] = json!(["10.0.0.5"]);
    let (s, v) = as_session(
        &h,
        &op_sess,
        "POST",
        "/api/v1/identity/connections",
        Some(onprem),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let onprem_id = v["id"].as_str().unwrap().to_owned();

    // Regular tenant admin can still update non-allowlist fields when preserving
    // the existing allowlist, but cannot change or clear it.
    let mut same_allow = oidc_body("OnPrem IdP Renamed", "x");
    same_allow["network_allowlist"] = json!(["10.0.0.5"]);
    let (s, v) = as_session(
        &h,
        &tenant_admin,
        "PUT",
        &format!("/api/v1/identity/connections/{onprem_id}"),
        Some(same_allow),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let mut changed_allow = oidc_body("OnPrem IdP Hijacked", "x");
    changed_allow["network_allowlist"] = json!(["10.0.0.6"]);
    let (s, v) = as_session(
        &h,
        &tenant_admin,
        "PUT",
        &format!("/api/v1/identity/connections/{onprem_id}"),
        Some(changed_allow),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
}

#[tokio::test]
async fn pat_api_client_and_static_token_cannot_bypass_scope_ceiling() {
    let h = harness();
    let root = h.tenant();
    // Create a child tenant so descendant scopes are meaningful.
    let _child = h
        .state
        .tenants
        .create_tenant(
            h.state.next_id(),
            Some(root.clone()),
            crate::mgmt::tenants::TenantKind::Organisation,
            "child-org".to_owned(),
            "Child Org".to_owned(),
            crate::mgmt::tenants::TenantSettings::default(),
            None,
        )
        .unwrap();

    // Allow restricted permissions on API credentials so PATs/clients can hold
    // both `role_binding.manage` and `idp.manage` to exercise both endpoints.
    h.state
        .api_auth
        .set_tenant_settings(
            &root,
            crate::api_auth::TenantApiSettings {
                allow_restricted_permissions: true,
                ..crate::api_auth::TenantApiSettings::default()
            },
        )
        .unwrap();

    let small_role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            root.clone(),
            "Viewer Custom".to_owned(),
            String::new(),
            vec!["group.view".to_owned()],
            true,
            false,
            None,
        )
        .unwrap();

    let bearer_call = |token: String, method: &'static str, uri: &'static str, body: Value| {
        let app = h.app.clone();
        async move {
            let req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap();
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (status, v)
        }
    };

    // 1. TenantOnly user mints a PAT and tries to escalate to descendant scopes.
    let pat_user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            root.clone(),
            "pat-admin".into(),
            "pat-admin@example.test".into(),
            "PAT Admin".into(),
            "palisade-super-strong-passphrase",
            false,
            false,
        )
        .unwrap();
    let pat_role = h
        .state
        .rbac
        .create_role(
            h.state.next_id(),
            root.clone(),
            "TenantOnly Delegator".into(),
            String::new(),
            vec![
                "role_binding.manage".into(),
                "idp.manage".into(),
                "group.view".into(),
            ],
            false,
            false,
            None,
        )
        .unwrap();
    h.state
        .rbac
        .grant_binding(
            RoleBinding {
                id: "b-pat-user".into(),
                principal_id: pat_user.id.clone(),
                role_id: pat_role.id,
                scope: RoleScope {
                    tenant_id: root.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: BindingSource::Manual,
                granted_by: None,
            },
            None,
        )
        .unwrap();
    let (_, pat_secret) = h
        .state
        .api_auth
        .create_pat(
            &pat_user.id,
            &root,
            crate::api_auth::NewPersonalToken {
                name: "escalate-pat".into(),
                scopes: vec![
                    "role_binding.manage".into(),
                    "idp.manage".into(),
                    "group.view".into(),
                ],
                expires_in_days: Some(30),
                inactivity_expiry_days: None,
                allowed_cidrs: vec![],
            },
            NOW,
        )
        .unwrap();
    let pat = pat_secret.expose().to_owned();

    for scope_kind in ["tenant_and_descendants", "descendants_only"] {
        let (s, v) = bearer_call(
            pat.clone(),
            "POST",
            "/api/v1/rbac/bindings",
            json!({
                "principal_id": "victim-user",
                "role_id": small_role.id,
                "scope_kind": scope_kind,
            }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "PAT rbac {scope_kind}: {v}");
        assert_eq!(v["type"], "https://palisade.dev/problems/grant-ceiling");

        let (s, v) = bearer_call(
            pat.clone(),
            "PUT",
            "/api/v1/identity/role-mappings",
            json!({
                "rules": [{
                    "source": "oidc_claim",
                    "match": { "value": "x" },
                    "roles": [small_role.id],
                    "scope": { "scope_kind": scope_kind },
                }]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "PAT mapping {scope_kind}: {v}");
        assert_eq!(v["type"], "https://palisade.dev/problems/grant-ceiling");
    }

    // TenantOnly grants with the PAT remain allowed within the user's bindings.
    let (s, v) = bearer_call(
        pat.clone(),
        "POST",
        "/api/v1/rbac/bindings",
        json!({
            "principal_id": "ok-user",
            "role_id": small_role.id,
            "scope_kind": "tenant_only",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = bearer_call(
        pat,
        "PUT",
        "/api/v1/identity/role-mappings",
        json!({
            "rules": [{
                "source": "oidc_claim",
                "match": { "value": "ok" },
                "roles": [small_role.id],
                "scope": { "scope_kind": "tenant_only" },
            }]
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // 2. TenantOnly API client (even carrying tenant.impersonate in scopes) cannot
    //    delegate TenantAndDescendants or DescendantsOnly.
    let (_, svc_secret, _) = h
        .state
        .api_auth
        .create_client(
            &root,
            true,
            crate::api_auth::NewApiClient {
                name: "tenant-only-client".into(),
                aup_accepted: true,
                bindings: vec![crate::api_auth::CredentialBinding {
                    tenant_id: root.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec![
                        "role_binding.manage".into(),
                        "idp.manage".into(),
                        "group.view".into(),
                        "tenant.impersonate".into(),
                    ],
                }],
                expires_in_days: Some(30),
                ..crate::api_auth::NewApiClient::default()
            },
            "tester",
            NOW,
        )
        .unwrap();
    let svc = svc_secret.expose().to_owned();
    for scope_kind in ["tenant_and_descendants", "descendants_only"] {
        let (s, v) = bearer_call(
            svc.clone(),
            "POST",
            "/api/v1/rbac/bindings",
            json!({
                "principal_id": "victim-user",
                "role_id": small_role.id,
                "scope_kind": scope_kind,
            }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "Client rbac {scope_kind}: {v}");

        let (s, v) = bearer_call(
            svc.clone(),
            "PUT",
            "/api/v1/identity/role-mappings",
            json!({
                "rules": [{
                    "source": "oidc_claim",
                    "match": { "value": "x" },
                    "roles": [small_role.id],
                    "scope": { "scope_kind": scope_kind },
                }]
            }),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "Client mapping {scope_kind}: {v}");
    }
    let (s, v) = bearer_call(
        svc,
        "POST",
        "/api/v1/rbac/bindings",
        json!({
            "principal_id": "ok-client-target",
            "role_id": small_role.id,
            "scope_kind": "tenant_only",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");

    // 3. API client with TenantAndDescendants binding IS allowed to delegate descendants.
    let (_, desc_secret, _) = h
        .state
        .api_auth
        .create_client(
            &root,
            true,
            crate::api_auth::NewApiClient {
                name: "desc-client".into(),
                aup_accepted: true,
                bindings: vec![crate::api_auth::CredentialBinding {
                    tenant_id: root.clone(),
                    scope_kind: ScopeKind::TenantAndDescendants,
                    role: None,
                    scopes: vec![
                        "role_binding.manage".into(),
                        "idp.manage".into(),
                        "group.view".into(),
                    ],
                }],
                expires_in_days: Some(30),
                ..crate::api_auth::NewApiClient::default()
            },
            "tester",
            NOW,
        )
        .unwrap();
    let desc_tok = desc_secret.expose().to_owned();
    let (s, v) = bearer_call(
        desc_tok.clone(),
        "POST",
        "/api/v1/rbac/bindings",
        json!({
            "principal_id": "desc-target",
            "role_id": small_role.id,
            "scope_kind": "tenant_and_descendants",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = bearer_call(
        desc_tok,
        "PUT",
        "/api/v1/identity/role-mappings",
        json!({
            "rules": [{
                "source": "oidc_claim",
                "match": { "value": "desc" },
                "roles": [small_role.id],
                "scope": { "scope_kind": "tenant_and_descendants" },
            }]
        }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // 4. Legacy static token without tenant.impersonate is capped at TenantOnly.
    let limited_static = h
        .state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(h.state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec![
                    "role_binding.manage".to_owned(),
                    "idp.manage".to_owned(),
                    "group.view".to_owned(),
                ],
                description: "scoped-static".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            h.state.clock.now(),
        )
        .unwrap();
    let static_tok = limited_static.token.expose().to_owned();
    let (s, v) = bearer_call(
        static_tok.clone(),
        "POST",
        "/api/v1/rbac/bindings",
        json!({
            "principal_id": "static-victim",
            "role_id": small_role.id,
            "scope_kind": "tenant_and_descendants",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = bearer_call(
        static_tok.clone(),
        "PUT",
        "/api/v1/identity/role-mappings",
        json!({
            "rules": [{
                "source": "oidc_claim",
                "match": { "value": "static" },
                "roles": [small_role.id],
                "scope": { "scope_kind": "descendants_only" },
            }]
        }),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, v) = bearer_call(
        static_tok,
        "POST",
        "/api/v1/rbac/bindings",
        json!({
            "principal_id": "static-ok",
            "role_id": small_role.id,
            "scope_kind": "tenant_only",
        }),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
}

#[tokio::test]
async fn scim_patch_group_enforces_member_cap() {
    let h = harness();
    let (cid, token) = scim_setup(&h).await;
    let (s, u) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "overflow@example.test" })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let extra_uid = u["id"].as_str().unwrap().to_owned();

    // Seed a group already at the 10,000-member limit.
    let members: BTreeSet<String> = (0..MAX_SCIM_GROUP_MEMBERS)
        .map(|i| format!("existing-member-{i:05}"))
        .collect();
    let gid = h.state.next_id().to_string();
    h.state.identity.put_scim_group(super::super::ScimGroup {
        id: gid.clone(),
        tenant_id: h.tenant(),
        connection_id: cid.clone(),
        display_name: "HugeGroup".to_owned(),
        external_id: None,
        members,
        version: 1,
    });

    // Adding even one more member via PATCH must fail with 400 tooMany and leave
    // the stored group untouched.
    let (s, v) = h
        .scim(
            &token,
            "PATCH",
            &format!("/scim/v2/Groups/{gid}"),
            Some(json!({
                "schemas": [scim::PATCH_SCHEMA],
                "Operations": [{
                    "op": "add",
                    "path": "members",
                    "value": [{ "value": extra_uid }],
                }]
            })),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["scimType"], "tooMany");
    assert_eq!(
        h.state
            .identity
            .scim_group(&cid, &gid)
            .unwrap()
            .members
            .len(),
        MAX_SCIM_GROUP_MEMBERS
    );
}

#[tokio::test]
async fn scim_valid_members_rejects_local_break_glass_and_other_connection_users() {
    let h = harness();
    let (_cid1, token1) = scim_setup(&h).await;
    // Create a local non-SCIM user and a break-glass user in the same tenant.
    let local_user = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "local-only".to_owned(),
            "local@example.test".to_owned(),
            "Secret Local Display Name".to_owned(),
            "LocalPass-12345!",
            false,
            false,
        )
        .unwrap();
    let break_glass = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "bg-admin".to_owned(),
            "bg@example.test".to_owned(),
            "Break Glass Account".to_owned(),
            "BreakGlass-12345!",
            true,
            false,
        )
        .unwrap();
    let operator = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "inst-op".to_owned(),
            "op@example.test".to_owned(),
            "Instance Operator".to_owned(),
            "Operator-12345!",
            false,
            true,
        )
        .unwrap();

    for (label, uid) in [
        ("local", &local_user.id),
        ("break-glass", &break_glass.id),
        ("operator", &operator.id),
    ] {
        let (s, v) = h
            .scim(
                &token1,
                "POST",
                "/scim/v2/Groups",
                Some(json!({
                    "displayName": format!("Probe-{label}"),
                    "members": [{ "value": uid }],
                })),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{label}: {v}");
        assert_eq!(v["scimType"], "invalidValue");
    }
}

#[tokio::test]
async fn scim_delete_user_checks_deletability_before_revoking_and_scopes_to_tenant() {
    let h = harness();
    let (cid, token) = scim_setup(&h).await;
    let other_tenant = h
        .state
        .tenants
        .create_tenant(
            h.state.next_id(),
            Some(h.tenant()),
            super::super::super::tenants::TenantKind::Organisation,
            "other-tenant".to_owned(),
            "Other Tenant".to_owned(),
            super::super::super::tenants::TenantSettings::default(),
            None,
        )
        .unwrap();

    // 1. Break-glass account that somehow has SCIM metadata: DELETE returns 403
    //    and leaves its RBAC bindings and PATs completely untouched.
    let bg = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant(),
            "bg-protected".to_owned(),
            "bg-prot@example.test".to_owned(),
            "BG Protected".to_owned(),
            "BreakGlass-98765!",
            true,
            false,
        )
        .unwrap();
    h.state.identity.set_scim_user_meta(
        &bg.id,
        super::super::ScimUserMeta {
            connection_id: cid.clone(),
            external_id: None,
            given_name: None,
            family_name: None,
            created: NOW,
            modified: NOW,
        },
    );
    h.state
        .rbac
        .grant_binding(
            super::super::super::rbac::RoleBinding {
                id: h.state.next_id().to_string(),
                principal_id: bg.id.clone(),
                role_id: "builtin:tenant_admin".to_owned(),
                scope: super::super::super::rbac::RoleScope {
                    tenant_id: h.tenant(),
                    scope_kind: super::super::super::rbac::ScopeKind::TenantOnly,
                    group_ids: Vec::new(),
                    policy_ids: Vec::new(),
                    rule_group_ids: Vec::new(),
                },
                source: super::super::super::rbac::BindingSource::Manual,
                valid_from_secs: 0,
                valid_until_secs: None,
                granted_by: Some("test".to_owned()),
            },
            None,
        )
        .unwrap();
    let (bg_pat, _) = h
        .state
        .api_auth
        .create_pat(
            &bg.id,
            &h.tenant(),
            crate::api_auth::NewPersonalToken {
                name: "bg-pat".to_owned(),
                scopes: vec!["api.use".to_owned()],
                expires_in_days: Some(7),
                ..crate::api_auth::NewPersonalToken::default()
            },
            NOW,
        )
        .unwrap();

    let (s_bg, v_bg) = h
        .scim(&token, "DELETE", &format!("/scim/v2/Users/{}", bg.id), None)
        .await;
    assert_eq!(s_bg, StatusCode::FORBIDDEN, "{v_bg}");
    assert_eq!(h.state.rbac.bindings_for_principal(&bg.id).len(), 1);
    assert!(
        h.state
            .api_auth
            .list_pats(&bg.id)
            .iter()
            .any(|p| p.id == bg_pat.id && p.revoked_at.is_none())
    );

    // 2. Normal SCIM user with bindings/PATs in both the SCIM tenant and another
    //    tenant: DELETE revokes only the SCIM tenant's bindings and PATs.
    let (s_cr, u_cr) = h
        .scim(
            &token,
            "POST",
            "/scim/v2/Users",
            Some(json!({ "userName": "scoped-del@example.test" })),
        )
        .await;
    assert_eq!(s_cr, StatusCode::CREATED, "{u_cr}");
    let uid = u_cr["id"].as_str().unwrap().to_owned();
    for tid in [h.tenant(), other_tenant.id.clone()] {
        h.state
            .rbac
            .grant_binding(
                super::super::super::rbac::RoleBinding {
                    id: h.state.next_id().to_string(),
                    principal_id: uid.clone(),
                    role_id: "builtin:auditor".to_owned(),
                    scope: super::super::super::rbac::RoleScope {
                        tenant_id: tid.clone(),
                        scope_kind: super::super::super::rbac::ScopeKind::TenantOnly,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    source: super::super::super::rbac::BindingSource::Manual,
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    granted_by: Some("test".to_owned()),
                },
                None,
            )
            .unwrap();
        h.state
            .api_auth
            .create_pat(
                &uid,
                &tid,
                crate::api_auth::NewPersonalToken {
                    name: format!("pat-{tid}"),
                    scopes: vec!["api.use".to_owned()],
                    expires_in_days: Some(7),
                    ..crate::api_auth::NewPersonalToken::default()
                },
                NOW,
            )
            .unwrap();
    }

    let (s_del, _) = h
        .scim(&token, "DELETE", &format!("/scim/v2/Users/{uid}"), None)
        .await;
    assert_eq!(s_del, StatusCode::NO_CONTENT);
    let remaining_bindings = h.state.rbac.bindings_for_principal(&uid);
    assert_eq!(remaining_bindings.len(), 1);
    assert_eq!(remaining_bindings[0].scope.tenant_id, other_tenant.id);
    let pats = h.state.api_auth.list_pats(&uid);
    assert!(
        pats.iter()
            .any(|p| p.tenant_id == h.tenant() && p.revoked_at.is_some())
    );
    assert!(
        pats.iter()
            .any(|p| p.tenant_id == other_tenant.id && p.revoked_at.is_none())
    );
}
