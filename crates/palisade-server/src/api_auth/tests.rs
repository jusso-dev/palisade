//! Unit and router-level tests for API credentials (#187).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use palisade_proto::events::Timestamp;
use palisade_proto::pki::Clock;
use regex_automata::meta::Regex;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::oauth::{AccessClaims, JwtError, JwtSigner};
use super::ratelimit::{BruteForceGuard, EndpointClass, TokenBucketLimiter, classify};
use super::tokens::{self, TokenFormatError, TokenHasher, TokenKind};
use super::*;
use crate::mgmt::auth::Argon2Params;
use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope};
use crate::token::MemoryTokenStore;

/// 2026-01-01T00:00:00Z.
const T0: i64 = 1_767_225_600;
const PASSWORD: &str = "palisade-super-strong-passphrase";

#[derive(Debug)]
struct FakeClock(AtomicI64);

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst) * 1_000_000).unwrap()
    }
}

struct Harness {
    state: MgmtState,
    clock: Arc<FakeClock>,
    app: Router,
    root: String,
}

impl Harness {
    fn new() -> Self {
        let clock = Arc::new(FakeClock(AtomicI64::new(T0)));
        let state = MgmtState::new(
            Argon2Params::for_tests(),
            Arc::new(MemoryTokenStore::default()),
            None,
            None,
            clock.clone(),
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
        let root = state.root_tenant_id.to_string();
        Self {
            state,
            clock,
            app,
            root,
        }
    }

    fn advance(&self, secs: i64) {
        self.clock.0.fetch_add(secs, Ordering::SeqCst);
    }

    fn now(&self) -> i64 {
        self.clock.0.load(Ordering::SeqCst)
    }

    /// A user bound to `role` in the root tenant.
    fn user(&self, name: &str, role: &str) -> String {
        let u = self
            .state
            .auth
            .create_user(
                self.state.next_id(),
                self.root.clone(),
                name.to_owned(),
                format!("{name}@palisade.test"),
                name.to_owned(),
                PASSWORD,
                false,
                false,
            )
            .unwrap();
        self.state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: self.state.next_id().to_string(),
                    principal_id: u.id.clone(),
                    role_id: role.to_owned(),
                    scope: RoleScope {
                        tenant_id: self.root.clone(),
                        scope_kind: ScopeKind::TenantAndDescendants,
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
        u.id
    }

    fn pat(&self, user_id: &str, scopes: &[&str]) -> String {
        let (_, raw) = self
            .state
            .api_auth
            .create_pat(
                user_id,
                &self.root,
                NewPersonalToken {
                    name: "ci".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    ..NewPersonalToken::default()
                },
                self.now(),
            )
            .unwrap();
        raw.expose().clone()
    }

    fn client(&self, scopes: &[&str], cidrs: &[&str]) -> (ApiClient, String) {
        let (c, raw, _) = self
            .state
            .api_auth
            .create_client(
                &self.root,
                false,
                NewApiClient {
                    name: "pipeline".to_owned(),
                    aup_accepted: true,
                    bindings: vec![CredentialBinding {
                        tenant_id: self.root.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        role: None,
                        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    }],
                    allowed_cidrs: cidrs.iter().map(|s| (*s).to_owned()).collect(),
                    expires_in_days: Some(30),
                    ..NewApiClient::default()
                },
                "creator",
                self.now(),
            )
            .unwrap();
        (c, raw.expose().clone())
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

    async fn get(&self, path: &str, bearer: &str) -> (StatusCode, HeaderMap, Value) {
        self.send(
            Request::get(path)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    async fn post(&self, path: &str, bearer: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
        self.send(
            Request::post(path)
                .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    async fn token(
        &self,
        client_id: &str,
        secret: &str,
        extra: &str,
    ) -> (StatusCode, HeaderMap, Value) {
        let basic = STANDARD.encode(format!("{client_id}:{secret}"));
        self.send(
            Request::post("/api/v1/oauth/token")
                .header(header::AUTHORIZATION, format!("Basic {basic}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("grant_type=client_credentials{extra}")))
                .unwrap(),
        )
        .await
    }

    /// A console session for `username`: (cookie header, CSRF token).
    async fn login(&self, username: &str) -> (String, String) {
        let (st, hdrs, body) = self
            .send(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "username": username, "password": PASSWORD }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let cookies: Vec<String> = hdrs
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        (
            cookies.join("; "),
            body["csrf_token"].as_str().unwrap().to_owned(),
        )
    }

    fn audit_actions(&self) -> Vec<String> {
        self.state
            .audit
            .all_for_tenant(&self.root)
            .into_iter()
            .map(|e| e.action)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Token format.
// ---------------------------------------------------------------------------

#[test]
fn generated_tokens_match_published_regex_and_validate_offline() {
    let re = Regex::new(tokens::TOKEN_REGEX).unwrap();
    for kind in [TokenKind::Pat, TokenKind::Svc, TokenKind::Ent] {
        for _ in 0..32 {
            let t = tokens::generate(kind).unwrap();
            let s = t.expose();
            assert!(re.is_match(s), "{} does not match", tokens::redact(s));
            assert!(s.starts_with(&format!("pal_{kind}_")));
            assert_eq!(s.len(), 4 + 3 + 1 + tokens::BODY_LEN + 1 + tokens::CRC_LEN);
            assert_eq!(tokens::validate_offline(s), Ok(kind));
        }
    }
}

#[test]
fn checksum_rejects_single_character_changes() {
    let t = tokens::generate(TokenKind::Svc).unwrap();
    let s = t.expose().clone();
    // Flip one body character.
    let mut bytes = s.clone().into_bytes();
    bytes[10] = if bytes[10] == b'a' { b'b' } else { b'a' };
    let flipped = String::from_utf8(bytes).unwrap();
    assert_eq!(
        tokens::validate_offline(&flipped),
        Err(TokenFormatError::BadChecksum)
    );
    // Swap the kind: the checksum covers it.
    let swapped = s.replacen("pal_svc_", "pal_pat_", 1);
    assert_eq!(
        tokens::validate_offline(&swapped),
        Err(TokenFormatError::BadChecksum)
    );
    for bad in [
        "",
        "pal_",
        "pal_xyz_a_b",
        "ghp_abc",
        &format!("{s}_x"),
        &s[..s.len() - 1],
    ] {
        assert_eq!(
            tokens::validate_offline(bad),
            Err(TokenFormatError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn redaction_keeps_prefix_and_last_four_only() {
    let t = tokens::generate(TokenKind::Pat).unwrap();
    let s = t.expose();
    let r = tokens::redact(s);
    assert!(r.starts_with("pal_pat_..."));
    assert!(r.ends_with(&s[s.len() - 4..]));
    assert_eq!(r.len(), "pal_pat_...".len() + 4);
    assert!(!r.contains(&s[8..20]));
    // Debug and Display of the wrapper never show the value.
    assert!(!format!("{t:?}{t}").contains(&s[8..20]));
}

#[test]
fn peppered_hash_verifies_and_depends_on_pepper() {
    let h1 = TokenHasher::new(b"pepper-one");
    let h2 = TokenHasher::new(b"pepper-two");
    let digest = h1.hash("pal_pat_x");
    assert!(h1.verify("pal_pat_x", &digest));
    assert!(!h1.verify("pal_pat_y", &digest));
    assert!(!h2.verify("pal_pat_x", &digest));
    assert_ne!(h1.hash("a"), h2.hash("a"));
}

#[test]
fn hash_comparison_is_constant_time_shape() {
    // `ct_eq` must not short-circuit: equal-length inputs differing in the
    // first or last byte take the same path. Check behaviour, not timing.
    let a = [0u8; 32];
    let mut first = a;
    first[0] = 1;
    let mut last = a;
    last[31] = 1;
    assert!(crate::mgmt::auth::ct_eq(&a, &a));
    assert!(!crate::mgmt::auth::ct_eq(&a, &first));
    assert!(!crate::mgmt::auth::ct_eq(&a, &last));
    assert!(!crate::mgmt::auth::ct_eq(&a, &a[..31]));
}

// ---------------------------------------------------------------------------
// Scopes.
// ---------------------------------------------------------------------------

#[test]
fn scope_shorthands_expand_to_families() {
    let read = expand_scopes(&["policy:read"]).unwrap();
    assert!(read.contains("policy.view"));
    assert!(read.contains("policy.view_history"));
    assert!(!read.contains("policy.create"));
    let full = expand_scopes(&["policy:full"]).unwrap();
    assert!(full.contains("policy.create"));
    assert!(full.contains("policy.view"));
    assert!(!full.contains("group.view"));
    let all_read = expand_scopes(&["*:read"]).unwrap();
    assert!(all_read.contains("group.view") && all_read.contains("policy.view"));
    assert!(!all_read.contains("group.create"));
    let explicit = expand_scopes(&["approval.approve_group"]).unwrap();
    assert_eq!(explicit.to_names(), vec!["approval.approve_group"]);
    assert_eq!(
        expand_scopes(&["nope:read", "*:full", "policy:write", "bogus.perm"]).unwrap_err(),
        vec!["nope:read", "*:full", "policy:write", "bogus.perm"]
    );
}

#[test]
fn cannot_grant_what_you_do_not_have() {
    let granter = expand_scopes(&["policy:read"]).unwrap();
    let ok = expand_scopes(&["policy.view"]).unwrap();
    assert!(grant_ceiling_violations(ok, granter).is_empty());
    let too_much = expand_scopes(&["policy.view", "policy.create"]).unwrap();
    assert_eq!(
        grant_ceiling_violations(too_much, granter),
        vec!["policy.create"]
    );
}

#[test]
fn restricted_permissions_need_tenant_opt_in() {
    let req = expand_scopes(&["tenant.delete", "policy.view", "override.generate"]).unwrap();
    let v = restricted_violations(req, false);
    assert!(v.contains(&"tenant.delete") && v.contains(&"override.generate"));
    assert!(!v.contains(&"policy.view"));
    assert!(restricted_violations(req, true).is_empty());
    // Catalogue entries not grantable to API credentials are restricted too.
    assert!(restricted_set().contains("user.delete"));
}

#[tokio::test]
async fn pat_permissions_are_user_permissions_intersected_with_scopes() {
    let h = Harness::new();
    let ro = h.user("reader", "Read Only");
    let raw = h.pat(&ro, &["policy:full"]);
    let CredentialMatch::Pat(pat) = h.state.api_auth.lookup(&raw, h.now()).unwrap() else {
        panic!("not a pat");
    };
    let perms = pat_permissions(&h.state, &pat);
    assert!(perms.contains("policy.view"));
    // `policy:full` names create, but the Read Only user does not hold it.
    assert!(!perms.contains("policy.create"));
    // Nothing outside the scopes.
    assert!(!perms.contains("group.view"));
}

// ---------------------------------------------------------------------------
// Rate limiting and brute force.
// ---------------------------------------------------------------------------

#[test]
fn token_bucket_limits_and_recovers() {
    let l = TokenBucketLimiter::default();
    let t = 1_000_000;
    for i in 0..120 {
        let d = l.check("k", 120, t);
        assert!(d.allowed, "request {i}");
        assert_eq!(d.limit, 120);
    }
    let d = l.check("k", 120, t);
    assert!(!d.allowed);
    assert_eq!(d.remaining, 0);
    assert_eq!(d.retry_after_secs, 1);
    assert_eq!(d.reset_secs, 60);
    // 0.5 s refills one request at 120/min.
    assert!(l.check("k", 120, t + 500).allowed);
    assert!(!l.check("k", 120, t + 500).allowed);
    // A full minute refills the bucket.
    let d = l.check("k", 120, t + 61_000);
    assert!(d.allowed);
    assert_eq!(d.remaining, 119);
    // Keys are independent.
    assert!(l.check("other", 1, t).allowed);
    assert!(!l.check("other", 1, t).allowed);
}

#[test]
fn endpoints_are_classified() {
    assert_eq!(classify("GET", "/api/v1/policies"), EndpointClass::Read);
    assert_eq!(
        classify("PATCH", "/api/v1/policies/x"),
        EndpointClass::Write
    );
    assert_eq!(classify("POST", "/api/v1/oauth/token"), EndpointClass::Auth);
    assert_eq!(
        classify("GET", "/api/v1/audit/export"),
        EndpointClass::Export
    );
    assert_eq!(
        classify("POST", "/api/v1/events/search"),
        EndpointClass::Heavy
    );
    assert_eq!(
        classify("POST", "/api/v1/policies/import"),
        EndpointClass::Heavy
    );
}

#[test]
fn brute_force_locks_user_after_ten_and_ip_after_thirty() {
    let g = BruteForceGuard::default();
    let now = T0;
    for _ in 0..9 {
        g.record_failure("client-a", "10.0.0.1", now);
    }
    assert_eq!(g.locked("client-a", "10.0.0.9", now), None);
    g.record_failure("client-a", "10.0.0.1", now);
    assert_eq!(g.locked("client-a", "10.0.0.9", now), Some(900));
    assert_eq!(g.locked("client-a", "10.0.0.9", now + 900), None);
    // Failures older than three minutes do not count.
    let g = BruteForceGuard::default();
    for _ in 0..9 {
        g.record_failure("client-b", "10.0.0.2", now);
    }
    g.record_failure("client-b", "10.0.0.2", now + 181);
    assert_eq!(g.locked("client-b", "10.0.0.3", now + 181), None);
    // Thirty failures from one IP across many IDs block the IP.
    let g = BruteForceGuard::default();
    for i in 0..30 {
        g.record_failure(&format!("c{i}"), "10.9.9.9", now);
    }
    assert!(g.locked("fresh", "10.9.9.9", now).is_some());
    assert!(g.locked("fresh", "10.9.9.8", now).is_none());
}

// ---------------------------------------------------------------------------
// JWT.
// ---------------------------------------------------------------------------

fn claims(now: i64) -> AccessClaims {
    AccessClaims {
        iss: oauth::DEFAULT_ISSUER.to_owned(),
        sub: "client".to_owned(),
        aud: oauth::AUDIENCE.to_owned(),
        tenant: "t".to_owned(),
        scope: "policy.view".to_owned(),
        jti: "j1".to_owned(),
        iat: now,
        nbf: now,
        exp: now + 3600,
        cnf: None,
    }
}

fn forge(header: &Value, payload: &AccessClaims, sig: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap()),
        URL_SAFE_NO_PAD.encode(sig)
    )
}

#[test]
fn jwt_round_trips_and_rejects_alg_confusion() {
    let s = JwtSigner::generate(oauth::DEFAULT_ISSUER).unwrap();
    let c = claims(T0);
    let tok = s.sign(&c).unwrap();
    assert_eq!(s.verify(&tok, T0 + 10).unwrap(), c);
    assert_eq!(s.verify(&tok, T0 + 3600), Err(JwtError::Expired));

    let kid = s.active_kid();
    // `alg: none` with an empty signature.
    let none = forge(
        &json!({ "alg": "none", "typ": "at+jwt", "kid": kid }),
        &c,
        b"",
    );
    assert_eq!(s.verify(&none, T0), Err(JwtError::UnsupportedAlg));
    // HS256 keyed with the published public key (classic confusion).
    let jwks = s.jwks();
    let x = URL_SAFE_NO_PAD
        .decode(jwks["keys"][0]["x"].as_str().unwrap())
        .unwrap();
    let hs_header = json!({ "alg": "HS256", "typ": "at+jwt", "kid": kid });
    let unsigned = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hs_header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&c).unwrap())
    );
    let mac = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &x),
        unsigned.as_bytes(),
    );
    let hs = format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref()));
    assert_eq!(s.verify(&hs, T0), Err(JwtError::UnsupportedAlg));
    for alg in ["RS256", "ES256", "eddsa", "EdDSA "] {
        let t = forge(
            &json!({ "alg": alg, "typ": "at+jwt", "kid": kid }),
            &c,
            b"x",
        );
        assert_eq!(s.verify(&t, T0), Err(JwtError::UnsupportedAlg), "{alg}");
    }
    // Missing typ, unknown kid, crit header, tampered payload.
    let t = forge(&json!({ "alg": "EdDSA", "kid": kid }), &c, b"x");
    assert_eq!(s.verify(&t, T0), Err(JwtError::UnsupportedAlg));
    let t = forge(
        &json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "zz" }),
        &c,
        b"x",
    );
    assert_eq!(s.verify(&t, T0), Err(JwtError::UnknownKey));
    let t = forge(
        &json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": kid, "crit": ["x"] }),
        &c,
        b"x",
    );
    assert_eq!(s.verify(&t, T0), Err(JwtError::Malformed));
    let mut elevated = c.clone();
    elevated.scope = "tenant.delete".to_owned();
    let parts: Vec<&str> = tok.split('.').collect();
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&elevated).unwrap()),
        parts[2]
    );
    assert_eq!(s.verify(&tampered, T0), Err(JwtError::BadSignature));
}

#[test]
fn jwt_key_rotation_keeps_old_kid_verifiable_and_publishes_both() {
    let s = JwtSigner::generate(oauth::DEFAULT_ISSUER).unwrap();
    let old_kid = s.active_kid();
    let old = s.sign(&claims(T0)).unwrap();
    let new_kid = s.rotate(T0).unwrap();
    assert_ne!(old_kid, new_kid);
    assert_eq!(s.active_kid(), new_kid);
    assert!(s.verify(&old, T0 + 1).is_ok());
    let fresh = s.sign(&claims(T0)).unwrap();
    assert!(s.verify(&fresh, T0 + 1).is_ok());
    let kids: Vec<String> = s.jwks()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect();
    assert!(kids.contains(&old_kid) && kids.contains(&new_kid));
    // After the longest token lifetime the retired key is dropped.
    s.rotate(T0 + oauth::MAX_ACCESS_TOKEN_TTL_SECS + 100)
        .unwrap();
    assert_eq!(s.verify(&old, T0 + 1), Err(JwtError::UnknownKey));
}

// ---------------------------------------------------------------------------
// Lifecycle.
// ---------------------------------------------------------------------------

#[test]
fn pat_lifetime_defaults_and_bounds() {
    let store = ApiAuthStore::with_pepper(b"p");
    let req = |d: Option<i64>| NewPersonalToken {
        name: "t".to_owned(),
        scopes: vec!["policy:read".to_owned()],
        expires_in_days: d,
        ..NewPersonalToken::default()
    };
    let (p, _) = store.create_pat("u", "t", req(None), T0).unwrap();
    assert_eq!(p.expires_at, T0 + 90 * DAY_SECS);
    assert_eq!(p.inactivity_expiry_days, 90);
    assert!(store.create_pat("u", "t", req(Some(365)), T0).is_ok());
    assert!(matches!(
        store.create_pat("u", "t", req(Some(366)), T0),
        Err(ApiAuthError::Validation(_))
    ));
    assert!(matches!(
        store.create_pat("u", "t", req(Some(0)), T0),
        Err(ApiAuthError::Validation(_))
    ));
}

#[test]
fn expiry_and_inactivity_use_the_clock() {
    let store = ApiAuthStore::with_pepper(b"p");
    let (_, raw) = store
        .create_pat(
            "u",
            "t",
            NewPersonalToken {
                name: "t".to_owned(),
                scopes: vec!["policy:read".to_owned()],
                expires_in_days: Some(200),
                inactivity_expiry_days: Some(10),
                ..NewPersonalToken::default()
            },
            T0,
        )
        .unwrap();
    let raw = raw.expose().clone();
    assert!(store.lookup(&raw, T0 + 9 * DAY_SECS).is_ok());
    let CredentialMatch::Pat(p) = store.lookup(&raw, T0).unwrap() else {
        panic!()
    };
    store.touch(&p.id, "10.0.0.1", "ci/1.0", T0 + 9 * DAY_SECS);
    // Use resets the inactivity clock.
    assert!(store.lookup(&raw, T0 + 18 * DAY_SECS).is_ok());
    assert_eq!(
        store.lookup(&raw, T0 + 20 * DAY_SECS).unwrap_err(),
        CredentialError::Expired
    );
    let p = &store.list_pats("u")[0];
    assert_eq!(p.usage.use_count, 1);
    assert_eq!(p.usage.last_used_ip.as_deref(), Some("10.0.0.1"));
    assert_eq!(p.usage.last_used_user_agent.as_deref(), Some("ci/1.0"));
}

#[test]
fn expiry_warnings_fire_once_per_stage() {
    let store = ApiAuthStore::with_pepper(b"p");
    let (p, _) = store
        .create_pat(
            "u",
            "t",
            NewPersonalToken {
                name: "t".to_owned(),
                scopes: vec!["policy:read".to_owned()],
                expires_in_days: Some(30),
                inactivity_expiry_days: Some(0),
                ..NewPersonalToken::default()
            },
            T0,
        )
        .unwrap();
    assert!(store.take_expiry_notices(T0).is_empty());
    let at = |d: i64| p.expires_at - d * DAY_SECS;
    let n = store.take_expiry_notices(at(14));
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].days_before, 14);
    assert_eq!(n[0].owner_user_id, "u");
    assert!(store.take_expiry_notices(at(13)).is_empty());
    assert_eq!(store.take_expiry_notices(at(7))[0].days_before, 7);
    assert_eq!(store.take_expiry_notices(at(1))[0].days_before, 1);
    assert!(store.take_expiry_notices(at(0) - 1).is_empty());
}

#[test]
fn rotation_overlap_bounds() {
    let store = ApiAuthStore::with_pepper(b"p");
    let (c, _, warnings) = store
        .create_client(
            "t",
            false,
            NewApiClient {
                name: "svc".to_owned(),
                aup_accepted: true,
                bindings: vec![CredentialBinding {
                    tenant_id: "t".to_owned(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec!["policy:read".to_owned()],
                }],
                ..NewApiClient::default()
            },
            "u",
            T0,
        )
        .unwrap();
    assert_eq!(warnings.len(), 1, "missing expiry is warned");
    assert!(store.rotate_secret(&c.id, Some(7 * DAY_SECS), T0).is_ok());
    assert!(matches!(
        store.rotate_secret(&c.id, Some(7 * DAY_SECS + 1), T0),
        Err(ApiAuthError::Validation(_))
    ));
    // No acceptable-use acknowledgement.
    assert!(matches!(
        store.create_client("t", false, NewApiClient::default(), "u", T0),
        Err(ApiAuthError::Validation(_))
    ));
}

#[test]
fn cidr_allowlists_combine() {
    let own = vec!["10.0.0.0/8".to_owned()];
    let tenant = vec!["10.1.0.0/16".to_owned()];
    assert!(ip_allowed("10.1.2.3", &[&own, &tenant]));
    assert!(!ip_allowed("10.2.2.3", &[&own, &tenant]));
    assert!(ip_allowed("192.0.2.1", &[&[], &[]]));
    assert!(!ip_allowed("not-an-ip", &[&own]));
    assert!(validate_cidrs(&["10.0.0.0/33".to_owned()]).is_err());
    assert!(validate_cidrs(&["2001:db8::/32".to_owned()]).is_ok());
}

// ---------------------------------------------------------------------------
// End to end through the management router.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pat_with_policy_read_lists_but_cannot_create() {
    let h = Harness::new();
    let admin = h.user("admin", "Super Admin");
    let pat = h.pat(&admin, &["policy:read"]);
    let (st, hdrs, body) = h.get("/api/v1/policies", &pat).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(hdrs["ratelimit-limit"], "600");
    assert_eq!(hdrs["ratelimit-remaining"], "599");
    assert!(hdrs.contains_key("ratelimit-reset"));
    let (st, _, body) = h
        .post("/api/v1/policies", &pat, json!({ "name": "p" }))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["missing_permission"], "policy.create");
}

#[tokio::test]
async fn me_reports_principal_permissions_and_tier() {
    let h = Harness::new();
    let admin = h.user("admin", "Super Admin");
    let pat = h.pat(&admin, &["policy:read"]);
    let (st, _, body) = h.get("/api/v1/me", &pat).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["principal"]["kind"], "pat");
    assert_eq!(body["principal"]["user_id"], admin);
    assert_eq!(body["acting_tenant"], h.root);
    assert_eq!(body["rate_limit"]["tier"], "default");
    assert_eq!(body["rate_limit"]["limits"]["write"], 120);
    let perms: Vec<&str> = body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(perms.contains(&"policy.view") && !perms.contains(&"policy.create"));
    assert!(body["expires_at"].as_i64().unwrap() > h.now());
}

#[tokio::test]
async fn disabled_user_pats_fail_immediately() {
    let h = Harness::new();
    let admin = h.user("admin", "Super Admin");
    let pat = h.pat(&admin, &["policy:read"]);
    assert_eq!(h.get("/api/v1/policies", &pat).await.0, StatusCode::OK);
    h.state
        .auth
        .set_user_active(&admin, false, h.now())
        .unwrap();
    let (st, hdrs, _) = h.get("/api/v1/policies", &pat).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(hdrs.contains_key(header::WWW_AUTHENTICATE));
    // Re-enabling the account does not resurrect a token revoked by SCIM,
    // but a token only blocked by the account status works again.
    h.state.auth.set_user_active(&admin, true, h.now()).unwrap();
    assert_eq!(h.get("/api/v1/policies", &pat).await.0, StatusCode::OK);
    h.state.api_auth.revoke_user_pats(&admin, h.now());
    assert_eq!(
        h.get("/api/v1/policies", &pat).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn pat_fails_when_user_loses_roles() {
    let h = Harness::new();
    let admin = h.user("admin", "Super Admin");
    let pat = h.pat(&admin, &["policy:read"]);
    for b in h.state.rbac.bindings_for_principal(&admin) {
        h.state.rbac.revoke_binding(&b.id);
    }
    assert_eq!(
        h.get("/api/v1/policies", &pat).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn ip_allowlist_denies_with_problem_and_audit() {
    let h = Harness::new();
    // The test client connects from 127.0.0.1.
    let (_, secret) = h.client(&["policy:read"], &["10.0.0.0/8"]);
    let (st, _, body) = h.get("/api/v1/policies", &secret).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "https://palisade.dev/problems/ip-not-allowed");
    assert!(
        h.audit_actions()
            .contains(&"api.credential.ip_denied".to_owned())
    );
    let audit = h.state.audit.all_for_tenant(&h.root);
    let rec = audit
        .iter()
        .find(|e| e.action == "api.credential.ip_denied")
        .unwrap();
    // Only the redacted form of the token is recorded.
    let logged = serde_json::to_string(rec).unwrap();
    assert!(!logged.contains(&secret));
    assert!(logged.contains(&tokens::redact(&secret)));

    // Tenant-wide allowlist applies to otherwise unrestricted credentials.
    let (_, open) = h.client(&["policy:read"], &[]);
    assert_eq!(h.get("/api/v1/policies", &open).await.0, StatusCode::OK);
    h.state
        .api_auth
        .set_tenant_settings(
            &h.root,
            TenantApiSettings {
                allowed_cidrs: vec!["192.0.2.0/24".to_owned()],
                ..TenantApiSettings::default()
            },
        )
        .unwrap();
    assert_eq!(
        h.get("/api/v1/policies", &open).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn write_limit_returns_429_with_retry_after_and_recovers() {
    let h = Harness::new();
    let (_, secret) = h.client(&["group:full"], &[]);
    let body = json!({ "name": "" });
    for i in 0..120 {
        let (st, _, b) = h.post("/api/v1/groups", &secret, body.clone()).await;
        assert_ne!(st, StatusCode::TOO_MANY_REQUESTS, "request {i}: {b}");
    }
    let (st, hdrs, b) = h.post("/api/v1/groups", &secret, body.clone()).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(b["type"], "https://palisade.dev/problems/rate-limited");
    assert_eq!(hdrs[header::RETRY_AFTER], "1");
    assert_eq!(hdrs["ratelimit-remaining"], "0");
    // Reads have their own bucket.
    assert_eq!(h.get("/api/v1/groups", &secret).await.0, StatusCode::OK);
    h.advance(60);
    let (st, _, _) = h.post("/api/v1/groups", &secret, body).await;
    assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn oauth_flow_issues_scoped_jwt_and_revocation_takes_effect() {
    let h = Harness::new();
    let (c, secret) = h.client(&["policy:read", "group:read"], &[]);
    let (st, hdrs, body) = h.token(&c.id, &secret, "&scope=policy.view").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(hdrs[header::CACHE_CONTROL], "no-store");
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 3600);
    assert_eq!(body["scope"], "policy.view");
    let at = body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(h.get("/api/v1/policies", &at).await.0, StatusCode::OK);
    // Scope narrowed: groups are not in the token.
    let (st, _, b) = h.get("/api/v1/groups", &at).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(b["missing_permission"], "group.view");
    // Introspection.
    let (_, _, me) = h.get("/api/v1/me", &at).await;
    assert_eq!(me["principal"]["kind"], "oauth_access_token");
    assert_eq!(me["principal"]["id"], c.id);
    // JWKS publishes the signing key.
    let (st, _, jwks) = h
        .send(
            Request::get("/.well-known/jwks.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(jwks["keys"][0]["crv"], "Ed25519");
    // A scope beyond the client's grants is refused.
    let (st, _, b) = h.token(&c.id, &secret, "&scope=policy.create").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "invalid_scope");
    // Revocation by jti.
    let claims = h.state.api_auth.signer.verify(&at, h.now()).unwrap();
    h.state
        .api_auth
        .revoke_jti(&claims.jti, claims.exp, h.now());
    assert_eq!(
        h.get("/api/v1/policies", &at).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Expiry by fake clock.
    let (_, _, body) = h.token(&c.id, &secret, "").await;
    let at2 = body["access_token"].as_str().unwrap().to_owned();
    h.advance(3601);
    assert_eq!(
        h.get("/api/v1/policies", &at2).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Disabling the client invalidates outstanding tokens.
    let (_, _, body) = h.token(&c.id, &secret, "").await;
    let at3 = body["access_token"].as_str().unwrap().to_owned();
    h.state
        .api_auth
        .set_client_disabled(&c.id, true, h.now())
        .unwrap();
    assert_eq!(
        h.get("/api/v1/policies", &at3).await.0,
        StatusCode::UNAUTHORIZED
    );
    h.state
        .api_auth
        .set_client_disabled(&c.id, false, h.now())
        .unwrap();
    assert_eq!(
        h.get("/api/v1/policies", &at3).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, _, _) = h.token(&c.id, &secret, "").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        h.audit_actions()
            .contains(&"api.oauth.token_issued".to_owned())
    );
}

#[tokio::test]
async fn oauth_token_endpoint_rejects_bad_requests() {
    let h = Harness::new();
    let (c, secret) = h.client(&["policy:read"], &[]);
    let (st, _, b) = h
        .send(
            Request::post("/api/v1/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=password"))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "unsupported_grant_type");
    // Form credentials work too.
    let (st, _, _) = h
        .send(
            Request::post("/api/v1/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=client_credentials&client_id={}&client_secret={secret}",
                    c.id
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    // A valid secret presented for another client ID fails.
    let (other, _) = h.client(&["policy:read"], &[]);
    let (st, _, b) = h.token(&other.id, &secret, "").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(b["error"], "invalid_client");
}

#[tokio::test]
async fn token_endpoint_locks_out_after_ten_failures() {
    let h = Harness::new();
    let (c, secret) = h.client(&["policy:read"], &[]);
    let wrong = tokens::generate(TokenKind::Svc).unwrap();
    for i in 0..10 {
        let (st, _, _) = h.token(&c.id, wrong.expose(), "").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "attempt {i}");
        // Stay under the 10/min request limit of the endpoint.
        h.advance(7);
    }
    let (st, hdrs, b) = h.token(&c.id, &secret, "").await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{b}");
    let retry: i64 = hdrs[header::RETRY_AFTER].to_str().unwrap().parse().unwrap();
    assert!(retry > 800 && retry <= 900, "{retry}");
    let failed = h
        .audit_actions()
        .iter()
        .filter(|a| *a == "api.oauth.token_failed")
        .count();
    assert_eq!(failed, 10);
    h.advance(901);
    assert_eq!(h.token(&c.id, &secret, "").await.0, StatusCode::OK);
}

#[tokio::test]
async fn rotated_secret_overlaps_then_fails() {
    let h = Harness::new();
    let (c, old) = h.client(&["policy:read"], &[]);
    let (_, new) = h
        .state
        .api_auth
        .rotate_secret(&c.id, Some(3600), h.now())
        .unwrap();
    let new = new.expose().clone();
    assert_eq!(h.get("/api/v1/policies", &old).await.0, StatusCode::OK);
    assert_eq!(h.get("/api/v1/policies", &new).await.0, StatusCode::OK);
    h.advance(3600);
    assert_eq!(
        h.get("/api/v1/policies", &old).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.get("/api/v1/policies", &new).await.0, StatusCode::OK);
    // Default overlap is 24 hours.
    let (_, newer) = h
        .state
        .api_auth
        .rotate_secret(&c.id, None, h.now())
        .unwrap();
    h.advance(DAY_SECS - 1);
    assert_eq!(h.get("/api/v1/policies", &new).await.0, StatusCode::OK);
    h.advance(1);
    assert_eq!(
        h.get("/api/v1/policies", &new).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.get("/api/v1/policies", newer.expose()).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn mtls_bound_client_needs_its_certificate() {
    let h = Harness::new();
    let (c, secret, _) = h
        .state
        .api_auth
        .create_client(
            &h.root,
            false,
            NewApiClient {
                name: "bound".to_owned(),
                aup_accepted: true,
                bindings: vec![CredentialBinding {
                    tenant_id: h.root.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    role: None,
                    scopes: vec!["policy:read".to_owned()],
                }],
                cert_thumbprint: Some(oauth::cert_thumbprint(b"cert-der")),
                ..NewApiClient::default()
            },
            "u",
            h.now(),
        )
        .unwrap();
    let secret = secret.expose().clone();
    // No certificate: refused at the token endpoint and as a bearer.
    let (st, _, _) = h.token(&c.id, &secret, "").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(
        h.get("/api/v1/policies", &secret).await.0,
        StatusCode::UNAUTHORIZED
    );
    // A client-supplied thumbprint header is ignored.
    let (st, _, _) = h
        .send(
            Request::get("/api/v1/policies")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(
                    "x-palisade-internal-cert-x5t",
                    oauth::cert_thumbprint(b"cert-der"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // With the certificate the token carries a `cnf` claim.
    let mut req = Request::post("/api/v1/oauth/token")
        .header(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(format!("{}:{secret}", c.id))),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    req.extensions_mut()
        .insert(crate::http::ClientCert(Arc::from(&b"cert-der"[..])));
    let (st, _, body) = h.send(req).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let at = body["access_token"].as_str().unwrap();
    let claims = h.state.api_auth.signer.verify(at, h.now()).unwrap();
    assert!(claims.cnf.is_some());
    assert_eq!(
        h.get("/api/v1/policies", at).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn console_creates_clients_and_pats_within_its_permissions() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let helper = h.user("helper", "Helpdesk");
    let (cookie, csrf) = h.login("admin").await;
    let post = |path: &str, body: Value| {
        Request::post(path)
            .header(header::COOKIE, &cookie)
            .header(crate::mgmt::auth::CSRF_HEADER_NAME, &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    // Create an API client.
    let (st, hdrs, body) = h
        .send(post(
            "/api/v1/api-clients",
            json!({
                "name": "deploy-bot",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{ "tenant_id": h.root, "role": "Read Only" }],
            }),
        ))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(hdrs[header::CACHE_CONTROL], "no-store");
    let secret = body["client_secret"].as_str().unwrap().to_owned();
    assert_eq!(tokens::validate_offline(&secret), Ok(TokenKind::Ent));
    assert!(body.get("hash").is_none());
    let client_id = body["id"].as_str().unwrap().to_owned();
    assert_eq!(h.get("/api/v1/policies", &secret).await.0, StatusCode::OK);
    // The listing never shows the secret.
    let (_, _, list) = h
        .send(
            Request::get("/api/v1/api-clients")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(list["total"], 1);
    assert!(!list.to_string().contains(&secret));
    // Rotate through the API.
    let (st, _, rot) = h
        .send(post(
            &format!("/api/v1/api-clients/{client_id}/actions/rotate"),
            json!({ "overlap_secs": 60 }),
        ))
        .await;
    assert_eq!(st, StatusCode::OK, "{rot}");
    h.advance(61);
    assert_eq!(
        h.get("/api/v1/policies", &secret).await.0,
        StatusCode::UNAUTHORIZED
    );
    let rotated = rot["client_secret"].as_str().unwrap();
    assert_eq!(h.get("/api/v1/policies", rotated).await.0, StatusCode::OK);
    // Restricted permissions are refused without tenant opt-in.
    let (st, _, body) = h
        .send(post(
            "/api/v1/api-clients",
            json!({
                "name": "danger",
                "aup_accepted": true,
                "bindings": [{ "tenant_id": h.root, "scopes": ["tenant.delete"] }],
            }),
        ))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["restricted_permissions"][0], "tenant.delete");
    // A PAT with the session.
    let (st, _, pat) = h
        .send(post(
            "/api/v1/tokens",
            json!({ "name": "laptop", "scopes": ["policy:read"] }),
        ))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{pat}");
    let raw = pat["token"].as_str().unwrap().to_owned();
    assert_eq!(tokens::validate_offline(&raw), Ok(TokenKind::Pat));
    assert_eq!(h.get("/api/v1/policies", &raw).await.0, StatusCode::OK);
    // PATs cannot mint PATs.
    let (st, _, _) = h
        .post(
            "/api/v1/tokens",
            &raw,
            json!({ "name": "x", "scopes": ["policy:read"] }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let actions = h.audit_actions();
    for a in [
        "api.client.created",
        "api.client.secret_rotated",
        "api.pat.created",
    ] {
        assert!(actions.contains(&a.to_owned()), "{a} missing");
    }
    // The audit trail names the token in the request and never holds a
    // full token.
    let audit = serde_json::to_string(&h.state.audit.all_for_tenant(&h.root)).unwrap();
    assert!(!audit.contains(&secret) && !audit.contains(&raw));

    // A Helpdesk user cannot hand out what they do not hold.
    let (cookie2, csrf2) = h.login("helper").await;
    let (st, _, body) = h
        .send(
            Request::post("/api/v1/api-clients")
                .header(header::COOKIE, &cookie2)
                .header(crate::mgmt::auth::CSRF_HEADER_NAME, &csrf2)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "name": "escalate",
                        "aup_accepted": true,
                        "bindings": [{ "tenant_id": h.root, "role": "Super Admin" }],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let _ = helper;
}

#[tokio::test]
async fn token_requests_record_api_channel_and_token_id() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let (c, secret) = h.client(&["group:full"], &[]);
    let (st, _, body) = h
        .post("/api/v1/groups", &secret, json!({ "name": "Build agents" }))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let entry = h
        .state
        .audit
        .all_for_tenant(&h.root)
        .into_iter()
        .rfind(|e| e.actor_id == c.id)
        .unwrap();
    assert_eq!(entry.channel, "api");
    assert_eq!(entry.session_id.as_deref(), Some(c.secrets[0].id.as_str()));
    // Last use is recorded.
    let c = h.state.api_auth.get_client(&c.id).unwrap();
    assert_eq!(c.usage.use_count, 1);
    assert_eq!(c.usage.last_used_ip.as_deref(), Some("127.0.0.1"));
}

#[tokio::test]
async fn legacy_admin_tokens_still_work() {
    let h = Harness::new();
    let issued = h
        .state
        .api_tokens
        .issue(
            crate::token::CreateTokenRequest {
                tenant: palisade_proto::events::TenantId(h.state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec!["policy.view".to_owned()],
                description: "legacy".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            h.state.clock.now(),
        )
        .unwrap();
    let (st, hdrs, _) = h.get("/api/v1/policies", issued.token.expose()).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!hdrs.contains_key("ratelimit-limit"));
}

// ---------------------------------------------------------------------------
// Console session authorisation: scoped bindings, impersonation, ceilings.
// ---------------------------------------------------------------------------

impl Harness {
    /// One console request with session cookies and the CSRF header.
    async fn call(
        &self,
        method: &str,
        path: &str,
        (cookie, csrf): &(String, String),
        tenant: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, cookie)
            .header(crate::mgmt::auth::CSRF_HEADER_NAME, csrf)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = tenant {
            req = req.header("palisade-tenant", t);
        }
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let (st, _, v) = self.send(req.body(body).unwrap()).await;
        (st, v)
    }

    /// A root-tenant user with no bindings yet.
    fn bare_user(&self, name: &str) -> String {
        self.state
            .auth
            .create_user(
                self.state.next_id(),
                self.root.clone(),
                name.to_owned(),
                format!("{name}@palisade.test"),
                name.to_owned(),
                PASSWORD,
                false,
                false,
            )
            .unwrap()
            .id
    }

    /// Binds `role` in the root tenant only, limited to `groups` if any.
    fn bind(&self, user_id: &str, role: &str, groups: &[&str]) {
        self.state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: self.state.next_id().to_string(),
                    principal_id: user_id.to_owned(),
                    role_id: role.to_owned(),
                    scope: RoleScope {
                        tenant_id: self.root.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: groups.iter().map(|s| (*s).to_owned()).collect(),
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
    }

    /// A custom root-tenant role holding `perms`.
    fn role(&self, name: &str, perms: &[&str]) -> String {
        self.state
            .rbac
            .create_role(
                self.state.next_id(),
                self.root.clone(),
                name.to_owned(),
                String::new(),
                perms.iter().map(|s| (*s).to_owned()).collect(),
                false,
                false,
                None,
            )
            .unwrap()
            .id
    }

    /// A child organisation of the root tenant.
    fn child(&self, slug: &str) -> String {
        self.state
            .tenants
            .create_tenant(
                self.state.next_id(),
                Some(self.root.clone()),
                crate::mgmt::tenants::TenantKind::Organisation,
                slug.to_owned(),
                slug.to_owned(),
                crate::mgmt::tenants::TenantSettings::default(),
                None,
            )
            .unwrap()
            .id
    }
}

#[tokio::test]
async fn group_scoped_binding_cannot_impersonate_a_child_tenant() {
    let h = Harness::new();
    let child = h.child("acme");
    let user = h.bare_user("scoped");
    h.bind(&user, "Super Admin", &["group-1"]);
    let sess = h.login("scoped").await;
    let policy = json!({ "name": "Planted" });
    let (st, _) = h
        .call("POST", "/api/v1/policies", &sess, None, policy.clone())
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, body) = h
        .call("POST", "/api/v1/policies", &sess, Some(&child), policy)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(h.state.policies.list_policies(&child, true).is_empty());
    // Nor through the tenant routes, which name their target in the path.
    let (st, body) = h
        .call(
            "PATCH",
            &format!("/api/v1/tenants/{child}"),
            &sess,
            None,
            json!({ "display_name": "Taken over" }),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // A tenant-wide holder still can.
    let admin = h.bare_user("wide");
    h.bind(&admin, "Super Admin", &[]);
    let sess = h.login("wide").await;
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/policies",
            &sess,
            Some(&child),
            json!({ "name": "Managed" }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn group_scoped_permissions_cannot_be_granted_tenant_wide() {
    let h = Harness::new();
    let user = h.bare_user("binder");
    h.bind(&user, "Super Admin", &["group-1"]);
    let binder = h.role("Binder", &["role.manage", "role_binding.manage"]);
    h.bind(&user, &binder, &[]);
    let sess = h.login("binder").await;
    // Each grant is within the caller's combined permissions, but nothing
    // they hold tenant-wide includes publishing.
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/rbac/bindings",
            &sess,
            None,
            json!({ "principal_id": user, "role_id": "Super Admin" }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, body) = h
        .call(
            "PUT",
            &format!("/api/v1/rbac/roles/{binder}"),
            &sess,
            None,
            json!({ "permissions": ["role.manage", "role_binding.manage", "policy.publish"] }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/rbac/roles",
            &sess,
            None,
            json!({ "name": "Publisher", "permissions": ["policy.publish"] }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    // What they do hold tenant-wide can still be granted.
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/rbac/bindings",
            &sess,
            None,
            json!({ "principal_id": user, "role_id": binder }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn api_clients_stay_within_the_callers_permissions_and_tenants() {
    let h = Harness::new();
    let child = h.child("acme");
    let (publisher, old_secret) = h.client(&["policy:full"], &[]);
    let manager = h.bare_user("manager");
    let role = h.role(
        "Client manager",
        &[
            "api_client.manage_own",
            "api_client.manage_any",
            "policy.view",
        ],
    );
    h.bind(&manager, &role, &[]);
    let sess = h.login("manager").await;
    // Rotating someone else's stronger client would hand its secret over.
    let rotate = format!("/api/v1/api-clients/{}/actions/rotate", publisher.id);
    let (st, body) = h.call("POST", &rotate, &sess, None, Value::Null).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body.get("client_secret").is_none());
    assert_eq!(
        h.get("/api/v1/policies", &old_secret).await.0,
        StatusCode::OK
    );
    // The caller has no access to the child tenant, so neither has a client
    // they create.
    let (st, _) = h
        .call("GET", "/api/v1/policies", &sess, Some(&child), Value::Null)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let new_client = |binding: Value| {
        json!({
            "name": "reader",
            "aup_accepted": true,
            "expires_in_days": 30,
            "bindings": [binding],
        })
    };
    for binding in [
        json!({ "tenant_id": child, "scopes": ["policy.view"] }),
        json!({
            "tenant_id": h.root,
            "scope_kind": "tenant_and_descendants",
            "scopes": ["policy.view"],
        }),
    ] {
        let (st, body) = h
            .call(
                "POST",
                "/api/v1/api-clients",
                &sess,
                None,
                new_client(binding),
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    }
    // Their own tenant and permissions still work, and so does rotation.
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &sess,
            None,
            new_client(json!({ "tenant_id": h.root, "scopes": ["policy.view"] })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let own = format!(
        "/api/v1/api-clients/{}/actions/rotate",
        body["id"].as_str().unwrap()
    );
    let (st, body) = h.call("POST", &own, &sess, None, Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn personal_tokens_do_not_defeat_separation_of_duties() {
    let h = Harness::new();
    let author = h.user("author", "Super Admin");
    let sess = h.login("author").await;
    let pat = h.pat(&author, &["policy:full", "approval:full"]);

    // Policy drafts: write in the console, review with a token, and the
    // other way round.
    let (_, policy) = h
        .call(
            "POST",
            "/api/v1/policies",
            &sess,
            None,
            json!({ "name": "Servers", "require_review": true }),
        )
        .await;
    let base = format!("/api/v1/policies/{}", policy["id"].as_str().unwrap());
    let draft = format!("{base}/draft");
    let review = format!("{base}/draft/review");
    let approve = json!({ "decision": "approved" });
    let submit = format!("{base}/draft/submit");
    let doc = json!({ "document": {} });
    let (st, _) = h.call("PUT", &draft, &sess, None, doc.clone()).await;
    assert_eq!(st, StatusCode::OK);
    h.call("POST", &submit, &sess, None, Value::Null).await;
    let (st, _, body) = h.post(&review, &pat, approve.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    let (st, _, body) = h
        .send(
            Request::put(&draft)
                .header(header::AUTHORIZATION, format!("Bearer {pat}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(doc.to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    h.call("POST", &submit, &sess, None, Value::Null).await;
    let (st, body) = h.call("POST", &review, &sess, None, approve.clone()).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // Approval requests.
    let (_, request) = h
        .call(
            "POST",
            "/api/v1/approvals",
            &sess,
            None,
            json!({
                "computer_id": "pc-1",
                "hostname": "PC-1",
                "requester_sid": "S-1-5-21-1",
                "requester_email": "author@palisade.test",
                "file_name": "tool.exe",
                "file_path": "C:/tool.exe",
                "reason": "needed",
            }),
        )
        .await;
    let decide = format!(
        "/api/v1/approvals/{}/approve",
        request["id"].as_str().unwrap()
    );
    let (st, _, body) = h.post(&decide, &pat, json!({})).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Someone else's token still counts as a second person.
    let reviewer = h.user("reviewer", "Super Admin");
    let other = h.pat(&reviewer, &["policy:full", "approval:full"]);
    let (st, _, body) = h.post(&review, &other, approve).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, body) = h.post(&decide, &other, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn step_up_guesses_lock_the_account() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let sess = h.login("admin").await;
    let step_up = |password: &str| json!({ "password": password });
    let path = "/api/v1/auth/step-up";
    for _ in 1..crate::mgmt::auth::MAX_USER_FAILURES {
        let (st, _) = h.call("POST", path, &sess, None, step_up("wrong")).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let (st, _) = h.call("POST", path, &sess, None, step_up("wrong")).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    // Even the right password waits for the lockout to pass.
    let (st, _) = h.call("POST", path, &sess, None, step_up(PASSWORD)).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    h.advance(crate::mgmt::auth::BASE_LOCKOUT_SECS + 1);
    let (st, body) = h.call("POST", path, &sess, None, step_up(PASSWORD)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_deleted_mapped_role_does_not_keep_old_directory_grants() {
    use crate::mgmt::identity::{MappingInput, MappingRule, MappingTarget, apply_mapping};
    let h = Harness::new();
    let user = h.bare_user("sso");
    let staff_role = h.role("Staff", &["policy.view"]);
    let rule = |id: &str, group: &str, role: &str| -> MappingRule {
        serde_json::from_value(json!({
            "id": id,
            "source": "oidc_claim",
            "match": { "claim": "groups", "value": group },
            "roles": [role],
        }))
        .unwrap()
    };
    h.state.identity.replace_rules(
        &h.root,
        vec![
            rule("r1", "admins", "Super Admin"),
            rule("r2", "staff", &staff_role),
        ],
    );
    let sign_in = |group: &str| {
        let mut input = MappingInput::default();
        input
            .oidc_claims
            .insert("groups".to_owned(), vec![group.to_owned()]);
        apply_mapping(
            &h.state.identity,
            &h.state.rbac,
            MappingTarget {
                tenant_id: &h.root,
                tenant_ancestors: &BTreeSet::new(),
                user_id: &user,
                source: BindingSource::Idp,
                now: h.now(),
            },
            &input,
            || h.state.next_id().to_string(),
        )
    };
    assert_eq!(sign_in("admins").unwrap().1.len(), 1);
    h.state.rbac.delete_role(&staff_role).unwrap();
    // The identity provider moved the user out of `admins`.
    assert!(sign_in("staff").unwrap().1.is_empty());
    assert!(h.state.rbac.bindings_for_principal(&user).is_empty());
}

#[tokio::test]
async fn console_approval_needs_the_request_types_permission() {
    use palisade_proto::approvals::RequestType;

    let h = Harness::new();
    h.user("boss", "Super Admin");
    h.user("helpdesk", "Helpdesk");
    let boss = h.login("boss").await;
    let helpdesk = h.login("helpdesk").await;
    for (kind, needed) in [
        (
            RequestType::Elevate,
            Some("approval.approve_with_elevation"),
        ),
        (RequestType::Install, Some("approval.approve_new_install")),
        (RequestType::Execute, None),
    ] {
        let (_, req) = h
            .call(
                "POST",
                "/api/v1/approvals",
                &boss,
                None,
                json!({
                    "request_type": kind,
                    "computer_id": "pc-1",
                    "hostname": "PC-1",
                    "requester_sid": "S-1-5-21-1",
                    "file_name": "tool.exe",
                    "file_path": "C:/tool.exe",
                    "reason": "needed",
                }),
            )
            .await;
        let path = format!("/api/v1/approvals/{}/approve", req["id"].as_str().unwrap());
        let (st, body) = h.call("POST", &path, &helpdesk, None, json!({})).await;
        match needed {
            Some(perm) => {
                assert_eq!(st, StatusCode::FORBIDDEN, "{kind:?}: {body}");
                assert_eq!(body["missing_permission"], perm);
                let (st, body) = h.call("POST", &path, &boss, None, json!({})).await;
                assert_eq!(st, StatusCode::OK, "{kind:?}: {body}");
            }
            None => assert_eq!(st, StatusCode::OK, "{kind:?}: {body}"),
        }
    }
}

#[tokio::test]
async fn deleted_tenants_are_read_only() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let child = h.child("acme");
    let sess = h.login("admin").await;
    let (st, body) = h
        .call(
            "DELETE",
            &format!("/api/v1/tenants/{child}"),
            &sess,
            None,
            json!({ "confirm_slug": "acme" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, body) = h
        .call(
            "POST",
            "/api/v1/policies",
            &sess,
            Some(&child),
            json!({ "name": "Late" }),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    let (st, _) = h
        .call("GET", "/api/v1/policies", &sess, Some(&child), Value::Null)
        .await;
    assert_eq!(st, StatusCode::OK);
    // Resuming is the way back.
    let resume = format!("/api/v1/tenants/{child}/resume");
    let (st, body) = h.call("POST", &resume, &sess, None, Value::Null).await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn rollback_replaces_the_queued_revision() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let sess = h.login("admin").await;
    let (_, policy) = h
        .call(
            "POST",
            "/api/v1/policies",
            &sess,
            None,
            json!({ "name": "Servers" }),
        )
        .await;
    let base = format!("/api/v1/policies/{}", policy["id"].as_str().unwrap());
    for _ in 0..2 {
        let doc = json!({ "document": {} });
        h.call("PUT", &format!("{base}/draft"), &sess, None, doc)
            .await;
        let (st, body) = h
            .call("POST", &format!("{base}/publish"), &sess, None, Value::Null)
            .await;
        assert_eq!(st, StatusCode::CREATED, "{body}");
    }
    let (st, body) = h
        .call(
            "POST",
            &format!("{base}/rollback"),
            &sess,
            None,
            json!({ "target_revision": 1, "reason": "revision 2 blocks payroll" }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (_, queue) = h
        .call("GET", "/api/v1/deployments/queue", &sess, None, Value::Null)
        .await;
    assert_eq!(queue["pending_count"], 1);
    assert_eq!(queue["items"][0]["revision_no"], 3, "{queue}");
}

#[tokio::test]
async fn admin_changes_are_audited() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let role = h.role("Viewer", &[]);
    let sess = h.login("admin").await;
    let id_of = |v: &Value| v["id"].as_str().unwrap().to_owned();
    let post = |path: &str, body: Value| {
        let (h, sess, path) = (&h, &sess, path.to_owned());
        async move { h.call("POST", &path, sess, None, body).await.1 }
    };
    let group = id_of(&post("/api/v1/groups", json!({ "name": "Kiosks" })).await);
    let policy = id_of(&post("/api/v1/policies", json!({ "name": "Kiosks" })).await);
    let policy_path = format!("/api/v1/policies/{policy}");
    let doc = json!({ "document": {} });
    h.call("PUT", &format!("{policy_path}/draft"), &sess, None, doc)
        .await;
    post(&format!("{policy_path}/publish"), json!({})).await;
    let mut deployments = Vec::new();
    for _ in 0..2 {
        let body = json!({
            "items": [{ "policy_id": policy, "revision_no": 1, "previous_revision_no": 1 }],
            "strategy": { "type": "immediate" },
        });
        deployments.push(id_of(&post("/api/v1/deployments", body).await));
    }
    h.call("DELETE", &policy_path, &sess, None, Value::Null)
        .await;
    let rule_group = id_of(&post("/api/v1/rule-groups", json!({ "name": "Tools" })).await);
    let rule_group = format!("/api/v1/rule-groups/{rule_group}");
    let group = format!("/api/v1/groups/{group}");
    let deploy = |n: usize, op: &str| format!("/api/v1/deployments/{}/{op}", deployments[n]);
    let none = Value::Null;
    for (method, path, body, action) in [
        (
            "PUT",
            format!("/api/v1/rbac/roles/{role}"),
            json!({ "permissions": ["policy.view"] }),
            "role.update",
        ),
        (
            "PATCH",
            group.clone(),
            json!({ "mode": "pass_through" }),
            "group.update",
        ),
        ("DELETE", group, none.clone(), "group.delete"),
        (
            "POST",
            "/api/v1/groups/batch".to_owned(),
            json!({ "items": [{ "name": "B1" }] }),
            "group.create",
        ),
        (
            "POST",
            "/api/v1/groups/batch".to_owned(),
            json!({ "atomic": true, "items": [{ "name": "B2" }] }),
            "group.create",
        ),
        (
            "PUT",
            "/api/v1/assignment-rules".to_owned(),
            json!({ "rules": [] }),
            "assignment_rules.replace",
        ),
        (
            "POST",
            format!("{policy_path}/restore"),
            none.clone(),
            "policy.restore",
        ),
        (
            "PUT",
            rule_group.clone(),
            json!({ "entries": [] }),
            "rule_group.update",
        ),
        ("DELETE", rule_group, none.clone(), "rule_group.delete"),
        ("POST", deploy(0, "pause"), none.clone(), "deploy.pause"),
        ("POST", deploy(0, "resume"), none.clone(), "deploy.resume"),
        ("POST", deploy(0, "advance"), none.clone(), "deploy.advance"),
        ("POST", deploy(1, "abort"), none.clone(), "deploy.abort"),
    ] {
        let before = h.audit_actions().len();
        let (st, res) = h.call(method, &path, &sess, None, body).await;
        assert!(st.is_success(), "{method} {path}: {st} {res}");
        let new = h.audit_actions().split_off(before);
        assert_eq!(new, [action], "{method} {path}");
    }
    assert!(h.audit_actions().contains(&"rule_group.create".to_owned()));
}

#[tokio::test]
async fn failed_logins_are_audited_until_the_lockout() {
    let h = Harness::new();
    h.user("admin", "Super Admin");
    let failures = || {
        h.audit_actions()
            .iter()
            .filter(|a| *a == "admin.login.failure")
            .count()
    };
    for _ in 0..3 * crate::mgmt::auth::MAX_USER_FAILURES {
        h.send(
            Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "admin", "password": "wrong" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
    }
    // Attempts refused by the lockout are not recorded, so guessing cannot
    // flood the audit log.
    assert_eq!(failures(), crate::mgmt::auth::MAX_USER_FAILURES - 1);
    let log = serde_json::to_string(&h.state.audit.all_for_tenant(&h.root)).unwrap();
    assert!(!log.contains("wrong"));
}

#[tokio::test]
async fn rotate_enforces_grant_ceiling_across_child_and_descendant_bindings_and_downgraded_owners()
{
    let h = Harness::new();
    let child = h.child("acme");
    let root_admin = h.user("root-admin", "Super Admin");
    let root_sess = h.login("root-admin").await;

    // 1. Create a parent-owned client bound ONLY to `child` with `Super Admin`,
    //    and a second parent-owned client bound `DescendantsOnly` with `Super Admin`.
    let (st1, child_client) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "child-super-admin",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": child,
                    "scope_kind": "tenant_only",
                    "role": "Super Admin",
                }],
            }),
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED, "{child_client}");
    let child_client_id = child_client["id"].as_str().unwrap().to_owned();

    let (st2, desc_client) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "desc-super-admin",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": h.root,
                    "scope_kind": "descendants_only",
                    "role": "Super Admin",
                }],
            }),
        )
        .await;
    assert_eq!(st2, StatusCode::CREATED, "{desc_client}");
    let desc_client_id = desc_client["id"].as_str().unwrap().to_owned();

    // Also create a child-bound Read Only client to verify `tenant.impersonate`
    // does not short-circuit per-target-tenant binding reach checks.
    let (st3, child_ro) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "child-reader",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": child,
                    "scope_kind": "tenant_only",
                    "scopes": ["policy.view"],
                }],
            }),
        )
        .await;
    assert_eq!(st3, StatusCode::CREATED, "{child_ro}");
    let child_ro_id = child_ro["id"].as_str().unwrap().to_owned();

    // Lower-privileged operator holding `api_client.manage_any` + `tenant.impersonate` +
    // `policy.view` on `root` (TenantOnly — NOT Super Admin, no child binding).
    let op = h.bare_user("impersonating-op");
    let op_role = h.role(
        "Impersonating Client Manager",
        &[
            "api_client.manage_own",
            "api_client.manage_any",
            "tenant.impersonate",
            "policy.view",
        ],
    );
    h.bind(&op, &op_role, &[]);
    let op_sess = h.login("impersonating-op").await;

    for target_id in [&child_client_id, &desc_client_id, &child_ro_id] {
        let path = format!("/api/v1/api-clients/{target_id}/actions/rotate");
        let (st, body) = h.call("POST", &path, &op_sess, None, Value::Null).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "rotate {target_id}: {body}");
        assert!(body.get("client_secret").is_none());
    }

    // 2. Downgraded owner cannot rotate their own stronger client.
    let (st4, own_client) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "owner-policy-full",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": h.root,
                    "scope_kind": "tenant_only",
                    "scopes": ["policy:full"],
                }],
            }),
        )
        .await;
    assert_eq!(st4, StatusCode::CREATED, "{own_client}");
    let own_client_id = own_client["id"].as_str().unwrap().to_owned();

    // Revoke root_admin's Super Admin binding and downgrade to manage_own + policy.view.
    for b in h.state.rbac.bindings_for_principal(&root_admin) {
        h.state.rbac.revoke_binding(&b.id);
    }
    let downgraded_role = h.role(
        "Downgraded Owner",
        &["api_client.manage_own", "policy.view"],
    );
    h.bind(&root_admin, &downgraded_role, &[]);

    let (st_down, body_down) = h
        .call(
            "POST",
            &format!("/api/v1/api-clients/{own_client_id}/actions/rotate"),
            &root_sess,
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st_down, StatusCode::FORBIDDEN, "{body_down}");
    assert!(body_down.get("client_secret").is_none());
}

#[tokio::test]
async fn enable_enforces_step_up_grant_ceiling_and_binding_reach() {
    let h = Harness::new();
    let child = h.child("acme");
    let root_admin = h.user("root-admin", "Super Admin");
    let root_sess = h.login("root-admin").await;

    // Create a root-scoped policy:full client and a child-scoped policy.view client.
    let (st1, own_client) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "enable-own-policy-full",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": h.root,
                    "scope_kind": "tenant_only",
                    "scopes": ["policy:full"],
                }],
            }),
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED, "{own_client}");
    let own_client_id = own_client["id"].as_str().unwrap().to_owned();

    let (st2, child_client) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &root_sess,
            None,
            json!({
                "name": "enable-child-reader",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": child,
                    "scope_kind": "tenant_only",
                    "scopes": ["policy.view"],
                }],
            }),
        )
        .await;
    assert_eq!(st2, StatusCode::CREATED, "{child_client}");
    let child_client_id = child_client["id"].as_str().unwrap().to_owned();

    // Disable both clients.
    for id in [&own_client_id, &child_client_id] {
        let (st, body) = h
            .call(
                "POST",
                &format!("/api/v1/api-clients/{id}/actions/disable"),
                &root_sess,
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "disable {id}: {body}");
        assert_eq!(body["disabled"], true);
    }

    // 1. Step-up freshness is enforced on `actions/enable`: advancing past the
    //    step-up window causes `enable` to fail with 403 step-up required.
    h.advance(crate::mgmt::auth::DEFAULT_STEP_UP_WINDOW_SECS + 10);
    let (st_stale, body_stale) = h
        .call(
            "POST",
            &format!("/api/v1/api-clients/{own_client_id}/actions/enable"),
            &root_sess,
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st_stale, StatusCode::FORBIDDEN, "{body_stale}");
    assert!(
        h.state
            .api_auth
            .get_client(&own_client_id)
            .unwrap()
            .disabled,
        "client must remain disabled when step-up fails"
    );

    // Re-authenticate step-up for root_admin, then verify enabling succeeds when
    // root_admin still holds the client's permissions.
    let (st_su, body_su) = h
        .call(
            "POST",
            "/api/v1/auth/step-up",
            &root_sess,
            None,
            json!({ "password": PASSWORD }),
        )
        .await;
    assert_eq!(st_su, StatusCode::OK, "{body_su}");
    let (st_ok, body_ok) = h
        .call(
            "POST",
            &format!("/api/v1/api-clients/{own_client_id}/actions/enable"),
            &root_sess,
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["disabled"], false);

    // Disable own_client again for downgraded-owner check.
    let (st_dis, _) = h
        .call(
            "POST",
            &format!("/api/v1/api-clients/{own_client_id}/actions/disable"),
            &root_sess,
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st_dis, StatusCode::OK);

    // 2. Lower-privileged operator with `api_client.manage_any` + `tenant.impersonate` +
    //    `policy.view` on `root` (TenantOnly) cannot enable a child-bound client
    //    or a stronger client.
    let op = h.bare_user("enable-op");
    let op_role = h.role(
        "Enable Operator",
        &[
            "api_client.manage_own",
            "api_client.manage_any",
            "tenant.impersonate",
            "policy.view",
        ],
    );
    h.bind(&op, &op_role, &[]);
    let op_sess = h.login("enable-op").await;
    for target_id in [&own_client_id, &child_client_id] {
        let (st, body) = h
            .call(
                "POST",
                &format!("/api/v1/api-clients/{target_id}/actions/enable"),
                &op_sess,
                None,
                Value::Null,
            )
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "enable {target_id}: {body}");
        assert!(
            h.state.api_auth.get_client(target_id).unwrap().disabled,
            "{target_id} must remain disabled"
        );
    }

    // 3. Downgraded owner cannot re-enable their own stronger disabled client.
    for b in h.state.rbac.bindings_for_principal(&root_admin) {
        h.state.rbac.revoke_binding(&b.id);
    }
    let downgraded_role = h.role(
        "Downgraded Enable Owner",
        &["api_client.manage_own", "policy.view"],
    );
    h.bind(&root_admin, &downgraded_role, &[]);
    let (st_down, body_down) = h
        .call(
            "POST",
            &format!("/api/v1/api-clients/{own_client_id}/actions/enable"),
            &root_sess,
            None,
            Value::Null,
        )
        .await;
    assert_eq!(st_down, StatusCode::FORBIDDEN, "{body_down}");
    assert!(
        h.state
            .api_auth
            .get_client(&own_client_id)
            .unwrap()
            .disabled,
        "downgraded owner must not revive stronger disabled client"
    );
}

#[tokio::test]
async fn client_create_canonicalizes_tenant_slug_to_uuid() {
    let h = Harness::new();
    let child_id = h.child("acme");
    h.user("admin", "Super Admin");
    let sess = h.login("admin").await;

    let (st, body) = h
        .call(
            "POST",
            "/api/v1/api-clients",
            &sess,
            None,
            json!({
                "name": "slug-bound-client",
                "aup_accepted": true,
                "expires_in_days": 30,
                "bindings": [{
                    "tenant_id": "acme",
                    "scope_kind": "tenant_only",
                    "scopes": ["policy:read"],
                }],
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["bindings"][0]["tenant_id"], child_id);
    let secret = body["client_secret"].as_str().unwrap();

    // Secret immediately authorizes requests in the child tenant via canonical UUID.
    let (st_get, _, _) = h
        .send(
            Request::get("/api/v1/policies")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header("palisade-tenant", &child_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(st_get, StatusCode::OK);
}

#[test]
fn brute_force_guard_preserves_multi_failure_victims_under_flood_and_caps_maps() {
    let g = BruteForceGuard::with_max_buckets(16);
    let mut now = T0;

    // Victim accumulates 9 failures (1 short of MAX_USER_FAILURES = 10) from distinct IPs.
    for i in 0..9 {
        g.record_failure("victim-client", &format!("198.51.100.{i}"), now);
    }
    assert_eq!(g.locked("victim-client", "203.0.113.250", now), None);

    // Attacker floods 64 unique bogus client IDs (1 failure each) trying to evict victim.
    for i in 0..64 {
        now += 1;
        g.record_failure(&format!("bogus-{i}"), &format!("192.0.2.{}", i % 200), now);
        assert!(g.user_bucket_count() <= 16);
        assert!(g.ip_bucket_count() <= 16);
    }

    // Victim's 9 prior failures survived the flood: the 10th attempt locks it immediately!
    g.record_failure("victim-client", "203.0.113.250", now);
    assert!(
        g.locked("victim-client", "203.0.113.251", now).is_some(),
        "victim counter must not be wiped by unique-key flood"
    );

    // Even actively locked bogus keys cannot grow the map past max_buckets.
    for i in 0..32 {
        now += 1;
        let id = format!("locked-flood-{i}");
        for _ in 0..10 {
            g.record_failure(&id, "203.0.113.10", now);
        }
        assert!(g.user_bucket_count() <= 16);
        assert!(g.ip_bucket_count() <= 16);
    }

    // Expired lockouts and stale failures are pruned once past lockout + window
    // as soon as the map reaches capacity again.
    let later = now + ratelimit::MAX_LOCKOUT_SECS + ratelimit::BRUTE_FORCE_WINDOW_SECS + 10;
    g.record_failure("fresh-after-expiry-1", "203.0.113.99", later);
    g.record_failure("fresh-after-expiry-2", "203.0.113.98", later);
    assert_eq!(g.user_bucket_count(), 2);
}

#[test]
fn token_bucket_limiter_hard_caps_active_flood_evicting_oldest() {
    let limiter = TokenBucketLimiter::with_max_buckets(10);
    let base_ms = 1_000_000_i64;

    // 50 unique keys all active within 500 ms (well inside the 60s idle window).
    for i in 0..50_i64 {
        let d = limiter.check(&format!("flood-{i}"), 2, base_ms + i * 10);
        assert!(d.allowed);
        assert!(
            limiter.bucket_count() <= 10,
            "bucket count {} exceeded cap 10",
            limiter.bucket_count()
        );
    }

    // The newest key retained its consumed bucket (1 remaining out of 2).
    let d_newest = limiter.check("flood-49", 2, base_ms + 500);
    assert!(d_newest.allowed);
    assert_eq!(d_newest.remaining, 0);
}
