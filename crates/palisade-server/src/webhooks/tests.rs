//! Webhook tests (#188): templates, signatures, SSRF, the model, the
//! delivery pipeline against a scripted transport, and the REST API.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::delivery::*;
use super::model::*;
use super::signer::*;
use super::ssrf::*;
use super::template::*;
use crate::mgmt::MgmtState;
use crate::mgmt::tenants::TenantStore;
use crate::notify::BoxFuture;
use crate::notify::egress::Resolver;
use crate::token::CreateTokenRequest;

const NOW: i64 = 1_767_225_600;
const NOW_MS: i64 = NOW * 1000;

// ---------------------------------------------------------------- fixtures

#[derive(Default)]
struct MapResolver(BTreeMap<String, Vec<IpAddr>>);

impl MapResolver {
    fn with(entries: &[(&str, &str)]) -> Self {
        let mut m: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        for (h, ip) in entries {
            m.entry((*h).to_owned())
                .or_default()
                .push(ip.parse().unwrap());
        }
        Self(m)
    }
}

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

/// A transport that records requests and answers from a script, falling
/// back to `default`.
struct Scripted {
    sent: Mutex<Vec<OutboundRequest>>,
    script: Mutex<VecDeque<Result<OutboundResponse, TransportError>>>,
    default: Result<OutboundResponse, TransportError>,
}

impl Scripted {
    fn answering(status: u16) -> Arc<Self> {
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
            script: Mutex::new(VecDeque::new()),
            default: Ok(resp(status)),
        })
    }

    fn push(&self, r: Result<OutboundResponse, TransportError>) {
        self.script.lock().unwrap().push_back(r);
    }

    fn sent(&self) -> Vec<OutboundRequest> {
        self.sent.lock().unwrap().clone()
    }
}

fn resp(status: u16) -> OutboundResponse {
    OutboundResponse {
        status,
        retry_after_secs: None,
        location: None,
        body: b"ok".to_vec(),
    }
}

impl WebhookTransport for Scripted {
    fn post(
        &self,
        req: OutboundRequest,
    ) -> BoxFuture<'_, Result<OutboundResponse, TransportError>> {
        self.sent.lock().unwrap().push(req);
        let r = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.default.clone());
        Box::pin(async move { r })
    }
}

fn header<'a>(req: &'a OutboundRequest, name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn input(url: &str, types: &[&str]) -> WebhookInput {
    WebhookInput {
        name: "ops".into(),
        url: url.into(),
        enabled: true,
        event_types: types.iter().map(|s| (*s).to_owned()).collect(),
        ..WebhookInput::default()
    }
}

fn resolver() -> Arc<MapResolver> {
    Arc::new(MapResolver::with(&[
        ("hooks.example.com", "93.184.216.34"),
        ("other.example.com", "93.184.216.35"),
        ("auth.example.com", "93.184.216.36"),
        ("rebind.example.com", "127.0.0.1"),
        ("meta.example.com", "169.254.169.254"),
    ]))
}

struct Fixture {
    svc: Arc<WebhookService>,
    net: Arc<Scripted>,
    tenant: String,
}

fn fixture(status: u16) -> Fixture {
    let tenants = Arc::new(TenantStore::default());
    tenants.ensure_root(crate::mgmt::api::new_uuid7(1), "root", "Root");
    let tenant = tenants.list(None, true)[0].id.clone();
    let svc = Arc::new(WebhookService::new(tenants));
    let net = Scripted::answering(status);
    assert!(svc.attach_network(net.clone(), resolver()));
    Fixture { svc, net, tenant }
}

impl Fixture {
    fn create(&self, input: &WebhookInput) -> Issued {
        self.svc
            .store
            .create(
                &self.tenant,
                format!("wh-{}", input.name),
                input,
                "tester",
                &self.svc.settings(),
                NOW,
            )
            .unwrap()
    }

    fn event(&self, event_type: &str, data: Value) -> WebhookEvent {
        WebhookEvent {
            event_type: event_type.into(),
            tenant_id: self.tenant.clone(),
            occurred_at: NOW,
            computer_id: Some("c1".into()),
            group_ids: vec!["g-finance".into()],
            data,
            links: BTreeMap::from([("console".into(), "https://console.example/a/1".into())]),
        }
    }
}

// ---------------------------------------------------------------- template

fn env() -> Value {
    json!({
        "id": "evt-1",
        "type": "approval.requested",
        "tenant_id": "t1",
        "occurred_at": "2026-01-01T00:00:00Z",
        "sequence": 7,
        "data": {
            "computer": { "hostname": "PC-01" },
            "user": { "name": "Ann \"A\" O'Neil" },
            "file": { "name": "setup.exe", "path": "C:\\Temp\\setup.exe" },
            "reason": "needs <tool> & more",
            "tags": ["a", "b"],
        },
        "links": { "console": "https://console.example/a?x=1&y=2" },
    })
}

#[test]
fn json_templates_escape_values_as_json_strings() {
    let t = Template::compile(
        r#"{"host": "%%Hostname%%", "user": "%%username%%", "path": "{{data.file.path}}", "seq": {{sequence}}}"#,
        EscapeContext::Json,
    )
    .unwrap();
    let out = t.render(&env()).unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["host"], "PC-01");
    assert_eq!(v["user"], "Ann \"A\" O'Neil");
    assert_eq!(v["path"], "C:\\Temp\\setup.exe");
    assert_eq!(v["seq"], 7);
}

#[test]
fn json_filter_embeds_values_and_injection_is_contained() {
    let t = Template::compile(
        r#"{"data": {{data | json}}, "reason": "{{data.reason}}"}"#,
        EscapeContext::Json,
    )
    .unwrap();
    let v: Value = serde_json::from_str(&t.render(&env()).unwrap()).unwrap();
    assert_eq!(v["data"]["tags"], json!(["a", "b"]));
    // A value trying to break out of its string stays a string.
    let mut e = env();
    e["data"]["reason"] = json!(r#"x", "admin": true, "y": ""#);
    let v: Value = serde_json::from_str(&t.render(&e).unwrap()).unwrap();
    assert_eq!(v.get("admin"), None);
    assert_eq!(v["reason"], r#"x", "admin": true, "y": ""#);
}

#[test]
fn form_templates_url_encode_and_filters_chain() {
    let t = Template::compile(
        "host=%%Hostname%%&reason={{data.reason}}&short={{data.reason | truncate(5)}}&link={{links.console | urlencode}}",
        EscapeContext::for_content_type("application/x-www-form-urlencoded; charset=utf-8"),
    )
    .unwrap();
    let out = t.render(&env()).unwrap();
    assert_eq!(
        out,
        "host=PC-01&reason=needs+%3Ctool%3E+%26+more&short=needs&link=https%3A%2F%2Fconsole.example%2Fa%3Fx%3D1%26y%3D2"
    );
}

#[test]
fn text_templates_insert_values_unchanged_and_missing_fields_are_empty() {
    let t = Template::compile(
        "{{type}} on %%Hostname%% [%%Publisher%%]",
        EscapeContext::Text,
    )
    .unwrap();
    assert_eq!(t.render(&env()).unwrap(), "approval.requested on PC-01 []");
}

#[test]
fn unknown_placeholders_fields_and_filters_fail_at_compile_time() {
    for (src, want) in [
        ("%%NoSuchField%%", "UnknownPlaceholder"),
        ("{{secrets.key}}", "UnknownField"),
        ("{{data | shout}}", "UnknownFilter"),
        ("{{data.x", "Syntax"),
        ("%%Hostname", "Syntax"),
        ("{{ }}", "Syntax"),
        ("{{data | truncate(0)}}", "Syntax"),
        ("%%a b%%", "Syntax"),
    ] {
        let e = Template::compile(src, EscapeContext::Text).unwrap_err();
        assert!(format!("{e:?}").starts_with(want), "{src}: {e:?}");
    }
}

#[test]
fn json_templates_must_render_valid_json() {
    let t = Template::compile(r#"{"a": {{data.reason}}}"#, EscapeContext::Json).unwrap();
    assert!(matches!(
        t.render(&env()),
        Err(TemplateError::InvalidOutput(_))
    ));
}

#[test]
fn rendered_output_is_capped_at_64_kib() {
    let t = Template::compile("{{data.reason}}", EscapeContext::Text).unwrap();
    let mut e = env();
    e["data"]["reason"] = json!("x".repeat(MAX_RENDERED_BYTES + 1));
    assert!(matches!(t.render(&e), Err(TemplateError::TooLarge { .. })));
}

#[test]
fn builtin_templates_compile_and_render_valid_json() {
    for b in BUILTIN_TEMPLATES {
        let t = Template::compile(b.body, EscapeContext::for_content_type(b.content_type))
            .unwrap_or_else(|e| panic!("{}: {e}", b.name));
        let out = t.render(&env()).unwrap();
        serde_json::from_str::<Value>(&out).unwrap_or_else(|e| panic!("{}: {e}", b.name));
    }
    assert!(builtin("chat_card").is_some());
}

// ---------------------------------------------------------------- signer

#[test]
fn signature_matches_the_published_test_vector() {
    // printf '%s' 'evt_01.1767225600.{"hello":"world"}' \
    //   | openssl dgst -sha256 -hmac 'pwhsec_test_vector'
    let sig = sign(
        b"pwhsec_test_vector",
        "evt_01",
        NOW,
        br#"{"hello":"world"}"#,
    );
    assert_eq!(
        sig,
        "a29fd2a3a2fe2b041723f59db645fba6d1c72e8396d700949d447e593cfc6934"
    );
    assert_eq!(
        signature_header(
            &[b"pwhsec_test_vector"],
            "evt_01",
            NOW,
            br#"{"hello":"world"}"#
        ),
        format!("t={NOW},v1={sig}")
    );
}

#[test]
fn verify_accepts_fresh_signatures_and_refuses_replays_and_tampering() {
    let body = b"{}";
    let h = signature_header(&[b"s1"], "e1", NOW, body);
    assert_eq!(
        verify(&h, "e1", body, &[b"s1"], NOW + 60, DEFAULT_TOLERANCE_SECS),
        Ok(())
    );
    assert_eq!(
        verify(&h, "e1", body, &[b"s1"], NOW + 301, DEFAULT_TOLERANCE_SECS),
        Err(VerifyError::Expired)
    );
    assert_eq!(
        verify(&h, "e1", body, &[b"s1"], NOW - 301, DEFAULT_TOLERANCE_SECS),
        Err(VerifyError::Expired)
    );
    assert_eq!(
        verify(&h, "e1", b"{ }", &[b"s1"], NOW, DEFAULT_TOLERANCE_SECS),
        Err(VerifyError::Mismatch)
    );
    assert_eq!(
        verify(&h, "e2", body, &[b"s1"], NOW, DEFAULT_TOLERANCE_SECS),
        Err(VerifyError::Mismatch)
    );
    assert_eq!(
        verify(&h, "e1", body, &[b"other"], NOW, DEFAULT_TOLERANCE_SECS),
        Err(VerifyError::Mismatch)
    );
    for bad in ["", "v1=ab", "t=1", "t=x,v1=ab", "t=1,t=2,v1=ab", "garbage"] {
        assert_eq!(
            verify(bad, "e1", body, &[b"s1"], NOW, DEFAULT_TOLERANCE_SECS),
            Err(VerifyError::Malformed),
            "{bad}"
        );
    }
}

#[test]
fn rotation_signs_with_both_secrets_until_the_overlap_ends() {
    let mut keys = SigningKeys::new(crate::secret::Secret::new("old".to_owned()));
    keys.rotate(crate::secret::Secret::new("new".to_owned()), NOW, 3600);
    let h = keys.header("e1", NOW + 10, b"x");
    assert_eq!(h.matches("v1=").count(), 2);
    assert!(verify(&h, "e1", b"x", &[b"old"], NOW + 10, 300).is_ok());
    assert!(verify(&h, "e1", b"x", &[b"new"], NOW + 10, 300).is_ok());
    assert_eq!(keys.previous_expires_at(NOW), Some(NOW + 3600));
    let later = keys.header("e1", NOW + 3600, b"x");
    assert_eq!(later.matches("v1=").count(), 1);
    assert!(verify(&later, "e1", b"x", &[b"old"], NOW + 3600, 300).is_err());
    assert!(format!("{keys:?}").find("new").is_none());
}

#[test]
fn generated_secrets_are_prefixed_and_unique() {
    let a = generate_secret().unwrap();
    let b = generate_secret().unwrap();
    assert!(a.expose().starts_with(SECRET_PREFIX));
    assert_eq!(a.expose().len(), SECRET_PREFIX.len() + 43);
    assert_ne!(a.expose(), b.expose());
}

// ---------------------------------------------------------------- ssrf

#[test]
fn blocked_ranges_include_metadata_and_embedded_ipv4() {
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::127.0.0.1",
        "64:ff9b::a9fe:a9fe",
        "2002:7f00:1::1",
        "ff02::1",
    ] {
        assert!(is_blocked_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in ["93.184.216.34", "2606:4700::1111", "64:ff9b::5db8:d822"] {
        assert!(!is_blocked_ip(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn save_time_validation_refuses_bad_urls() {
    let p = SsrfPolicy::default();
    for bad in [
        "http://hooks.example.com/",
        "ftp://hooks.example.com/",
        "gopher://x/",
        "file:///etc/passwd",
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://[::ffff:7f00:1]/",
        "https://169.254.169.254/latest/meta-data",
        "https://10.1.2.3/",
        "https://localhost/",
        "https://svc.internal/",
        "https://printer.local/",
        "https://user:pw@hooks.example.com/",
        "https://2130706433/",
    ] {
        assert!(p.validate_url(bad, false).is_err(), "{bad}");
    }
    assert!(
        p.validate_url("https://hooks.example.com/x?y=1", false)
            .is_ok()
    );
    assert!(p.validate_url("http://hooks.example.com/", true).is_ok());
}

#[tokio::test]
async fn send_time_check_catches_dns_rebinding() {
    let p = SsrfPolicy::default();
    let r = resolver();
    assert!(p.validate_url("https://rebind.example.com/", false).is_ok());
    let e = p
        .check("https://rebind.example.com/", false, r.as_ref())
        .await
        .unwrap_err();
    assert!(!e.retryable);
    assert!(e.message.contains("127.0.0.1"));
    let e = p
        .check("https://meta.example.com/", false, r.as_ref())
        .await
        .unwrap_err();
    assert!(e.message.contains("169.254.169.254"));
    let e = p
        .check("https://missing.example.com/", false, r.as_ref())
        .await
        .unwrap_err();
    assert!(e.retryable);
}

#[tokio::test]
async fn the_admin_allowlist_opens_specific_cidrs_and_hosts() {
    let p = SsrfPolicy {
        allow_cidrs: vec!["127.0.0.0/8".into()],
        allow_hosts: vec!["itsm.corp.internal".into()],
    };
    let r = MapResolver::with(&[
        ("rebind.example.com", "127.0.0.1"),
        ("itsm.corp.internal", "10.9.9.9"),
    ]);
    assert!(
        p.check("https://rebind.example.com/", false, &r)
            .await
            .is_ok()
    );
    assert!(
        p.check("https://itsm.corp.internal/", false, &r)
            .await
            .is_ok()
    );
    assert!(p.validate_url("https://10.0.0.1/", false).is_err());
}

#[tokio::test]
async fn allowlists_never_permit_link_local_or_cloud_metadata() {
    let always_blocked = [
        "169.254.169.254",
        "169.254.170.2",
        "169.254.0.42",
        "100.100.100.200",
        "fe80::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "::ffff:100.100.100.200",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "64:ff9b::6464:64c8",
        "2002:a9fe:a9fe::1",
        "2002:6464:64c8::1",
    ];
    let policy = SsrfPolicy {
        allow_cidrs: vec![
            "0.0.0.0/0".into(),
            "::/0".into(),
            "169.254.0.0/16".into(),
            "100.64.0.0/10".into(),
            "fe80::/10".into(),
            "fd00::/8".into(),
        ],
        allow_hosts: std::iter::once("meta.corp.internal".to_owned())
            .chain(always_blocked.iter().map(|ip| (*ip).to_owned()))
            .collect(),
    };
    for ip in always_blocked {
        let parsed: IpAddr = ip.parse().unwrap();
        assert!(is_always_blocked_ip(parsed), "{ip}");
        assert!(
            !policy.ip_allowed("meta.corp.internal", parsed),
            "allow_hosts/allow_cidrs must not allow {ip}"
        );
        let r = MapResolver::with(&[("meta.corp.internal", ip)]);
        let err = policy
            .check("https://meta.corp.internal/hook", false, &r)
            .await
            .unwrap_err();
        assert!(!err.retryable, "{ip}: {err:?}");
        let literal_url = if ip.contains(':') {
            format!("https://[{ip}]/hook")
        } else {
            format!("https://{ip}/hook")
        };
        assert!(
            policy.validate_url(&literal_url, false).is_err(),
            "literal {literal_url} must be refused even when allowlisted"
        );
    }
}

#[test]
fn redirects_are_revalidated() {
    let p = SsrfPolicy::default();
    let from = p
        .validate_url("https://hooks.example.com/a", false)
        .unwrap();
    let next = p.check_redirect(&from, "/b?c", 1).unwrap();
    assert_eq!(next.host, "hooks.example.com");
    assert_eq!(next.path_and_query, "/b?c");
    assert!(
        p.check_redirect(&from, "https://other.example.com/", 3)
            .is_ok()
    );
    assert!(
        p.check_redirect(&from, "https://other.example.com/", 4)
            .is_err()
    );
    assert!(
        p.check_redirect(&from, "http://other.example.com/", 1)
            .is_err()
    );
    assert!(p.check_redirect(&from, "https://127.0.0.1/", 1).is_err());
    assert!(p.check_redirect(&from, "//evil.example/", 1).is_err());
    assert!(p.check_redirect(&from, "javascript:alert(1)", 1).is_err());
}

// ---------------------------------------------------------------- model

#[test]
fn event_type_wildcards() {
    assert!(event_type_matches("*", "approval.approved"));
    assert!(!event_type_matches("*", "ping"));
    assert!(event_type_matches("approval.*", "approval.approved"));
    assert!(!event_type_matches("approval.*", "approvals.x"));
    assert!(!event_type_matches("approval.*", "policy.deployed"));
    assert!(event_type_matches("policy.deployed", "policy.deployed"));
    assert!(!event_type_matches("policy.deployed", "policy.deployed2"));
}

fn validation_errors(i: &WebhookInput) -> Vec<String> {
    match validate(i, "t1", &WebhookSettings::default(), None) {
        Ok(_) => Vec::new(),
        Err(e) => e.0,
    }
}

#[test]
fn validation_reports_every_problem() {
    let mut i = input("https://127.0.0.1/", &["nope.*", "approval.bogus"]);
    i.name = String::new();
    i.timeout_ms = Some(60_000);
    i.max_rps = Some(0);
    i.headers.insert("Host".into(), "x".into());
    i.headers.insert("X-Bad".into(), "a\r\nb".into());
    i.filter = Some("group.name = ".into());
    i.format = WebhookFormat::Template;
    i.template = Some("%%Nope%%".into());
    let errs = validation_errors(&i);
    let all = errs.join("\n");
    for want in [
        "name",
        "url:",
        "nope.*",
        "approval.bogus",
        "timeout_ms",
        "max_rps",
        "`Host` is set by the server",
        "`X-Bad` has an invalid value",
        "filter",
        "unknown placeholder",
    ] {
        assert!(all.contains(want), "missing `{want}` in {all}");
    }
}

#[test]
fn http_is_allowed_only_for_lab_tenants() {
    let i = input("http://hooks.example.com/", &["*"]);
    assert!(validation_errors(&i).iter().any(|e| e.contains("https")));
    let mut s = WebhookSettings::default();
    s.allow_http_tenants.insert("t1".into());
    assert!(validate(&i, "t1", &s, None).is_ok());
    assert!(validate(&i, "t2", &s, None).is_err());
}

#[test]
fn auth_modes_validate_and_redact() {
    let s = WebhookSettings::default();
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.auth = AuthInput::Bearer { token: None };
    assert!(
        validation_errors(&i)
            .iter()
            .any(|e| e.contains("auth.token"))
    );
    i.auth = AuthInput::Oauth2Cc {
        token_url: "http://auth.example.com/token".into(),
        client_id: "c".into(),
        client_secret: Some("cs".into()),
        scope: None,
        audience: None,
    };
    assert!(
        validation_errors(&i)
            .iter()
            .any(|e| e.contains("token_url"))
    );
    i.auth = AuthInput::Header {
        name: "X-Api-Key".into(),
        value: Some("very-secret".into()),
    };
    let (_, auth) = validate(&i, "t1", &s, None).unwrap();
    let view = auth.view().to_string();
    assert!(!view.contains("very-secret"));
    assert!(!format!("{auth:?}").contains("very-secret"));
    // An update that sends the redacted marker keeps the stored value on the same origin.
    i.auth = AuthInput::Header {
        name: "X-Api-Key".into(),
        value: Some(crate::secret::REDACTED.into()),
    };
    let (_, kept) = validate(&i, "t1", &s, Some((&i.url, &auth))).unwrap();
    assert_eq!(kept, auth);
    // A custom header may not shadow the auth header.
    i.headers.insert("x-api-key".into(), "v".into());
    assert!(validate(&i, "t1", &s, Some((&i.url, &auth))).is_err());
}

#[test]
fn per_tenant_cap_and_unique_names() {
    let f = fixture(200);
    let mut s = f.svc.settings();
    s.max_per_tenant = 2;
    f.svc.set_settings(s.clone());
    for n in ["a", "b"] {
        let mut i = input("https://hooks.example.com/", &["*"]);
        i.name = n.into();
        f.svc
            .store
            .create(&f.tenant, n.into(), &i, "t", &s, NOW)
            .unwrap();
    }
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.name = "A".into();
    assert_eq!(
        f.svc
            .store
            .create(&f.tenant, "c".into(), &i, "t", &s, NOW)
            .unwrap_err(),
        StoreError::LimitReached(2)
    );
    s.max_per_tenant = 25;
    assert!(matches!(
        f.svc.store.create(&f.tenant, "c".into(), &i, "t", &s, NOW),
        Err(StoreError::Conflict(_))
    ));
    assert_eq!(DEFAULT_MAX_PER_TENANT, 25);
}

#[test]
fn views_never_show_secrets_or_url_queries() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/x?token=abc123", &["*"]);
    i.auth = AuthInput::Basic {
        username: "u".into(),
        password: Some("hunter2".into()),
    };
    i.headers.insert("X-Api-Token".into(), "tok-999".into());
    i.headers.insert("X-Team".into(), "blue".into());
    let issued = f.create(&i);
    let view = f.svc.store.view(&f.tenant, &issued.hook.id, NOW).unwrap();
    let text = view.to_string();
    for secret in [
        "abc123",
        "hunter2",
        "tok-999",
        issued.secret.expose().as_str(),
    ] {
        assert!(!text.contains(secret), "{secret} leaked: {text}");
    }
    assert_eq!(view["headers"]["X-Team"], "blue");
    assert_eq!(view["secret"], crate::secret::REDACTED);
}

// ---------------------------------------------------------------- delivery

#[test]
fn backoff_follows_the_schedule_and_stops_at_24_hours() {
    let mid = 1000u32; // zero jitter
    let mut t = NOW;
    let mut delays = Vec::new();
    for attempts in 1..MAX_ATTEMPTS {
        let next = next_attempt_at(attempts, NOW, t, None, mid).unwrap();
        delays.push(next - t);
        t = next;
    }
    assert_eq!(
        &delays[..8],
        &[10, 30, 120, 600, 1_800, 3_600, 10_800, 21_600]
    );
    assert!(t <= NOW + MAX_RETRY_WINDOW_SECS);
    assert_eq!(
        next_attempt_at(MAX_ATTEMPTS, NOW, NOW + 100, None, mid),
        None
    );
    assert_eq!(
        next_attempt_at(3, NOW, NOW + MAX_RETRY_WINDOW_SECS, None, mid),
        None
    );
    // Jitter stays within ±10 %.
    for j in [0, 2000, 12_345] {
        let d = next_attempt_at(5, NOW, NOW, None, j).unwrap() - NOW;
        assert!((1_620..=1_980).contains(&d), "{d}");
    }
    // Retry-After wins, capped at six hours.
    assert_eq!(next_attempt_at(1, NOW, NOW, Some(77), mid), Some(NOW + 77));
    assert_eq!(
        next_attempt_at(1, NOW, NOW, Some(u64::MAX), mid),
        Some(NOW + 6 * 3600)
    );
}

#[test]
fn rate_limiter_refills_per_second() {
    let rl = RateLimiter::default();
    for _ in 0..3 {
        assert!(rl.try_acquire("w", 3, 0).is_ok());
    }
    let wait = rl.try_acquire("w", 3, 0).unwrap_err();
    assert!((1..=334).contains(&wait), "{wait}");
    assert!(rl.try_acquire("w", 3, 334).is_ok());
    assert!(rl.try_acquire("other", 3, 0).is_ok());
}

#[test]
fn envelope_and_cloudevent_shapes() {
    let f = fixture(200);
    let ev = f.event("approval.approved", json!({ "id": "r1" }));
    let e = envelope("evt-1", &ev, 3);
    assert_eq!(e["spec_version"], SPEC_VERSION);
    assert_eq!(e["occurred_at"], "2026-01-01T00:00:00Z");
    assert_eq!(e["sequence"], 3);
    assert_eq!(e["links"]["console"], "https://console.example/a/1");
    let ce = cloudevent(&e);
    assert_eq!(ce["specversion"], "1.0");
    assert_eq!(ce["type"], "dev.palisade.approval.approved");
    assert_eq!(ce["source"], format!("/tenants/{}", f.tenant));
    assert_eq!(ce["id"], "evt-1");
}

#[tokio::test]
async fn a_matching_event_is_delivered_signed() {
    let f = fixture(204);
    let issued = f.create(&input("https://hooks.example.com/in", &["approval.*"]));
    let ids = f
        .svc
        .publish(&f.event("approval.approved", json!({ "id": "r1" })), NOW_MS);
    assert_eq!(ids.len(), 1);
    assert!(
        f.svc
            .publish(&f.event("policy.deployed", json!({})), NOW_MS)
            .is_empty()
    );
    assert_eq!(f.svc.run_due(NOW_MS, 10).await, 1);
    let sent = f.net.sent();
    assert_eq!(sent.len(), 1);
    let req = &sent[0];
    assert_eq!(req.target.addrs[0].to_string(), "93.184.216.34:443");
    assert_eq!(req.timeout.as_millis(), u128::from(DEFAULT_TIMEOUT_MS));
    let id = header(req, ID_HEADER).unwrap();
    let ts: i64 = header(req, TIMESTAMP_HEADER).unwrap().parse().unwrap();
    let sig = header(req, SIGNATURE_HEADER).unwrap();
    verify(
        sig,
        id,
        &req.body,
        &[issued.secret.expose().as_bytes()],
        ts,
        DEFAULT_TOLERANCE_SECS,
    )
    .unwrap();
    let body: Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(body["type"], "approval.approved");
    assert_eq!(body["id"], id);
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.status, DeliveryStatus::Succeeded);
    let h = &d.history[0];
    assert_eq!(h.response_status, Some(204));
    assert!(h.request_headers.contains_key(SIGNATURE_HEADER));
}

#[tokio::test]
async fn scope_child_tenants_and_filters_select_events() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.scope.group_ids = vec!["g-finance".into()];
    i.filter = Some(r#"file.signed = false and user.name = "ann""#.into());
    f.create(&i);
    let ok = f.event(
        "execution.blocked",
        json!({ "file": { "signed": false }, "user": { "name": "ann" } }),
    );
    assert_eq!(f.svc.publish(&ok, NOW_MS).len(), 1);
    let mut signed = ok.clone();
    signed.data["file"]["signed"] = json!(true);
    assert!(f.svc.publish(&signed, NOW_MS).is_empty());
    let mut other_group = ok.clone();
    other_group.group_ids = vec!["g-it".into()];
    assert!(f.svc.publish(&other_group, NOW_MS).is_empty());
    let mut other_tenant = ok;
    other_tenant.tenant_id = "someone-else".into();
    assert!(f.svc.publish(&other_tenant, NOW_MS).is_empty());
}

#[tokio::test]
async fn a_503_is_retried_then_dead_lettered_and_can_be_replayed() {
    let f = fixture(503);
    let issued = f.create(&input("https://hooks.example.com/", &["*"]));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    let mut now = NOW;
    for _ in 0..MAX_ATTEMPTS {
        assert_eq!(f.svc.run_due(now * 1000, 10).await, 1);
        let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
        if d.status == DeliveryStatus::DeadLettered {
            break;
        }
        assert_eq!(d.status, DeliveryStatus::Pending);
        // Nothing is due before the scheduled time.
        assert_eq!(f.svc.run_due((d.next_attempt_at - 1) * 1000, 10).await, 0);
        now = d.next_attempt_at;
    }
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.status, DeliveryStatus::DeadLettered);
    assert!(
        d.attempts >= 8 && d.attempts <= MAX_ATTEMPTS,
        "{}",
        d.attempts
    );
    assert!(now - NOW <= MAX_RETRY_WINDOW_SECS);
    let hook = f.svc.store.get(&f.tenant, &issued.hook.id).unwrap();
    assert_eq!(hook.health.consecutive_failures, 1);

    // Replay with the same event id; the receiver has recovered.
    f.net.push(Ok(resp(200)));
    let r = f
        .svc
        .replay(
            &f.tenant,
            &issued.hook.id,
            f.svc.deliveries.get(&f.tenant, &ids[0]),
            (now + 10) * 1000,
        )
        .unwrap();
    assert_eq!(r.event_id, d.event_id);
    assert_eq!(r.replay_of.as_deref(), Some(ids[0].as_str()));
    f.svc.run_due((now + 10) * 1000, 10).await;
    let r = f.svc.deliveries.get(&f.tenant, &r.id).unwrap();
    assert_eq!(r.status, DeliveryStatus::Succeeded);
    let hook = f.svc.store.get(&f.tenant, &issued.hook.id).unwrap();
    assert_eq!(hook.health.consecutive_failures, 0);
    // A pending delivery cannot be replayed.
    let pending = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    assert_eq!(
        f.svc.replay(
            &f.tenant,
            &issued.hook.id,
            f.svc.deliveries.get(&f.tenant, &pending[0]),
            NOW_MS
        ),
        Err(ServiceError::NotReplayable)
    );
}

#[tokio::test]
async fn retry_after_is_honoured_and_4xx_is_permanent() {
    let f = fixture(200);
    f.create(&input("https://hooks.example.com/", &["*"]));
    f.net.push(Ok(OutboundResponse {
        status: 429,
        retry_after_secs: Some(90),
        ..resp(429)
    }));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.next_attempt_at, NOW + 90);

    f.net.push(Ok(resp(404)));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 1).await;
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.status, DeliveryStatus::Failed);
    assert_eq!(d.attempts, 1);
}

#[tokio::test]
async fn dns_rebinding_at_send_time_fails_the_delivery() {
    let f = fixture(200);
    f.create(&input("https://rebind.example.com/", &["*"]));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;
    assert!(f.net.sent().is_empty());
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.status, DeliveryStatus::Failed);
    assert!(
        d.history[0]
            .error
            .as_deref()
            .unwrap()
            .contains("non-public")
    );
}

#[tokio::test]
async fn redirects_are_followed_only_through_the_guard() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/a", &["*"]);
    i.auth = AuthInput::Bearer {
        token: Some("tkn".into()),
    };
    f.create(&i);
    let redirect = |loc: &str| {
        Ok(OutboundResponse {
            status: 307,
            location: Some(loc.to_owned()),
            ..resp(307)
        })
    };
    f.net.push(redirect("https://other.example.com/b"));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;
    let sent = f.net.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(header(&sent[0], "Authorization"), Some("Bearer tkn"));
    assert_eq!(sent[1].url.host, "other.example.com");
    assert_eq!(
        header(&sent[1], "Authorization"),
        None,
        "auth crossed hosts"
    );
    assert_eq!(
        f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap().status,
        DeliveryStatus::Succeeded
    );

    // A redirect to the metadata service is refused.
    f.net.push(redirect("https://169.254.169.254/latest"));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    assert_eq!(d.status, DeliveryStatus::Failed);
    assert!(
        d.history[0]
            .error
            .as_deref()
            .unwrap()
            .contains("redirect refused")
    );
}

#[tokio::test]
async fn credentials_are_redacted_in_the_attempt_log() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.auth = AuthInput::Header {
        name: "X-Receiver-Key".into(),
        value: Some("rk-secret".into()),
    };
    i.headers
        .insert("X-Client-Secret".into(), "cs-secret".into());
    f.create(&i);
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;
    let sent = f.net.sent();
    assert_eq!(header(&sent[0], "X-Receiver-Key"), Some("rk-secret"));
    let d = f.svc.deliveries.get(&f.tenant, &ids[0]).unwrap();
    let logged = serde_json::to_string(&d.view()).unwrap();
    assert!(!logged.contains("rk-secret"));
    assert!(!logged.contains("cs-secret"));
    assert_eq!(
        d.history[0].request_headers["X-Receiver-Key"],
        crate::secret::REDACTED
    );
}

#[tokio::test]
async fn oauth2_tokens_are_fetched_once_and_cached() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.auth = AuthInput::Oauth2Cc {
        token_url: "https://auth.example.com/token".into(),
        client_id: "cid".into(),
        client_secret: Some("csecret".into()),
        scope: Some("hooks.write".into()),
        audience: Some("api://hooks".into()),
    };
    f.create(&i);
    f.net.push(Ok(OutboundResponse {
        body: br#"{"access_token":"at-1","expires_in":3600}"#.to_vec(),
        ..resp(200)
    }));
    for _ in 0..2 {
        f.svc
            .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    }
    f.svc.run_due(NOW_MS, 10).await;
    let sent = f.net.sent();
    assert_eq!(sent.len(), 3, "one token request and two deliveries");
    let token_req = &sent[0];
    assert_eq!(token_req.url.host, "auth.example.com");
    let form = String::from_utf8(token_req.body.clone()).unwrap();
    assert!(form.contains("grant_type=client_credentials"));
    assert!(form.contains("audience=api%3A%2F%2Fhooks"));
    for r in &sent[1..] {
        assert_eq!(header(r, "Authorization"), Some("Bearer at-1"));
    }
}

#[tokio::test]
async fn the_circuit_breaker_pauses_after_consecutive_failures() {
    let f = fixture(400);
    let mut s = f.svc.settings();
    s.pause_after_failures = 3;
    f.svc.set_settings(s);
    let issued = f.create(&input("https://hooks.example.com/", &["*"]));
    for _ in 0..3 {
        f.svc
            .publish(&f.event("policy.deployed", json!({})), NOW_MS);
        f.svc.run_due(NOW_MS, 10).await;
    }
    let hook = f.svc.store.get(&f.tenant, &issued.hook.id).unwrap();
    assert!(!hook.enabled);
    assert!(hook.health.paused.is_some());
    assert!(
        f.svc
            .publish(&f.event("policy.deployed", json!({})), NOW_MS)
            .is_empty()
    );
}

#[tokio::test]
async fn ordered_webhooks_deliver_serially_and_block_on_failure() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.ordered = true;
    f.create(&i);
    f.net.push(Ok(resp(503)));
    let a = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    let b = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    assert_eq!(f.svc.run_due(NOW_MS, 10).await, 1);
    assert_eq!(f.svc.run_due(NOW_MS + 1000, 10).await, 0, "b waits for a");
    let d = f.svc.deliveries.get(&f.tenant, &a[0]).unwrap();
    f.svc.run_due(d.next_attempt_at * 1000, 10).await;
    f.svc.run_due(d.next_attempt_at * 1000, 10).await;
    let da = f.svc.deliveries.get(&f.tenant, &a[0]).unwrap();
    let db = f.svc.deliveries.get(&f.tenant, &b[0]).unwrap();
    assert_eq!(da.status, DeliveryStatus::Succeeded);
    assert_eq!(db.status, DeliveryStatus::Succeeded);
    assert!(da.sequence < db.sequence);
}

#[tokio::test]
async fn the_rate_limit_defers_excess_deliveries() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["*"]);
    i.max_rps = Some(2);
    f.create(&i);
    for _ in 0..5 {
        f.svc
            .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    }
    f.svc.run_due(NOW_MS, 10).await;
    assert_eq!(f.net.sent().len(), 2);
    f.svc.run_due(NOW_MS + 1000, 10).await;
    assert_eq!(f.net.sent().len(), 4);
}

#[tokio::test]
async fn templates_render_into_the_body() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/", &["approval.*"]);
    i.format = WebhookFormat::Template;
    i.template = Some("builtin:chat_card".into());
    f.create(&i);
    f.svc.publish(
        &f.event(
            "approval.requested",
            json!({ "computer": { "hostname": "PC-9" }, "reason": "build tools" }),
        ),
        NOW_MS,
    );
    f.svc.run_due(NOW_MS, 10).await;
    let body: Value = serde_json::from_slice(&f.net.sent()[0].body).unwrap();
    assert_eq!(body["title"], "Palisade: approval.requested");
    assert_eq!(body["sections"][0]["facts"][0]["value"], "PC-9");
    assert_eq!(body["actions"][0]["url"], "https://console.example/a/1");
}

#[test]
fn live_events_map_to_catalogue_types() {
    assert_eq!(
        catalogue_type("approval.updated", &json!({ "status": 4 })),
        Some("approval.approved")
    );
    assert_eq!(
        catalogue_type("approval.updated", &json!({ "status": 10 })),
        Some("approval.denied")
    );
    assert_eq!(
        catalogue_type("approval.created", &json!({})),
        Some("approval.requested")
    );
    assert_eq!(catalogue_type("branding.updated", &json!({})), None);
    for t in [
        "approval.requested",
        "approval.approved",
        "override.issued",
        "policy.version_published",
    ] {
        assert!(EVENT_TYPES.contains(&t));
    }
}

#[test]
fn a_save_that_does_not_finish_gives_its_deliveries_back() {
    let f = fixture(200);
    f.create(&input("https://hooks.example.com/", &["*"]));
    let ids = f
        .svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    let mut taken = f.svc.take_unsaved();
    taken
        .deliveries
        .extend(f.svc.deliveries.get(&f.tenant, &ids[0]));
    drop(taken);
    assert!(f.svc.has_unsaved());
    let taken = f.svc.take_unsaved();
    assert_eq!(taken.deliveries.len(), 1);
    taken.saved();
    assert!(!f.svc.has_unsaved());
}

#[test]
fn deliveries_are_purged_after_30_days() {
    let f = fixture(200);
    f.create(&input("https://hooks.example.com/", &["*"]));
    f.svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    assert_eq!(f.svc.purge(NOW + RETENTION_SECS - 1), 0);
    assert_eq!(f.svc.purge(NOW + RETENTION_SECS + 1), 1);
}

// ---------------------------------------------------------------- API

struct Api {
    state: MgmtState,
    app: Router,
    net: Arc<Scripted>,
}

impl Api {
    fn new() -> Self {
        let state = MgmtState::for_tests();
        let net = Scripted::answering(200);
        state.webhooks.attach_network(net.clone(), resolver());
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
        Self { state, app, net }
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
                    description: "webhook test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                self.state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", issued.token.expose())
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
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v)
    }
}

#[tokio::test]
async fn api_crud_test_send_rotate_and_replay() {
    let api = Api::new();
    let admin = api.token(&["webhook.manage", "webhook.view"]);
    let viewer = api.token(&["webhook.view"]);

    let body = json!({
        "name": "ITSM",
        "url": "https://hooks.example.com/in?key=q1",
        "event_types": ["approval.*"],
        "auth": { "mode": "bearer", "token": "bt-123" },
        "headers": { "X-Team": "sec" },
    });
    let (st, created) = api
        .call("POST", "/api/v1/webhooks", &viewer, Some(body.clone()))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{created}");
    let (st, created) = api
        .call("POST", "/api/v1/webhooks", &admin, Some(body))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with(SECRET_PREFIX));
    assert_eq!(created["auth"]["token"], crate::secret::REDACTED);
    assert_eq!(created["url"], "https://hooks.example.com/in?[REDACTED]");

    let (st, list) = api.call("GET", "/api/v1/webhooks", &viewer, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["total"], 1);
    let text = list.to_string();
    assert!(!text.contains(&secret) && !text.contains("bt-123") && !text.contains("q1"));

    // A loopback URL is refused at save time.
    let (st, err) = api
        .call(
            "POST",
            "/api/v1/webhooks",
            &admin,
            Some(json!({ "name": "x", "url": "https://127.0.0.1/", "event_types": ["*"] })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    // Unknown placeholders are refused at save time.
    let (st, err) = api
        .call(
            "POST",
            "/api/v1/webhooks",
            &admin,
            Some(json!({
                "name": "y", "url": "https://hooks.example.com/", "event_types": ["*"],
                "format": "template", "template": "{\"h\": \"%%Bogus%%\"}",
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(err["detail"].as_str().unwrap().contains("Bogus"));

    // Replace, keeping the stored bearer token.
    let (st, updated) = api
        .call(
            "PUT",
            &format!("/api/v1/webhooks/{id}"),
            &admin,
            Some(json!({
                "name": "ITSM",
                "url": "https://hooks.example.com/in",
                "event_types": ["approval.*", "policy.deployed"],
                "auth": { "mode": "bearer", "token": "[REDACTED]" },
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    assert_eq!(updated["revision"], 2);

    // Test send.
    let (st, tested) = api
        .call("POST", &format!("/api/v1/webhooks/{id}/test"), &admin, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{tested}");
    assert_eq!(tested["ok"], true);
    let sent = api.net.sent();
    let ping = sent.last().unwrap();
    assert_eq!(header(ping, "Authorization"), Some("Bearer bt-123"));
    let ping_body: Value = serde_json::from_slice(&ping.body).unwrap();
    assert_eq!(ping_body["type"], "ping");
    let ts: i64 = header(ping, TIMESTAMP_HEADER).unwrap().parse().unwrap();
    verify(
        header(ping, SIGNATURE_HEADER).unwrap(),
        header(ping, ID_HEADER).unwrap(),
        &ping.body,
        &[secret.as_bytes()],
        ts,
        DEFAULT_TOLERANCE_SECS,
    )
    .unwrap();

    // Rotate: both secrets verify during the overlap.
    let (st, rotated) = api
        .call(
            "POST",
            &format!("/api/v1/webhooks/{id}/rotate-secret"),
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let new_secret = rotated["secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, secret);
    api.call("POST", &format!("/api/v1/webhooks/{id}/test"), &admin, None)
        .await;
    let ping = api.net.sent().pop().unwrap();
    let sig = header(&ping, SIGNATURE_HEADER).unwrap();
    assert_eq!(sig.matches("v1=").count(), 2);
    for s in [&secret, &new_secret] {
        verify(
            sig,
            header(&ping, ID_HEADER).unwrap(),
            &ping.body,
            &[s.as_bytes()],
            ts,
            300,
        )
        .unwrap();
    }

    // Approving a request emits approval.approved through the live-event hook.
    api.state.publish_live_event(
        &api.state.root_tenant_id.to_string(),
        "approval.updated",
        json!({ "id": "req-1", "number": "A-1", "status": 4 }),
    );
    let now_ms = api.state.clock.now().unix_micros() / 1000;
    api.state.webhooks.run_due(now_ms, 10).await;
    let last = api.net.sent().pop().unwrap();
    let ev: Value = serde_json::from_slice(&last.body).unwrap();
    assert_eq!(ev["type"], "approval.approved");
    assert_eq!(ev["links"]["api"], "/api/v1/approvals/req-1");

    // Delivery log and replay.
    let (st, log) = api
        .call(
            "GET",
            &format!("/api/v1/webhooks/{id}/deliveries"),
            &viewer,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(log["total"], 3);
    assert!(!log.to_string().contains("bt-123"));
    let real = log["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["test"] == false)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, replayed) = api
        .call(
            "POST",
            &format!("/api/v1/webhooks/{id}/deliveries/{real}/replay"),
            &admin,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{replayed}");
    assert_eq!(replayed["replay_of"], real);

    // Delete.
    let (st, _) = api
        .call("DELETE", &format!("/api/v1/webhooks/{id}"), &admin, None)
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = api
        .call("GET", &format!("/api/v1/webhooks/{id}"), &viewer, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Every change was audited.
    let actions: Vec<String> = api
        .state
        .audit
        .all_for_tenant(&api.state.root_tenant_id.to_string())
        .into_iter()
        .map(|e| e.action)
        .filter(|a| a.starts_with("webhook."))
        .collect();
    for want in [
        "webhook.created",
        "webhook.updated",
        "webhook.tested",
        "webhook.secret_rotated",
        "webhook.delivery_replayed",
        "webhook.deleted",
    ] {
        assert!(
            actions.iter().any(|a| a == want),
            "{want} not in {actions:?}"
        );
    }
}

#[test]
fn update_requires_reentering_auth_secrets_when_origin_changes() {
    let f = fixture(200);
    let mut settings = f.svc.settings();
    settings.allow_http_tenants.insert(f.tenant.clone());
    f.svc.set_settings(settings.clone());

    let cases: Vec<(&str, AuthInput, AuthInput, AuthInput)> = vec![
        (
            "bearer",
            AuthInput::Bearer {
                token: Some("tok-orig".into()),
            },
            AuthInput::Bearer {
                token: Some(crate::secret::REDACTED.into()),
            },
            AuthInput::Bearer {
                token: Some("tok-new".into()),
            },
        ),
        (
            "basic",
            AuthInput::Basic {
                username: "svc".into(),
                password: Some("pw-orig".into()),
            },
            AuthInput::Basic {
                username: "svc".into(),
                password: None,
            },
            AuthInput::Basic {
                username: "svc".into(),
                password: Some("pw-new".into()),
            },
        ),
        (
            "header",
            AuthInput::Header {
                name: "X-Api-Key".into(),
                value: Some("key-orig".into()),
            },
            AuthInput::Header {
                name: "X-Api-Key".into(),
                value: Some(crate::secret::REDACTED.into()),
            },
            AuthInput::Header {
                name: "X-Api-Key".into(),
                value: Some("key-new".into()),
            },
        ),
        (
            "oauth2",
            AuthInput::Oauth2Cc {
                token_url: "https://auth.example.com/token".into(),
                client_id: "cid".into(),
                client_secret: Some("cs-orig".into()),
                scope: None,
                audience: None,
            },
            AuthInput::Oauth2Cc {
                token_url: "https://auth.example.com/token".into(),
                client_id: "cid".into(),
                client_secret: Some(crate::secret::REDACTED.into()),
                scope: None,
                audience: None,
            },
            AuthInput::Oauth2Cc {
                token_url: "https://auth.example.com/token".into(),
                client_id: "cid".into(),
                client_secret: Some("cs-new".into()),
                scope: None,
                audience: None,
            },
        ),
    ];

    for (name, create_auth, redacted_auth, fresh_auth) in cases {
        let mut init = input("https://hooks.example.com/v1", &["*"]);
        init.name = format!("origin-{name}");
        init.auth = create_auth;
        let issued = f.create(&init);

        // Path and query changes on the same origin keep the stored secret.
        let mut same_origin = init.clone();
        same_origin.url = "https://hooks.example.com/v2?env=prod".into();
        same_origin.auth = redacted_auth.clone();
        f.svc
            .store
            .update(&f.tenant, &issued.hook.id, &same_origin, &settings, NOW + 1)
            .expect("same-origin path change must keep secret");

        // Changing host, port, or scheme must refuse to reuse the stored secret.
        for bad_url in [
            "https://other.example.com/v2",
            "https://hooks.example.com:8443/v2",
            "http://hooks.example.com/v2",
        ] {
            let mut moved = same_origin.clone();
            moved.url = bad_url.into();
            moved.auth = redacted_auth.clone();
            let err = f
                .svc
                .store
                .update(&f.tenant, &issued.hook.id, &moved, &settings, NOW + 2)
                .expect_err("origin change without new secret must fail");
            assert!(
                matches!(err, StoreError::Invalid(_)),
                "{name} -> {bad_url}: {err:?}"
            );
        }

        // Re-entering a secret allows moving to the new origin.
        let mut moved_ok = same_origin;
        moved_ok.url = "https://other.example.com/v2".into();
        moved_ok.auth = fresh_auth;
        f.svc
            .store
            .update(&f.tenant, &issued.hook.id, &moved_ok, &settings, NOW + 3)
            .expect("origin change with re-entered secret must succeed");
    }

    // OAuth2 token_url origin change must also require re-entering client_secret,
    // even when the webhook URL itself stays unchanged.
    let mut oauth_init = input("https://hooks.example.com/v1", &["*"]);
    oauth_init.name = "origin-oauth-token-url".into();
    oauth_init.auth = AuthInput::Oauth2Cc {
        token_url: "https://auth.example.com/oauth/token".into(),
        client_id: "cid".into(),
        client_secret: Some("cs-orig".into()),
        scope: None,
        audience: None,
    };
    let issued = f.create(&oauth_init);

    let mut same_token_origin = oauth_init.clone();
    same_token_origin.auth = AuthInput::Oauth2Cc {
        token_url: "https://auth.example.com/v2/token".into(),
        client_id: "cid".into(),
        client_secret: Some(crate::secret::REDACTED.into()),
        scope: None,
        audience: None,
    };
    f.svc
        .store
        .update(
            &f.tenant,
            &issued.hook.id,
            &same_token_origin,
            &settings,
            NOW + 1,
        )
        .expect("same token_url origin path change keeps client_secret");

    for bad_token_url in [
        "https://other.example.com/oauth/token",
        "https://auth.example.com:8443/oauth/token",
    ] {
        let mut changed_token = oauth_init.clone();
        changed_token.auth = AuthInput::Oauth2Cc {
            token_url: bad_token_url.into(),
            client_id: "cid".into(),
            client_secret: Some(crate::secret::REDACTED.into()),
            scope: None,
            audience: None,
        };
        let err = f
            .svc
            .store
            .update(
                &f.tenant,
                &issued.hook.id,
                &changed_token,
                &settings,
                NOW + 2,
            )
            .expect_err("token_url origin change must require client_secret re-entry");
        assert!(matches!(err, StoreError::Invalid(_)), "{err:?}");
    }
}

#[test]
fn signer_verify_handles_extreme_timestamps_without_panicking() {
    let secret = b"pwhsec_test";
    for (hdr, now, tol) in [
        ("t=-9223372036854775808,v1=00", 0_i64, 300_i64),
        ("t=-9223372036854775808,v1=00", i64::MAX, 300_i64),
        ("t=9223372036854775807,v1=00", i64::MIN, 300_i64),
        ("t=100,v1=00", 100_i64, -1_i64),
    ] {
        assert_eq!(
            verify(hdr, "evt-1", b"{}", &[secret.as_slice()], now, tol),
            Err(VerifyError::Expired)
        );
    }
}

#[tokio::test]
async fn cross_host_redirects_strip_custom_headers_and_auth_while_same_origin_keeps_them() {
    let f = fixture(200);
    let mut i = input("https://hooks.example.com/a", &["*"]);
    i.auth = AuthInput::Bearer {
        token: Some("tkn".into()),
    };
    i.headers.insert("X-Client-Secret".into(), "s-123".into());
    i.headers
        .insert("X-Routing-Tag".into(), "private-tag".into());
    f.create(&i);

    let redirect = |status: u16, loc: &str| {
        Ok(OutboundResponse {
            status,
            location: Some(loc.to_owned()),
            ..resp(status)
        })
    };

    // Hop 1: same-origin redirect keeps auth and custom headers.
    // Hop 2: cross-host redirect strips auth and all custom headers.
    // Hop 3: bouncing back to original host still keeps auth and custom headers stripped.
    f.net.push(redirect(307, "https://hooks.example.com/a2"));
    f.net.push(redirect(308, "https://other.example.com/b"));
    f.net.push(redirect(307, "https://hooks.example.com/c"));
    f.svc
        .publish(&f.event("policy.deployed", json!({})), NOW_MS);
    f.svc.run_due(NOW_MS, 10).await;

    let sent = f.net.sent();
    assert_eq!(sent.len(), 4);
    for hop in &sent[..2] {
        assert_eq!(header(hop, "Authorization"), Some("Bearer tkn"));
        assert_eq!(header(hop, "X-Client-Secret"), Some("s-123"));
        assert_eq!(header(hop, "X-Routing-Tag"), Some("private-tag"));
    }
    for hop in &sent[2..] {
        assert_eq!(header(hop, "Authorization"), None);
        assert_eq!(header(hop, "X-Client-Secret"), None);
        assert_eq!(header(hop, "X-Routing-Tag"), None);
        // Core envelope/signature headers still accompany the payload.
        assert!(header(hop, SIGNATURE_HEADER).is_some());
    }
}

#[test]
fn memory_delivery_store_enforces_hard_cap_even_when_all_pending() {
    let store = MemoryDeliveryStore::default();
    let make_for = |tenant: &str, id: &str, seq: u64, status: DeliveryStatus| Delivery {
        id: id.to_owned(),
        tenant_id: tenant.to_owned(),
        webhook_id: format!("wh-{tenant}"),
        event_id: format!("e-{id}"),
        event_type: "policy.deployed".into(),
        sequence: seq,
        test: false,
        status,
        attempts: 0,
        created_at: NOW,
        next_attempt_at: NOW,
        first_attempt_at: None,
        completed_at: None,
        body: b"{}".to_vec(),
        history: Vec::new(),
        replay_of: None,
    };

    // Seed Tenant A with an older pending delivery; Tenant B flooding past the
    // global cap must evict Tenant B's own pending deliveries rather than Tenant A's.
    store.insert(make_for("tenant-a", "a-0", 0, DeliveryStatus::Pending));
    for i in 0..(MAX_STORED_DELIVERIES + 5) {
        store.insert(make_for(
            "tenant-b",
            &format!("b-{i}"),
            i as u64,
            DeliveryStatus::Pending,
        ));
    }
    assert!(
        store.get("tenant-a", "a-0").is_some(),
        "Tenant B flooding must not evict Tenant A's pending delivery"
    );
    // Tenant B's oldest 6 pending entries were evicted; newest survive.
    for i in 0..6 {
        assert!(
            store.get("tenant-b", &format!("b-{i}")).is_none(),
            "b-{i} should have been evicted"
        );
    }
    assert!(store.get("tenant-b", "b-6").is_some());
    assert!(
        store
            .get("tenant-b", &format!("b-{}", MAX_STORED_DELIVERIES + 4))
            .is_some()
    );
    assert_eq!(
        store
            .list_for_webhook("tenant-b", "wh-tenant-b", MAX_STORED_DELIVERIES + 100)
            .len(),
        MAX_STORED_DELIVERIES - 1
    );

    // Updating an existing delivery does not evict anything.
    store.put(make_for("tenant-b", "b-6", 6, DeliveryStatus::Succeeded));
    assert_eq!(
        store.get("tenant-b", "b-6").unwrap().status,
        DeliveryStatus::Succeeded
    );
    // Next insert prefers evicting the terminal entry `b-6` over pending `b-7`.
    store.insert(make_for(
        "tenant-b",
        &format!("b-{}", MAX_STORED_DELIVERIES + 5),
        (MAX_STORED_DELIVERIES + 5) as u64,
        DeliveryStatus::Pending,
    ));
    assert!(store.get("tenant-b", "b-6").is_none());
    assert!(store.get("tenant-b", "b-7").is_some());
    assert!(store.get("tenant-a", "a-0").is_some());
}

#[test]
fn oauth_token_cache_prunes_expired_entries_and_enforces_hard_cap() {
    let f = fixture(200);
    let tok = crate::secret::Secret::new("tok-value".to_owned());

    // Seed expired entries, then insert a fresh entry: expired ones are pruned.
    for i in 0..10 {
        f.svc.cache_oauth_token(
            &format!("exp-{i}"),
            format!("exp-{i}#1"),
            &tok,
            NOW,
            NOW + 30,
        );
    }
    assert_eq!(f.svc.cached_token_count(), 10);
    f.svc
        .cache_oauth_token("fresh", "fresh#1".to_owned(), &tok, NOW + 60, NOW + 300);
    assert_eq!(f.svc.cached_token_count(), 1);
    assert!(f.svc.has_cached_token("fresh#1"));

    // Explicit purge drops entries once they pass expiry.
    f.svc.purge(NOW + 300);
    assert_eq!(f.svc.cached_token_count(), 0);

    // Inserting past MAX_CACHED_TOKENS enforces the hard cap by evicting the
    // soonest-to-expire entries.
    for i in 0..(MAX_CACHED_TOKENS + 16) {
        let id = format!("hook-{i}");
        let exp = NOW + 1_000 + i64::try_from(i).unwrap();
        f.svc
            .cache_oauth_token(&id, format!("{id}#1"), &tok, NOW, exp);
    }
    assert_eq!(f.svc.cached_token_count(), MAX_CACHED_TOKENS);
    for i in 0..16 {
        assert!(
            !f.svc.has_cached_token(&format!("hook-{i}#1")),
            "soonest-to-expire hook-{i} should have been evicted"
        );
    }
    assert!(
        f.svc
            .has_cached_token(&format!("hook-{}#1", MAX_CACHED_TOKENS + 15))
    );
}
