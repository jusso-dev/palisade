use std::sync::{Arc, Mutex};

use serde_json::Value;

use super::*;
use crate::notify::BoxFuture;
use crate::notify::channels::{
    Connector, HttpResponse, HyperTransport, Io, test_mock::DuplexHttpServer,
};
use crate::notify::egress::CheckedTarget;
use crate::notify::egress::tests::StaticResolver;
use crate::notify::template::{Card, CardButton};
use crate::notify::test_support::MapSecrets;

/// Records requests and answers with canned responses.
#[derive(Default)]
pub struct MockTransport {
    pub requests: Mutex<Vec<HttpRequest>>,
    pub responses: Mutex<Vec<Result<HttpResponse, NotifyError>>>,
}

impl HttpTransport for MockTransport {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, NotifyError>> {
        self.requests.lock().unwrap().push(req);
        let r = {
            let mut q = self.responses.lock().unwrap();
            if q.is_empty() {
                Ok(HttpResponse {
                    status: 200,
                    retry_after_secs: None,
                    body: Vec::new(),
                })
            } else {
                q.remove(0)
            }
        };
        Box::pin(async move { r })
    }
}

pub fn message() -> RenderedMessage {
    RenderedMessage {
        subject: "Approval needed".into(),
        text: "Sam asked to run tool.exe".into(),
        html: String::new(),
        card: Card {
            title: "Approval needed".into(),
            summary: "Sam asked to run tool.exe".into(),
            colour: "#c0262d".into(),
            facts: vec![("Device".into(), "pc-01".into())],
            buttons: vec![CardButton {
                label: "Approve".into(),
                url: "https://console.example.com/approvals/link/tok".into(),
            }],
        },
        custom_json: Some("{\"msg\":\"hi \\\"there\\\"\"}".into()),
    }
}

fn config(format: WebhookFormat, signed: bool) -> WebhookConfig {
    WebhookConfig {
        name: "ops".into(),
        url: SecretRef::new("chat.ops.url"),
        format,
        signing_secret: signed.then(|| SecretRef::new("chat.ops.signing")),
    }
}

fn sender(transport: Arc<dyn HttpTransport>, url: &str) -> WebhookSender {
    WebhookSender {
        transport,
        resolver: Arc::new(StaticResolver::with(&[
            ("hooks.example.com", "93.184.216.34"),
            ("evil.example.com", "10.0.0.1"),
        ])),
        egress: EgressPolicy::default(),
        secrets: Arc::new(MapSecrets::with(&[
            ("chat.ops.url", url),
            ("chat.ops.signing", "s3cret"),
        ])),
    }
}

#[tokio::test]
async fn card_payload_is_posted_to_the_checked_address_and_signed() {
    let t = Arc::new(MockTransport::default());
    let s = sender(t.clone(), "https://hooks.example.com/services/abc?x=1");
    s.send(
        &config(WebhookFormat::Card(CardDialect::CardV1), true),
        &message(),
        "m-1",
        1000,
    )
    .await
    .unwrap();
    let reqs = t.requests.lock().unwrap();
    let r = &reqs[0];
    assert_eq!(r.target.addrs, vec!["93.184.216.34:443".parse().unwrap()]);
    assert_eq!(r.url.path_and_query, "/services/abc?x=1");
    assert_eq!(r.content_type, "application/json");
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        body["attachments"][0]["content"]["actions"][0]["title"],
        "Approve"
    );
    let header = |n: &str| {
        r.headers
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(header(MESSAGE_ID_HEADER).as_deref(), Some("m-1"));
    assert_eq!(header(TIMESTAMP_HEADER).as_deref(), Some("1000"));
    let sig = header(SIGNATURE_HEADER).unwrap();
    crate::notify::approval::verify_callback(b"s3cret", 1000, &r.body, &sig, 1000).unwrap();
}

#[tokio::test]
async fn unsigned_webhooks_carry_no_signature() {
    let t = Arc::new(MockTransport::default());
    let s = sender(t.clone(), "https://hooks.example.com/x");
    s.send(&config(WebhookFormat::PlainJson, false), &message(), "m", 0)
        .await
        .unwrap();
    let reqs = t.requests.lock().unwrap();
    assert!(reqs[0].headers.iter().all(|(k, _)| k != SIGNATURE_HEADER));
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body["subject"], "Approval needed");
}

#[tokio::test]
async fn custom_payloads_send_the_rendered_json() {
    let t = Arc::new(MockTransport::default());
    let s = sender(t.clone(), "https://hooks.example.com/x");
    s.send(&config(WebhookFormat::Custom, false), &message(), "m", 0)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&t.requests.lock().unwrap()[0].body).unwrap();
    assert_eq!(body["msg"], "hi \"there\"");
}

#[tokio::test]
async fn private_destinations_are_refused_before_any_request() {
    let t = Arc::new(MockTransport::default());
    for url in [
        "https://evil.example.com/x",
        "https://127.0.0.1/x",
        "http://hooks.example.com/x",
        "https://user:pw@hooks.example.com/x",
    ] {
        let s = sender(t.clone(), url);
        let e = s
            .send(&config(WebhookFormat::PlainJson, false), &message(), "m", 0)
            .await
            .unwrap_err();
        assert!(matches!(e, NotifyError::Egress(_)), "{url}: {e:?}");
        assert!(!e.to_string().contains("pw@"), "{e}");
    }
    assert!(t.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_missing_url_secret_is_reported_by_name() {
    let t = Arc::new(MockTransport::default());
    let mut s = sender(t, "https://hooks.example.com/x");
    s.secrets = Arc::new(MapSecrets::default());
    let e = s
        .send(&config(WebhookFormat::PlainJson, false), &message(), "m", 0)
        .await
        .unwrap_err();
    assert_eq!(e, NotifyError::Secret("chat.ops.url".into()));
}

#[tokio::test]
async fn server_errors_are_retryable_and_client_errors_are_not() {
    let t = Arc::new(MockTransport::default());
    t.responses.lock().unwrap().extend([
        Ok(HttpResponse {
            status: 503,
            retry_after_secs: Some(7),
            body: vec![],
        }),
        Ok(HttpResponse {
            status: 404,
            retry_after_secs: None,
            body: vec![],
        }),
    ]);
    let s = sender(t, "https://hooks.example.com/x");
    let c = config(WebhookFormat::PlainJson, false);
    assert!(
        s.send(&c, &message(), "m", 0)
            .await
            .unwrap_err()
            .is_retryable()
    );
    assert!(
        !s.send(&c, &message(), "m", 0)
            .await
            .unwrap_err()
            .is_retryable()
    );
}

/// Routes every connection to the duplex server.
struct DuplexConnector(Arc<DuplexHttpServer>);

impl Connector for DuplexConnector {
    fn connect<'a>(&'a self, _t: &'a CheckedTarget) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>> {
        Box::pin(async move { Ok(self.0.connect()) })
    }
}

fn http_sender(server: Arc<DuplexHttpServer>) -> WebhookSender {
    let tls = crate::notify::channels::tls_client_config(false, &[server.ca_der()]).unwrap();
    let mut s = sender(
        Arc::new(HyperTransport::new(Arc::new(DuplexConnector(server)), tls)),
        "https://hooks.example.com/services/abc",
    );
    s.egress.allow_http = false;
    s
}

#[tokio::test]
async fn the_real_http_client_posts_a_card_over_tls_to_a_mock_webhook() {
    let server = DuplexHttpServer::start(vec![(200, String::new())]);
    let s = http_sender(server.clone());
    s.send(
        &config(WebhookFormat::Card(CardDialect::BlocksV1), true),
        &message(),
        "m-9",
        1234,
    )
    .await
    .unwrap();
    let got = server.requests();
    assert_eq!(got.len(), 1);
    let r = &got[0];
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, "/services/abc");
    assert_eq!(r.header("host").as_deref(), Some("hooks.example.com"));
    assert_eq!(r.header("x-palisade-message-id").as_deref(), Some("m-9"));
    let sig = r.header("x-palisade-signature").unwrap();
    crate::notify::approval::verify_callback(b"s3cret", 1234, &r.body, &sig, 1234).unwrap();
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["text"], "Approval needed");
}

#[tokio::test]
async fn the_real_http_client_does_not_follow_redirects() {
    let server = DuplexHttpServer::start(vec![(302, "http://169.254.169.254/".into())]);
    let s = http_sender(server.clone());
    let e = s
        .send(&config(WebhookFormat::PlainJson, false), &message(), "m", 0)
        .await
        .unwrap_err();
    assert!(!e.is_retryable());
    assert!(e.to_string().contains("redirect"), "{e}");
    assert_eq!(server.requests().len(), 1);
}

#[tokio::test]
async fn the_real_http_client_reports_retry_after() {
    let server = DuplexHttpServer::start(vec![(429, String::new())]);
    let s = http_sender(server);
    match s
        .send(&config(WebhookFormat::PlainJson, false), &message(), "m", 0)
        .await
        .unwrap_err()
    {
        NotifyError::Delivery {
            retryable: true,
            retry_after_secs: Some(9),
            ..
        } => {}
        e => panic!("{e:?}"),
    }
}

#[test]
fn custom_format_without_a_template_is_a_config_error() {
    let mut m = message();
    m.custom_json = None;
    assert!(matches!(
        payload(WebhookFormat::Custom, &m),
        Err(NotifyError::Config(_))
    ));
}
