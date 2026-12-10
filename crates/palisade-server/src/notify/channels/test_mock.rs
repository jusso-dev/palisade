//! In-process mock servers for the channel tests. Connections are
//! `tokio::io::duplex` pipes, so no socket is opened.

use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use palisade_proto::events::{DnsName, Timestamp};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::TlsAcceptor;

use super::Io;

/// The host name in the mock server certificate.
pub const MOCK_HOST: &str = "hooks.example.com";
/// A second name, for the SMTP relay and the token endpoint.
pub const MOCK_MAIL_HOST: &str = "mail.example.com";

struct Pki {
    chain: Vec<CertificateDer<'static>>,
    key: Vec<u8>,
    root: CertificateDer<'static>,
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let now = Timestamp::from_str("2026-11-29T00:00:00.000000Z").unwrap();
        let names = [
            DnsName::from_str(MOCK_HOST).unwrap(),
            DnsName::from_str(MOCK_MAIL_HOST).unwrap(),
        ];
        let dev = crate::enrol::Authority::generate(now, &names).unwrap();
        Pki {
            chain: dev
                .server_chain
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect(),
            key: dev.server_key.expose().to_vec(),
            root: CertificateDer::from(dev.authority.root_der().to_vec()),
        }
    })
}

/// The mock CA certificate, to trust in the client.
pub fn ca_der() -> CertificateDer<'static> {
    pki().root.clone()
}

/// A TLS acceptor for the mock servers.
pub fn acceptor() -> TlsAcceptor {
    let p = pki();
    let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            p.chain.clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.key.clone())),
        )
        .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

/// A request the mock HTTP server received.
#[derive(Clone, Debug)]
pub struct Received {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Received {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }
}

/// An HTTPS server over duplex pipes. Each response is `(status, extra)`:
/// `extra` is the `Location` for 3xx, or the body otherwise. A 429 carries
/// `Retry-After: 9`.
pub struct DuplexHttpServer {
    responses: Mutex<Vec<(u16, String)>>,
    received: Mutex<Vec<Received>>,
}

impl DuplexHttpServer {
    pub fn start(responses: Vec<(u16, String)>) -> Arc<Self> {
        Arc::new(Self {
            responses: Mutex::new(responses),
            received: Mutex::new(Vec::new()),
        })
    }

    pub fn ca_der(&self) -> CertificateDer<'static> {
        ca_der()
    }

    pub fn requests(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }

    /// A client end of a fresh connection.
    pub fn connect(self: &Arc<Self>) -> Box<dyn Io> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(tls) = acceptor().accept(server).await else {
                return;
            };
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let this = Arc::clone(&this);
                async move {
                    let method = req.method().to_string();
                    let path = req.uri().to_string();
                    let headers = req
                        .headers()
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_owned()))
                        .collect();
                    let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                    this.received.lock().unwrap().push(Received {
                        method,
                        path,
                        headers,
                        body,
                    });
                    Ok::<_, std::convert::Infallible>(this.respond())
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });
        Box::new(client)
    }

    fn respond(&self) -> Response<Full<Bytes>> {
        let (status, extra) = {
            let mut q = self.responses.lock().unwrap();
            if q.is_empty() {
                (200, String::new())
            } else {
                q.remove(0)
            }
        };
        let mut b = Response::builder().status(status);
        if (300..400).contains(&status) {
            b = b.header("location", extra.as_str());
            return b.body(Full::new(Bytes::new())).unwrap();
        }
        if status == 429 {
            b = b.header("retry-after", "9");
        }
        b.body(Full::new(Bytes::from(extra))).unwrap()
    }
}
