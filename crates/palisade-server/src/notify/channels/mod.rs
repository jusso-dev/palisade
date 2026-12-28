//! Notification delivery channels (#205) and the transports they share.
//!
//! Every adapter reaches the network through two seams, so tests run the
//! real protocol code against in-process mock servers without sockets:
//!
//! - [`Connector`] opens a byte stream to a [`CheckedTarget`]. The
//!   production [`TcpConnector`] connects only to the addresses the egress
//!   check resolved, never to the host name again.
//! - [`HttpTransport`] sends one HTTP request. [`HyperTransport`] speaks
//!   HTTP/1.1 over a [`Connector`] stream, with TLS for `https`, a total
//!   timeout, a response size limit, and **no redirect following** (a
//!   redirect is a delivery failure, so a webhook cannot bounce the server
//!   to an internal address).

pub mod console;
pub mod email;
pub mod webhook;

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::egress::{CheckedTarget, ParsedUrl};
use super::{BoxFuture, NotifyError};

/// Default connect, TLS and request timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest response body read, in bytes.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;
/// The `User-Agent` sent with notifications.
pub const USER_AGENT: &str = concat!("palisade-notify/", env!("CARGO_PKG_VERSION"));

/// HTTP/1.1 transport and framing headers owned by [`HyperTransport`] that
/// callers may never inject through [`HttpRequest::headers`].
const RESERVED_TRANSPORT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "proxy-authorization",
    "keep-alive",
];

fn is_reserved_transport_header(name: &str) -> bool {
    let trimmed = name.trim();
    RESERVED_TRANSPORT_HEADERS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(trimmed))
}

/// A bidirectional byte stream.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Opens streams to checked targets.
pub trait Connector: Send + Sync {
    /// A stream to one of `target`'s addresses.
    fn connect<'a>(
        &'a self,
        target: &'a CheckedTarget,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>>;
}

/// Connects over TCP to the checked addresses, in order.
#[derive(Clone, Copy, Debug)]
pub struct TcpConnector {
    /// Per-address connect timeout.
    pub timeout: Duration,
}

impl Default for TcpConnector {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

impl Connector for TcpConnector {
    fn connect<'a>(
        &'a self,
        target: &'a CheckedTarget,
    ) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>> {
        Box::pin(async move {
            let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses");
            for addr in &target.addrs {
                match tokio::time::timeout(self.timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => {
                        let _ = s.set_nodelay(true);
                        return Ok(Box::new(s) as Box<dyn Io>);
                    }
                    Ok(Err(e)) => last = e,
                    Err(_) => {
                        last =
                            std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out");
                    }
                }
            }
            Err(last)
        })
    }
}

/// A TLS client configuration for notification egress: the restricted
/// `ring` provider, TLS 1.2 or later, and the OS roots plus `extra_roots`.
///
/// # Errors
///
/// [`NotifyError::Config`] when rustls refuses the policy or no root is
/// usable.
pub fn tls_client_config(
    use_os_roots: bool,
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, NotifyError> {
    let mut roots = RootCertStore::empty();
    if use_os_roots {
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
    }
    for cert in extra_roots {
        roots
            .add(cert.clone())
            .map_err(|e| NotifyError::Config(format!("unusable extra root: {e}")))?;
    }
    if roots.is_empty() {
        return Err(NotifyError::Config(
            "no trusted roots for notification TLS".into(),
        ));
    }
    let provider = Arc::new(crate::tls::provider(crate::config::CryptoProfile::Default));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| NotifyError::Config(format!("TLS policy rejected: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Wraps `io` in TLS to `host`.
///
/// # Errors
///
/// A retryable delivery error when the handshake fails or `host` is not a
/// valid server name.
pub async fn tls_connect(
    tls: &Arc<ClientConfig>,
    host: &str,
    io: Box<dyn Io>,
) -> Result<Box<dyn Io>, NotifyError> {
    let name = ServerName::try_from(host.to_owned())
        .map_err(|_| NotifyError::permanent("host is not a valid TLS server name"))?;
    let stream = TlsConnector::from(Arc::clone(tls))
        .connect(name, io)
        .await
        .map_err(|e| NotifyError::retryable(format!("TLS handshake with `{host}` failed: {e}")))?;
    Ok(Box::new(stream))
}

/// An outbound HTTP request (POST unless `method` says otherwise).
#[derive(Clone, Debug)]
pub struct HttpRequest {
    /// The method; notifications use `POST`, object storage uploads `PUT`.
    pub method: hyper::Method,
    /// The parsed URL.
    pub url: ParsedUrl,
    /// Where to connect.
    pub target: CheckedTarget,
    /// Extra headers.
    pub headers: Vec<(String, String)>,
    /// The `Content-Type`.
    pub content_type: String,
    /// The body.
    pub body: Vec<u8>,
}

/// An HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// The `Retry-After` header, in seconds, when it is an integer.
    pub retry_after_secs: Option<u64>,
    /// The body, up to [`MAX_RESPONSE_BYTES`].
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Maps the status to a delivery result: 2xx succeeds, 408, 425, 429
    /// and 5xx are retryable, everything else (including redirects) is
    /// permanent.
    ///
    /// # Errors
    ///
    /// A delivery error describing the status. It never includes the URL.
    pub fn into_result(self, what: &str) -> Result<Self, NotifyError> {
        match self.status {
            200..=299 => Ok(self),
            300..=399 => Err(NotifyError::permanent(format!(
                "{what} answered with redirect {}; redirects are not followed",
                self.status
            ))),
            408 | 425 | 429 | 500..=599 => Err(NotifyError::Delivery {
                message: format!("{what} answered {}", self.status),
                retryable: true,
                retry_after_secs: self.retry_after_secs,
            }),
            s => Err(NotifyError::permanent(format!("{what} answered {s}"))),
        }
    }
}

/// Sends HTTP requests.
pub trait HttpTransport: Send + Sync {
    /// Sends `req` and returns the response.
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, NotifyError>>;
}

/// HTTP/1.1 over a [`Connector`], with TLS for `https`.
#[derive(Clone)]
pub struct HyperTransport {
    connector: Arc<dyn Connector>,
    tls: Arc<ClientConfig>,
    /// Total time for connect, TLS, request and response.
    pub timeout: Duration,
}

impl std::fmt::Debug for HyperTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyperTransport")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl HyperTransport {
    /// A transport using `connector` and `tls`.
    #[must_use]
    pub fn new(connector: Arc<dyn Connector>, tls: Arc<ClientConfig>) -> Self {
        Self {
            connector,
            tls,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    async fn exchange(&self, req: HttpRequest) -> Result<HttpResponse, NotifyError> {
        for (k, _) in &req.headers {
            if is_reserved_transport_header(k) {
                return Err(NotifyError::permanent(format!(
                    "reserved HTTP transport header `{}` is not allowed",
                    k.trim()
                )));
            }
        }
        let io = self.connector.connect(&req.target).await.map_err(|e| {
            NotifyError::retryable(format!("cannot connect to `{}`: {e}", req.target.host))
        })?;
        let io = if req.url.https {
            tls_connect(&self.tls, &req.target.host, io).await?
        } else {
            io
        };
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| NotifyError::retryable(format!("HTTP handshake failed: {e}")))?;
        let mut builder = hyper::Request::builder()
            .method(req.method.clone())
            .uri(req.url.path_and_query.as_str())
            .header(hyper::header::HOST, req.url.authority())
            .header(hyper::header::USER_AGENT, USER_AGENT)
            .header(hyper::header::CONTENT_TYPE, req.content_type.as_str());
        for (k, v) in &req.headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        let request = builder
            .body(Full::new(Bytes::from(req.body)))
            .map_err(|_| NotifyError::permanent("invalid HTTP request header"))?;
        let exchange = async move {
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| NotifyError::retryable(format!("HTTP request failed: {e}")))?;
            drop(sender);
            let status = response.status().as_u16();
            let retry_after_secs = response
                .headers()
                .get(hyper::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok());
            let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
                .map(|b| b.to_bytes().to_vec())
                .unwrap_or_default();
            Ok(HttpResponse {
                status,
                retry_after_secs,
                body,
            })
        };
        let (result, _) = tokio::join!(exchange, conn);
        result
    }
}

impl HttpTransport for HyperTransport {
    fn send(&self, req: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, NotifyError>> {
        Box::pin(async move {
            tokio::time::timeout(self.timeout, self.exchange(req))
                .await
                .map_err(|_| NotifyError::retryable("HTTP request timed out"))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16) -> HttpResponse {
        HttpResponse {
            status,
            retry_after_secs: Some(42),
            body: Vec::new(),
        }
    }

    #[test]
    fn statuses_map_to_retry_classes() {
        assert!(resp(204).into_result("hook").is_ok());
        for s in [408, 425, 429, 500, 503] {
            let e = resp(s).into_result("hook").unwrap_err();
            assert!(e.is_retryable(), "{s}");
        }
        for s in [301, 302, 307, 400, 401, 403, 404, 410] {
            assert!(
                !resp(s).into_result("hook").unwrap_err().is_retryable(),
                "{s}"
            );
        }
        match resp(429).into_result("hook").unwrap_err() {
            NotifyError::Delivery {
                retry_after_secs, ..
            } => assert_eq!(retry_after_secs, Some(42)),
            e => panic!("{e:?}"),
        }
    }

    #[test]
    fn a_tls_config_needs_some_root() {
        assert!(tls_client_config(false, &[]).is_err());
    }

    #[tokio::test]
    async fn hyper_transport_rejects_reserved_http1_transport_headers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingConnector(AtomicUsize);
        impl Connector for CountingConnector {
            fn connect<'a>(
                &'a self,
                _target: &'a CheckedTarget,
            ) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "must not connect when headers are invalid",
                    ))
                })
            }
        }

        let connector = Arc::new(CountingConnector(AtomicUsize::new(0)));
        let tls = tls_client_config(false, &[test_mock::ca_der()]).unwrap();
        let transport = HyperTransport::new(connector.clone(), tls);
        let url =
            super::super::egress::parse_url("https://hooks.example.com/notify", false).unwrap();
        let target = CheckedTarget {
            host: "hooks.example.com".to_owned(),
            addrs: vec!["93.184.216.34:443".parse().unwrap()],
        };

        for header_name in [
            "Host",
            "host",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "TE",
            "Upgrade",
            "Proxy-Authorization",
            "Keep-Alive",
            "  transfer-encoding  ",
        ] {
            let err = transport
                .send(HttpRequest {
                    method: hyper::Method::POST,
                    url: url.clone(),
                    target: target.clone(),
                    headers: vec![(header_name.to_owned(), "evil".to_owned())],
                    content_type: "application/json".to_owned(),
                    body: b"{}".to_vec(),
                })
                .await
                .unwrap_err();
            assert!(!err.is_retryable(), "{header_name}: {err:?}");
            assert!(
                err.to_string().contains("reserved HTTP transport header"),
                "{header_name}: {err}"
            );
        }
        assert_eq!(
            connector.0.load(Ordering::SeqCst),
            0,
            "reserved headers must fail before opening a connection"
        );
    }

    #[tokio::test]
    async fn hyper_transport_allows_non_reserved_headers() {
        struct MockConn(Arc<test_mock::DuplexHttpServer>);
        impl Connector for MockConn {
            fn connect<'a>(
                &'a self,
                _target: &'a CheckedTarget,
            ) -> BoxFuture<'a, std::io::Result<Box<dyn Io>>> {
                let server = Arc::clone(&self.0);
                Box::pin(async move { Ok(server.connect()) })
            }
        }

        let server = test_mock::DuplexHttpServer::start(vec![(200, "ok".into())]);
        let tls = tls_client_config(false, &[server.ca_der()]).unwrap();
        let transport = HyperTransport::new(Arc::new(MockConn(Arc::clone(&server))), tls);
        let url = super::super::egress::parse_url(
            &format!("https://{}/notify", test_mock::MOCK_HOST),
            false,
        )
        .unwrap();
        let target = CheckedTarget {
            host: test_mock::MOCK_HOST.to_owned(),
            addrs: vec!["93.184.216.34:443".parse().unwrap()],
        };

        let resp = transport
            .send(HttpRequest {
                method: hyper::Method::POST,
                url,
                target,
                headers: vec![("X-Custom-Token".to_owned(), "abc123".to_owned())],
                content_type: "application/json".to_owned(),
                body: b"{}".to_vec(),
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].header("x-custom-token").as_deref(), Some("abc123"));
    }
}

#[cfg(test)]
pub(crate) mod test_mock;
