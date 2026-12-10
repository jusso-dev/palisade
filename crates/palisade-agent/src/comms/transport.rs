//! The device opens one mutually authenticated connection to a selected server,
//! directly or through HTTP CONNECT. Both HTTP/2 gRPC and HTTP/1.1 use the same
//! pinned rustls verifier and bounded response limits. Bulk bodies share one
//! device-wide byte budget and a network deadline independent of local pacing.

#![forbid(unsafe_code)]

use palisade_policy::model::{CommsEndpoint, EndpointMode};
use std::fmt;
use std::sync::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU32, Ordering},
};
use std::time::Duration;

use palisade_proto::comms::http::{self, HeadError};
use palisade_proto::comms::proxy;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::tls::PIN_MISMATCH;

/// The deadline for each request, from connect to the last body byte (#62:
/// 30 s by default).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// An `https://host[:port]` endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// The host name or IP literal, without brackets.
    pub host: String,
    /// The port.
    pub port: u16,
}

impl Endpoint {
    /// Parses `https://host[:port][/]`. Paths, queries, credentials and other
    /// schemes are refused, so a URL cannot smuggle anything into a request.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| "the endpoint must use https://".to_owned())?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        if rest.is_empty()
            || rest.contains(['/', '?', '#', '@'])
            || rest.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(
                "the endpoint must be https://host[:port] with nothing after it".to_owned(),
            );
        }
        let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| "the endpoint has an unclosed IPv6 literal".to_owned())?;
            let port = match after {
                "" => 443,
                p => p
                    .strip_prefix(':')
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| "the endpoint has an invalid port".to_owned())?,
            };
            (host.to_owned(), port)
        } else {
            match rest.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_owned(),
                    p.parse()
                        .map_err(|_| "the endpoint has an invalid port".to_owned())?,
                ),
                None => (rest.to_owned(), 443),
            }
        };
        if host.is_empty() || port == 0 {
            return Err("the endpoint has no host or port".to_owned());
        }
        ServerName::try_from(host.clone())
            .map_err(|_| "the endpoint has an invalid host name".to_owned())?;
        Ok(Self { host, port })
    }

    pub(super) fn authority(&self) -> String {
        authority(&self.host, self.port)
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Start the other address family while the first is still connecting, so a
/// slow IPv6 or IPv4 address cannot consume the entire route deadline.
pub(super) async fn connect_tcp(host: &str, port: u16) -> std::io::Result<TcpStream> {
    use hyper_util::client::legacy::connect::HttpConnector;
    use tower::ServiceExt;

    // HttpConnector uses the URI only to open a TCP socket. For both direct
    // and CONNECT routes, connect_route authenticates TLS to the origin.
    let uri = tonic::transport::Uri::builder()
        .scheme("http")
        .authority(authority(host, port))
        .path_and_query("/")
        .build()
        .map_err(std::io::Error::other)?;
    let socket = HttpConnector::new()
        .oneshot(uri)
        .await
        .map_err(std::io::Error::other)?
        .into_inner();
    // The OS resolver chose the address, so overlay split DNS applies (#239).
    if let (Ok(peer), Ok(local)) = (socket.peer_addr(), socket.local_addr()) {
        tracing::debug!(
            event = "comms.connected",
            host,
            peer = %peer,
            local = %local,
            family = if peer.is_ipv4() { "ipv4" } else { "ipv6" },
            via = palisade_proto::comms::overlay::Via::of_source(peer.ip()).as_str(),
            "connected"
        );
    }
    Ok(socket)
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "https://{}", self.authority())
    }
}

/// An explicit HTTP proxy: `http://host:port`, with optional Basic
/// credentials. Proxy credentials are secrets: `Debug` never prints them,
/// and storing them DPAPI-protected is #62's remaining work.
#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    /// The proxy host.
    pub host: String,
    /// The proxy port.
    pub port: u16,
    /// `Proxy-Authorization` value, such as `Basic <base64>`.
    pub authorization: Option<String>,
}

impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proxy")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Proxy {
    /// Parses `http://host:port[/]`.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| "the proxy must use an http:// URL".to_owned())?;
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = rest
            .rsplit_once(':')
            .ok_or_else(|| "the proxy URL needs a port".to_owned())?;
        let port: u16 = port
            .parse()
            .map_err(|_| "the proxy URL has an invalid port".to_owned())?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty()
            || port == 0
            || ServerName::try_from(host.to_owned()).is_err()
            || host.contains(['/', '@', '?', '#'])
        {
            return Err("the proxy URL must be http://host:port".to_owned());
        }
        Ok(Self {
            host: host.to_owned(),
            port,
            authorization: None,
        })
    }

    /// Attaches HTTP Basic `Proxy-Authorization` credentials loaded from
    /// DPAPI-protected bootstrap storage (#57, #62).
    pub fn with_basic_auth(&mut self, creds: &crate::bootstrap::ProxyCredentials) {
        use zeroize::Zeroizing;

        let raw = Zeroizing::new(format!("{}:{}", creds.username(), creds.password()));
        let encoded = encode_base64(raw.as_bytes());
        self.authorization = Some(format!("Basic {encoded}"));
    }
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Whether `host` is in a `NO_PROXY`-style list: comma-separated names, a
/// leading `.` or `*.` for a domain and its subdomains, `*` for all.
#[must_use]
pub fn bypasses(no_proxy: &[String], host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    no_proxy.iter().any(|entry| {
        let entry = entry.trim().to_ascii_lowercase();
        if entry == "*" {
            return true;
        }
        let domain = entry.trim_start_matches("*.").trim_start_matches('.');
        !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
    })
}

/// How a request failed. The caller backs off on every kind; the kinds
/// differ in what they are logged and reported as.
#[derive(Debug)]
pub enum TransportError {
    /// TCP connect, the proxy tunnel or the TLS handshake failed (an ADR
    /// 0015 handshake failure).
    Connect(String),
    /// The server's chain did not end in a pinned root
    /// (`transport.pin_mismatch`: possible interception).
    PinMismatch,
    /// The response was not well-formed HTTP, or was too large.
    Protocol(String),
    /// Signed communications settings defer bulk uploads.
    Deferred,
    /// The deadline passed.
    Timeout,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "cannot connect: {e}"),
            Self::PinMismatch => f.write_str(
                "the server's certificate chain does not end in a pinned CA (transport.pin_mismatch)",
            ),
            Self::Protocol(e) => write!(f, "malformed response: {e}"),
            Self::Deferred => f.write_str("bulk uploads are deferred"),
            Self::Timeout => f.write_str("the request timed out"),
        }
    }
}

impl std::error::Error for TransportError {}

/// A response: status, `Retry-After` and body.
#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// `Retry-After` in seconds, if the server sent one.
    pub retry_after: Option<u32>,
    /// The authenticated server accepts zstd uploads.
    pub accepts_zstd: bool,
    /// The authenticated server accepts chain-v1 event batches.
    pub summary_chain: bool,
    /// The authenticated server accepts class defaults on check-in.
    pub class_modes: bool,
    /// The authenticated server offers a gRPC nudge stream.
    pub push: bool,
    /// The body.
    pub body: Vec<u8>,
}

// Enrolment and grant retrieval can both return credentials in the body.
impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("retry_after", &self.retry_after)
            .field("accepts_zstd", &self.accepts_zstd)
            .field("summary_chain", &self.summary_chain)
            .field("class_modes", &self.class_modes)
            .field("push", &self.push)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Shared across inventory, event and repository writers on one device.
#[derive(Default)]
struct UploadBudget {
    kbps: AtomicU32,
    paused: AtomicBool,
    turn: tokio::sync::Mutex<()>,
}

impl UploadBudget {
    /// Pay for the next chunk before writing it. The shared turn keeps
    /// concurrent uploads within one aggregate rate and cancellation releases it.
    async fn chunk(&self, remaining: usize) -> Result<usize, TransportError> {
        let _turn = self.turn.lock().await;
        if self.paused.load(Ordering::Acquire) {
            return Err(TransportError::Deferred);
        }
        let rate = u64::from(self.kbps.load(Ordering::Acquire)) * 125;
        if rate == 0 {
            return Ok(remaining);
        }
        // At most 100 ms of wire bytes, or one TLS record at high rates.
        let size = remaining.min(usize::try_from((rate / 10).clamp(1, 16_384)).unwrap_or(16_384));
        let nanos = (u64::try_from(size).unwrap_or(16_384) * 1_000_000_000).div_ceil(rate);
        tokio::time::sleep(Duration::from_nanos(nanos)).await;
        Ok(size)
    }
}

/// The active transport selected by the ADR 0015 fallback state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportMode {
    /// Primary gRPC over HTTP/2 transport.
    Grpc,
    /// Automatic HTTPS + JSON over HTTP/1.1 fallback transport.
    HttpsFallback,
}

/// Diagnostic status of one configured direct or relay route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteStatus {
    /// Endpoint or relay URL from policy.
    pub url: String,
    /// Route priority (lower is preferred).
    pub priority: u8,
    /// Failover or load-balance selection mode.
    pub mode: EndpointMode,
    /// Whether the route is currently healthy (not in failure cooldown).
    pub healthy: bool,
    /// Most recent successful connect latency, if measured.
    pub latency: Option<Duration>,
}

#[derive(Clone)]
struct Route {
    config: CommsEndpoint,
    server: Endpoint,
    relay: Option<Proxy>,
    latency: Option<Duration>,
    failed: Option<tokio::time::Instant>,
}

struct Routes {
    list: Vec<Route>,
    turn: usize,
    cooldown: Duration,
}

impl Default for Routes {
    fn default() -> Self {
        Self {
            list: Vec::new(),
            turn: 0,
            cooldown: Duration::from_secs(5),
        }
    }
}

impl Routes {
    fn ordered(&mut self) -> Vec<Route> {
        let mut routes = self.list.clone();
        let turn = self.turn;
        let cooldown = self.cooldown;
        self.turn = self.turn.wrapping_add(1);
        routes.sort_by_key(|r| {
            let recent_failure = r.failed.is_some_and(|t| t.elapsed() < cooldown);
            let latency = if r.config.mode == EndpointMode::Loadbalance {
                r.latency.unwrap_or_default()
            } else {
                Duration::ZERO
            };
            (recent_failure, r.config.priority, latency)
        });
        // Periodically sample another peer at the best priority; normal traffic
        // prefers the observed lowest-latency peer.
        if turn % 4 == 3
            && let Some(first) = routes
                .first()
                .filter(|r| r.config.mode == EndpointMode::Loadbalance && r.failed.is_none())
        {
            let peers = routes
                .iter()
                .take_while(|r| r.config.priority == first.config.priority && r.failed.is_none())
                .count();
            if peers > 1
                && let Some(peers_slice) = routes.get_mut(..peers)
            {
                peers_slice.rotate_left((turn / 4 + 1) % peers);
            }
        }
        routes
    }
}

/// Where requests go and how.
#[derive(Clone)]
pub struct Client {
    endpoint: Endpoint,
    tls: Arc<ClientConfig>,
    proxy: Option<Proxy>,
    no_proxy: Vec<String>,
    #[cfg(windows)]
    system_proxy: Arc<super::system_proxy::Resolver>,
    uploads_zstd: Arc<AtomicBool>,
    pub(super) summary_chain: Arc<AtomicBool>,
    push: Arc<AtomicBool>,
    selection: Arc<super::rpc::Selection>,
    grpc_retry_s: Arc<AtomicU32>,
    event_interval_s: Arc<AtomicU32>,
    budget: Arc<UploadBudget>,
    routes: Arc<Mutex<Routes>>,
    active_endpoint: Arc<Mutex<Option<String>>>,
    pub(super) origin: Option<palisade_proto::comms::ImageOrigin>,
    pub(super) event_owner: Option<crate::pipeline::core::EventOwner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A client for `endpoint`, with TLS configuration `tls` and an
    /// optional proxy.
    #[must_use]
    pub fn new(endpoint: Endpoint, tls: Arc<ClientConfig>, proxy: Option<Proxy>) -> Self {
        Self {
            endpoint,
            tls,
            proxy,
            origin: None,
            event_owner: None,
            no_proxy: Vec::new(),
            #[cfg(windows)]
            system_proxy: Arc::default(),
            summary_chain: Arc::default(),
            uploads_zstd: Arc::new(AtomicBool::new(false)),
            push: Arc::default(),
            selection: Arc::default(),
            grpc_retry_s: Arc::new(AtomicU32::new(900)),
            event_interval_s: Arc::new(AtomicU32::new(30)),
            budget: Arc::default(),
            routes: Arc::default(),
            active_endpoint: Arc::default(),
        }
    }

    /// Bind the event uploader to the identity used to construct this mTLS client.
    pub(crate) fn with_event_owner(mut self, owner: crate::pipeline::core::EventOwner) -> Self {
        self.event_owner = Some(owner);
        self
    }

    pub(super) fn with_bypass(mut self, hosts: Vec<String>) -> Self {
        self.no_proxy = hosts;
        self
    }

    fn direct_proxy(&self, server: &Endpoint) -> Option<&Proxy> {
        self.proxy
            .as_ref()
            .filter(|_| !bypasses(&self.no_proxy, &server.host))
    }

    /// Install an already validated signed route list, preserving measurements
    /// while its configuration is unchanged.
    pub fn configure_routes(&self, configured: &[CommsEndpoint]) {
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        if routes.list.iter().map(|r| &r.config).eq(configured) {
            return;
        }
        routes.list = configured
            .iter()
            .filter_map(|config| {
                let (server, relay) = if config.url.starts_with("http://") {
                    (self.endpoint.clone(), Some(Proxy::parse(&config.url).ok()?))
                } else {
                    (Endpoint::parse(&config.url).ok()?, None)
                };
                Some(Route {
                    config: config.clone(),
                    server,
                    relay,
                    latency: None,
                    failed: None,
                })
            })
            .collect();
        routes.turn = 0;
    }

    /// Returns the active transport mode selected by ADR 0015.
    #[must_use]
    pub fn transport_mode(&self) -> TransportMode {
        if self.selection.primary() {
            TransportMode::Grpc
        } else {
            TransportMode::HttpsFallback
        }
    }

    #[cfg(test)]
    pub(super) fn expire_grpc_probe_due(&self) {
        self.selection.expire_fallback_due();
    }

    /// Overrides the failover cooldown window before a failed preferred route is
    /// retried automatically.
    pub fn set_failover_cooldown(&self, cooldown: Duration) {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cooldown = cooldown;
    }

    /// Snapshot of all configured routes and their current health/latency.
    #[must_use]
    pub fn route_statuses(&self) -> Vec<RouteStatus> {
        let guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let cooldown = guard.cooldown;
        guard
            .list
            .iter()
            .map(|r| RouteStatus {
                url: r.config.url.clone(),
                priority: r.config.priority,
                mode: r.config.mode,
                healthy: !r.failed.is_some_and(|t| t.elapsed() < cooldown),
                latency: r.latency,
            })
            .collect()
    }

    /// Probes currently-failed routes for TLS/CONNECT reachability so the
    /// client can fail back to a preferred relay or server immediately once it
    /// recovers. Returns how many routes recovered.
    pub async fn probe_preferred_routes(&self) -> usize {
        let candidates: Vec<Route> = {
            let guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .list
                .iter()
                .filter(|r| r.failed.is_some())
                .cloned()
                .collect()
        };
        let mut recovered = 0usize;
        for route in candidates {
            let started = tokio::time::Instant::now();
            let ok = tokio::time::timeout(
                Duration::from_millis(1500),
                self.connect_route(&route.server, route.relay.as_ref(), self.tls.clone()),
            )
            .await
            .is_ok_and(|res| res.is_ok());
            if ok {
                let elapsed = started.elapsed();
                let mut guard = self.routes.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.list.iter_mut().find(|r| r.config == route.config) {
                    entry.failed = None;
                    entry.latency = Some(elapsed);
                    recovered = recovered.saturating_add(1);
                }
            }
        }
        recovered
    }

    /// Apply signed upload limits to every clone, including the event worker.
    pub(super) fn configure_uploads(&self, kbps: u32, paused: bool) {
        self.budget.kbps.store(kbps, Ordering::Release);
        self.budget.paused.store(paused, Ordering::Release);
    }

    pub(super) fn with_image_origin(
        mut self,
        origin: Option<palisade_proto::comms::ImageOrigin>,
    ) -> Self {
        self.origin = origin;
        self
    }

    /// The endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The endpoint most recently connected (falling back to the primary
    /// configured endpoint when no alternate route has been chosen yet; #67).
    #[must_use]
    pub fn active_endpoint(&self) -> String {
        self.active_endpoint
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_else(|| self.endpoint.to_string())
    }

    /// Sends `method path` with `body` (JSON when given) and reads a
    /// response of at most `max_body` bytes, within [`REQUEST_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// [`TransportError`].
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        max_body: usize,
    ) -> Result<Response, TransportError> {
        use palisade_proto::comms::{self, compression};
        let mut deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
        if let Some(result) = self
            .selection
            .request(self, method, path, body, max_body, &mut deadline)
            .await
        {
            let reply = result?;
            #[cfg(feature = "test-util")]
            self.selection.record_transport(method, path, true);
            if path == comms::PATH_CHECKIN && reply.status == 200 {
                self.uploads_zstd
                    .store(reply.accepts_zstd, Ordering::Release);
                self.summary_chain
                    .store(reply.summary_chain, Ordering::Release);
                self.push.store(reply.push, Ordering::Release);
            }
            return Ok(reply);
        }
        let upload = (method == "POST")
            .then(|| compression::limit(path))
            .flatten();
        if upload.is_some() && self.budget.paused.load(Ordering::Acquire) {
            return Err(TransportError::Deferred);
        }
        let compressed = if self.uploads_zstd.load(Ordering::Acquire) {
            body.zip(upload)
                .and_then(|(data, limit)| compression::encode(data, limit))
        } else {
            None
        };
        let first = self
            .request_inner(
                method,
                path,
                compressed.as_deref().or(body),
                max_body,
                compressed.is_some(),
                &mut deadline,
            )
            .await?;
        let response = if compressed.is_some() && first.status == 415 {
            self.uploads_zstd.store(false, Ordering::Release);
            self.request_inner(method, path, body, max_body, false, &mut deadline)
                .await?
        } else {
            first
        };
        if method == "POST" && path == comms::PATH_CHECKIN && response.status == 200 {
            self.uploads_zstd
                .store(response.accepts_zstd, Ordering::Release);
            self.summary_chain
                .store(response.summary_chain, Ordering::Release);
            self.push.store(response.push, Ordering::Release);
        }
        #[cfg(feature = "test-util")]
        self.selection.record_transport(method, path, false);
        Ok(response)
    }

    #[cfg(feature = "test-util")]
    pub(crate) fn observed_grpc(&self, path: &str) -> bool {
        self.selection.observed_grpc(path)
    }

    async fn request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        max_body: usize,
        compressed: bool,
        deadline: &mut tokio::time::Instant,
    ) -> Result<Response, TransportError> {
        let (server, mut tls) = tokio::time::timeout_at(*deadline, self.connect(self.tls.clone()))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: palisade-agent/{}\r\n",
            server.authority(),
            env!("CARGO_PKG_VERSION")
        )
        .into_bytes();
        if path == palisade_proto::comms::PATH_ENROL
            && matches!(
                self.origin,
                Some(palisade_proto::comms::ImageOrigin::Template(_))
            )
        {
            let header = palisade_proto::comms::ENROL_POLICY_HEADER;
            request.extend_from_slice(format!("{header}: 1\r\n").as_bytes());
        }
        if path == palisade_proto::comms::PATH_CHECKIN
            && let Some(origin) = self.origin
        {
            let header = palisade_proto::comms::IMAGE_ORIGIN_HEADER;
            request.extend_from_slice(format!("{header}: {origin}\r\n").as_bytes());
        }
        if path == palisade_proto::comms::PATH_CHECKIN && self.budget.paused.load(Ordering::Acquire)
        {
            request.extend_from_slice(b"Palisade-Defer-Uploads: 1\r\n");
        }
        if compressed {
            request.extend_from_slice(b"Content-Encoding: zstd\r\n");
        }
        match body {
            Some(b) => {
                request.extend_from_slice(
                    format!(
                        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        b.len()
                    )
                    .as_bytes(),
                );
            }
            None => request.extend_from_slice(b"\r\n"),
        }
        let io_error = |e: std::io::Error| TransportError::Connect(e.to_string());
        tokio::time::timeout_at(*deadline, tls.write_all(&request))
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(io_error)?;
        let mut remaining = body.unwrap_or_default();
        let bulk = method == "POST" && palisade_proto::comms::compression::limit(path).is_some();
        while !remaining.is_empty() {
            let count = if bulk {
                let started = tokio::time::Instant::now();
                let count = self.budget.chunk(remaining.len()).await?;
                // Time spent obeying the local cap is outside the network deadline.
                *deadline += started.elapsed();
                count
            } else {
                remaining.len()
            };
            let (chunk, tail) = remaining.split_at(count);
            tokio::time::timeout_at(*deadline, tls.write_all(chunk))
                .await
                .map_err(|_| TransportError::Timeout)?
                .map_err(io_error)?;
            remaining = tail;
        }
        tokio::time::timeout_at(*deadline, async {
            tls.flush().await.map_err(io_error)?;
            read_response(&mut tls, max_body).await
        })
        .await
        .map_err(|_| TransportError::Timeout)?
    }

    pub(super) async fn upload_chunk(&self, remaining: usize) -> Result<usize, TransportError> {
        self.budget.chunk(remaining).await
    }

    #[cfg(windows)]
    pub(super) fn set_pac(&self, pac: Option<String>) {
        self.system_proxy.configure(pac);
    }

    /// Notifies the transport that network interfaces changed: clears cached
    /// proxy resolution (on Windows) and resets route failure cooldowns so
    /// preferred endpoints/relays are re-evaluated immediately.
    pub fn network_changed(&self) {
        #[cfg(windows)]
        self.system_proxy.network_changed();
        let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
        for route in &mut routes.list {
            route.failed = None;
        }
    }

    pub(super) fn supports_zstd(&self) -> bool {
        self.uploads_zstd.load(Ordering::Acquire)
    }

    pub(super) fn uploads_paused(&self) -> bool {
        self.budget.paused.load(Ordering::Acquire)
    }

    pub(super) fn configure_timers(&self, grpc_retry_s: u32, event_interval_s: u32) {
        self.grpc_retry_s.store(grpc_retry_s, Ordering::Release);
        self.event_interval_s
            .store(event_interval_s, Ordering::Release);
    }

    pub(super) fn event_interval(&self) -> Duration {
        Duration::from_secs(self.event_interval_s.load(Ordering::Acquire).into())
    }

    pub(super) fn supports_push(&self) -> bool {
        self.push.load(Ordering::Acquire) && self.selection.primary()
    }

    pub(super) async fn grpc_channel(&self) -> Result<tonic::transport::Channel, TransportError> {
        let mut h2 = (*self.tls).clone();
        h2.alpn_protocols = vec![b"h2".to_vec()];
        let (server, stream) = self.connect(Arc::new(h2)).await?;
        if stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
            return Err(TransportError::Protocol(
                "server did not negotiate h2".into(),
            ));
        }
        // Return the original trust error before tonic can erase it. Each channel
        // owns its already-authenticated connection; the outer loop reconnects.
        let mut stream = Some(hyper_util::rt::TokioIo::new(stream));
        tonic::transport::Endpoint::from_shared(format!("https://{}", server.authority()))
            .map_err(|e| TransportError::Connect(e.to_string()))?
            .connect_timeout(REQUEST_TIMEOUT)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            .connect_with_connector(tower::service_fn(move |_| {
                std::future::ready(
                    stream
                        .take()
                        .ok_or_else(|| std::io::Error::other("connection closed")),
                )
            }))
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))
    }

    pub(super) fn grpc_retry(&self) -> Duration {
        Duration::from_secs(u64::from(self.grpc_retry_s.load(Ordering::Acquire)))
    }

    async fn connect(
        &self,
        config: Arc<ClientConfig>,
    ) -> Result<(Endpoint, tokio_rustls::client::TlsStream<TcpStream>), TransportError> {
        let routes = self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ordered();
        if routes.is_empty() {
            let tls = self
                .connect_route(&self.endpoint, None, config.clone())
                .await?;
            *self
                .active_endpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(self.endpoint.to_string());
            return Ok((self.endpoint.clone(), tls));
        }
        let mut error = TransportError::Timeout;
        for route in routes {
            let start = tokio::time::Instant::now();
            // Five routes fit within the minimum 10 s heartbeat interval.
            let attempt = tokio::time::timeout(
                Duration::from_millis(1500),
                self.connect_route(&route.server, route.relay.as_ref(), config.clone()),
            )
            .await
            .unwrap_or(Err(TransportError::Timeout));
            if let Some(current) = self
                .routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .list
                .iter_mut()
                .find(|r| r.config == route.config)
            {
                match &attempt {
                    Ok(_) => {
                        current.latency = Some(start.elapsed());
                        current.failed = None;
                    }
                    Err(_) => current.failed = Some(tokio::time::Instant::now()),
                }
            }
            match attempt {
                Ok(tls) => {
                    *self
                        .active_endpoint
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) = Some(route.server.to_string());
                    return Ok((route.server, tls));
                }
                Err(TransportError::PinMismatch) => return Err(TransportError::PinMismatch),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    async fn connect_route(
        &self,
        server: &Endpoint,
        relay: Option<&Proxy>,
        config: Arc<ClientConfig>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, TransportError> {
        let proxy = relay.or_else(|| self.direct_proxy(server));
        #[cfg(windows)]
        let system;
        #[cfg(windows)]
        let proxy = if proxy.is_none()
            && !bypasses(&self.no_proxy, &server.host)
            && !server.host.eq_ignore_ascii_case("localhost")
            && !server
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            system = self.system_proxy.resolve(server).await?;
            system.as_ref()
        } else {
            proxy
        };
        let tcp = match proxy {
            None => connect_tcp(&server.host, server.port)
                .await
                .map_err(|e| TransportError::Connect(e.to_string()))?,
            Some(proxy) => Self::tunnel(server, proxy, relay.is_none()).await?,
        };
        let name = ServerName::try_from(server.host.clone())
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|e| {
                if e.to_string().contains(PIN_MISMATCH) {
                    TransportError::PinMismatch
                } else {
                    TransportError::Connect(e.to_string())
                }
            })
    }

    async fn tunnel(
        server: &Endpoint,
        proxy: &Proxy,
        _forward_proxy: bool,
    ) -> Result<TcpStream, TransportError> {
        let mut tcp = connect_tcp(&proxy.host, proxy.port)
            .await
            .map_err(|e| TransportError::Connect(format!("proxy: {e}")))?;
        let request =
            proxy::connect_request(&server.host, server.port, proxy.authorization.as_deref())
                .map_err(|e| TransportError::Connect(e.to_string()))?;
        tcp.write_all(&request)
            .await
            .map_err(|e| TransportError::Connect(format!("proxy: {e}")))?;
        // Read one byte at a time until the head ends, so no tunnel byte is
        // consumed: the TLS handshake starts right after it.
        let mut head = Vec::with_capacity(256);
        loop {
            let mut byte = [0u8; 1];
            let n = tcp
                .read(&mut byte)
                .await
                .map_err(|e| TransportError::Connect(format!("proxy: {e}")))?;
            if n == 0 {
                return Err(TransportError::Connect(
                    "the proxy closed the connection".to_owned(),
                ));
            }
            head.extend_from_slice(&byte);
            match proxy::parse_reply(&head) {
                Ok(reply) if reply.is_open() => return Ok(tcp),
                #[cfg(windows)]
                Ok(reply)
                    if reply.status == 407 && _forward_proxy && proxy.authorization.is_none() =>
                {
                    // A relay is never an SSPI peer. Start a fresh, dedicated
                    // proxy connection: the initial 407 may be close-delimited.
                    drop(tcp);
                    return super::integrated_proxy::authenticate(server, proxy, &head).await;
                }
                Ok(reply) => {
                    return Err(TransportError::Connect(format!(
                        "the proxy refused the tunnel with status {}",
                        reply.status
                    )));
                }
                Err(proxy::ProxyError::Incomplete) => {}
                Err(e) => return Err(TransportError::Connect(format!("proxy: {e}"))),
            }
        }
    }
}

/// Reads a response: the head, then a body framed by `Content-Length` or by
/// the connection closing, at most `max_body` bytes.
pub(super) async fn read_response<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    max_body: usize,
) -> Result<Response, TransportError> {
    let limit = http::MAX_HEAD.saturating_add(max_body);
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let head = loop {
        match http::parse_head(&buf) {
            Ok(h) => break h,
            Err(HeadError::Incomplete) => {}
            Err(e) => return Err(TransportError::Protocol(e.to_string())),
        }
        let n = read_some(stream, &mut chunk).await?;
        if n == 0 {
            return Err(TransportError::Protocol(
                "the connection closed before the response head".to_owned(),
            ));
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    if head.transfer_encoding {
        return Err(TransportError::Protocol(
            "Transfer-Encoding is not accepted".to_owned(),
        ));
    }
    let want = match head.content_length {
        Some(len) => {
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            if len > max_body {
                return Err(TransportError::Protocol(format!(
                    "the body is larger than {max_body} bytes"
                )));
            }
            Some(head.head_len + len)
        }
        None => None,
    };
    loop {
        if want.is_some_and(|w| buf.len() >= w) {
            break;
        }
        if buf.len() > limit {
            return Err(TransportError::Protocol(format!(
                "the body is larger than {max_body} bytes"
            )));
        }
        let n = read_some(stream, &mut chunk).await?;
        if n == 0 {
            if want.is_some() {
                return Err(TransportError::Protocol(
                    "the connection closed before the body ended".to_owned(),
                ));
            }
            break;
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
    let end = want.unwrap_or(buf.len());
    let body = buf.get(head.head_len..end).unwrap_or_default().to_vec();
    if body.len() > max_body {
        return Err(TransportError::Protocol(format!(
            "the body is larger than {max_body} bytes"
        )));
    }
    Ok(Response {
        status: head.status,
        retry_after: head.retry_after,
        accepts_zstd: head.accepts_zstd,
        summary_chain: head.summary_chain,
        class_modes: head.class_modes,
        push: head.push,
        body,
    })
}

/// Reads, treating a TLS close without `close_notify` as the end of the
/// stream: the body is framed by `Content-Length` where it matters.
async fn read_some<S: AsyncRead + Unpin>(
    stream: &mut S,
    chunk: &mut [u8],
) -> Result<usize, TransportError> {
    match stream.read(chunk).await {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Err(e) => Err(TransportError::Protocol(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn concurrent_uploads_share_the_device_wire_rate() {
        let budget = UploadBudget::default();
        budget.kbps.store(8, Ordering::Release);
        let started = tokio::time::Instant::now();
        let (a, b) = tokio::join!(budget.chunk(100), budget.chunk(100));
        assert_eq!((a.unwrap(), b.unwrap()), (100, 100));
        assert!(started.elapsed() >= Duration::from_millis(200));
        budget.paused.store(true, Ordering::Release);
        assert!(matches!(
            budget.chunk(100).await,
            Err(TransportError::Deferred)
        ));
    }

    #[test]
    fn endpoints_parse_strictly() {
        assert_eq!(
            Endpoint::parse("https://palisade.example").unwrap(),
            Endpoint {
                host: "palisade.example".to_owned(),
                port: 443
            }
        );
        let e = Endpoint::parse("https://localhost:8444/").unwrap();
        assert_eq!((e.host.as_str(), e.port), ("localhost", 8444));
        assert_eq!(e.to_string(), "https://localhost:8444");
        let v6 = Endpoint::parse("https://[2001:db8::1]:9443").unwrap();
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.to_string(), "https://[2001:db8::1]:9443");
        assert_eq!(Endpoint::parse("https://[::1]").unwrap().port, 443);
        for bad in [
            "http://x",
            "https://",
            "https://x/path",
            "https://u@x",
            "https://x:0",
            "https://x:port",
            "https://x?q",
            "https://[::1",
            "https://[::1]x",
            "https://a b",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn proxies_parse_and_hide_credentials() {
        let mut p = Proxy::parse("http://proxy.corp:3128/").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.corp", 3128));
        p.authorization = Some("Basic c2VjcmV0".to_owned());
        assert!(!format!("{p:?}").contains("c2VjcmV0"));
        for bad in [
            "https://p:1",
            "http://p",
            "http://p:x",
            "http://:1",
            "http://u@p:1",
        ] {
            assert!(Proxy::parse(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn relay_auth_challenge_is_terminal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Endpoint::parse("https://origin.example:443").unwrap();
        let tls = super::super::tls::client_config(Vec::new(), None).unwrap();
        let client = Client::new(server, tls.clone(), None);
        client.configure_routes(&[CommsEndpoint {
            url: format!("http://{addr}"),
            priority: 0,
            mode: EndpointMode::Failover,
        }]);
        let peer = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Nothing listens for another connection. Accept only the expected
            // anonymous request, then refuse the tunnel as a relay would.
            drop(listener);
            let request = proxy::connect_request("origin.example", 443, None).unwrap();
            let mut received = vec![0; request.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert!(received == request);
            socket.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\n\r\n").await.unwrap();
        };
        let ((), result) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(peer, client.connect(tls))
        })
        .await
        .unwrap();
        assert!(
            matches!(result, Err(TransportError::Connect(e)) if e == "the proxy refused the tunnel with status 407")
        );
    }

    #[test]
    fn no_proxy_matches_names_and_domains() {
        let list = vec![".corp.example".to_owned(), "palisade".to_owned()];
        assert!(bypasses(&list, "srv.corp.example"));
        assert!(bypasses(&list, "corp.example"));
        assert!(bypasses(&list, "PALISADE"));
        assert!(!bypasses(&list, "notcorp.example"));
        assert!(!bypasses(&list, "palisade.other"));
        assert!(bypasses(&["*".to_owned()], "anything"));
        assert!(!bypasses(&[String::new()], "anything"));
        assert!(bypasses(&["*.corp.example".to_owned()], "a.corp.example"));
    }

    #[tokio::test]
    async fn responses_are_framed_and_bounded() {
        async fn read(bytes: &[u8], max: usize) -> Result<Response, TransportError> {
            let (mut a, mut b) = tokio::io::duplex(64 * 1024);
            a.write_all(bytes).await.unwrap();
            drop(a);
            read_response(&mut b, max).await
        }
        let r = read(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}extra", 10)
            .await
            .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"{}"[..]));
        let r = read(
            b"HTTP/1.1 429 Slow\r\nRetry-After: 7\r\n\r\nuntil close",
            64,
        )
        .await
        .unwrap();
        assert_eq!(r.retry_after, Some(7));
        assert_eq!(r.body, b"until close");
        for (bytes, max) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nshort"[..],
                64,
            ),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n", 10),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 10),
            (b"HTTP/1.1 200 OK\r\n\r\n0123456789abc", 10),
            (b"garbage\r\n\r\n", 10),
            (b"HTTP/1.1 200", 10),
        ] {
            assert!(
                matches!(read(bytes, max).await, Err(TransportError::Protocol(_))),
                "{:?}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn errors_display() {
        for e in [
            TransportError::Connect("x".to_owned()),
            TransportError::PinMismatch,
            TransportError::Protocol("x".to_owned()),
            TransportError::Timeout,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
