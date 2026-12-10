//! Connectivity diagnostics (`pal agent diag connectivity`, #239).
//!
//! For each configured endpoint, in route order, the probe reports: the DNS
//! result through the OS resolver (so overlay split DNS applies), the TCP
//! connect, the TLS handshake with the pin check, mutual TLS with the device
//! certificate, one authenticated RPC round trip (`GET /v1/trust`), and the
//! path MTU estimate from the connection's TCP maximum segment size.
//!
//! The probe never relaxes verification: it uses the same pinned verifier as
//! check-in, and a pin mismatch stops at the TLS step with
//! `transport.pin_mismatch` before any request is sent.

#![forbid(unsafe_code)]

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use palisade_policy::model::CommsEndpoint;
use palisade_proto::comms::overlay::Via;
use palisade_proto::events::Timestamp;
use palisade_proto::policy_bundle::select::Load;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::CommsConfig;
use super::identity::IdentityStore;
use super::tls::{PIN_MISMATCH, TlsOptions};
use super::transport::{Endpoint, Proxy, TransportError};
use crate::policy_cache::{PolicyCache, Protector};

/// Bound on each probe step.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(5);

/// IPv4 and TCP headers without options, added to the MSS for the MTU.
const V4_HEADERS: u32 = 40;
/// IPv6 and TCP headers without options.
const V6_HEADERS: u32 = 60;

/// One endpoint to probe.
#[derive(Clone, Debug)]
pub struct Target {
    /// The URL as configured.
    pub url: String,
    /// The server the TLS session authenticates.
    pub server: Endpoint,
    /// A relay to tunnel through, for `http://` relay endpoints.
    pub relay: Option<Proxy>,
}

impl Target {
    /// A target for a configured endpoint URL: an `https://` server, or an
    /// `http://` relay that tunnels to `primary`.
    ///
    /// # Errors
    ///
    /// The URL is neither a valid server endpoint nor a valid relay.
    pub fn parse(url: &str, primary: &Endpoint) -> Result<Self, String> {
        if url.starts_with("http://") {
            Ok(Self {
                url: url.to_owned(),
                server: primary.clone(),
                relay: Some(Proxy::parse(url)?),
            })
        } else {
            Ok(Self {
                url: url.to_owned(),
                server: Endpoint::parse(url)?,
                relay: None,
            })
        }
    }

    /// The route kind: a relay, or overlay/direct from the resolved address.
    fn via(&self, resolved: Option<IpAddr>) -> Option<Via> {
        if self.relay.is_some() {
            return Some(Via::Relay);
        }
        resolved.map(Via::of_source)
    }
}

/// Outcome of one probe step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum Step {
    /// Succeeded.
    Ok {
        /// What was found, for example the resolved addresses.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// Elapsed milliseconds.
        ms: u64,
    },
    /// Failed; later steps were skipped.
    Failed {
        /// Why. `transport.pin_mismatch` for a server outside the pins.
        error: String,
    },
    /// Not run, because an earlier step failed or it does not apply.
    Skipped,
}

impl Step {
    fn ok(detail: Option<String>, started: Instant) -> Self {
        Self::Ok {
            detail,
            ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn failed(error: impl Into<String>) -> Self {
        Self::Failed {
            error: error.into(),
        }
    }

    /// Whether the step succeeded.
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }
}

/// The result for one endpoint.
#[derive(Clone, Debug, Serialize)]
pub struct EndpointReport {
    /// The URL as configured.
    pub url: String,
    /// `direct`, `overlay` or `relay`, once known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<Via>,
    /// DNS resolution through the OS resolver.
    pub dns: Step,
    /// TCP connect (to the relay for relayed endpoints).
    pub tcp: Step,
    /// TLS handshake and certificate pin check.
    pub tls: Step,
    /// Whether the server accepted the device certificate.
    pub mtls: Step,
    /// One authenticated request round trip.
    pub rpc: Step,
    /// Path MTU estimate from the TCP maximum segment size, when the OS
    /// reports it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_mtu: Option<u32>,
}

impl EndpointReport {
    fn new(url: &str) -> Self {
        Self {
            url: url.to_owned(),
            via: None,
            dns: Step::Skipped,
            tcp: Step::Skipped,
            tls: Step::Skipped,
            mtls: Step::Skipped,
            rpc: Step::Skipped,
            path_mtu: None,
        }
    }

    /// Whether every step that ran succeeded and the RPC completed.
    #[must_use]
    pub fn reachable(&self) -> bool {
        self.rpc.is_ok()
    }
}

/// The whole report.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// One entry per endpoint, in route order.
    pub endpoints: Vec<EndpointReport>,
}

impl Report {
    /// Exit code: 0 when the first endpoint is fully reachable, 1 when only
    /// a fallback is, 3 when none is.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.endpoints.iter().position(EndpointReport::reachable) {
            Some(0) => 0,
            Some(_) => 1,
            None => 3,
        }
    }

    /// Human-readable table.
    #[must_use]
    pub fn render_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();
        for e in &self.endpoints {
            let via = e.via.map_or("-", Via::as_str);
            let _ = writeln!(out, "{} (via {via})", e.url);
            for (name, step) in [
                ("dns", &e.dns),
                ("tcp", &e.tcp),
                ("tls", &e.tls),
                ("mtls", &e.mtls),
                ("rpc", &e.rpc),
            ] {
                let line = match step {
                    Step::Ok { detail, ms } => match detail {
                        Some(d) => format!("ok   {ms} ms  {d}"),
                        None => format!("ok   {ms} ms"),
                    },
                    Step::Failed { error } => format!("FAIL {error}"),
                    Step::Skipped => "skip".to_owned(),
                };
                let _ = writeln!(out, "  {name:<5}{line}");
            }
            match e.path_mtu {
                Some(mtu) => {
                    let _ = writeln!(out, "  mtu  {mtu} (estimate)");
                }
                None => {
                    let _ = writeln!(out, "  mtu  unknown");
                }
            }
        }
        out
    }
}

/// Probes each target in order with `tls`, the same pinned client
/// configuration check-in uses (with the device certificate when enrolled).
pub async fn probe(targets: &[Target], tls: Arc<ClientConfig>) -> Report {
    let mut endpoints = Vec::with_capacity(targets.len());
    for target in targets {
        endpoints.push(probe_one(target, Arc::clone(&tls)).await);
    }
    Report { endpoints }
}

/// The endpoints check-in would try, in priority order: the signed policy's
/// `comms.endpoints` when it has any, otherwise `primary`. Entries that do
/// not parse are reported, not dropped.
#[must_use]
pub fn plan(primary: &Endpoint, configured: &[CommsEndpoint]) -> Vec<Result<Target, String>> {
    if configured.is_empty() {
        return vec![Ok(Target {
            url: primary.to_string(),
            server: primary.clone(),
            relay: None,
        })];
    }
    let mut sorted: Vec<&CommsEndpoint> = configured.iter().collect();
    sorted.sort_by_key(|e| e.priority);
    sorted
        .into_iter()
        .map(|e| Target::parse(&e.url, primary).map_err(|why| format!("{}: {why}", e.url)))
        .collect()
}

/// Probes a [`plan`]: invalid entries become failed rows.
pub async fn probe_plan(plan: &[Result<Target, String>], tls: Arc<ClientConfig>) -> Report {
    let mut endpoints = Vec::with_capacity(plan.len());
    for entry in plan {
        endpoints.push(match entry {
            Ok(target) => probe_one(target, Arc::clone(&tls)).await,
            Err(why) => {
                let url = why.split_once(": ").map_or(why.as_str(), |(u, _)| u);
                let mut report = EndpointReport::new(url);
                report.dns = Step::failed(format!("invalid endpoint: {why}"));
                report
            }
        });
    }
    Report { endpoints }
}

/// Runs the probe from local state: the enrolled identity (or, before
/// enrolment, the install-time server and CA pin) and the signed policy's
/// endpoints. `protector` unseals the identity.
///
/// # Errors
///
/// No server is configured, or the identity cannot be read.
pub async fn run(
    comms: &CommsConfig,
    protector: Box<dyn Protector>,
    cache: Option<&PolicyCache>,
    now: Timestamp,
) -> Result<Report, String> {
    let options = TlsOptions {
        crypto_profile: comms.crypto_profile,
        trust_mode: comms.trust_mode,
        os_roots: None,
    };
    let store = IdentityStore::new(&comms.data_dir, protector);
    let identity = store
        .load()
        .map_err(|e| format!("cannot read the device identity: {e}"))?;
    let (primary, tls) = match (identity, &comms.bootstrap) {
        (Some(identity), _) => {
            let primary = Endpoint::parse(&identity.checkin_url)?;
            let (_, set) = super::anchor_of(&identity, now).map_err(|e| e.to_string())?;
            let trust = Arc::new(arc_swap::ArcSwap::from_pointee(set));
            let shared = super::tls::SharedClientIdentity::new_device(
                identity.chain.clone(),
                identity.key.clone(),
            );
            let tls = super::tls::enrolled_config_with_options(trust, shared, &options)?;
            (primary, tls)
        }
        (None, Some((server, pin))) => (
            server.clone(),
            super::tls::client_config_with_options(vec![*pin], None, &options)?,
        ),
        (None, None) => {
            return Err("not enrolled, and no server or CA pin is configured".to_owned());
        }
    };
    let configured = cache.map(configured_endpoints).unwrap_or_default();
    Ok(probe_plan(&plan(&primary, &configured), tls).await)
}

/// `comms.endpoints` from the active signed policy, as check-in reads it.
fn configured_endpoints(cache: &PolicyCache) -> Vec<CommsEndpoint> {
    let current = cache.current();
    if !matches!(
        current.load(),
        Load::Active { signed: true, .. } | Load::Previous(_)
    ) {
        return Vec::new();
    }
    current
        .policy()
        .policy()
        .document()
        .policy
        .settings
        .comms
        .as_ref()
        .map(|c| c.endpoints.clone())
        .unwrap_or_default()
}

/// [`run`] with the installed configuration, the platform protector and the
/// configured policy cache, for `palisade-agent --diag-connectivity`.
///
/// # Errors
///
/// As [`run`], or the installed configuration is unreadable.
pub async fn run_installed(
    config: &crate::config::AgentConfig,
    now: Timestamp,
) -> Result<Report, String> {
    let var = |k: &str| std::env::var(k).ok();
    let comms = super::host_config(config, &var, &super::installed_transport)?
        .ok_or_else(|| "comms are disabled: offline, or no server is configured".to_owned())?;
    #[cfg(windows)]
    let protector = crate::policy_cache::protect::platform();
    #[cfg(not(windows))]
    let protector: Box<dyn Protector> = Box::new(
        crate::policy_cache::MemoryProtector::new()
            .map_err(|e| format!("cannot initialise the protector: {e}"))?,
    );
    let cache = crate::admin::open_configured_policy_cache(Some(&comms.data_dir), now, config).ok();
    run(&comms, protector, cache.as_ref(), now).await
}

async fn probe_one(target: &Target, tls: Arc<ClientConfig>) -> EndpointReport {
    let mut report = EndpointReport::new(&target.url);
    let (host, port) = match &target.relay {
        Some(relay) => (relay.host.as_str(), relay.port),
        None => (target.server.host.as_str(), target.server.port),
    };

    let started = Instant::now();
    let addrs = match tokio::time::timeout(STEP_TIMEOUT, resolve(host, port)).await {
        Ok(Ok(addrs)) if !addrs.is_empty() => addrs,
        Ok(Ok(_)) => {
            report.dns = Step::failed("no addresses");
            return report;
        }
        Ok(Err(e)) => {
            report.dns = Step::failed(e.to_string());
            return report;
        }
        Err(_) => {
            report.dns = Step::failed("timed out");
            return report;
        }
    };
    let listed = addrs
        .iter()
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    report.dns = Step::ok(Some(listed), started);

    let started = Instant::now();
    let mut tcp = None;
    let mut last_error = String::from("no address answered");
    for addr in &addrs {
        match tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_error = format!("{addr}: {e}"),
            Err(_) => last_error = format!("{addr}: timed out"),
        }
    }
    let Some(mut tcp) = tcp else {
        report.tcp = Step::failed(last_error);
        return report;
    };
    let peer = tcp.peer_addr().ok();
    report.via = target.via(peer.map(|p| p.ip()));
    report.path_mtu = peer.and_then(|p| path_mtu(&tcp, p));
    report.tcp = Step::ok(peer.map(|p| p.to_string()), started);

    if let Some(relay) = &target.relay {
        let started = Instant::now();
        match tokio::time::timeout(STEP_TIMEOUT, tunnel(tcp, &target.server, relay)).await {
            Ok(Ok(stream)) => {
                tcp = stream;
                report.tcp = Step::ok(
                    Some(format!(
                        "{} via relay {}",
                        target.server,
                        peer.map(|p| p.to_string()).unwrap_or_default()
                    )),
                    started,
                );
            }
            Ok(Err(e)) => {
                report.tcp = Step::failed(e.to_string());
                return report;
            }
            Err(_) => {
                report.tcp = Step::failed("relay tunnel timed out");
                return report;
            }
        }
    }

    let started = Instant::now();
    let name = match ServerName::try_from(target.server.host.clone()) {
        Ok(n) => n,
        Err(e) => {
            report.tls = Step::failed(e.to_string());
            return report;
        }
    };
    let mut config = (*tls).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let has_identity = config.client_auth_cert_resolver.has_certs();
    let mut stream = match tokio::time::timeout(
        STEP_TIMEOUT,
        TlsConnector::from(Arc::new(config)).connect(name, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let text = e.to_string();
            report.tls = Step::failed(if text.contains(PIN_MISMATCH) {
                PIN_MISMATCH.to_owned()
            } else {
                text
            });
            return report;
        }
        Err(_) => {
            report.tls = Step::failed("handshake timed out");
            return report;
        }
    };
    let version = stream
        .get_ref()
        .1
        .protocol_version()
        .map(|v| format!("{v:?}, pin ok"));
    report.tls = Step::ok(version, started);

    if !has_identity {
        report.mtls = Step::failed("not enrolled: no device certificate");
        return report;
    }

    // With TLS 1.3 the server checks the client certificate after the
    // handshake, so a refused certificate shows up as a refused request.
    let started = Instant::now();
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: palisade-agent/{} diag\r\n\r\n",
        palisade_proto::comms::PATH_TRUST,
        target.server.authority(),
        env!("CARGO_PKG_VERSION")
    );
    let exchange = async {
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        stream
            .flush()
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        super::transport::read_response(&mut stream, palisade_proto::comms::MAX_ENROL_RESPONSE)
            .await
    };
    match tokio::time::timeout(STEP_TIMEOUT, exchange).await {
        Ok(Ok(response)) if (200..300).contains(&response.status) => {
            report.mtls = Step::ok(Some("device certificate accepted".to_owned()), started);
            report.rpc = Step::ok(
                Some(format!(
                    "{} {}",
                    palisade_proto::comms::PATH_TRUST,
                    response.status
                )),
                started,
            );
        }
        Ok(Ok(response)) if matches!(response.status, 401 | 403) => {
            report.mtls = Step::failed(format!(
                "the server refused the device certificate ({})",
                response.status
            ));
        }
        Ok(Ok(response)) => {
            report.mtls = Step::ok(None, started);
            report.rpc = Step::failed(format!("status {}", response.status));
        }
        Ok(Err(e)) => report.mtls = Step::failed(e.to_string()),
        Err(_) => report.mtls = Step::failed("request timed out"),
    }
    report
}

/// Resolves through the OS resolver, as check-in does.
async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

async fn tunnel(
    tcp: TcpStream,
    server: &Endpoint,
    relay: &Proxy,
) -> Result<TcpStream, TransportError> {
    use palisade_proto::comms::proxy;
    use tokio::io::AsyncReadExt as _;
    let mut tcp = tcp;
    let request = proxy::connect_request(&server.host, server.port, relay.authorization.as_deref())
        .map_err(|e| TransportError::Connect(e.to_string()))?;
    tcp.write_all(&request)
        .await
        .map_err(|e| TransportError::Connect(format!("relay: {e}")))?;
    let mut head = Vec::with_capacity(256);
    loop {
        let mut byte = [0u8; 1];
        let n = tcp
            .read(&mut byte)
            .await
            .map_err(|e| TransportError::Connect(format!("relay: {e}")))?;
        if n == 0 {
            return Err(TransportError::Connect(
                "the relay closed the connection".to_owned(),
            ));
        }
        head.extend_from_slice(&byte);
        match proxy::parse_reply(&head) {
            Ok(reply) if reply.is_open() => return Ok(tcp),
            Ok(reply) => {
                return Err(TransportError::Connect(format!(
                    "the relay refused the tunnel with status {}",
                    reply.status
                )));
            }
            Err(proxy::ProxyError::Incomplete) => {}
            Err(e) => return Err(TransportError::Connect(format!("relay: {e}"))),
        }
    }
}

/// The path MTU implied by the connection's maximum segment size.
#[cfg(unix)]
fn path_mtu(tcp: &TcpStream, peer: SocketAddr) -> Option<u32> {
    let mss = socket2::SockRef::from(tcp).tcp_mss().ok()?;
    mtu_from_mss(mss, peer.is_ipv4())
}

/// The OS does not report the negotiated segment size here.
#[cfg(not(unix))]
fn path_mtu(_tcp: &TcpStream, _peer: SocketAddr) -> Option<u32> {
    None
}

/// MTU from an MSS: the segment plus IP and TCP headers.
#[must_use]
pub fn mtu_from_mss(mss: u32, ipv4: bool) -> Option<u32> {
    (mss > 0).then(|| mss + if ipv4 { V4_HEADERS } else { V6_HEADERS })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mtu_adds_ip_and_tcp_headers() {
        assert_eq!(mtu_from_mss(1240, true), Some(1280));
        assert_eq!(mtu_from_mss(1220, false), Some(1280));
        assert_eq!(mtu_from_mss(1380, true), Some(1420));
        assert_eq!(mtu_from_mss(0, true), None);
    }

    #[test]
    fn targets_parse_servers_and_relays() {
        let primary = Endpoint::parse("https://palisade-server.overlay.test:8444").unwrap();
        let direct = Target::parse("https://100.64.0.7:8444", &primary).unwrap();
        assert!(direct.relay.is_none());
        assert_eq!(direct.server.host, "100.64.0.7");
        assert_eq!(
            direct.via(Some("100.64.0.7".parse().unwrap())),
            Some(Via::Overlay)
        );
        let relay = Target::parse("http://relay.lab.test:3128", &primary).unwrap();
        assert_eq!(relay.server, primary);
        assert_eq!(
            relay.via(Some("192.0.2.1".parse().unwrap())),
            Some(Via::Relay)
        );
        assert!(Target::parse("ftp://x", &primary).is_err());
    }

    #[test]
    fn plan_orders_by_priority_and_keeps_invalid_entries() {
        use palisade_policy::model::EndpointMode;
        let primary = Endpoint::parse("https://palisade-server.overlay.test:8444").unwrap();
        let only = plan(&primary, &[]);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].as_ref().unwrap().server, primary);
        let ep = |url: &str, priority| CommsEndpoint {
            url: url.to_owned(),
            priority,
            mode: EndpointMode::default(),
        };
        let planned = plan(
            &primary,
            &[
                ep("http://relay.lab.test:3128", 2),
                ep("https://palisade.example.test", 1),
                ep("https://100.64.0.7:8444", 0),
                ep("gopher://nope", 3),
            ],
        );
        let urls: Vec<_> = planned
            .iter()
            .map(|p| p.as_ref().map(|t| t.url.as_str()).unwrap_or("invalid"))
            .collect();
        assert_eq!(
            urls,
            [
                "https://100.64.0.7:8444",
                "https://palisade.example.test",
                "http://relay.lab.test:3128",
                "invalid"
            ]
        );
    }

    #[test]
    fn exit_code_prefers_the_first_endpoint() {
        let ok = |url: &str| EndpointReport {
            rpc: Step::Ok {
                detail: None,
                ms: 1,
            },
            ..EndpointReport::new(url)
        };
        let bad = EndpointReport::new;
        let r = |endpoints| Report { endpoints };
        assert_eq!(r(vec![ok("a"), bad("b")]).exit_code(), 0);
        assert_eq!(r(vec![bad("a"), ok("b")]).exit_code(), 1);
        assert_eq!(r(vec![bad("a"), bad("b")]).exit_code(), 3);
        assert_eq!(r(vec![]).exit_code(), 3);
        let text = r(vec![ok("https://a")]).render_text();
        assert!(text.contains("https://a (via -)"), "{text}");
        assert!(text.contains("rpc  ok"), "{text}");
        assert!(text.contains("dns  skip"), "{text}");
        assert!(text.contains("mtu  unknown"), "{text}");
    }

    #[test]
    fn steps_serialise_with_a_status_tag() {
        assert_eq!(
            serde_json::to_value(Step::failed(PIN_MISMATCH)).unwrap(),
            serde_json::json!({"status": "failed", "error": "transport.pin_mismatch"})
        );
        assert_eq!(
            serde_json::to_value(Step::Skipped).unwrap(),
            serde_json::json!({"status": "skipped"})
        );
    }
}
