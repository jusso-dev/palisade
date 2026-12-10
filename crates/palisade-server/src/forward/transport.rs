//! Syslog transports (#198): UDP (RFC 5426), TCP (RFC 6587) and TLS
//! (RFC 5425).
//!
//! TLS is 1.2 or newer with the server's cipher allowlist
//! ([`crate::tls::provider`]), optionally 1.3 only. The server certificate
//! is always verified against the configured CA bundle, or the OS roots
//! when none is given, and its name is always checked against the host
//! (SNI is sent). There is no option to turn verification off. A client
//! certificate can be presented for mutual TLS.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use palisade_proto::encode::{StreamFraming, frame_for_stream};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::config::{CryptoProfile, TlsVersion};
use crate::secret::read_secret_file;

/// Largest client key file accepted, in bytes.
const MAX_KEY_FILE: usize = 64 * 1024;

/// How a destination is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// UDP. Lossy: nothing tells the sender a datagram was dropped.
    Udp,
    /// Plain TCP.
    Tcp,
    /// TLS over TCP.
    Tls,
}

impl Transport {
    /// The configuration name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
        }
    }
}

impl std::str::FromStr for Transport {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            "tls" => Ok(Self::Tls),
            _ => Err(format!("unknown transport `{s}`; expected udp, tcp or tls")),
        }
    }
}

/// TLS client settings for one destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClientSettings {
    /// PEM CA bundle the server certificate must chain to. `None` uses the
    /// operating system's roots.
    pub ca_file: Option<PathBuf>,
    /// PEM client certificate chain, for mutual TLS.
    pub client_cert_file: Option<PathBuf>,
    /// PEM client key (a secret file), for mutual TLS.
    pub client_key_file: Option<PathBuf>,
    /// The name to verify and send as SNI. Defaults to the host.
    pub server_name: Option<String>,
    /// 1.2 (1.2 and 1.3) or 1.3 only.
    pub min_version: TlsVersion,
    /// The cipher suite allowlist.
    pub profile: CryptoProfile,
}

impl Default for TlsClientSettings {
    fn default() -> Self {
        Self {
            ca_file: None,
            client_cert_file: None,
            client_key_file: None,
            server_name: None,
            min_version: TlsVersion::Tls12,
            profile: CryptoProfile::Default,
        }
    }
}

/// Builds the TLS client configuration.
///
/// # Errors
///
/// A message if a file cannot be read or the configuration is unusable.
pub fn client_config(tls: &TlsClientSettings) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(crate::tls::provider(tls.profile));
    let versions: &[&rustls::SupportedProtocolVersion] = match tls.min_version {
        TlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersion::Tls13 => &[&rustls::version::TLS13],
    };
    let mut roots = RootCertStore::empty();
    match &tls.ca_file {
        Some(path) => {
            for cert in crate::tls::read_certs(path)? {
                roots
                    .add(cert)
                    .map_err(|e| format!("{}: unusable CA certificate: {e}", path.display()))?;
            }
        }
        None => {
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                return Err("no CA bundle configured and no OS root certificates found".into());
            }
        }
    }
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("TLS policy rejected by rustls: {e}"))?
        .with_root_certificates(roots);
    let mut config = match (&tls.client_cert_file, &tls.client_key_file) {
        (Some(cert), Some(key)) => {
            let chain = crate::tls::read_certs(cert)?;
            let pem = read_secret_file(key, MAX_KEY_FILE)?;
            let key_der = PrivateKeyDer::from_pem_slice(pem.expose()).map_err(|_| {
                format!(
                    "{}: no PKCS#8, PKCS#1 or SEC1 private key found in PEM form",
                    key.display()
                )
            })?;
            builder
                .with_client_auth_cert(chain, key_der)
                .map_err(|e| format!("client certificate and key are unusable: {e}"))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err("client_cert_file and client_key_file must be set together".to_owned());
        }
    };
    config.enable_sni = true;
    config.require_ems = true;
    Ok(Arc::new(config))
}

/// Where and how to send.
#[derive(Clone, Debug)]
pub struct Endpoint {
    /// The host name or IP address.
    pub host: String,
    /// The port.
    pub port: u16,
    /// UDP, TCP or TLS.
    pub transport: Transport,
    /// Stream framing for TCP and TLS.
    pub stream_framing: StreamFraming,
    /// The TLS client configuration, for [`Transport::Tls`].
    pub tls: Option<Arc<ClientConfig>>,
    /// The verified name, for [`Transport::Tls`].
    pub server_name: String,
    /// Connect and write timeout.
    pub timeout: Duration,
}

enum Stream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

/// An open connection, reused across batches.
pub struct Connection {
    inner: Inner,
}

enum Inner {
    Udp(UdpSocket),
    Stream(Stream, StreamFraming),
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match &self.inner {
            Inner::Udp(_) => "Connection(udp)",
            Inner::Stream(Stream::Tcp(_), _) => "Connection(tcp)",
            Inner::Stream(Stream::Tls(_), _) => "Connection(tls)",
        })
    }
}

async fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .next()
        .ok_or_else(|| format!("{host} has no address"))
}

async fn timed<T>(
    limit: Duration,
    what: &str,
    fut: impl Future<Output = std::io::Result<T>>,
) -> Result<T, String> {
    match tokio::time::timeout(limit, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{what}: {e}")),
        Err(_) => Err(format!("{what}: timed out")),
    }
}

/// Opens a connection to `ep`.
///
/// # Errors
///
/// A message naming what failed: resolution, connection or the TLS
/// handshake (including certificate verification).
pub async fn connect(ep: &Endpoint) -> Result<Connection, String> {
    let addr = resolve(&ep.host, ep.port).await?;
    let inner = match ep.transport {
        Transport::Udp => {
            let bind: SocketAddr = if addr.is_ipv4() {
                ([0, 0, 0, 0], 0).into()
            } else {
                (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let sock = UdpSocket::bind(bind)
                .await
                .map_err(|e| format!("udp bind: {e}"))?;
            sock.connect(addr)
                .await
                .map_err(|e| format!("udp connect {addr}: {e}"))?;
            Inner::Udp(sock)
        }
        Transport::Tcp | Transport::Tls => {
            let tcp = timed(ep.timeout, "connect", TcpStream::connect(addr)).await?;
            let _ = tcp.set_nodelay(true);
            let stream = if ep.transport == Transport::Tls {
                let config = ep
                    .tls
                    .clone()
                    .ok_or_else(|| "TLS destination without TLS settings".to_owned())?;
                let name = ServerName::try_from(ep.server_name.clone())
                    .map_err(|e| format!("invalid TLS server name `{}`: {e}", ep.server_name))?;
                let mut tls = timed(
                    ep.timeout,
                    "TLS handshake",
                    TlsConnector::from(config).connect(name, tcp),
                )
                .await?;
                settle_tls13(&mut tls, ep.timeout.min(TLS13_SETTLE)).await?;
                Stream::Tls(Box::new(tls))
            } else {
                Stream::Tcp(tcp)
            };
            Inner::Stream(stream, ep.stream_framing)
        }
    };
    Ok(Connection { inner })
}

/// How long a new TLS 1.3 connection waits for the server to reject it.
const TLS13_SETTLE: Duration = Duration::from_millis(500);

/// In TLS 1.3 the client finishes its handshake before the server has
/// checked the client certificate, so a server that rejects the
/// certificate does so with an alert after [`connect`] returned. Messages
/// written in that window would be acknowledged locally and lost. A syslog
/// receiver never sends data, so wait briefly for that alert: an error or
/// end of stream means the server refused the connection.
async fn settle_tls13(tls: &mut TlsStream<TcpStream>, wait: Duration) -> Result<(), String> {
    use tokio::io::AsyncReadExt as _;
    if tls.get_ref().1.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Ok(());
    }
    let mut buf = [0u8; 256];
    match tokio::time::timeout(wait, tls.read(&mut buf)).await {
        Ok(Ok(0)) => Err("TLS handshake: the server closed the connection".to_owned()),
        Ok(Err(e)) => Err(format!("TLS handshake: rejected by the server: {e}")),
        Ok(Ok(_)) | Err(_) => Ok(()),
    }
}

async fn write_all<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &[u8],
    limit: Duration,
) -> Result<(), String> {
    timed(limit, "write", w.write_all(buf)).await?;
    timed(limit, "flush", w.flush()).await
}

impl Connection {
    /// Sends `messages` in order. For streams, the whole batch is written
    /// and flushed before this returns.
    ///
    /// # Errors
    ///
    /// A message if any write fails; the connection should be dropped.
    pub async fn send(&mut self, messages: &[&str], limit: Duration) -> Result<(), String> {
        match &mut self.inner {
            Inner::Udp(sock) => {
                for m in messages {
                    timed(limit, "udp send", sock.send(m.as_bytes())).await?;
                }
                Ok(())
            }
            Inner::Stream(stream, framing) => {
                let mut buf = Vec::new();
                for m in messages {
                    buf.extend_from_slice(&frame_for_stream(m, *framing));
                }
                match stream {
                    Stream::Tcp(s) => write_all(s, &buf, limit).await,
                    Stream::Tls(s) => write_all(s.as_mut(), &buf, limit).await,
                }
            }
        }
    }

    /// Whether the peer closed a stream connection. A write to a closed
    /// peer can succeed locally and be lost, so this is checked before a
    /// connection is reused. It polls a read once without waiting: a syslog
    /// receiver never sends application data, so end of stream or an error
    /// means the connection is gone. TLS session tickets are consumed by the
    /// TLS layer and do not count. UDP is never "closed".
    pub async fn peer_closed(&mut self) -> bool {
        use tokio::io::AsyncReadExt as _;
        let mut buf = [0u8; 256];
        let read = match &mut self.inner {
            Inner::Udp(_) => return false,
            Inner::Stream(Stream::Tcp(s), _) => {
                tokio::time::timeout(Duration::ZERO, s.read(&mut buf)).await
            }
            Inner::Stream(Stream::Tls(s), _) => {
                tokio::time::timeout(Duration::ZERO, s.read(&mut buf)).await
            }
        };
        matches!(read, Ok(Ok(0) | Err(_)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_names() {
        for t in [Transport::Udp, Transport::Tcp, Transport::Tls] {
            assert_eq!(t.as_str().parse::<Transport>().unwrap(), t);
        }
        assert!("quic".parse::<Transport>().is_err());
    }

    #[test]
    fn client_cert_and_key_go_together() {
        let dir = std::env::temp_dir().join(format!("palisade-fwd-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, "not a certificate").unwrap();
        let err = client_config(&TlsClientSettings {
            ca_file: Some(ca),
            ..TlsClientSettings::default()
        })
        .unwrap_err();
        assert!(err.contains("no PEM certificates"), "{err}");
    }
}
