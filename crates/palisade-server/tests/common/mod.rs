//! Shared fixtures: a throwaway CA, server and client certificates, config
//! files, and a minimal HTTP/1.1-over-TLS client.

#![allow(dead_code, missing_docs, clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

pub mod x509;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509::{Ca, Usage};

/// A benign test hash explicitly labelled as a mandatory catalogue deny.
pub fn fixture_indicator(hash: &str) -> palisade_server::catalogue::Catalogue {
    palisade_server::catalogue::Catalogue::from_json(&serde_json::json!({
        "format":"palisade.catalogue.v1","version":"1.0.0","date":"2026-11-29",
        "entries":[{"id":"org.example.indicator","name":"Benign indicator fixture","vendor":"Example",
        "category":"known_malicious","identification":{"deny_hashes":[hash]},
        "recommended_rules":["deny_hash"],"unassessed":true,"references":["https://example.org/fixture"]}]
    }).to_string()).unwrap()
}

pub struct Pki {
    pub dir: PathBuf,
    pub ca_pem: String,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub agent_ca: PathBuf,
    pub client_cert_pem: String,
    pub client_key_pem: String,
    pub other_client_cert_pem: String,
    pub other_client_key_pem: String,
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fresh directory under the system temp dir.
pub fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "palisade-server-it-{}-{tag}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn write_secret(path: &Path, contents: &str) {
    use std::io::Write as _;
    let _ = std::fs::remove_file(path);
    palisade_server::secret::create_secret_file(path)
        .unwrap()
        .write_all(contents.as_bytes())
        .unwrap();
}

/// A CA, a server certificate for `server_sans`, an agent CA with one
/// client certificate, and a client certificate from an unrelated CA.
pub fn pki(tag: &str, server_sans: &[&str]) -> Pki {
    let dir = temp_dir(tag);
    let server_ca = Ca::new("test server CA");
    let (server_cert, server_key) = server_ca.issue(server_sans, Usage::Server);
    let agent_ca = Ca::new("test agent CA");
    let (client_cert, client_key) = agent_ca.issue(&["agent-1"], Usage::Client);
    let rogue_ca = Ca::new("unrelated CA");
    let (other_cert, other_key) = rogue_ca.issue(&["agent-x"], Usage::Client);

    let server_cert_path = dir.join("server.crt");
    std::fs::write(&server_cert_path, &server_cert).unwrap();
    let server_key_path = dir.join("server.key");
    write_secret(&server_key_path, &server_key);
    let agent_ca_path = dir.join("agent-ca.crt");
    std::fs::write(&agent_ca_path, agent_ca.pem()).unwrap();
    Pki {
        ca_pem: server_ca.pem(),
        dir,
        server_cert: server_cert_path,
        server_key: server_key_path,
        agent_ca: agent_ca_path,
        client_cert_pem: client_cert,
        client_key_pem: client_key,
        other_client_cert_pem: other_cert,
        other_client_key_pem: other_key,
    }
}

/// A free TCP port on loopback, reserved for this process until it exits.
pub fn free_port() -> u16 {
    let [port] = free_ports::<1>();
    port
}

/// `N` distinct free TCP ports on loopback, reserved for this process until
/// it exits. No other test gets them, in this process or another.
///
/// Asking the OS for port 0 and closing the socket does not reserve
/// anything: before the server under test binds the port, the OS can give it
/// to another test process, which then holds it for longer than the server's
/// test waits. So the ports come from below the range the OS hands out
/// (Linux starts at 32768, others at 49152), in blocks that one process
/// claims with a file lock.
pub fn free_ports<const N: usize>() -> [u16; N] {
    let mut ports = PORTS.lock().unwrap_or_else(PoisonError::into_inner);
    std::array::from_fn(|_| ports.next_free())
}

const FIRST_PORT: u16 = 20_000;
const BLOCK: u16 = 100;
const BLOCKS: u16 = 120;

static PORTS: Mutex<ReservedPorts> = Mutex::new(ReservedPorts {
    locks: Vec::new(),
    left: 0..0,
});

struct ReservedPorts {
    /// The lock of every block taken. The OS releases them at exit.
    locks: Vec<std::fs::File>,
    /// What is left of the newest block.
    left: std::ops::Range<u16>,
}

impl ReservedPorts {
    fn next_free(&mut self) -> u16 {
        loop {
            let Some(port) = self.left.next() else {
                self.take_block();
                continue;
            };
            // Something other than these tests may listen here.
            if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
    }

    fn take_block(&mut self) {
        let dir = std::env::temp_dir().join("palisade-test-ports");
        std::fs::create_dir_all(&dir).unwrap();
        let start = u16::try_from(std::process::id() % u32::from(BLOCKS)).unwrap();
        for i in 0..BLOCKS {
            let block = (start + i) % BLOCKS;
            let lock = std::fs::File::create(dir.join(format!("{block}.lock"))).unwrap();
            // Fails for a block this process already holds, too.
            if lock.try_lock().is_ok() {
                self.locks.push(lock);
                let first = FIRST_PORT + block * BLOCK;
                self.left = first..first + BLOCK;
                return;
            }
        }
        panic!("every block of test ports is taken; see {}", dir.display());
    }
}

/// Builds a client config trusting the test server CA.
pub fn client_config(
    pki: &Pki,
    versions: &[&'static SupportedProtocolVersion],
    client_cert: Option<(&str, &str)>,
    alpn: &[&[u8]],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.ca_pem.as_bytes()).unwrap())
        .unwrap();
    let provider = Arc::new(palisade_server::tls::ring_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots);
    let mut cfg = match client_cert {
        None => builder.with_no_client_auth(),
        Some((cert, key)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap(),
    };
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

pub async fn connect(
    cfg: Arc<ClientConfig>,
    addr: SocketAddr,
    name: &str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(name.to_owned()).unwrap();
    TlsConnector::from(cfg).connect(name, tcp).await
}

pub struct HttpResponse {
    pub status: u16,
    pub head: String,
    pub body: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim().to_owned())
        })
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or(serde_json::Value::Null)
    }
}

/// Sends one raw HTTP/1.1 request (with `Connection: close`) and reads the
/// whole response. Handles `Content-Length` bodies only.
pub async fn http1(stream: &mut TlsStream<TcpStream>, request: &[u8]) -> HttpResponse {
    stream.write_all(request).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf).await;
    parse_response(&buf)
}

pub fn parse_response(buf: &[u8]) -> HttpResponse {
    let text = String::from_utf8_lossy(buf).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    HttpResponse {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

pub async fn grpc_client(
    mtls: &ClientConfig,
    agent: u16,
) -> palisade_proto::comms::grpc::agent_service_client::AgentServiceClient<tonic::transport::Channel>
{
    let mut config = mtls.clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);
    let endpoint =
        tonic::transport::Endpoint::from_shared(format!("https://localhost:{agent}")).unwrap();
    let conn = endpoint
        .connect_with_connector(tower::service_fn(move |_| {
            let config = config.clone();
            async move {
                let stream = connect(config, ([127, 0, 0, 1], agent).into(), "localhost").await?;
                assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .unwrap();
    palisade_proto::comms::grpc::agent_service_client::AgentServiceClient::new(conn)
}

pub fn get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Writes a config file and returns its path.
pub fn write_config(pki: &Pki, body: &str) -> PathBuf {
    let text = format!(
        "[tls]\ncert_file = {:?}\nkey_file = {:?}\n{body}",
        pki.server_cert.display().to_string(),
        pki.server_key.display().to_string()
    );
    let path = pki.dir.join("server.toml");
    std::fs::write(&path, text).unwrap();
    path
}

#[cfg(test)]
mod port_tests {
    /// Regression test: a port must stay reserved after the call that chose
    /// it. When it did not, another test could take it before the server
    /// under test bound it, and the server never became ready.
    #[test]
    fn free_ports_are_never_handed_out_twice() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..100 {
            for port in super::free_ports::<3>() {
                assert!(seen.insert(port), "{port} was handed out twice");
                // Below every range the OS picks from for port 0.
                assert!(port < 32_768, "{port}");
            }
        }
    }
}
