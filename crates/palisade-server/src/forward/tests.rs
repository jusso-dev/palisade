//! Loopback tests of syslog output (#198): every transport, framing and
//! encoding against a receiver on 127.0.0.1, TLS with mutual
//! authentication, TLS failures that must fail, and an outage with a
//! restart in the middle that must lose nothing and keep the order.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use palisade_proto::encode::{EncodeOptions, Encoding, Filter, Framing, StreamFraming};
use palisade_proto::events::{Category, DnsName, Event, HostId, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::{Clock, FixedClock, SystemClock};
use palisade_proto::syslog::{SyslogPayload, parse_syslog};
use tokio::io::BufReader;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use super::transport::{TlsClientSettings, Transport};
use super::*;
use crate::config::{CryptoProfile, TlsSettings, TlsVersion};
use crate::enrol::dev::DevServer;
use crate::ingest::syslog::{FrameError, read_framed_message};

const UUID: &str = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";

fn uuid(n: u8) -> Uuid7 {
    let mut b = [n; 16];
    b[6] = 0x70;
    b[8] = 0x80;
    Uuid7::from_bytes(b).unwrap()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-fwd-{name}-{}-{}",
        std::process::id(),
        SystemClock.now().unix_micros()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn event(seq: u64, outcome: &str) -> Event {
    let prev = if seq == 0 {
        serde_json::Value::Null
    } else {
        serde_json::json!("ab".repeat(32))
    };
    let mut v = serde_json::json!({
        "schema_version": "1.10.0",
        "event_id": UUID,
        "event_type": "exec.decision",
        "category": "execution",
        "action": "execute",
        "outcome": outcome,
        "severity": 6,
        "description": format!("event {seq}"),
        "ts": "2026-11-24T03:15:22.123456Z",
        "clock_synced": true,
        "tenant_id": UUID,
        "host": { "id": UUID, "name": "WS-0001" },
        "seq": seq,
        "policy": { "rule_name": "Block downloads", "name": "Workstations" },
        "user": { "name": "alice" },
        "file": {
            "path": "C:\\Users\\alice\\Downloads\\tool.exe",
            "hashes": { "sha256": "ab".repeat(32) }
        }
    });
    if !prev.is_null() {
        v["prev_hash"] = prev;
    }
    let e = Event::from_json(&v.to_string()).unwrap();
    e.validate().unwrap();
    e
}

fn destination(name: &str, addr: SocketAddr, transport: Transport) -> DestinationSettings {
    DestinationSettings {
        name: name.to_owned(),
        enabled: true,
        host: addr.ip().to_string(),
        port: addr.port(),
        transport,
        stream_framing: StreamFraming::OctetCounting,
        tls: TlsClientSettings::default(),
        encode: EncodeOptions::default(),
        filter: Filter::default(),
        max_queue_age: config::DEFAULT_MAX_QUEUE_AGE,
        max_queue_bytes: config::DEFAULT_MAX_QUEUE_BYTES,
        backlog_alert_messages: 1_000,
        backlog_alert_age: Duration::from_secs(3600),
        retry_initial: Duration::from_millis(20),
        retry_max: Duration::from_millis(200),
        timeout: Duration::from_secs(5),
    }
}

fn settings(dir: &Path, dests: Vec<DestinationSettings>) -> ForwardSettings {
    ForwardSettings {
        queue_dir: dir.join("queue"),
        server_host_id: HostId(uuid(9)),
        server_host_name: Some("palisade-server".to_owned()),
        destinations: dests,
    }
}

/// Accepts stream connections and passes every frame on, in order.
fn spawn_stream_receiver(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
) -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let tx = tx.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => {
                        let Ok(stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        pump(BufReader::new(stream), tx).await;
                    }
                    None => pump(BufReader::new(tcp), tx).await,
                }
            });
        }
    });
    rx
}

async fn pump<R: tokio::io::AsyncBufRead + Unpin>(mut r: R, tx: mpsc::UnboundedSender<String>) {
    loop {
        match read_framed_message(&mut r, 64 * 1024).await {
            Ok(frame) => {
                let _ = tx.send(String::from_utf8(frame).unwrap());
            }
            Err(FrameError::Eof | FrameError::Io) => return,
            Err(e) => panic!("bad frame: {e:?}"),
        }
    }
}

async fn recv_n(rx: &mut mpsc::UnboundedReceiver<String>, n: usize) -> Vec<String> {
    let mut out = Vec::new();
    while out.len() < n {
        let m = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("timed out waiting for syslog messages")
            .expect("receiver closed");
        out.push(m);
    }
    out
}

async fn wait_until(mut f: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("condition not reached");
}

fn now() -> Timestamp {
    SystemClock.now()
}

fn descriptions(messages: &[String]) -> Vec<String> {
    messages
        .iter()
        .map(|m| {
            let parsed = parse_syslog(m.as_bytes(), now()).unwrap();
            match parsed.payload {
                SyslogPayload::Cef(c) => c.extensions["msg"].clone(),
                _ => Event::from_json(&parsed.raw_message)
                    .unwrap()
                    .description
                    .to_string(),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------

#[tokio::test]
async fn udp_delivers_each_encoding() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let dir = temp_dir("udp");
    let mut dests = Vec::new();
    for (i, enc) in Encoding::ALL.iter().enumerate() {
        let mut d = destination(&format!("udp-{i}"), addr, Transport::Udp);
        d.encode.encoding = *enc;
        d.encode.framing = if i % 2 == 0 {
            Framing::Rfc5424
        } else {
            Framing::Rfc3164
        };
        dests.push(d);
    }
    let fwd = Forwarder::start(&settings(&dir, dests), Arc::new(SystemClock)).unwrap();
    fwd.offer(&event(0, "blocked"));
    let mut seen = Vec::new();
    let mut buf = vec![0u8; 65_536];
    for _ in 0..Encoding::ALL.len() {
        let (n, _) = tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let parsed = parse_syslog(&buf[..n], now()).unwrap();
        seen.push(match parsed.payload {
            SyslogPayload::Cef(_) => "cef",
            SyslogPayload::Leef(_) => "leef",
            SyslogPayload::KeyValue(_) => "kv",
            SyslogPayload::Text(_) => "json",
        });
    }
    seen.sort_unstable();
    assert_eq!(seen, ["cef", "json", "kv", "leef"]);
    wait_until(|| fwd.status().iter().all(|s| s.queued == 0)).await;
    assert!(fwd.status().iter().all(|s| s.lossy && s.delivered == 1));
    fwd.shutdown().await;
}

#[tokio::test]
async fn tcp_octet_counting_and_lf_framing_keep_order() {
    for framing in [StreamFraming::OctetCounting, StreamFraming::NonTransparent] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut rx = spawn_stream_receiver(listener, None);
        let dir = temp_dir("tcp");
        let mut d = destination("tcp", addr, Transport::Tcp);
        d.stream_framing = framing;
        d.encode.encoding = Encoding::Cef;
        let fwd = Forwarder::start(&settings(&dir, vec![d]), Arc::new(SystemClock)).unwrap();
        for seq in 0..50 {
            fwd.offer(&event(seq, "blocked"));
        }
        let got = recv_n(&mut rx, 50).await;
        let expected: Vec<String> = (0..50).map(|s| format!("event {s}")).collect();
        assert_eq!(descriptions(&got), expected, "{framing}");
        wait_until(|| fwd.status()[0].delivered == 50).await;
        assert_eq!(fwd.status()[0].queued, 0);
        fwd.shutdown().await;
    }
}

#[tokio::test]
async fn filters_select_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, None);
    let dir = temp_dir("filter");
    let mut d = destination("blocked-only", addr, Transport::Tcp);
    d.filter.outcomes = vec![palisade_proto::events::Outcome::Blocked];
    let mut off = destination("disabled", addr, Transport::Tcp);
    off.enabled = false;
    let fwd = Forwarder::start(&settings(&dir, vec![d, off]), Arc::new(SystemClock)).unwrap();
    fwd.offer(&event(0, "allowed"));
    fwd.offer(&event(1, "blocked"));
    let got = recv_n(&mut rx, 1).await;
    assert_eq!(descriptions(&got), ["event 1"]);
    let status = fwd.status();
    let disabled = status.iter().find(|s| s.name == "disabled").unwrap();
    assert_eq!((disabled.queued, disabled.delivered), (0, 0));
    fwd.shutdown().await;
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

struct Pki {
    dev: DevServer,
    dir: PathBuf,
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pki(name: &str, clock: Arc<dyn Clock + Send + Sync>) -> Pki {
    let dir = temp_dir(name);
    let dev = DevServer::create_with_clock(
        &dir,
        &[DnsName::normalise("localhost").unwrap()],
        crate::enrol::EnrolSettings::default(),
        clock,
    )
    .unwrap();
    Pki { dev, dir }
}

impl Pki {
    fn acceptor(&self, client_ca: bool) -> TlsAcceptor {
        crate::ingest::syslog::build_syslog_tls_acceptor(&crate::ingest::syslog::SyslogTlsConfig {
            tls: TlsSettings {
                cert_file: self.dev.cert_file.clone(),
                key_file: self.dev.key_file.clone(),
                min_version: TlsVersion::Tls12,
                profile: CryptoProfile::Default,
            },
            client_ca_file: client_ca.then(|| self.dev.agent_ca_file.clone()),
        })
        .unwrap()
    }

    /// A client certificate chain and key, written to files.
    fn client_files(&self) -> (PathBuf, PathBuf) {
        use std::io::Write as _;
        let (key, pkcs8) = palisade_proto::pki::leaf_key::LeafKey::generate().unwrap();
        let cert = self
            .dev
            .authority
            .issue_device(
                key.public_key(),
                HostId(uuid(44)),
                TenantId(uuid(1)),
                SystemClock.now(),
                30,
            )
            .unwrap();
        let chain = format!(
            "{}{}",
            pem("CERTIFICATE", cert.der()),
            pem("CERTIFICATE", self.dev.authority.issuing_der())
        );
        let cert_file = self.dir.join("client.pem");
        std::fs::write(&cert_file, chain).unwrap();
        let key_file = self.dir.join("client.key");
        let _ = std::fs::remove_file(&key_file);
        let mut f = crate::secret::create_secret_file(&key_file).unwrap();
        f.write_all(pem("PRIVATE KEY", pkcs8.expose()).as_bytes())
            .unwrap();
        (cert_file, key_file)
    }

    fn tls_settings(&self, mtls: bool) -> TlsClientSettings {
        let (client_cert_file, client_key_file) = if mtls {
            let (c, k) = self.client_files();
            (Some(c), Some(k))
        } else {
            (None, None)
        };
        TlsClientSettings {
            ca_file: Some(self.dev.root_file.clone()),
            client_cert_file,
            client_key_file,
            server_name: Some("localhost".to_owned()),
            min_version: TlsVersion::Tls12,
            profile: CryptoProfile::Default,
        }
    }
}

#[tokio::test]
async fn tls_with_mutual_authentication_delivers_rfc5424() {
    let pki = pki("mtls", Arc::new(SystemClock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, Some(pki.acceptor(true)));
    for min in [TlsVersion::Tls12, TlsVersion::Tls13] {
        let mut d = destination("siem", addr, Transport::Tls);
        d.tls = pki.tls_settings(true);
        d.tls.min_version = min;
        let iter_dir = pki.dir.join(format!("{min:?}"));
        std::fs::create_dir_all(&iter_dir).unwrap();
        let fwd = Forwarder::start(&settings(&iter_dir, vec![d]), Arc::new(SystemClock)).unwrap();
        for seq in 0..10 {
            fwd.offer(&event(seq, "blocked"));
        }
        let got = recv_n(&mut rx, 10).await;
        let expected: Vec<String> = (0..10).map(|s| format!("event {s}")).collect();
        assert_eq!(descriptions(&got), expected);
        let first = parse_syslog(got[0].as_bytes(), now()).unwrap();
        assert_eq!(first.structured_data[0].id, "palisade@32473");
        wait_until(|| fwd.status()[0].delivered == 10).await;
        let test = fwd.test_send("siem", TenantId(uuid(1))).await.unwrap();
        assert!(test.ok, "{test:?}");
        assert_eq!(recv_n(&mut rx, 1).await.len(), 1);
        fwd.shutdown().await;
    }
}

#[tokio::test]
async fn tls_without_a_required_client_certificate_fails() {
    let pki = pki("nocert", Arc::new(SystemClock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, Some(pki.acceptor(true)));
    let mut d = destination("siem", addr, Transport::Tls);
    d.tls = pki.tls_settings(false);
    let fwd = Forwarder::start(&settings(&pki.dir, vec![d]), Arc::new(SystemClock)).unwrap();
    fwd.offer(&event(0, "blocked"));
    // The handshake may complete on the client before the server rejects
    // it, so wait for the error the worker records.
    wait_until(|| fwd.status()[0].last_error.is_some()).await;
    assert!(rx.try_recv().is_err());
    let st = &fwd.status()[0];
    assert_eq!((st.queued, st.delivered), (1, 0), "{st:?}");
    let test = fwd.test_send("siem", TenantId(uuid(1))).await.unwrap();
    assert!(!test.ok, "{test:?}");
    fwd.shutdown().await;
}

#[tokio::test]
async fn tls_with_the_wrong_host_name_fails() {
    let pki = pki("wrongname", Arc::new(SystemClock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, Some(pki.acceptor(false)));
    let mut d = destination("siem", addr, Transport::Tls);
    d.tls = pki.tls_settings(false);
    d.tls.server_name = Some("siem.example.org".to_owned());
    let fwd = Forwarder::start(&settings(&pki.dir, vec![d]), Arc::new(SystemClock)).unwrap();
    let test = fwd.test_send("siem", TenantId(uuid(1))).await.unwrap();
    assert!(!test.ok);
    assert!(
        test.detail.contains("NotValidForName") || test.detail.contains("not valid for"),
        "{}",
        test.detail
    );
    fwd.offer(&event(0, "blocked"));
    wait_until(|| fwd.status()[0].last_error.is_some()).await;
    assert!(rx.try_recv().is_err());
    assert_eq!(fwd.status()[0].delivered, 0);
    fwd.shutdown().await;
}

#[tokio::test]
async fn tls_with_an_expired_certificate_fails() {
    // A hierarchy made two years ago: its server certificate (365 days)
    // has expired.
    let past =
        Timestamp::from_unix_micros(SystemClock.now().unix_micros() - 2 * 365 * 86_400 * 1_000_000)
            .unwrap();
    let pki = pki("expired", Arc::new(FixedClock(past)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _rx = spawn_stream_receiver(listener, Some(pki.acceptor(false)));
    let mut d = destination("siem", addr, Transport::Tls);
    d.tls = pki.tls_settings(false);
    let fwd = Forwarder::start(&settings(&pki.dir, vec![d]), Arc::new(SystemClock)).unwrap();
    let test = fwd.test_send("siem", TenantId(uuid(1))).await.unwrap();
    assert!(!test.ok);
    assert!(
        test.detail.contains("certificate expired"),
        "{}",
        test.detail
    );
    fwd.shutdown().await;
}

#[tokio::test]
async fn tls_against_an_untrusted_ca_fails() {
    let trusted = pki("trusted", Arc::new(SystemClock));
    let other = pki("other", Arc::new(SystemClock));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _rx = spawn_stream_receiver(listener, Some(other.acceptor(false)));
    let mut d = destination("siem", addr, Transport::Tls);
    d.tls = trusted.tls_settings(false);
    let fwd = Forwarder::start(&settings(&trusted.dir, vec![d]), Arc::new(SystemClock)).unwrap();
    let test = fwd.test_send("siem", TenantId(uuid(1))).await.unwrap();
    assert!(!test.ok);
    // Both test hierarchies name their CAs alike, so the chain is built
    // and the signature check fails.
    assert!(
        test.detail.contains("invalid peer certificate"),
        "{}",
        test.detail
    );
    fwd.shutdown().await;
}

// ---------------------------------------------------------------------------
// Reliability
// ---------------------------------------------------------------------------

/// The destination is down while events arrive and the server restarts;
/// when it comes back every event arrives once, in order. Time is
/// compressed: what matters is that the queue holds across retries and a
/// restart, not the wall-clock length of the outage.
#[tokio::test]
async fn outage_and_restart_lose_nothing_and_keep_order() {
    // Reserve a port, then free it so connections are refused.
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let dir = temp_dir("outage");
    let mut d = destination("siem", addr, Transport::Tcp);
    d.encode.encoding = Encoding::Cef;
    d.backlog_alert_messages = 5;
    let s = settings(&dir, vec![d]);

    let fwd = Forwarder::start(&s, Arc::new(SystemClock)).unwrap();
    for seq in 0..20 {
        fwd.offer(&event(seq, "blocked"));
    }
    wait_until(|| fwd.status()[0].last_error.is_some()).await;
    let st = &fwd.status()[0];
    assert_eq!(st.queued, 20);
    assert!(st.backlog_alert);
    assert!(!st.connected);
    fwd.shutdown().await;
    drop(fwd);

    // Restart while still down; more events arrive.
    let fwd = Forwarder::start(&s, Arc::new(SystemClock)).unwrap();
    assert_eq!(fwd.status()[0].queued, 20);
    for seq in 20..30 {
        fwd.offer(&event(seq, "blocked"));
    }

    // The receiver comes back.
    let listener = TcpListener::bind(addr).await.unwrap();
    let mut rx = spawn_stream_receiver(listener, None);
    let got = recv_n(&mut rx, 30).await;
    let expected: Vec<String> = (0..30).map(|s| format!("event {s}")).collect();
    assert_eq!(descriptions(&got), expected);
    wait_until(|| fwd.status()[0].queued == 0).await;
    wait_until(|| !fwd.status()[0].backlog_alert).await;
    assert!(rx.try_recv().is_err(), "a message was sent twice");
    fwd.shutdown().await;
}

/// The receiver drops the connection; the next batch reconnects instead of
/// writing into the closed socket.
#[tokio::test]
async fn receiver_restart_reconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = temp_dir("reconnect");
    let fwd = Forwarder::start(
        &settings(&dir, vec![destination("siem", addr, Transport::Tcp)]),
        Arc::new(SystemClock),
    )
    .unwrap();
    // First receiver: take one message, then close.
    let first = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(tcp);
        let m = read_framed_message(&mut r, 64 * 1024).await.unwrap();
        drop(r);
        drop(listener);
        String::from_utf8(m).unwrap()
    });
    fwd.offer(&event(0, "blocked"));
    let m = tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(descriptions(&[m]), ["event 0"]);
    wait_until(|| fwd.status()[0].delivered == 1).await;
    // Second receiver on the same port.
    let listener = TcpListener::bind(addr).await.unwrap();
    let mut rx = spawn_stream_receiver(listener, None);
    // Give the client time to see the close.
    tokio::time::sleep(Duration::from_millis(50)).await;
    fwd.offer(&event(1, "blocked"));
    let got = recv_n(&mut rx, 1).await;
    assert_eq!(descriptions(&got), ["event 1"]);
    fwd.shutdown().await;
}

#[tokio::test]
async fn queue_age_limit_drops_old_messages() {
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let dir = temp_dir("age");
    let mut d = destination("siem", addr, Transport::Tcp);
    d.max_queue_age = Duration::from_secs(60);
    let s = settings(&dir, vec![d]);
    // Queue with a clock two minutes in the past.
    let past = Timestamp::from_unix_micros(SystemClock.now().unix_micros() - 120_000_000).unwrap();
    let fwd = Forwarder::start(&s, Arc::new(FixedClock(past))).unwrap();
    fwd.shutdown().await;
    fwd.offer(&event(0, "blocked"));
    assert_eq!(fwd.status()[0].queued, 1);
    drop(fwd);
    let fwd = Forwarder::start(&s, Arc::new(SystemClock)).unwrap();
    wait_until(|| fwd.status()[0].dropped_age == 1).await;
    assert_eq!(fwd.status()[0].queued, 0);
    fwd.shutdown().await;
}

// ---------------------------------------------------------------------------
// Event sources
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forwarding_store_offers_only_new_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, None);
    let dir = temp_dir("store");
    let fwd = Forwarder::start(
        &settings(&dir, vec![destination("siem", addr, Transport::Tcp)]),
        Arc::new(SystemClock),
    )
    .unwrap();
    let inner = crate::enrol::MemoryEvents::default();
    let store = ForwardingStore {
        inner: &inner,
        forwarder: &fwd,
    };
    let e = event(0, "blocked");
    let tenant = e.tenant_id;
    let host = e.host.id;
    use crate::enrol::EventStore as _;
    assert_eq!(
        store.store(tenant, host, &e).unwrap(),
        crate::enrol::events::Stored::New
    );
    assert_eq!(
        store.store(tenant, host, &e).unwrap(),
        crate::enrol::events::Stored::Duplicate
    );
    assert_eq!(recv_n(&mut rx, 1).await.len(), 1);
    wait_until(|| fwd.status()[0].delivered == 1).await;
    assert!(rx.try_recv().is_err());
    fwd.shutdown().await;
}

#[tokio::test]
async fn admin_audit_goes_to_its_own_destination() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut audit_rx = spawn_stream_receiver(listener, None);
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_addr = other.local_addr().unwrap();
    let mut events_rx = spawn_stream_receiver(other, None);
    let dir = temp_dir("audit");
    let mut audit_dest = destination("audit", addr, Transport::Tcp);
    audit_dest.filter.categories = vec![Category::AdminAudit];
    let mut events_dest = destination("events", other_addr, Transport::Tcp);
    events_dest.filter.exclude_categories = vec![Category::AdminAudit];
    let fwd = Forwarder::start(
        &settings(&dir, vec![audit_dest, events_dest]),
        Arc::new(SystemClock),
    )
    .unwrap();
    let state = crate::mgmt::MgmtState::for_tests();
    assert!(state.attach_syslog_output(Arc::clone(&fwd)));
    let record = crate::mgmt::audit::NewAuditRecord {
        tenant_id: state.root_tenant_id,
        on_behalf_of_tenant: None,
        actor_id: "u-1".to_owned(),
        actor_kind: crate::mgmt::audit::ActorKind::User,
        actor_display: "alice@example.test".to_owned(),
        auth_method: crate::mgmt::audit::AuthMethod::Password,
        session_id: None,
        source_ip: "192.0.2.4".to_owned(),
        user_agent: "test".to_owned(),
        channel: crate::mgmt::audit::AuditChannel::Console,
        action: "policy.updated".to_owned(),
        category: crate::mgmt::audit::AuditCategory::Policy,
        outcome: crate::mgmt::audit::AuditOutcome::Success,
        severity: crate::mgmt::audit::AuditSeverity::Notice,
        target_type: "policy".to_owned(),
        target_id: "p-1".to_owned(),
        target_display: "Workstations".to_owned(),
        before: None,
        after: Some(serde_json::json!({ "name": "Workstations" })),
        reason: None,
        ticket_ref: None,
        request_id: "r-1".to_owned(),
        correlation_id: None,
    };
    state.record_audit(record).await.unwrap();
    fwd.offer(&event(0, "blocked"));
    let audit = recv_n(&mut audit_rx, 1).await;
    let parsed = parse_syslog(audit[0].as_bytes(), now()).unwrap();
    assert_eq!(parsed.msg_id.as_deref(), Some("admin.action"));
    let e = Event::from_json(&parsed.raw_message).unwrap();
    assert_eq!(
        e.admin.unwrap().object_name.unwrap().as_str(),
        "Workstations"
    );
    let other = recv_n(&mut events_rx, 1).await;
    assert_eq!(descriptions(&other), ["event 0"]);
    wait_until(|| fwd.status().iter().all(|s| s.delivered == 1)).await;
    fwd.shutdown().await;
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_send_api_reports_the_transport_result() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut rx = spawn_stream_receiver(listener, None);
    let down = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let dir = temp_dir("api");
    let fwd = Forwarder::start(
        &settings(
            &dir,
            vec![
                destination("up", addr, Transport::Tcp),
                destination("down", down, Transport::Tcp),
            ],
        ),
        Arc::new(SystemClock),
    )
    .unwrap();
    let state = crate::mgmt::MgmtState::for_tests();
    state.attach_syslog_output(Arc::clone(&fwd));
    let token = state
        .api_tokens
        .issue(
            crate::token::CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec!["admin:all".to_owned()],
                description: "test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    let bearer = format!("Bearer {}", token.token.expose());
    let app = crate::mgmt::routes::router(state.clone());
    let call = |method: &str, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", &bearer)
            .body(Body::empty())
            .unwrap()
    };
    let json = |res: axum::response::Response| async move {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };

    let res = app
        .clone()
        .oneshot(call("POST", "/api/v1/integrations/syslog/up/test"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["transport"], "tcp");
    let got = recv_n(&mut rx, 1).await;
    let parsed = parse_syslog(got[0].as_bytes(), now()).unwrap();
    assert_eq!(parsed.msg_id.as_deref(), Some("agent.started"));

    let res = app
        .clone()
        .oneshot(call("POST", "/api/v1/integrations/syslog/down/test"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["ok"], false);
    assert!(
        body["detail"].as_str().unwrap().contains("connect"),
        "{body}"
    );

    let res = app
        .clone()
        .oneshot(call("POST", "/api/v1/integrations/syslog/nope/test"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let res = app
        .clone()
        .oneshot(call("GET", "/api/v1/integrations/syslog"))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"][0]["name"], "down");

    // The test sends were audited.
    let audited = state
        .audit
        .list(&state.root_tenant_id.to_string(), None, 1000)
        .into_iter()
        .filter(|e| e.action == "integration.syslog.test")
        .count();
    assert_eq!(audited, 2);
    fwd.shutdown().await;
}

#[tokio::test]
async fn syslog_api_scopes_destinations_to_acting_tenant_and_instance_perms() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt as _;

    let global_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let global_addr = global_listener.local_addr().unwrap();
    let mut global_rx = spawn_stream_receiver(global_listener, None);

    let ta_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ta_addr = ta_listener.local_addr().unwrap();
    let mut ta_rx = spawn_stream_receiver(ta_listener, None);

    let tb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tb_addr = tb_listener.local_addr().unwrap();
    let mut tb_rx = spawn_stream_receiver(tb_listener, None);

    let state = crate::mgmt::MgmtState::for_tests();
    let tenant_a = TenantId(state.next_id());
    let tenant_b = TenantId(state.next_id());

    let dir = temp_dir("api-tenant-scope");
    let global_dest = destination("siem-global", global_addr, Transport::Tcp);
    let mut ta_dest = destination("siem-tenant-a", ta_addr, Transport::Tcp);
    ta_dest.filter.tenants = vec![tenant_a];
    let mut tb_dest = destination("siem-tenant-b", tb_addr, Transport::Tcp);
    tb_dest.filter.tenants = vec![tenant_b];

    let fwd = Forwarder::start(
        &settings(&dir, vec![global_dest, ta_dest, tb_dest]),
        Arc::new(SystemClock),
    )
    .unwrap();
    state.attach_syslog_output(Arc::clone(&fwd));

    let issue = |tenant: TenantId, scopes: &[&str]| {
        let tok = state
            .api_tokens
            .issue(
                crate::token::CreateTokenRequest {
                    tenant,
                    env: "test".to_owned(),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    description: "test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        format!("Bearer {}", tok.token.expose())
    };
    let tenant_a_bearer = issue(tenant_a, &["integration.view", "integration.manage"]);
    let tenant_a_admin_all = issue(tenant_a, &["admin:all"]);
    let instance_admin = issue(
        TenantId(state.root_tenant_id),
        &[
            "integration.view",
            "integration.manage",
            "instance.settings_view",
            "instance.settings_manage",
        ],
    );

    let app = crate::mgmt::routes::router(state.clone());
    let call = |method: &str, uri: &str, bearer: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", bearer)
            .body(Body::empty())
            .unwrap()
    };
    let json = |res: axum::response::Response| async move {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    };

    // Tenant A admin sees ONLY siem-tenant-a (neither global nor Tenant B).
    for bearer in [&tenant_a_bearer, &tenant_a_admin_all] {
        let res = app
            .clone()
            .oneshot(call("GET", "/api/v1/integrations/syslog", bearer))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json(res).await;
        assert_eq!(body["total"], 1, "{body}");
        assert_eq!(body["items"][0]["name"], "siem-tenant-a");

        // Cannot test Tenant B's or global destination -> 404.
        for forbidden_dest in ["siem-tenant-b", "siem-global"] {
            let res = app
                .clone()
                .oneshot(call(
                    "POST",
                    &format!("/api/v1/integrations/syslog/{forbidden_dest}/test"),
                    bearer,
                ))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND, "{forbidden_dest}");
        }
    }
    assert!(tb_rx.try_recv().is_err());
    assert!(global_rx.try_recv().is_err());

    // Tenant A admin CAN test its own scoped destination.
    let res = app
        .clone()
        .oneshot(call(
            "POST",
            "/api/v1/integrations/syslog/siem-tenant-a/test",
            &tenant_a_bearer,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(recv_n(&mut ta_rx, 1).await.len(), 1);

    // Instance admin on root tenant sees all 3 destinations and can test global.
    let res = app
        .clone()
        .oneshot(call("GET", "/api/v1/integrations/syslog", &instance_admin))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = json(res).await;
    assert_eq!(body["total"], 3, "{body}");

    let res = app
        .clone()
        .oneshot(call(
            "POST",
            "/api/v1/integrations/syslog/siem-global/test",
            &instance_admin,
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(recv_n(&mut global_rx, 1).await.len(), 1);

    fwd.shutdown().await;
}
