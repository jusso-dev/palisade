//! Relay agent role for segmented networks (#62).
//!
//! A relay forwards downstream agent traffic to allowlisted upstream
//! management servers over HTTP `CONNECT` tunnels without terminating TLS,
//! holding server private keys, or inspecting/forging signed payloads
//! (ADR 0015, ADR 0017). It also maintains a bounded [`SignedArtefactCache`]
//! of opaque signed policy bundles and trust sets so segmented branches can
//! serve verified artefacts locally while downstream agents still verify every
//! signature against their own pinned trust anchor.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;

use palisade_core::platform::{Clock, UtcTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

/// Maximum HTTP request head accepted by the relay, in bytes.
const MAX_RELAY_HEAD: usize = 8 * 1024;
/// Default maximum concurrent tunnels/connections handled by one relay.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
/// Default timeout for reading a relay request head or connecting upstream.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum total bytes stored in [`SignedArtefactCache`] (32 MiB).
pub const DEFAULT_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum entries stored in [`SignedArtefactCache`].
pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 64;
/// Default lifetime of a cached signed artefact before expiry (1 hour).
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(3_600);

/// An upstream management server the relay is permitted to tunnel to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// Canonical `host:port` authority presented in `CONNECT host:port`.
    pub authority: String,
    /// Socket address the relay dials for this upstream.
    pub connect_addr: SocketAddr,
}

impl UpstreamTarget {
    /// Creates an allowlisted upstream target for `host:port` resolving to
    /// `connect_addr`.
    #[must_use]
    pub fn new(host: &str, port: u16, connect_addr: SocketAddr) -> Self {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self {
            authority: authority.to_ascii_lowercase(),
            connect_addr,
        }
    }
}

/// Configuration for [`RelayServer`].
#[derive(Clone, Debug)]
pub struct RelayConfig {
    /// Local address to bind (use port `0` for an ephemeral port in tests).
    pub bind: SocketAddr,
    /// Explicit allowlist of upstream management authorities. Requests for any
    /// other authority are refused fail-closed (`403 Forbidden`).
    pub allowed_upstreams: Vec<UpstreamTarget>,
    /// Maximum concurrent downstream connections.
    pub max_connections: usize,
    /// Timeout for reading the `CONNECT`/HTTP head and dialling upstream.
    pub connect_timeout: Duration,
    /// Maximum total bytes held in the signed artefact cache.
    pub cache_max_bytes: usize,
    /// Maximum entries held in the signed artefact cache.
    pub cache_max_entries: usize,
    /// Time-to-live for cached signed artefacts.
    pub cache_ttl: Duration,
}

impl RelayConfig {
    /// Builds a relay configuration with conservative defaults.
    #[must_use]
    pub fn new(bind: SocketAddr, allowed_upstreams: Vec<UpstreamTarget>) -> Self {
        Self {
            bind,
            allowed_upstreams,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            cache_max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            cache_ttl: DEFAULT_CACHE_TTL,
        }
    }
}

/// Kind of opaque signed artefact cached by a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignedArtefactKind {
    /// Signed policy bundle envelope (`Envelope`), keyed by bundle SHA-256 hex.
    PolicyBundle,
    /// Signed trust-set envelope (`SignedTrustSet`), keyed by trust version.
    TrustSet,
}

#[derive(Clone)]
struct CachedArtefact {
    bytes: Arc<[u8]>,
    cached_at: UtcTime,
    insertion_order: u64,
}

struct CacheInner {
    entries: BTreeMap<(SignedArtefactKind, String), CachedArtefact>,
    total_bytes: usize,
    next_order: u64,
}

/// Bounded cache of opaque end-to-end signed envelopes held by a relay.
///
/// The relay never signs or modifies cached bytes; downstream agents always
/// verify signatures against their own pinned trust anchor.
pub struct SignedArtefactCache {
    inner: Mutex<CacheInner>,
    max_bytes: usize,
    max_entries: usize,
    ttl_micros: i64,
    clock: Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for SignedArtefactCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedArtefactCache")
            .field("max_bytes", &self.max_bytes)
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl SignedArtefactCache {
    /// Creates an empty signed-artefact cache.
    #[must_use]
    pub fn new(
        max_bytes: usize,
        max_entries: usize,
        ttl: Duration,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let ttl_micros = i64::try_from(ttl.as_micros()).unwrap_or(i64::MAX);
        Self {
            inner: Mutex::new(CacheInner {
                entries: BTreeMap::new(),
                total_bytes: 0,
                next_order: 0,
            }),
            max_bytes,
            max_entries,
            ttl_micros,
            clock,
        }
    }

    /// Inserts opaque signed `bytes` under `(kind, key)`. Returns `false` if
    /// `bytes` is empty or exceeds the cache's byte budget.
    pub fn put(&self, kind: SignedArtefactKind, key: impl Into<String>, bytes: Vec<u8>) -> bool {
        if bytes.is_empty() || bytes.len() > self.max_bytes || self.max_entries == 0 {
            return false;
        }
        let now = self.clock.now_utc();
        let key = key.into();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.evict_expired(&mut guard, now);
        if let Some(old) = guard.entries.remove(&(kind, key.clone())) {
            guard.total_bytes = guard.total_bytes.saturating_sub(old.bytes.len());
        }
        while (guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(bytes.len()) > self.max_bytes)
            && !guard.entries.is_empty()
        {
            let oldest = guard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.insertion_order)
                .map(|(k, _)| k.clone());
            if let Some(evict_key) = oldest {
                if let Some(removed) = guard.entries.remove(&evict_key) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes.len());
                }
            } else {
                break;
            }
        }
        let len = bytes.len();
        let order = guard.next_order;
        guard.next_order = guard.next_order.saturating_add(1);
        guard.entries.insert(
            (kind, key),
            CachedArtefact {
                bytes: Arc::from(bytes),
                cached_at: now,
                insertion_order: order,
            },
        );
        guard.total_bytes = guard.total_bytes.saturating_add(len);
        true
    }

    /// Looks up a non-expired cached signed artefact.
    #[must_use]
    pub fn get(&self, kind: SignedArtefactKind, key: &str) -> Option<Arc<[u8]>> {
        let now = self.clock.now_utc();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.evict_expired(&mut guard, now);
        guard
            .entries
            .get(&(kind, key.to_owned()))
            .map(|entry| Arc::clone(&entry.bytes))
    }

    /// Number of currently cached artefacts.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Whether the cache is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total bytes held in the cache.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes
    }

    fn evict_expired(&self, guard: &mut CacheInner, now: UtcTime) {
        let ttl = self.ttl_micros;
        let expired: Vec<_> = guard
            .entries
            .iter()
            .filter(|(_, entry)| now.0.saturating_sub(entry.cached_at.0) >= ttl)
            .map(|(k, _)| k.clone())
            .collect();
        for key in expired {
            if let Some(removed) = guard.entries.remove(&key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes.len());
            }
        }
    }
}

/// Live counters exposed by a running [`RelayServer`].
#[derive(Debug, Default)]
pub struct RelayMetrics {
    /// Currently open CONNECT tunnels.
    pub active_tunnels: AtomicUsize,
    /// Total CONNECT tunnels established since start.
    pub total_tunnels: AtomicU64,
    /// Requests rejected because the requested authority was not allowlisted.
    pub rejected_targets: AtomicU64,
    /// Upstream TCP dial failures.
    pub connect_errors: AtomicU64,
    /// Signed-artefact cache hits.
    pub cache_hits: AtomicU64,
    /// Signed-artefact cache misses.
    pub cache_misses: AtomicU64,
}

/// Handle to a running [`RelayServer`]. Dropping it signals shutdown.
pub struct RelayHandle {
    addr: SocketAddr,
    cache: Arc<SignedArtefactCache>,
    metrics: Arc<RelayMetrics>,
    stop: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for RelayHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHandle")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl RelayHandle {
    /// The socket address the relay is listening on.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The `http://host:port` relay endpoint URL suitable for `CommsEndpoint`.
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Shared handle to the relay's signed-artefact cache.
    #[must_use]
    pub fn cache(&self) -> &Arc<SignedArtefactCache> {
        &self.cache
    }

    /// Shared handle to the relay's live metrics.
    #[must_use]
    pub fn metrics(&self) -> &Arc<RelayMetrics> {
        &self.metrics
    }

    /// Stops the relay listener cleanly.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

/// A forwarding and signed-artefact caching relay for segmented networks (#62).
pub struct RelayServer;

impl RelayServer {
    /// Binds and spawns a relay listener configured by `config`.
    ///
    /// # Errors
    ///
    /// [`io::Error`] if binding the listening socket fails.
    pub async fn spawn(
        config: RelayConfig,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> io::Result<RelayHandle> {
        let listener = TcpListener::bind(config.bind).await?;
        let addr = listener.local_addr()?;
        let cache = Arc::new(SignedArtefactCache::new(
            config.cache_max_bytes,
            config.cache_max_entries,
            config.cache_ttl,
            clock,
        ));
        let metrics = Arc::new(RelayMetrics::default());
        let upstreams: Arc<BTreeMap<String, SocketAddr>> = Arc::new(
            config
                .allowed_upstreams
                .into_iter()
                .map(|u| (u.authority.to_ascii_lowercase(), u.connect_addr))
                .collect(),
        );
        let semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
        let connect_timeout = config.connect_timeout;
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let loop_cache = Arc::clone(&cache);
        let loop_metrics = Arc::clone(&metrics);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                            let mut stream = stream;
                            let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            continue;
                        };
                        let upstreams = Arc::clone(&upstreams);
                        let cache = Arc::clone(&loop_cache);
                        let metrics = Arc::clone(&loop_metrics);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, upstreams, cache, metrics, connect_timeout).await;
                        });
                    }
                }
            }
        });

        Ok(RelayHandle {
            addr,
            cache,
            metrics,
            stop: stop_tx,
            task: Some(task),
        })
    }
}

async fn handle_connection(
    mut downstream: TcpStream,
    upstreams: Arc<BTreeMap<String, SocketAddr>>,
    cache: Arc<SignedArtefactCache>,
    metrics: Arc<RelayMetrics>,
    connect_timeout: Duration,
) {
    let head = match tokio::time::timeout(connect_timeout, read_request_head(&mut downstream)).await
    {
        Ok(Ok(head)) => head,
        _ => return,
    };
    let Ok(head_str) = std::str::from_utf8(&head) else {
        let _ = write_simple(&mut downstream, 400, "Bad Request", b"").await;
        return;
    };
    let Some(request_line) = head_str.lines().next() else {
        let _ = write_simple(&mut downstream, 400, "Bad Request", b"").await;
        return;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_simple(&mut downstream, 400, "Bad Request", b"").await;
        return;
    };
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        let _ = write_simple(&mut downstream, 400, "Bad Request", b"").await;
        return;
    }

    match method {
        "CONNECT" => {
            let key = target.to_ascii_lowercase();
            let Some(&upstream_addr) = upstreams.get(&key) else {
                metrics.rejected_targets.fetch_add(1, Ordering::Relaxed);
                let _ = write_simple(&mut downstream, 403, "Forbidden", b"").await;
                return;
            };
            let mut upstream = match tokio::time::timeout(
                connect_timeout,
                TcpStream::connect(upstream_addr),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                _ => {
                    metrics.connect_errors.fetch_add(1, Ordering::Relaxed);
                    let _ = write_simple(&mut downstream, 502, "Bad Gateway", b"").await;
                    return;
                }
            };
            if downstream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return;
            }
            metrics.active_tunnels.fetch_add(1, Ordering::Relaxed);
            metrics.total_tunnels.fetch_add(1, Ordering::Relaxed);
            let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
            metrics.active_tunnels.fetch_sub(1, Ordering::Relaxed);
        }
        "GET" => {
            if target == "/relay/healthz" {
                let _ = write_simple(&mut downstream, 200, "OK", br#"{"status":"ok"}"#).await;
                return;
            }
            let lookup = if let Some(hash) = target.strip_prefix("/relay/v1/policy/") {
                valid_cache_key(hash).then_some((SignedArtefactKind::PolicyBundle, hash))
            } else if let Some(ver) = target.strip_prefix("/relay/v1/trust/") {
                valid_cache_key(ver).then_some((SignedArtefactKind::TrustSet, ver))
            } else {
                None
            };
            let Some((kind, key)) = lookup else {
                let _ = write_simple(&mut downstream, 404, "Not Found", b"").await;
                return;
            };
            match cache.get(kind, key) {
                Some(bytes) => {
                    metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    if downstream.write_all(header.as_bytes()).await.is_ok() {
                        let _ = downstream.write_all(&bytes).await;
                    }
                }
                None => {
                    metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
                    let _ = write_simple(&mut downstream, 404, "Not Found", b"").await;
                }
            }
        }
        _ => {
            let _ = write_simple(&mut downstream, 405, "Method Not Allowed", b"").await;
        }
    }
}

fn valid_cache_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

async fn read_request_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while head.len() < MAX_RELAY_HEAD {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "closed before head",
            ));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "relay request head too large",
    ))
}

async fn write_simple(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    let bodyless = (100..200).contains(&status) || status == 204;
    let content_length = if bodyless {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    let head = format!("HTTP/1.1 {status} {reason}\r\n{content_length}Connection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).await?;
    if !bodyless && !body.is_empty() {
        stream.write_all(body).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::platform::MonotonicTime;
    use std::sync::atomic::AtomicI64;

    struct TestClock(AtomicI64);
    impl TestClock {
        fn new(micros: i64) -> Self {
            Self(AtomicI64::new(micros))
        }
        fn advance_secs(&self, secs: i64) {
            self.0.fetch_add(secs * 1_000_000, Ordering::AcqRel);
        }
    }
    impl Clock for TestClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0.load(Ordering::Acquire))
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(0)
        }
    }

    #[test]
    fn signed_artefact_cache_enforces_bounds_and_ttl() {
        let clock = Arc::new(TestClock::new(1_700_000_000_000_000));
        let cache = SignedArtefactCache::new(16, 2, Duration::from_secs(60), clock.clone());

        assert!(cache.put(SignedArtefactKind::PolicyBundle, "h1", vec![1; 8]));
        assert!(cache.put(SignedArtefactKind::TrustSet, "1", vec![2; 8]));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.total_bytes(), 16);

        // Inserting a third evicts oldest ("h1")
        assert!(cache.put(SignedArtefactKind::PolicyBundle, "h2", vec![3; 8]));
        assert!(cache.get(SignedArtefactKind::PolicyBundle, "h1").is_none());
        assert_eq!(
            cache
                .get(SignedArtefactKind::PolicyBundle, "h2")
                .unwrap()
                .as_ref(),
            &[3; 8]
        );

        // Oversized entry refused
        assert!(!cache.put(SignedArtefactKind::PolicyBundle, "big", vec![4; 17]));

        // After TTL elapses, entries expire
        clock.advance_secs(61);
        assert!(cache.get(SignedArtefactKind::PolicyBundle, "h2").is_none());
        assert!(cache.get(SignedArtefactKind::TrustSet, "1").is_none());
    }

    #[tokio::test]
    async fn relay_refuses_unlisted_targets_and_serves_cached_signed_artefacts() {
        let clock = Arc::new(TestClock::new(1_700_000_000_000_000));
        let config = RelayConfig::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![UpstreamTarget::new(
                "allowed.example",
                8443,
                SocketAddr::from(([127, 0, 0, 1], 1)),
            )],
        );
        let relay = RelayServer::spawn(config, clock).await.unwrap();
        relay
            .cache()
            .put(SignedArtefactKind::TrustSet, "42", b"signed-bytes".to_vec());

        // Unlisted CONNECT target refused with 403
        let mut conn = TcpStream::connect(relay.addr()).await.unwrap();
        conn.write_all(b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"));
        assert_eq!(relay.metrics().rejected_targets.load(Ordering::Relaxed), 1);

        // Cached signed trust set served verbatim
        let mut conn = TcpStream::connect(relay.addr()).await.unwrap();
        conn.write_all(b"GET /relay/v1/trust/42 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        conn.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(resp.ends_with(b"signed-bytes"));
        assert_eq!(relay.metrics().cache_hits.load(Ordering::Relaxed), 1);

        relay.shutdown().await;
    }
}
