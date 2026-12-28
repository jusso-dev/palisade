//! Inbound syslog listeners over UDP, TCP, and TLS (RFC 5425) (#207).
//!
//! Accepts RFC 5424 and RFC 3164 messages carrying CEF, LEEF, or `key=value`
//! network logs, enforces a CIDR source allowlist and per-source token-bucket
//! rate limiter, frames TCP/TLS streams using either RFC 6587 octet-counting
//! (`<len> <payload>`) or newline framing with strict size bounds and idle
//! timeouts, normalises messages into canonical hash-chained
//! `network.host.decision` (`SourceKind::ThirdParty`) events, and persists
//! them into [`EventStore`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use palisade_fileid::authenticode::CertSummary;
use palisade_proto::discovery::{
    DiscoveryItem, FORWARDED_SOURCE_LABEL_KEY, FORWARDED_SOURCE_LABEL_VALUE,
    forwarded::item_from_syslog_message,
};
use palisade_proto::events::{
    BoundedVec, Event, Host, HostId, LabelKey, Labels, Name, Sha256Hex, TenantId, Timestamp, Uuid7,
};
use palisade_proto::mapping::Envelope;
use palisade_proto::pki::Clock;
use palisade_proto::syslog::{
    CidrAllowlist, MAX_SYSLOG_BYTES, SourceParserRegistry, SourceRateLimiter,
    normalize_network_event_with_profiles, parse_syslog,
};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::enrol::EventStore;
use crate::enrol::events::Stored;

/// Default maximum concurrent TCP/TLS syslog connections.
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;
/// Default per-read idle timeout for TCP/TLS syslog connections.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum length of the RFC 6587 octet-count decimal prefix (`16384` is 5 digits).
const MAX_OCTET_DIGITS: usize = 6;

/// Configuration for [`SyslogIngestor`] and its UDP/TCP/TLS listeners.
#[derive(Clone, Debug)]
pub struct SyslogListenerConfig {
    /// Tenant under which normalised third-party events are stored.
    pub tenant: TenantId,
    /// Collector host identifier stamped onto normalised events.
    pub collector_host_id: HostId,
    /// Allowed sender CIDRs (fail-closed when empty).
    pub allowlist: CidrAllowlist,
    /// Sustained messages per second admitted per source IP (1-second burst).
    pub rate_limit_per_sec: u32,
    /// Maximum accepted message size in bytes (clamped to [`MAX_SYSLOG_BYTES`]).
    pub max_message_bytes: usize,
    /// Maximum concurrent TCP/TLS client connections.
    pub max_connections: usize,
    /// Idle read timeout per TCP/TLS client connection.
    pub idle_timeout: Duration,
    /// Configurable per-source regex and key=value parser profiles (#207).
    pub parser_profiles: SourceParserRegistry,
    /// Optional case-insensitive allowlist of mTLS client certificate Common
    /// Names. When non-empty, TLS connections must present a verified client
    /// certificate whose CN matches one of these values.
    pub allowed_client_cns: Vec<String>,
}

impl SyslogListenerConfig {
    /// Creates a configuration with safe defaults and the given CIDR allowlist.
    #[must_use]
    pub fn new(tenant: TenantId, collector_host_id: HostId, allowlist: CidrAllowlist) -> Self {
        Self {
            tenant,
            collector_host_id,
            allowlist,
            rate_limit_per_sec: 100,
            max_message_bytes: MAX_SYSLOG_BYTES,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            parser_profiles: SourceParserRegistry::default(),
            allowed_client_cns: Vec::new(),
        }
    }

    fn effective_max_bytes(&self) -> usize {
        self.max_message_bytes.clamp(1, MAX_SYSLOG_BYTES)
    }
}

/// TLS and optional mTLS settings for an RFC 5425 syslog TLS listener (#207).
#[derive(Clone, Debug)]
pub struct SyslogTlsConfig {
    /// Server certificate, key, minimum TLS version, and cryptographic profile.
    pub tls: crate::config::TlsSettings,
    /// Optional CA bundle PEM file for verifying client certificates (mTLS).
    /// When `Some`, every connecting TLS syslog sender must present a client
    /// certificate chaining to this CA bundle.
    pub client_ca_file: Option<PathBuf>,
}

/// Builds a [`TlsAcceptor`] for RFC 5425 inbound syslog, enforcing mTLS client
/// certificate verification when [`SyslogTlsConfig::client_ca_file`] is set (#207).
///
/// # Errors
///
/// Returns an error description if the server identity, CA bundle, or TLS
/// configuration cannot be loaded.
pub fn build_syslog_tls_acceptor(config: &SyslogTlsConfig) -> Result<TlsAcceptor, String> {
    let identity = crate::tls::Identity::load(&config.tls)?;
    let server_cfg = crate::tls::server_config(
        &config.tls,
        &identity,
        config.client_ca_file.as_deref(),
        &[],
    )?;
    Ok(TlsAcceptor::from(server_cfg))
}

/// Snapshot of [`SyslogIngestor`] counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyslogStatsSnapshot {
    /// Total frames received (including dropped ones).
    pub received: u64,
    /// Events newly stored in [`EventStore`].
    pub stored: u64,
    /// Forwarded file-discovery items extracted with `source = Forwarded` (#73).
    pub forwarded_discovery: u64,
    /// Duplicate events reported by [`EventStore`].
    pub duplicates: u64,
    /// Frames dropped by the CIDR source allowlist.
    pub dropped_allowlist: u64,
    /// Frames dropped by the per-source rate limiter.
    pub dropped_rate_limit: u64,
    /// Frames dropped for exceeding the maximum byte length.
    pub dropped_oversized: u64,
    /// Frames dropped due to malformed syslog/CEF/LEEF syntax.
    pub dropped_parse: u64,
    /// Parsed frames dropped because they carried insufficient network fields.
    pub dropped_normalize: u64,
    /// Events dropped because [`EventStore::store`] returned an error.
    pub dropped_store_error: u64,
    /// TLS connections rejected due to handshake failure or mTLS client certificate checks.
    pub dropped_tls_auth: u64,
    /// Currently open TCP/TLS client connections.
    pub active_connections: usize,
}

/// Atomic counters for an inbound syslog ingestor.
#[derive(Debug, Default)]
pub struct SyslogStats {
    received: AtomicU64,
    stored: AtomicU64,
    forwarded_discovery: AtomicU64,
    duplicates: AtomicU64,
    dropped_allowlist: AtomicU64,
    dropped_rate_limit: AtomicU64,
    dropped_oversized: AtomicU64,
    dropped_parse: AtomicU64,
    dropped_normalize: AtomicU64,
    dropped_store_error: AtomicU64,
    dropped_tls_auth: AtomicU64,
    active_connections: AtomicUsize,
}

impl SyslogStats {
    /// Takes a consistent-enough point-in-time snapshot of every counter.
    #[must_use]
    pub fn snapshot(&self) -> SyslogStatsSnapshot {
        SyslogStatsSnapshot {
            received: self.received.load(Ordering::Relaxed),
            stored: self.stored.load(Ordering::Relaxed),
            forwarded_discovery: self.forwarded_discovery.load(Ordering::Relaxed),
            duplicates: self.duplicates.load(Ordering::Relaxed),
            dropped_allowlist: self.dropped_allowlist.load(Ordering::Relaxed),
            dropped_rate_limit: self.dropped_rate_limit.load(Ordering::Relaxed),
            dropped_oversized: self.dropped_oversized.load(Ordering::Relaxed),
            dropped_parse: self.dropped_parse.load(Ordering::Relaxed),
            dropped_normalize: self.dropped_normalize.load(Ordering::Relaxed),
            dropped_store_error: self.dropped_store_error.load(Ordering::Relaxed),
            dropped_tls_auth: self.dropped_tls_auth.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }
}

/// Outcome of processing one inbound syslog frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestOutcome {
    /// Normalised and newly persisted.
    Stored,
    /// Extracted as a forwarded file-discovery item (`source = Forwarded`, #73).
    ForwardedDiscovery,
    /// Normalised but already present in the store.
    Duplicate,
    /// Rejected because the peer IP is not in the allowlist.
    DroppedAllowlist,
    /// Rejected because the peer exceeded its rate limit.
    DroppedRateLimit,
    /// Rejected because the frame was empty or oversized.
    DroppedOversized,
    /// Rejected because syslog parsing failed.
    DroppedParse,
    /// Rejected because network event normalisation failed.
    DroppedNormalize,
    /// Rejected because event storage failed.
    DroppedStoreError,
}

#[derive(Default)]
struct ChainHead {
    head: Option<(u64, [u8; 32])>,
}

/// Callback invoked for each forwarded file-discovery item extracted from an
/// inbound syslog/CEF/LEEF frame (#73).
pub type ForwardedDiscoverySink = Arc<dyn Fn(DiscoveryItem) + Send + Sync>;

/// Shared inbound syslog pipeline used by UDP, TCP, and TLS listeners (#207).
pub struct SyslogIngestor {
    config: SyslogListenerConfig,
    store: Arc<dyn EventStore>,
    clock: Arc<dyn Clock + Send + Sync>,
    limiter: Mutex<SourceRateLimiter>,
    chain: Mutex<ChainHead>,
    conn_limit: Arc<Semaphore>,
    discovery_sink: Option<ForwardedDiscoverySink>,
    stats: SyslogStats,
}

impl std::fmt::Debug for SyslogIngestor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyslogIngestor")
            .field("tenant", &self.config.tenant)
            .field("collector_host_id", &self.config.collector_host_id)
            .field("stats", &self.stats.snapshot())
            .finish_non_exhaustive()
    }
}

fn forwarded_labels() -> Labels {
    let mut map = BTreeMap::new();
    if let (Ok(k), Ok(v)) = (
        FORWARDED_SOURCE_LABEL_KEY.parse::<LabelKey>(),
        Name::new(FORWARDED_SOURCE_LABEL_VALUE),
    ) {
        map.insert(k, v);
    }
    Labels::new(map).unwrap_or_default()
}

impl SyslogIngestor {
    /// Builds a new ingestor backed by `store` and `clock`, seeding the
    /// hash-chain head from any events already persisted for
    /// `(config.tenant, config.collector_host_id)`.
    #[must_use]
    pub fn new(
        config: SyslogListenerConfig,
        store: Arc<dyn EventStore>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        let limiter = SourceRateLimiter::new(config.rate_limit_per_sec);
        let max_conns = config.max_connections.max(1);
        let head = store.latest_chain_head(config.tenant, config.collector_host_id);
        Self {
            config,
            store,
            clock,
            limiter: Mutex::new(limiter),
            chain: Mutex::new(ChainHead { head }),
            conn_limit: Arc::new(Semaphore::new(max_conns)),
            discovery_sink: None,
            stats: SyslogStats::default(),
        }
    }

    /// Attaches a sink that receives every forwarded file-discovery item
    /// (`source = Forwarded`) parsed from inbound syslog/CEF/LEEF frames (#73).
    #[must_use]
    pub fn with_discovery_sink(mut self, sink: ForwardedDiscoverySink) -> Self {
        self.discovery_sink = Some(sink);
        self
    }

    /// Returns a snapshot of the ingestor's counters.
    #[must_use]
    pub fn stats(&self) -> SyslogStatsSnapshot {
        self.stats.snapshot()
    }

    /// Checks whether `peer_ip` is permitted by the configured CIDR allowlist.
    #[must_use]
    pub fn is_allowed(&self, peer_ip: IpAddr) -> bool {
        self.config.allowlist.is_allowed(peer_ip)
    }

    /// Processes a single syslog message frame from `peer_ip`.
    pub fn ingest_frame(&self, peer_ip: IpAddr, frame: &[u8]) -> IngestOutcome {
        self.stats.received.fetch_add(1, Ordering::Relaxed);
        if !self.config.allowlist.is_allowed(peer_ip) {
            self.stats.dropped_allowlist.fetch_add(1, Ordering::Relaxed);
            return IngestOutcome::DroppedAllowlist;
        }
        let now = self.clock.now();
        let now_micros = u64::try_from(now.unix_micros()).unwrap_or(0);
        {
            let mut limiter = lock_unpoison(&self.limiter);
            if !limiter.allow(peer_ip, now_micros) {
                self.stats
                    .dropped_rate_limit
                    .fetch_add(1, Ordering::Relaxed);
                return IngestOutcome::DroppedRateLimit;
            }
        }
        let max_len = self.config.effective_max_bytes();
        if frame.is_empty() || frame.len() > max_len {
            self.stats.dropped_oversized.fetch_add(1, Ordering::Relaxed);
            return IngestOutcome::DroppedOversized;
        }
        let Ok(parsed) = parse_syslog(frame, now) else {
            self.stats.dropped_parse.fetch_add(1, Ordering::Relaxed);
            return IngestOutcome::DroppedParse;
        };
        let forwarded_item = match item_from_syslog_message(&parsed, now, None) {
            Ok(Some(item)) => {
                self.stats
                    .forwarded_discovery
                    .fetch_add(1, Ordering::Relaxed);
                if let Some(sink) = &self.discovery_sink {
                    sink(item);
                }
                true
            }
            Ok(None) | Err(_) => false,
        };
        let Some(event_id) = new_uuid7(now) else {
            self.stats
                .dropped_store_error
                .fetch_add(1, Ordering::Relaxed);
            return IngestOutcome::DroppedStoreError;
        };

        // Hold the chain mutex while stamping `(seq, prev_hash)` and storing so
        // concurrent UDP/TCP/TLS senders always produce a contiguous chain.
        // If another producer advanced the shared store and caused a sequence
        // collision (`Stored::Duplicate`), re-seed from `latest_chain_head` and
        // retry once before reporting `Duplicate`.
        let mut chain = lock_unpoison(&self.chain);
        let labels = forwarded_labels();
        for attempt in 0..2u8 {
            let (seq, prev_hash) = match chain.head {
                None => (0, None),
                Some((prev_seq, prev_digest)) => {
                    let Some(next_seq) = prev_seq.checked_add(1) else {
                        self.stats
                            .dropped_store_error
                            .fetch_add(1, Ordering::Relaxed);
                        return IngestOutcome::DroppedStoreError;
                    };
                    (next_seq, Some(Sha256Hex::from_bytes(prev_digest)))
                }
            };
            let envelope = Envelope {
                event_id,
                tenant_id: self.config.tenant,
                host: Host {
                    id: self.config.collector_host_id,
                    name: None,
                    fqdn: None,
                    domain: None,
                    os: None,
                    os_build: None,
                    arch: None,
                    agent_version: None,
                    ips: BoundedVec::default(),
                    groups: BoundedVec::default(),
                },
                seq,
                prev_hash,
                clock_synced: true,
                ts_agent_monotonic: None,
                clock_skew_ms: None,
                labels: labels.clone(),
            };
            let Ok(event) = normalize_network_event_with_profiles(
                &parsed,
                Some(peer_ip),
                &self.config.parser_profiles,
                &envelope,
                now,
            ) else {
                if forwarded_item {
                    return IngestOutcome::ForwardedDiscovery;
                }
                self.stats.dropped_normalize.fetch_add(1, Ordering::Relaxed);
                return IngestOutcome::DroppedNormalize;
            };
            let Ok(canonical) = event.to_canonical_json() else {
                self.stats
                    .dropped_store_error
                    .fetch_add(1, Ordering::Relaxed);
                return IngestOutcome::DroppedStoreError;
            };
            match self
                .store
                .store(self.config.tenant, self.config.collector_host_id, &event)
            {
                Ok(crate::enrol::events::Stored::New) => {
                    let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
                    chain.head = Some((seq, digest));
                    self.stats.stored.fetch_add(1, Ordering::Relaxed);
                    return IngestOutcome::Stored;
                }
                Ok(crate::enrol::events::Stored::Duplicate) => {
                    if let Some(latest) = self
                        .store
                        .latest_chain_head(self.config.tenant, self.config.collector_host_id)
                        && attempt == 0
                        && chain.head != Some(latest)
                    {
                        chain.head = Some(latest);
                        continue;
                    }
                    self.stats.duplicates.fetch_add(1, Ordering::Relaxed);
                    return IngestOutcome::Duplicate;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "syslog event store failed");
                    self.stats
                        .dropped_store_error
                        .fetch_add(1, Ordering::Relaxed);
                    return IngestOutcome::DroppedStoreError;
                }
            }
        }
        self.stats.duplicates.fetch_add(1, Ordering::Relaxed);
        IngestOutcome::Duplicate
    }
}

/// Errors returned while reading one framed message from a TCP/TLS stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The remote peer closed the stream cleanly at a frame boundary.
    Eof,
    /// A single frame exceeded `max_bytes` or declared an invalid octet count.
    Oversized,
    /// An I/O error occurred on the underlying stream.
    Io,
}

/// Reads one syslog frame from `reader`, supporting both RFC 6587
/// octet-counting (`<len> <bytes>`) and non-transparent newline framing
/// (`...\n` / `...\r\n`) within `max_bytes`.
///
/// # Errors
///
/// [`FrameError::Eof`] on clean end-of-stream, [`FrameError::Oversized`] when a
/// frame exceeds `max_bytes` (or has an invalid octet-count header), or
/// [`FrameError::Io`] on underlying read errors.
pub async fn read_framed_message<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let max_bytes = max_bytes.clamp(1, MAX_SYSLOG_BYTES);
    loop {
        let buf = reader.fill_buf().await.map_err(|_| FrameError::Io)?;
        if buf.is_empty() {
            return Err(FrameError::Eof);
        }
        // Skip empty leading CR/LF bytes between newline-delimited frames.
        let first = buf[0];
        if first == b'\r' || first == b'\n' {
            reader.consume(1);
            continue;
        }
        if first.is_ascii_digit() {
            return read_octet_counted(reader, max_bytes).await;
        }
        return read_newline_delimited(reader, max_bytes).await;
    }
}

async fn read_octet_counted<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut digits = Vec::with_capacity(MAX_OCTET_DIGITS);
    loop {
        let mut byte = [0u8; 1];
        match reader.read_exact(&mut byte).await {
            Ok(_) => {}
            Err(_) => return Err(FrameError::Eof),
        }
        let b = byte[0];
        if b == b' ' {
            break;
        }
        if !b.is_ascii_digit() || digits.len() >= MAX_OCTET_DIGITS {
            return Err(FrameError::Oversized);
        }
        digits.push(b);
    }
    let Ok(len_str) = std::str::from_utf8(&digits) else {
        return Err(FrameError::Oversized);
    };
    let Ok(len) = len_str.parse::<usize>() else {
        return Err(FrameError::Oversized);
    };
    if len == 0 || len > max_bytes {
        return Err(FrameError::Oversized);
    }
    let mut frame = vec![0u8; len];
    reader
        .read_exact(&mut frame)
        .await
        .map_err(|_| FrameError::Io)?;
    Ok(frame)
}

async fn read_newline_delimited<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await.map_err(|_| FrameError::Io)?;
        if buf.is_empty() {
            if out.is_empty() {
                return Err(FrameError::Eof);
            }
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos) > max_bytes {
                return Err(FrameError::Oversized);
            }
            out.extend_from_slice(&buf[..pos]);
            reader.consume(pos + 1);
            break;
        }
        let n = buf.len();
        if out.len().saturating_add(n) > max_bytes {
            return Err(FrameError::Oversized);
        }
        out.extend_from_slice(buf);
        reader.consume(n);
    }
    while out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(out)
}

const ERROR_BACKOFF: Duration = Duration::from_millis(100);

async fn sleep_or_shutdown(shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        () = tokio::time::sleep(ERROR_BACKOFF) => false,
    }
}

/// Spawns an async UDP syslog listener until `shutdown` signals `true` or drops.
pub fn spawn_udp_listener(
    socket: UdpSocket,
    ingestor: Arc<SyslogIngestor>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Allocate one extra byte so datagrams larger than MAX_SYSLOG_BYTES are
        // detected as oversized instead of silently truncated.
        let mut buf = vec![0u8; MAX_SYSLOG_BYTES + 1];
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((n, peer)) => {
                            let ing = Arc::clone(&ingestor);
                            let frame = buf[..n].to_vec();
                            let _ = tokio::task::spawn_blocking(move || {
                                ing.ingest_frame(peer.ip(), &frame)
                            })
                            .await;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "udp syslog recv_from failed");
                            if sleep_or_shutdown(&mut shutdown).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    })
}

#[derive(Debug)]
struct SyslogFileState {
    file: std::fs::File,
    heads: BTreeMap<(TenantId, HostId), (u64, [u8; 32])>,
    broken: Option<String>,
}

fn open_append_restricted(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Durable append-only JSONL [`EventStore`] for inbound syslog events (#207).
///
/// Unlike [`crate::enrol::MemoryEvents`], this store retains only the latest
/// `(seq, sha256)` chain head per `(tenant, collector)` in memory, preventing
/// unbounded heap growth while verifying and continuing the hash chain across
/// server restarts.
#[derive(Debug)]
pub struct SyslogFileStore {
    path: PathBuf,
    state: Mutex<SyslogFileState>,
}

impl SyslogFileStore {
    /// Opens or creates the JSONL syslog event file at `path`, restoring and
    /// verifying any existing hash chains so subsequent writes continue without
    /// resetting sequence numbers or breaking `prev_hash`.
    ///
    /// # Errors
    ///
    /// Returns an error message if the parent directory cannot be created, an
    /// existing file contains corrupt JSON or broken hash-chain links, or the
    /// file cannot be opened for appending.
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!("cannot create syslog output dir {}: {e}", parent.display())
            })?;
        }
        let mut heads = BTreeMap::new();
        if path.exists() {
            load_existing_syslog_chains(&path, &mut heads)?;
        }
        let file = open_append_restricted(&path)
            .map_err(|e| format!("cannot open syslog output file {}: {e}", path.display()))?;
        Ok(Self {
            path,
            state: Mutex::new(SyslogFileState {
                file,
                heads,
                broken: None,
            }),
        })
    }

    /// Path to the backing canonical JSONL file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn load_existing_syslog_chains(
    path: &Path,
    heads: &mut BTreeMap<(TenantId, HostId), (u64, [u8; 32])>,
) -> Result<(), String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read syslog output file {}: {e}", path.display()))?;
    let reader = std::io::BufReader::new(file);
    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res.map_err(|e| {
            format!(
                "cannot read syslog output file {} line {line_no}: {e}",
                path.display()
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Event = serde_json::from_str(&line).map_err(|e| {
            format!(
                "corrupt syslog event in {} line {line_no}: {e}",
                path.display()
            )
        })?;
        let canonical = event.to_canonical_json().map_err(|e| {
            format!(
                "cannot canonicalise syslog event in {} line {line_no}: {e}",
                path.display()
            )
        })?;
        let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        let key = (event.tenant_id, event.host.id);
        match heads.get(&key) {
            None => {
                if event.seq == 0 && event.prev_hash.is_some() {
                    return Err(format!(
                        "corrupt syslog chain in {} line {line_no}: seq 0 carries prev_hash",
                        path.display()
                    ));
                }
            }
            Some(&(prev_seq, prev_digest)) => {
                let expected_seq = prev_seq.checked_add(1).ok_or_else(|| {
                    format!(
                        "syslog sequence overflow in {} line {line_no}",
                        path.display()
                    )
                })?;
                if event.seq != expected_seq {
                    return Err(format!(
                        "corrupt syslog chain in {} line {line_no}: expected seq {expected_seq}, got {}",
                        path.display(),
                        event.seq
                    ));
                }
                let expected_prev = Sha256Hex::from_bytes(prev_digest);
                if event.prev_hash != Some(expected_prev) {
                    return Err(format!(
                        "corrupt syslog chain in {} line {line_no}: prev_hash mismatch at seq {}",
                        path.display(),
                        event.seq
                    ));
                }
            }
        }
        heads.insert(key, (event.seq, digest));
    }
    Ok(())
}

impl EventStore for SyslogFileStore {
    fn store(&self, tenant: TenantId, device: HostId, event: &Event) -> Result<Stored, String> {
        let mut state = lock_unpoison(&self.state);
        if let Some(err) = &state.broken {
            return Err(err.clone());
        }
        let key = (tenant, device);
        if let Some(&(last_seq, _)) = state.heads.get(&key)
            && event.seq <= last_seq
        {
            return Ok(Stored::Duplicate);
        }
        let canonical = event
            .to_canonical_json()
            .map_err(|e| format!("cannot canonicalise syslog event: {e}"))?;
        let digest: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        let before = state
            .file
            .metadata()
            .map_err(|e| format!("cannot stat {}: {e}", self.path.display()))?
            .len();
        let write_result = state
            .file
            .write_all(canonical.as_bytes())
            .and_then(|()| state.file.write_all(b"\n"))
            .and_then(|()| state.file.flush());
        if let Err(e) = write_result {
            if let Err(rollback) = state.file.set_len(before) {
                let msg = format!(
                    "syslog file {} corrupted after write error ({e}); rollback failed: {rollback}",
                    self.path.display()
                );
                state.broken = Some(msg.clone());
                return Err(msg);
            }
            return Err(format!("cannot append to {}: {e}", self.path.display()));
        }
        state.heads.insert(key, (event.seq, digest));
        Ok(Stored::New)
    }

    fn latest_chain_head(&self, tenant: TenantId, device: HostId) -> Option<(u64, [u8; 32])> {
        lock_unpoison(&self.state)
            .heads
            .get(&(tenant, device))
            .copied()
    }
}

/// Spawns an async TCP syslog listener (RFC 6587 octet-counting & newline
/// framing) until `shutdown` signals `true` or drops.
pub fn spawn_tcp_listener(
    listener: TcpListener,
    ingestor: Arc<SyslogIngestor>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!(error = %err, "tcp syslog accept failed");
                            if sleep_or_shutdown(&mut shutdown).await {
                                break;
                            }
                            continue;
                        }
                    };
                    if !ingestor.is_allowed(peer.ip()) {
                        ingestor.stats.received.fetch_add(1, Ordering::Relaxed);
                        ingestor.stats.dropped_allowlist.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&ingestor.conn_limit).try_acquire_owned() else {
                        continue;
                    };
                    let ing = Arc::clone(&ingestor);
                    let conn_shutdown = shutdown.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        ing.stats.active_connections.fetch_add(1, Ordering::Relaxed);
                        serve_stream(BufReader::new(stream), peer.ip(), &ing, conn_shutdown).await;
                        ing.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
        drop(listener);
        while connections.join_next().await.is_some() {}
    })
}

/// Spawns an async TLS syslog listener (RFC 5425, supporting mTLS when the
/// `TlsAcceptor`'s `ServerConfig` enforces client authentication) until
/// `shutdown` signals `true` or drops.
pub fn spawn_tls_listener(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    ingestor: Arc<SyslogIngestor>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(err) => {
                            tracing::warn!(error = %err, "tls syslog accept failed");
                            if sleep_or_shutdown(&mut shutdown).await {
                                break;
                            }
                            continue;
                        }
                    };
                    if !ingestor.is_allowed(peer.ip()) {
                        ingestor.stats.received.fetch_add(1, Ordering::Relaxed);
                        ingestor.stats.dropped_allowlist.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Ok(permit) = Arc::clone(&ingestor.conn_limit).try_acquire_owned() else {
                        continue;
                    };
                    let ing = Arc::clone(&ingestor);
                    let acc = acceptor.clone();
                    let mut conn_shutdown = shutdown.clone();
                    connections.spawn(async move {
                        let _permit = permit;
                        ing.stats.active_connections.fetch_add(1, Ordering::Relaxed);
                        let accept_fut =
                            tokio::time::timeout(ing.config.idle_timeout, acc.accept(stream));
                        tokio::pin!(accept_fut);
                        let handshake = loop {
                            if *conn_shutdown.borrow() {
                                break None;
                            }
                            tokio::select! {
                                changed = conn_shutdown.changed() => {
                                    if changed.is_err() || *conn_shutdown.borrow() {
                                        break None;
                                    }
                                }
                                res = &mut accept_fut => break Some(res),
                            }
                        };
                        match handshake {
                            Some(Ok(Ok(tls_stream))) => {
                                if !client_cert_allowed(
                                    tls_stream.get_ref().1.peer_certificates(),
                                    &ing.config.allowed_client_cns,
                                ) {
                                    ing.stats.dropped_tls_auth.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    serve_stream(
                                        BufReader::new(tls_stream),
                                        peer.ip(),
                                        &ing,
                                        conn_shutdown,
                                    )
                                    .await;
                                }
                            }
                            Some(Ok(Err(_)) | Err(_)) => {
                                ing.stats.dropped_tls_auth.fetch_add(1, Ordering::Relaxed);
                            }
                            None => {}
                        }
                        ing.stats.active_connections.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }
        drop(listener);
        while connections.join_next().await.is_some() {}
    })
}

/// Running inbound syslog listeners started by [`start_syslog_listeners`] (#207).
pub struct SyslogRuntime {
    ingestor: Arc<SyslogIngestor>,
    shutdown: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    tls_addr: Option<SocketAddr>,
}

impl std::fmt::Debug for SyslogRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyslogRuntime")
            .field("udp_addr", &self.udp_addr)
            .field("tcp_addr", &self.tcp_addr)
            .field("tls_addr", &self.tls_addr)
            .field("listeners", &self.handles.len())
            .finish_non_exhaustive()
    }
}

impl SyslogRuntime {
    /// Returns the shared [`SyslogIngestor`] backing these listeners.
    #[must_use]
    pub const fn ingestor(&self) -> &Arc<SyslogIngestor> {
        &self.ingestor
    }

    /// Bound UDP address, if enabled.
    #[must_use]
    pub const fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addr
    }

    /// Bound TCP address, if enabled.
    #[must_use]
    pub const fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    /// Bound TLS (RFC 5425) address, if enabled.
    #[must_use]
    pub const fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls_addr
    }

    /// Signals every syslog listener to stop accepting frames and waits for
    /// their tasks to finish cleanly.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for handle in self.handles {
            let _ = handle.await;
        }
    }
}

/// Binds and spawns every configured UDP, TCP, and TLS (RFC 5425) inbound
/// syslog listener from `[syslog]` settings (#207).
///
/// # Errors
///
/// Returns an error message if any configured socket cannot be bound or the
/// TLS acceptor cannot be built.
pub async fn start_syslog_listeners(
    cfg: &crate::config::SyslogSettings,
    tls: &crate::config::TlsSettings,
    store: Arc<dyn EventStore>,
    clock: Arc<dyn Clock + Send + Sync>,
) -> Result<SyslogRuntime, String> {
    let listener_cfg = cfg.listener_config()?;
    let tls_acceptor = if cfg.tls.is_some() {
        Some(build_syslog_tls_acceptor(&SyslogTlsConfig {
            tls: tls.clone(),
            client_ca_file: cfg.tls_client_ca_file.clone(),
        })?)
    } else {
        None
    };
    let udp_socket = match cfg.udp {
        Some(addr) => Some(
            UdpSocket::bind(addr)
                .await
                .map_err(|e| format!("cannot bind syslog UDP listener {addr}: {e}"))?,
        ),
        None => None,
    };
    let tcp_listener = match cfg.tcp {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("cannot bind syslog TCP listener {addr}: {e}"))?,
        ),
        None => None,
    };
    let tls_listener = match cfg.tls {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("cannot bind syslog TLS listener {addr}: {e}"))?,
        ),
        None => None,
    };

    let ingestor = Arc::new(SyslogIngestor::new(listener_cfg, store, clock));
    let (shutdown, shutdown_rx) = watch::channel(false);
    let mut handles = Vec::new();
    let udp_addr = udp_socket.as_ref().and_then(|s| s.local_addr().ok());
    let tcp_addr = tcp_listener.as_ref().and_then(|l| l.local_addr().ok());
    let tls_addr = tls_listener.as_ref().and_then(|l| l.local_addr().ok());

    if let Some(socket) = udp_socket {
        handles.push(spawn_udp_listener(
            socket,
            Arc::clone(&ingestor),
            shutdown_rx.clone(),
        ));
    }
    if let Some(listener) = tcp_listener {
        handles.push(spawn_tcp_listener(
            listener,
            Arc::clone(&ingestor),
            shutdown_rx.clone(),
        ));
    }
    if let (Some(listener), Some(acceptor)) = (tls_listener, tls_acceptor) {
        handles.push(spawn_tls_listener(
            listener,
            acceptor,
            Arc::clone(&ingestor),
            shutdown_rx,
        ));
    }

    Ok(SyslogRuntime {
        ingestor,
        shutdown,
        handles,
        udp_addr,
        tcp_addr,
        tls_addr,
    })
}

async fn serve_stream<R: AsyncBufRead + Unpin>(
    mut reader: R,
    peer_ip: IpAddr,
    ingestor: &Arc<SyslogIngestor>,
    mut shutdown: watch::Receiver<bool>,
) {
    let max_bytes = ingestor.config.effective_max_bytes();
    let idle = ingestor.config.idle_timeout;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let next = tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
                continue;
            }
            res = tokio::time::timeout(idle, read_framed_message(&mut reader, max_bytes)) => res,
        };
        match next {
            Ok(Ok(frame)) => {
                let ing = Arc::clone(ingestor);
                let _ =
                    tokio::task::spawn_blocking(move || ing.ingest_frame(peer_ip, &frame)).await;
            }
            Ok(Err(FrameError::Oversized)) => {
                ingestor.stats.received.fetch_add(1, Ordering::Relaxed);
                ingestor
                    .stats
                    .dropped_oversized
                    .fetch_add(1, Ordering::Relaxed);
                break;
            }
            Ok(Err(FrameError::Eof | FrameError::Io)) | Err(_) => break,
        }
    }
}

fn client_cert_allowed(
    certs: Option<&[rustls::pki_types::CertificateDer<'_>]>,
    allowed_cns: &[String],
) -> bool {
    if allowed_cns.is_empty() {
        return true;
    }
    let Some(leaf) = certs.and_then(|chain| chain.first()) else {
        return false;
    };
    let Ok(summary) = CertSummary::from_der(leaf.as_ref()) else {
        return false;
    };
    let Some(cn) = summary.subject.common_name() else {
        return false;
    };
    allowed_cns
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(cn))
}

fn lock_unpoison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn new_uuid7(now: Timestamp) -> Option<Uuid7> {
    let mut bytes = [0u8; 16];
    crate::tls::fill_random(&mut bytes).ok()?;
    let ms = u64::try_from(now.unix_micros().div_euclid(1_000))
        .ok()?
        .to_be_bytes();
    bytes[..6].copy_from_slice(&ms[2..]);
    bytes[6] = 0x70 | (bytes[6] & 0x0f);
    bytes[8] = 0x80 | (bytes[8] & 0x3f);
    Uuid7::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use palisade_proto::events::{EventType, SourceKind};
    use palisade_proto::pki::FixedClock;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpStream;

    use super::*;
    use crate::enrol::MemoryEvents;

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[15] = n;
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn ts() -> Timestamp {
        Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap()
    }

    fn loopback_allowlist() -> CidrAllowlist {
        CidrAllowlist::from_strs(["127.0.0.0/8", "::1/128"]).unwrap()
    }

    const SAMPLE_CEF: &str = "<134>1 2026-11-30T12:00:00Z fw-edge-1 edge-fw - - - \
        CEF:0|EdgeNet|Gateway|1.0|100|Outbound Block|7|\
        src=10.1.2.3 dst=198.51.100.10 spt=51234 dpt=443 proto=TCP act=deny";

    const SAMPLE_LEEF: &str = "<134>1 2026-11-30T12:00:01Z fw-edge-2 edge-fw - - - \
        LEEF:1.0|EdgeNet|Gateway|2.0|AllowConn|\
        src=10.1.2.4\tdst=203.0.113.5\tsrcPort=55000\tdstPort=80\tproto=TCP\taction=allow";

    #[tokio::test]
    async fn udp_listener_ingests_cef_and_leef_and_maintains_hash_chain() {
        let events = Arc::new(MemoryEvents::default());
        let cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        let ingestor = Arc::new(SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        ));

        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server_sock.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = spawn_udp_listener(server_sock, Arc::clone(&ingestor), rx);

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender.send_to(SAMPLE_CEF.as_bytes(), addr).await.unwrap();
        sender.send_to(SAMPLE_LEEF.as_bytes(), addr).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().stored < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.await.unwrap();

        let stored = events.events();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].event_type, EventType::NetworkHostDecision);
        assert_eq!(
            stored[0].source.as_ref().map(|s| s.kind),
            Some(SourceKind::ThirdParty)
        );
        assert_eq!(stored[0].seq, 0);
        assert!(stored[0].prev_hash.is_none());
        assert_eq!(stored[1].seq, 1);
        let expected_prev: [u8; 32] =
            Sha256::digest(stored[0].to_canonical_json().unwrap().as_bytes()).into();
        assert_eq!(
            stored[1].prev_hash,
            Some(Sha256Hex::from_bytes(expected_prev))
        );
    }

    #[tokio::test]
    async fn tcp_listener_handles_octet_counted_and_newline_frames() {
        let events = Arc::new(MemoryEvents::default());
        let cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        let ingestor = Arc::new(SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = spawn_tcp_listener(listener, Arc::clone(&ingestor), rx);

        let mut client = TcpStream::connect(addr).await.unwrap();
        // Frame 1: RFC 6587 octet-counted.
        let octet = format!("{} {}", SAMPLE_CEF.len(), SAMPLE_CEF);
        client.write_all(octet.as_bytes()).await.unwrap();
        // Frame 2: newline-delimited.
        client
            .write_all(format!("{SAMPLE_LEEF}\r\n").as_bytes())
            .await
            .unwrap();
        client.flush().await.unwrap();
        drop(client);

        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().stored < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.await.unwrap();
        assert_eq!(events.events().len(), 2);
    }

    #[tokio::test]
    async fn allowlist_and_rate_limit_drop_disallowed_or_excess_frames() {
        let events = Arc::new(MemoryEvents::default());
        let allow = CidrAllowlist::from_strs(["10.0.0.0/8"]).unwrap();
        let mut cfg = SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), allow);
        cfg.rate_limit_per_sec = 1;
        let ingestor = SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        );

        let denied_ip: IpAddr = "192.0.2.5".parse().unwrap();
        assert_eq!(
            ingestor.ingest_frame(denied_ip, SAMPLE_CEF.as_bytes()),
            IngestOutcome::DroppedAllowlist
        );
        let allowed_ip: IpAddr = "10.2.3.4".parse().unwrap();
        assert_eq!(
            ingestor.ingest_frame(allowed_ip, SAMPLE_CEF.as_bytes()),
            IngestOutcome::Stored
        );
        assert_eq!(
            ingestor.ingest_frame(allowed_ip, SAMPLE_CEF.as_bytes()),
            IngestOutcome::DroppedRateLimit
        );
        let stats = ingestor.stats();
        assert_eq!(stats.stored, 1);
        assert_eq!(stats.dropped_allowlist, 1);
        assert_eq!(stats.dropped_rate_limit, 1);
    }

    #[tokio::test]
    async fn tls_listener_accepts_rfc5425_octet_counted_syslog_over_tls() {
        use std::sync::Arc as StdArc;

        use palisade_proto::events::DnsName;
        use rustls::pki_types::{CertificateDer, ServerName};
        use rustls::{ClientConfig, RootCertStore};
        use tokio_rustls::TlsConnector;

        use crate::config::{CryptoProfile, TlsSettings, TlsVersion};
        use crate::enrol::dev::DevServer;
        use crate::tls::{Identity, provider, server_config};

        let dir = std::env::temp_dir().join(format!("palisade-syslog-tls-{}", uuid(77)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dev = DevServer::create(
            &dir,
            &[DnsName::normalise("localhost").unwrap()],
            crate::enrol::EnrolSettings::default(),
        )
        .unwrap();

        let tls_settings = TlsSettings {
            cert_file: dev.cert_file.clone(),
            key_file: dev.key_file.clone(),
            min_version: TlsVersion::Tls13,
            profile: CryptoProfile::Default,
        };
        let id = Identity::load(&tls_settings).unwrap();
        let srv_cfg = server_config(&tls_settings, &id, None, &[]).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);

        // Client trusts the dev root CA.
        let root_pem = std::fs::read(&dev.root_file).unwrap();
        let mut roots = RootCertStore::empty();
        for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(&root_pem) {
            let c: CertificateDer<'static> = cert.unwrap();
            roots.add(c).unwrap();
        }
        let client_cfg =
            ClientConfig::builder_with_provider(StdArc::new(provider(CryptoProfile::Default)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let connector = TlsConnector::from(StdArc::new(client_cfg));

        let events = Arc::new(MemoryEvents::default());
        let cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        let ingestor = Arc::new(SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = spawn_tls_listener(listener, acceptor, Arc::clone(&ingestor), rx);

        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let framed = format!("{} {}", SAMPLE_CEF.len(), SAMPLE_CEF);
        tls.write_all(framed.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        tls.shutdown().await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().stored < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(events.events().len(), 1);
    }

    #[test]
    fn restarted_ingestor_resumes_hash_chain_from_existing_store() {
        let events = Arc::new(MemoryEvents::default());
        let tenant = TenantId(uuid(1));
        let device = HostId(uuid(2));
        let peer: IpAddr = "127.0.0.1".parse().unwrap();

        let first = SyslogIngestor::new(
            SyslogListenerConfig::new(tenant, device, loopback_allowlist()),
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        );
        assert_eq!(
            first.ingest_frame(peer, SAMPLE_CEF.as_bytes()),
            IngestOutcome::Stored
        );
        drop(first);

        // Construct a brand-new ingestor over the same non-empty EventStore.
        let restarted = SyslogIngestor::new(
            SyslogListenerConfig::new(tenant, device, loopback_allowlist()),
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        );
        assert_eq!(
            restarted.ingest_frame(peer, SAMPLE_LEEF.as_bytes()),
            IngestOutcome::Stored
        );

        let stored = events.events();
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0].seq, 0);
        assert!(stored[0].prev_hash.is_none());
        assert_eq!(stored[1].seq, 1);
        let expected_prev: [u8; 32] =
            Sha256::digest(stored[0].to_canonical_json().unwrap().as_bytes()).into();
        assert_eq!(
            stored[1].prev_hash,
            Some(Sha256Hex::from_bytes(expected_prev))
        );
    }

    #[test]
    fn syslog_events_are_tagged_forwarded_and_extract_forwarded_discovery_items() {
        use palisade_proto::discovery::{DiscoverySource, is_forwarded_event};

        let events = Arc::new(MemoryEvents::default());
        let captured = Arc::new(Mutex::new(Vec::<DiscoveryItem>::new()));
        let captured_clone = Arc::clone(&captured);
        let cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        let ingestor = SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        )
        .with_discovery_sink(Arc::new(move |item| {
            captured_clone.lock().unwrap().push(item);
        }));
        let peer: IpAddr = "127.0.0.1".parse().unwrap();

        // Standard network syslog event gets tagged `discovery.source=forwarded`.
        assert_eq!(
            ingestor.ingest_frame(peer, SAMPLE_CEF.as_bytes()),
            IngestOutcome::Stored
        );
        let stored = events.events();
        assert_eq!(stored.len(), 1);
        assert!(is_forwarded_event(&stored[0]));
        assert_eq!(
            stored[0]
                .labels
                .as_map()
                .iter()
                .find(|(k, _)| k.as_str() == FORWARDED_SOURCE_LABEL_KEY)
                .map(|(_, v)| v.as_str()),
            Some(FORWARDED_SOURCE_LABEL_VALUE)
        );

        // File-decision CEF frame emits a `DiscoverySource::Forwarded` item.
        let file_sha = "ab".repeat(32);
        let file_cef = format!(
            "<134>1 2026-11-30T12:00:02Z win-host-9 collector - - - \
             CEF:0|Collector|Sensor|1.0|3076|AppAudit|5|\
             filePath=C:\\\\Apps\\\\tool.exe fileHashSha256={file_sha} act=audit"
        );
        assert_eq!(
            ingestor.ingest_frame(peer, file_cef.as_bytes()),
            IngestOutcome::ForwardedDiscovery
        );
        assert_eq!(ingestor.stats().forwarded_discovery, 1);
        let items = captured.lock().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].source, DiscoverySource::Forwarded);
        assert_eq!(items[0].device_name.as_deref(), Some("win-host-9"));
        assert_eq!(items[0].sha256.unwrap().to_string(), file_sha);
    }

    #[test]
    fn ingestor_applies_per_source_regex_and_kv_parser_profiles() {
        use std::collections::BTreeMap;

        use palisade_proto::syslog::{SourceParserKind, SourceParserProfile};

        let events = Arc::new(MemoryEvents::default());
        let mut cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        cfg.parser_profiles = SourceParserRegistry::compile(&[SourceParserProfile {
            name: "edge-regex".to_owned(),
            source_cidrs: loopback_allowlist(),
            app_name: Some("edgefw".to_owned()),
            hostname: None,
            kind: SourceParserKind::Regex {
                pattern: r"FLOW (?P<act>DENY|ALLOW) (?P<proto>TCP|UDP) (?P<src>[0-9.]+):(?P<spt>\d+) -> (?P<dst>[0-9.]+):(?P<dpt>\d+)".to_owned(),
                field_map: BTreeMap::new(),
            },
        }])
        .unwrap();
        let ingestor = SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        );

        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let line = b"<134>1 2026-11-30T12:00:00Z fw-01 edgefw - - - FLOW DENY TCP 10.1.2.3:50000 -> 198.51.100.7:443";
        assert_eq!(ingestor.ingest_frame(peer, line), IngestOutcome::Stored);
        let stored = events.events();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].network.as_ref().unwrap().remote_port, Some(443));
    }

    #[tokio::test]
    async fn tls_listener_mtls_verifies_client_certificates_and_cn_allowlist() {
        use std::sync::Arc as StdArc;

        use palisade_proto::events::DnsName;
        use palisade_proto::pki::leaf_key::LeafKey;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConfig, RootCertStore};
        use tokio_rustls::TlsConnector;

        use crate::config::{CryptoProfile, TlsSettings, TlsVersion};
        use crate::enrol::dev::DevServer;
        use crate::tls::provider;

        let dir = std::env::temp_dir().join(format!("palisade-syslog-mtls-{}", uuid(88)));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dev = DevServer::create(
            &dir,
            &[DnsName::normalise("localhost").unwrap()],
            crate::enrol::EnrolSettings::default(),
        )
        .unwrap();

        let tls_cfg = SyslogTlsConfig {
            tls: TlsSettings {
                cert_file: dev.cert_file.clone(),
                key_file: dev.key_file.clone(),
                min_version: TlsVersion::Tls13,
                profile: CryptoProfile::Default,
            },
            client_ca_file: Some(dev.agent_ca_file.clone()),
        };
        let acceptor = build_syslog_tls_acceptor(&tls_cfg).unwrap();

        // Issue a valid client cert signed by the trusted agent CA.
        let now = dev.clock.now();
        let client_device = HostId(uuid(44));
        let (client_key, client_pkcs8) = LeafKey::generate().unwrap();
        let client_cert = dev
            .authority
            .issue_device(
                client_key.public_key(),
                client_device,
                TenantId(uuid(1)),
                now,
                30,
            )
            .unwrap();
        let expected_cn = CertSummary::from_der(client_cert.der())
            .unwrap()
            .subject
            .common_name()
            .unwrap()
            .to_owned();

        let load_roots = || {
            let root_pem = std::fs::read(&dev.root_file).unwrap();
            let mut roots = RootCertStore::empty();
            for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(&root_pem) {
                let c: CertificateDer<'static> = cert.unwrap();
                roots.add(c).unwrap();
            }
            roots
        };

        let events = Arc::new(MemoryEvents::default());
        let mut cfg =
            SyslogListenerConfig::new(TenantId(uuid(1)), HostId(uuid(2)), loopback_allowlist());
        cfg.allowed_client_cns = vec![expected_cn];
        let ingestor = Arc::new(SyslogIngestor::new(
            cfg,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(ts())),
        ));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let handle = spawn_tls_listener(listener, acceptor, Arc::clone(&ingestor), rx);

        // 1. Client with NO client cert is rejected by mTLS handshake.
        let no_auth_cfg =
            ClientConfig::builder_with_provider(StdArc::new(provider(CryptoProfile::Default)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(load_roots())
                .with_no_client_auth();
        let no_auth_connector = TlsConnector::from(StdArc::new(no_auth_cfg));
        let tcp_no_auth = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut s) = no_auth_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_no_auth)
            .await
        {
            let _ = s.write_all(format!("{SAMPLE_CEF}\n").as_bytes()).await;
            let _ = s.shutdown().await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().dropped_tls_auth < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(events.events().len(), 0);

        // 2. Client with valid CA-signed cert whose CN is NOT in allowed_client_cns is rejected.
        let (other_key, other_pkcs8) = LeafKey::generate().unwrap();
        let other_cert = dev
            .authority
            .issue_device(
                other_key.public_key(),
                HostId(uuid(99)),
                TenantId(uuid(1)),
                now,
                30,
            )
            .unwrap();
        let other_chain = vec![
            CertificateDer::from(other_cert.der().to_vec()),
            CertificateDer::from(dev.authority.issuing_der().to_vec()),
        ];
        let other_client_cfg =
            ClientConfig::builder_with_provider(StdArc::new(provider(CryptoProfile::Default)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(load_roots())
                .with_client_auth_cert(
                    other_chain,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(other_pkcs8.expose().to_vec())),
                )
                .unwrap();
        let other_connector = TlsConnector::from(StdArc::new(other_client_cfg));
        let tcp_other = TcpStream::connect(addr).await.unwrap();
        if let Ok(mut s) = other_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_other)
            .await
        {
            let _ = s.write_all(format!("{SAMPLE_CEF}\n").as_bytes()).await;
            let _ = s.shutdown().await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().dropped_tls_auth < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(events.events().len(), 0);

        // 3. Client with valid CA-signed cert matching allowed_client_cns succeeds!
        let valid_chain = vec![
            CertificateDer::from(client_cert.der().to_vec()),
            CertificateDer::from(dev.authority.issuing_der().to_vec()),
        ];
        let valid_client_cfg =
            ClientConfig::builder_with_provider(StdArc::new(provider(CryptoProfile::Default)))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(load_roots())
                .with_client_auth_cert(
                    valid_chain,
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_pkcs8.expose().to_vec())),
                )
                .unwrap();
        let valid_connector = TlsConnector::from(StdArc::new(valid_client_cfg));
        let tcp_ok = TcpStream::connect(addr).await.unwrap();
        let mut tls_ok = valid_connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_ok)
            .await
            .unwrap();
        let framed = format!("{} {}", SAMPLE_CEF.len(), SAMPLE_CEF);
        tls_ok.write_all(framed.as_bytes()).await.unwrap();
        tls_ok.flush().await.unwrap();
        tls_ok.shutdown().await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while ingestor.stats().stored < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(events.events().len(), 1);
        assert_eq!(ingestor.stats().dropped_tls_auth, 2);
    }

    #[tokio::test]
    async fn start_syslog_listeners_binds_udp_and_tcp_and_shuts_down_cleanly() {
        let events = Arc::new(MemoryEvents::default());
        let settings = crate::config::SyslogSettings {
            tenant: TenantId(uuid(99)),
            collector_host_id: HostId(uuid(100)),
            allowlist: vec!["127.0.0.1/32".to_owned()],
            rate_limit_per_sec: 100,
            max_message_bytes: MAX_SYSLOG_BYTES,
            max_connections: 16,
            idle_timeout: Duration::from_secs(5),
            output_file: PathBuf::from("syslog-test.jsonl"),
            udp: Some("127.0.0.1:0".parse().unwrap()),
            tcp: Some("127.0.0.1:0".parse().unwrap()),
            tls: None,
            tls_client_ca_file: None,
            allowed_client_cns: Vec::new(),
        };
        let dummy_tls = crate::config::TlsSettings {
            cert_file: PathBuf::from("unused.pem"),
            key_file: PathBuf::from("unused.key"),
            min_version: crate::config::TlsVersion::Tls13,
            profile: crate::config::CryptoProfile::Default,
        };
        let rt = start_syslog_listeners(
            &settings,
            &dummy_tls,
            Arc::clone(&events) as Arc<dyn EventStore>,
            Arc::new(FixedClock(
                Timestamp::from_unix_micros(1_764_000_000_000_000).unwrap(),
            )),
        )
        .await
        .unwrap();
        let udp_addr = rt.udp_addr().unwrap();
        let tcp_addr = rt.tcp_addr().unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sender
            .send_to(SAMPLE_CEF.as_bytes(), udp_addr)
            .await
            .unwrap();

        let mut tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
        use tokio::io::AsyncWriteExt as _;
        tcp.write_all(format!("{SAMPLE_CEF}\n").as_bytes())
            .await
            .unwrap();
        tcp.shutdown().await.unwrap();

        // Keep an idle TCP connection open across shutdown to verify JoinSet draining.
        let _idle_tcp = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();

        tokio::time::timeout(Duration::from_secs(5), async {
            while rt.ingestor().stats().stored < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        tokio::time::timeout(Duration::from_secs(5), rt.shutdown())
            .await
            .expect("shutdown drains active connections promptly");
        assert_eq!(events.events().len(), 2);
    }

    #[test]
    fn syslog_file_store_continues_hash_chain_across_restarts_and_rejects_corruption() {
        let dir =
            std::env::temp_dir().join(format!("palisade-syslog-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("syslog.jsonl");
        let tenant = TenantId(uuid(71));
        let host = HostId(uuid(72));
        let clock = Arc::new(FixedClock(
            Timestamp::from_unix_micros(1_764_000_000_000_000).unwrap(),
        ));
        let allowlist = CidrAllowlist::from_strs(["127.0.0.1/32"]).unwrap();

        {
            let store = Arc::new(SyslogFileStore::open(path.clone()).unwrap());
            let ingestor = SyslogIngestor::new(
                SyslogListenerConfig::new(tenant, host, allowlist.clone()),
                store,
                Arc::clone(&clock) as Arc<dyn Clock + Send + Sync>,
            );
            assert_eq!(
                ingestor.ingest_frame(IpAddr::from([127, 0, 0, 1]), SAMPLE_CEF.as_bytes()),
                IngestOutcome::Stored
            );
            assert_eq!(
                ingestor.ingest_frame(IpAddr::from([127, 0, 0, 1]), SAMPLE_CEF.as_bytes()),
                IngestOutcome::Stored
            );
        }

        // Reopen on the same file: seq must continue at 2 with valid prev_hash.
        {
            let store = Arc::new(SyslogFileStore::open(path.clone()).unwrap());
            assert_eq!(
                store.latest_chain_head(tenant, host).map(|(s, _)| s),
                Some(1)
            );
            let ingestor = SyslogIngestor::new(
                SyslogListenerConfig::new(tenant, host, allowlist),
                store,
                clock,
            );
            assert_eq!(
                ingestor.ingest_frame(IpAddr::from([127, 0, 0, 1]), SAMPLE_CEF.as_bytes()),
                IngestOutcome::Stored
            );
        }

        // Verify all 3 persisted events form one unbroken hash chain.
        let contents = std::fs::read_to_string(&path).unwrap();
        let events: Vec<Event> = contents
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].seq, 0);
        assert_eq!(events[1].seq, 1);
        assert_eq!(events[2].seq, 2);
        let report = crate::enrol::events::verify_device_chain(&events, None);
        assert!(report.is_intact(), "{report:?}");

        // Corrupt the JSONL file and confirm SyslogFileStore::open fails closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "syslog file must be restricted to 0600");
        }
        let mut corrupt = contents;
        corrupt.push_str("{not-valid-json}\n");
        std::fs::write(&path, corrupt).unwrap();
        let err = SyslogFileStore::open(path).unwrap_err();
        assert!(err.contains("corrupt syslog event"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn read_newline_delimited_aborts_immediately_without_draining_endless_stream() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        /// Emits chunks of `'A'` forever (never sending `\n` or EOF) and counts reads.
        struct EndlessStream {
            reads: Arc<AtomicUsize>,
        }

        impl tokio::io::AsyncRead for EndlessStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.reads.fetch_add(1, Ordering::Relaxed);
                let fill = buf.remaining().min(64);
                buf.put_slice(&vec![b'A'; fill]);
                Poll::Ready(Ok(()))
            }
        }

        let reads = Arc::new(AtomicUsize::new(0));
        let mut reader = BufReader::with_capacity(
            64,
            EndlessStream {
                reads: Arc::clone(&reads),
            },
        );
        let err = read_framed_message(&mut reader, 100).await.unwrap_err();
        assert_eq!(err, FrameError::Oversized);
        // Aborted as soon as > 100 bytes were observed, instead of looping forever.
        assert!(
            reads.load(Ordering::Relaxed) <= 3,
            "must abort immediately after exceeding max_bytes"
        );
    }
}
