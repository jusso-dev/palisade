//! Outbound syslog forwarding (#198).
//!
//! Each configured destination has a durable queue ([`queue::Queue`]) and
//! one worker task. Events that pass the destination's [`Filter`] are encoded
//! at once (RFC 5424 or RFC 3164 around JSON, CEF, LEEF or `key=value`, by
//! `palisade_proto::encode`) and appended to the queue; the worker sends
//! them in order, in batches, and deletes them only after the transport
//! accepted them. When sending fails the worker drops the connection and
//! retries with exponential backoff, so a destination that is down for an
//! hour receives its backlog in order when it recovers.
//!
//! Delivery is at least once over TCP and TLS: a batch whose write failed is
//! sent again, so a receiver may see a message twice after a reconnect.
//! UDP is lossy: datagrams are dropped silently by the network or a busy
//! receiver, and configuration warns when it is chosen.
//!
//! The queue is bounded by age (default 7 days) and size (default 1 GiB).
//! Dropped messages are counted and logged as
//! `integration.destination.dropped`, and a growing backlog is reported once
//! as `integration.destination.backlog` until it clears.
//!
//! Forwarded events are the agents' events as they are stored, and the
//! server's admin audit records as `admin.*` canonical events. Inbound
//! syslog (#207) is not forwarded, so a destination that is also a source
//! cannot loop.

pub mod audit;
pub mod config;
pub mod queue;
pub mod transport;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use palisade_proto::encode::{self, EncodeOptions, Filter, StreamFraming};
use palisade_proto::events::{Event, HostId, TenantId};
use palisade_proto::pki::Clock;
use serde::Serialize;
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use self::queue::Queue;
use self::transport::{Connection, Endpoint, TlsClientSettings, Transport};

/// Messages sent per write.
const BATCH: usize = 256;
/// How often a quiet worker prunes its queue and checks the backlog.
const IDLE_TICK: Duration = Duration::from_secs(30);

/// One destination, validated.
#[derive(Clone, Debug)]
pub struct DestinationSettings {
    /// A unique name, used in logs, metrics and the API.
    pub name: String,
    /// Whether events are queued and sent.
    pub enabled: bool,
    /// The receiver's host name or IP address.
    pub host: String,
    /// The receiver's port.
    pub port: u16,
    /// UDP, TCP or TLS.
    pub transport: Transport,
    /// TCP and TLS framing.
    pub stream_framing: StreamFraming,
    /// TLS settings, for [`Transport::Tls`].
    pub tls: TlsClientSettings,
    /// How to encode events.
    pub encode: EncodeOptions,
    /// Which events to send.
    pub filter: Filter,
    /// Messages older than this are dropped from the queue.
    pub max_queue_age: Duration,
    /// The most bytes the queue holds; the oldest messages are dropped
    /// beyond it.
    pub max_queue_bytes: u64,
    /// A backlog of this many messages raises the backlog alert.
    pub backlog_alert_messages: u64,
    /// A backlog whose oldest message is this old raises the backlog alert.
    pub backlog_alert_age: Duration,
    /// The first retry delay; it doubles up to [`Self::retry_max`].
    pub retry_initial: Duration,
    /// The longest retry delay.
    pub retry_max: Duration,
    /// Connect, handshake and write timeout.
    pub timeout: Duration,
}

/// The `[syslog_output]` section, validated.
#[derive(Clone, Debug)]
pub struct ForwardSettings {
    /// The directory holding one queue file per destination.
    pub queue_dir: std::path::PathBuf,
    /// The device ID the server's own (admin audit) events carry.
    pub server_host_id: HostId,
    /// The server's host name, for its own events.
    pub server_host_name: Option<String>,
    /// The destinations.
    pub destinations: Vec<DestinationSettings>,
}

/// Counters and state of one destination.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DestinationStatus {
    /// The destination's name.
    pub name: String,
    /// `udp`, `tcp` or `tls`.
    pub transport: &'static str,
    /// `host:port`.
    pub address: String,
    /// The body encoding.
    pub encoding: String,
    /// Whether the destination is enabled.
    pub enabled: bool,
    /// Messages waiting.
    pub queued: u64,
    /// Bytes waiting.
    pub queued_bytes: u64,
    /// Messages sent.
    pub delivered: u64,
    /// Messages dropped because they were older than the maximum age.
    pub dropped_age: u64,
    /// Messages dropped to keep the queue under its maximum size.
    pub dropped_size: u64,
    /// Events that could not be encoded or queued.
    pub failed: u64,
    /// Messages that were shortened to fit.
    pub truncated: u64,
    /// Whether the backlog alert is raised.
    pub backlog_alert: bool,
    /// Whether a connection is open.
    pub connected: bool,
    /// The last send or connection error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// When a batch was last delivered, in microseconds since the epoch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_delivery_micros: Option<i64>,
    /// Whether UDP was chosen (lossy).
    pub lossy: bool,
}

/// The result of a test send.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TestResult {
    /// The destination.
    pub destination: String,
    /// `udp`, `tcp` or `tls`.
    pub transport: &'static str,
    /// Whether the transport accepted the message.
    pub ok: bool,
    /// What happened.
    pub detail: String,
    /// The message that was sent.
    pub message: String,
}

#[derive(Debug, Default)]
struct Counters {
    delivered: AtomicU64,
    dropped_age: AtomicU64,
    dropped_size: AtomicU64,
    failed: AtomicU64,
    truncated: AtomicU64,
    backlog_alert: AtomicBool,
    connected: AtomicBool,
    last_delivery: AtomicI64,
}

#[derive(Debug)]
struct Destination {
    settings: DestinationSettings,
    endpoint: Endpoint,
    queue: Queue,
    counters: Counters,
    last_error: Mutex<Option<String>>,
    wake: Notify,
}

impl Destination {
    fn set_error(&self, e: Option<String>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = e;
    }

    fn record_dropped(&self, d: queue::Dropped) {
        if d.by_age > 0 || d.by_size > 0 {
            self.counters
                .dropped_age
                .fetch_add(d.by_age, Ordering::Relaxed);
            self.counters
                .dropped_size
                .fetch_add(d.by_size, Ordering::Relaxed);
            tracing::error!(
                event = "integration.destination.dropped",
                destination = %self.settings.name,
                by_age = d.by_age,
                by_size = d.by_size,
                "syslog destination queue dropped messages"
            );
        }
    }

    /// Whether this destination is explicitly scoped to `tenant`.
    ///
    /// Unfiltered destinations (`filter.tenants.is_empty()`) are instance-wide
    /// and therefore not explicitly scoped to an individual tenant.
    fn allows_tenant(&self, tenant: TenantId) -> bool {
        !self.settings.filter.tenants.is_empty() && self.settings.filter.tenants.contains(&tenant)
    }

    fn status(&self) -> DestinationStatus {
        let (queued, queued_bytes) = self.queue.len();
        let c = &self.counters;
        let last = c.last_delivery.load(Ordering::Relaxed);
        DestinationStatus {
            name: self.settings.name.clone(),
            transport: self.settings.transport.as_str(),
            address: format!("{}:{}", self.settings.host, self.settings.port),
            encoding: self.settings.encode.encoding.to_string(),
            enabled: self.settings.enabled,
            queued,
            queued_bytes,
            delivered: c.delivered.load(Ordering::Relaxed),
            dropped_age: c.dropped_age.load(Ordering::Relaxed),
            dropped_size: c.dropped_size.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
            truncated: c.truncated.load(Ordering::Relaxed),
            backlog_alert: c.backlog_alert.load(Ordering::Relaxed),
            connected: c.connected.load(Ordering::Relaxed),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            last_delivery_micros: (last != 0).then_some(last),
            lossy: self.settings.transport == Transport::Udp,
        }
    }
}

/// The running forwarder: every destination's queue and worker.
pub struct Forwarder {
    destinations: BTreeMap<String, Arc<Destination>>,
    clock: Arc<dyn Clock + Send + Sync>,
    server_host_id: HostId,
    server_host_name: Option<String>,
    shutdown: watch::Sender<bool>,
    workers: Mutex<Vec<JoinHandle<()>>>,
}

impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Forwarder")
            .field(
                "destinations",
                &self.destinations.keys().collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

fn safe_file_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn endpoint(d: &DestinationSettings) -> Result<Endpoint, String> {
    let tls = if d.transport == Transport::Tls {
        Some(transport::client_config(&d.tls).map_err(|e| format!("{}: {e}", d.name))?)
    } else {
        None
    };
    Ok(Endpoint {
        host: d.host.clone(),
        port: d.port,
        transport: d.transport,
        stream_framing: d.stream_framing,
        tls,
        server_name: d.tls.server_name.clone().unwrap_or_else(|| d.host.clone()),
        timeout: d.timeout,
    })
}

impl Forwarder {
    /// Opens every destination's queue and starts its worker. Must be called
    /// inside a Tokio runtime.
    ///
    /// # Errors
    ///
    /// A message if the queue directory, a queue file or a TLS
    /// configuration cannot be set up.
    pub fn start(
        settings: &ForwardSettings,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(&settings.queue_dir)
            .map_err(|e| format!("{}: {e}", settings.queue_dir.display()))?;
        let mut destinations = BTreeMap::new();
        for d in &settings.destinations {
            let path = settings
                .queue_dir
                .join(format!("{}.sqlite", safe_file_name(&d.name)));
            let queue = Queue::open(&path, d.max_queue_bytes)?;
            let dest = Arc::new(Destination {
                endpoint: endpoint(d)?,
                settings: d.clone(),
                queue,
                counters: Counters::default(),
                last_error: Mutex::new(None),
                wake: Notify::new(),
            });
            destinations.insert(d.name.clone(), dest);
        }
        let (shutdown, rx) = watch::channel(false);
        let fwd = Arc::new(Self {
            destinations,
            clock,
            server_host_id: settings.server_host_id,
            server_host_name: settings.server_host_name.clone(),
            shutdown,
            workers: Mutex::new(Vec::new()),
        });
        let handles: Vec<JoinHandle<()>> = fwd
            .destinations
            .values()
            .filter(|d| d.settings.enabled)
            .map(|d| {
                tokio::spawn(run_worker(
                    Arc::clone(d),
                    Arc::clone(&fwd.clock),
                    rx.clone(),
                ))
            })
            .collect();
        *fwd.workers.lock().unwrap_or_else(PoisonError::into_inner) = handles;
        Ok(fwd)
    }

    /// Encodes `event` for every enabled destination it passes the filter
    /// of, and queues it. Never blocks on the network.
    pub fn offer(&self, event: &Event) {
        self.offer_many(std::slice::from_ref(event));
    }

    /// As [`Self::offer`] for several events, in order, with one queue write
    /// per destination.
    pub fn offer_many(&self, events: &[Event]) {
        let now = self.clock.now().unix_micros();
        for d in self.destinations.values() {
            if !d.settings.enabled {
                continue;
            }
            let mut messages = Vec::new();
            for event in events.iter().filter(|e| d.settings.filter.matches(e)) {
                match encode::encode(event, &d.settings.encode) {
                    Ok(m) => {
                        if m.truncated {
                            d.counters.truncated.fetch_add(1, Ordering::Relaxed);
                        }
                        messages.push(m.message);
                    }
                    Err(e) => {
                        d.counters.failed.fetch_add(1, Ordering::Relaxed);
                        tracing::error!(destination = %d.settings.name, error = %e, "cannot encode an event for syslog");
                    }
                }
            }
            if messages.is_empty() {
                continue;
            }
            let refs: Vec<&str> = messages.iter().map(String::as_str).collect();
            match d.queue.push_many(&refs, now) {
                Ok(dropped) => d.record_dropped(dropped),
                Err(e) => {
                    d.counters
                        .failed
                        .fetch_add(messages.len() as u64, Ordering::Relaxed);
                    tracing::error!(destination = %d.settings.name, error = %e, "cannot queue events for syslog");
                    continue;
                }
            }
            d.wake.notify_one();
        }
    }

    /// Queues the admin audit record `entry` as a canonical `admin.*`
    /// event.
    pub fn offer_audit(&self, entry: &crate::mgmt::audit::AuditEntry) {
        match audit::to_event(entry, self.server_host_id, self.server_host_name.as_deref()) {
            Ok(event) => self.offer(&event),
            Err(e) => {
                tracing::error!(error = %e, audit_id = %entry.id, "cannot convert an audit record for syslog")
            }
        }
    }

    /// The status of every destination, by name.
    #[must_use]
    pub fn status(&self) -> Vec<DestinationStatus> {
        self.destinations.values().map(|d| d.status()).collect()
    }

    /// The status of destinations explicitly scoped to `tenant`, by name.
    ///
    /// Unfiltered (instance-wide) destinations and destinations scoped to other
    /// tenants are omitted.
    #[must_use]
    pub fn status_for_tenant(&self, tenant: TenantId) -> Vec<DestinationStatus> {
        self.destinations
            .values()
            .filter(|d| d.allows_tenant(tenant))
            .map(|d| d.status())
            .collect()
    }

    /// Whether a destination named `name` exists.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.destinations.contains_key(name)
    }

    /// Whether a destination named `name` exists and is explicitly scoped to
    /// `tenant`.
    #[must_use]
    pub fn has_for_tenant(&self, name: &str, tenant: TenantId) -> bool {
        self.destinations
            .get(name)
            .is_some_and(|d| d.allows_tenant(tenant))
    }

    /// Like [`Self::test_send`], restricted to destinations explicitly scoped
    /// to `tenant`. Returns `None` if no such destination exists or it is
    /// outside `tenant`'s scope.
    pub async fn test_send_for_tenant(&self, name: &str, tenant: TenantId) -> Option<TestResult> {
        if !self.has_for_tenant(name, tenant) {
            return None;
        }
        self.test_send(name, tenant).await
    }

    /// Sends a synthetic event to the destination `name` on a fresh
    /// connection, outside the queue, and reports what the transport did.
    /// `None` if there is no such destination.
    pub async fn test_send(&self, name: &str, tenant: TenantId) -> Option<TestResult> {
        let d = self.destinations.get(name)?;
        let now = self.clock.now();
        let millis = u64::try_from(now.unix_micros().div_euclid(1000)).unwrap_or(0);
        let result = |ok: bool, detail: String, message: String| TestResult {
            destination: name.to_owned(),
            transport: d.settings.transport.as_str(),
            ok,
            detail,
            message,
        };
        let id = match crate::mgmt::api::try_new_uuid7(millis) {
            Ok(id) => id,
            Err(e) => return Some(result(false, e.to_owned(), String::new())),
        };
        let event = match encode::synthetic_event(tenant, self.server_host_id, id, now) {
            Ok(e) => e,
            Err(e) => return Some(result(false, e, String::new())),
        };
        let message = match encode::encode(&event, &d.settings.encode) {
            Ok(m) => m.message,
            Err(e) => return Some(result(false, e.to_string(), String::new())),
        };
        let outcome = async {
            let mut conn = transport::connect(&d.endpoint).await?;
            conn.send(&[&message], d.settings.timeout).await
        }
        .await;
        Some(match outcome {
            Ok(()) if d.settings.transport == Transport::Udp => result(
                true,
                "sent; UDP gives no delivery confirmation".to_owned(),
                message,
            ),
            Ok(()) => result(true, "delivered to the transport".to_owned(), message),
            Err(e) => result(false, e, message),
        })
    }

    /// Wakes every worker so it tries to send now.
    pub fn wake_all(&self) {
        for d in self.destinations.values() {
            d.wake.notify_one();
        }
    }

    /// Stops the workers. Queued messages stay on disk for the next start.
    pub async fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        let handles: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner));
        for h in handles {
            let _ = h.await;
        }
    }
}

/// Waits for `d`, a wake-up or shutdown. Returns `true` on shutdown.
async fn pause(d: Duration, wake: Option<&Notify>, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    let notified = async {
        match wake {
            Some(n) => n.notified().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        () = tokio::time::sleep(d) => false,
        () = notified => false,
        r = shutdown.changed() => r.is_err() || *shutdown.borrow(),
    }
}

fn check_backlog(d: &Destination, now_micros: i64) {
    let (count, _) = d.queue.len();
    let oldest_age = d
        .queue
        .peek(1)
        .ok()
        .and_then(|v| {
            v.first()
                .map(|m| now_micros.saturating_sub(m.enqueued_micros))
        })
        .unwrap_or(0);
    let age_limit = i64::try_from(d.settings.backlog_alert_age.as_micros()).unwrap_or(i64::MAX);
    let backlogged =
        count > 0 && (count >= d.settings.backlog_alert_messages || oldest_age >= age_limit);
    let was = d.counters.backlog_alert.swap(backlogged, Ordering::Relaxed);
    if backlogged && !was {
        tracing::warn!(
            event = "integration.destination.backlog",
            destination = %d.settings.name,
            queued = count,
            oldest_age_secs = oldest_age / 1_000_000,
            "syslog destination is falling behind"
        );
    } else if !backlogged && was {
        tracing::info!(
            event = "integration.destination.backlog_cleared",
            destination = %d.settings.name,
            "syslog destination caught up"
        );
    }
}

async fn run_worker(
    d: Arc<Destination>,
    clock: Arc<dyn Clock + Send + Sync>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut conn: Option<Connection> = None;
    let mut delay = d.settings.retry_initial;
    loop {
        if *shutdown.borrow() {
            break;
        }
        let now = clock.now().unix_micros();
        let age = i64::try_from(d.settings.max_queue_age.as_micros()).unwrap_or(i64::MAX);
        match d.queue.prune(now.saturating_sub(age)) {
            Ok(dropped) => d.record_dropped(dropped),
            Err(e) => {
                tracing::error!(destination = %d.settings.name, error = %e, "cannot prune the syslog queue")
            }
        }
        check_backlog(&d, now);
        let batch = match d.queue.peek(BATCH) {
            Ok(b) => b,
            Err(e) => {
                d.set_error(Some(e));
                if pause(delay, None, &mut shutdown).await {
                    break;
                }
                continue;
            }
        };
        if batch.is_empty() {
            if pause(IDLE_TICK, Some(&d.wake), &mut shutdown).await {
                break;
            }
            continue;
        }
        if let Some(c) = conn.as_mut()
            && c.peer_closed().await
        {
            conn = None;
        }
        if conn.is_none() {
            match transport::connect(&d.endpoint).await {
                Ok(c) => {
                    tracing::info!(destination = %d.settings.name, "syslog destination connected");
                    conn = Some(c);
                }
                Err(e) => {
                    d.counters.connected.store(false, Ordering::Relaxed);
                    tracing::warn!(destination = %d.settings.name, error = %e, retry_in_ms = delay.as_millis(), "syslog destination unreachable");
                    d.set_error(Some(e));
                    if pause(delay, None, &mut shutdown).await {
                        break;
                    }
                    delay = (delay * 2).min(d.settings.retry_max);
                    continue;
                }
            }
        }
        d.counters.connected.store(true, Ordering::Relaxed);
        let messages: Vec<&str> = batch.iter().map(|m| m.message.as_str()).collect();
        let Some(c) = conn.as_mut() else { continue };
        match c.send(&messages, d.settings.timeout).await {
            Ok(()) => {
                let last = batch.last().map_or(0, |m| m.id);
                if let Err(e) = d.queue.ack(last) {
                    tracing::error!(destination = %d.settings.name, error = %e, "cannot remove delivered messages from the syslog queue");
                }
                d.counters
                    .delivered
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                d.counters
                    .last_delivery
                    .store(clock.now().unix_micros(), Ordering::Relaxed);
                d.set_error(None);
                delay = d.settings.retry_initial;
            }
            Err(e) => {
                conn = None;
                d.counters.connected.store(false, Ordering::Relaxed);
                tracing::warn!(destination = %d.settings.name, error = %e, retry_in_ms = delay.as_millis(), "syslog send failed; will retry");
                d.set_error(Some(e));
                if pause(delay, None, &mut shutdown).await {
                    break;
                }
                delay = (delay * 2).min(d.settings.retry_max);
            }
        }
    }
    d.counters.connected.store(false, Ordering::Relaxed);
}

/// An [`crate::enrol::EventStore`] that queues each newly stored event for
/// forwarding after the wrapped store accepted it.
#[derive(Debug)]
pub struct ForwardingStore<'a> {
    /// The store events go to.
    pub inner: &'a dyn crate::enrol::EventStore,
    /// Where new events are offered.
    pub forwarder: &'a Forwarder,
}

impl crate::enrol::EventStore for ForwardingStore<'_> {
    fn store(
        &self,
        tenant: TenantId,
        device: HostId,
        event: &Event,
    ) -> Result<crate::enrol::events::Stored, String> {
        let stored = self.inner.store(tenant, device, event)?;
        if stored == crate::enrol::events::Stored::New {
            self.forwarder.offer(event);
        }
        Ok(stored)
    }

    fn latest_chain_head(&self, tenant: TenantId, device: HostId) -> Option<(u64, [u8; 32])> {
        self.inner.latest_chain_head(tenant, device)
    }
}

#[cfg(test)]
mod tests;
