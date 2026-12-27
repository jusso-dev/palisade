//! Process metrics in Prometheus text 0.0.4 and OpenMetrics 1.0.0 formats,
//! served exclusively on the loopback `metrics` listener (`GET /metrics`).
//!
//! Cardinality is bounded: HTTP counters and latency histograms key strictly
//! on the matched Axum route template (`MatchedPath`, or `"unmatched"`), a
//! normalised HTTP method allowlist, and status-code class (`2xx`..`5xx`),
//! never raw URL paths or query strings.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use palisade_proto::pki::{Clock as _, SystemClock};

use crate::config::ListenerKind;
use crate::db::Database;
use crate::health::{ClockHealth, DatabaseHealth, Health};

/// Standard Prometheus text exposition `Content-Type`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
/// OpenMetrics 1.0.0 text exposition `Content-Type`.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Histogram latency bucket upper bounds in seconds.
const LATENCY_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// Hard cap on distinct HTTP counter series to prevent memory growth.
const MAX_COUNTER_SERIES: usize = 2048;
/// Hard cap on distinct HTTP histogram series to prevent memory growth.
const MAX_HISTOGRAM_SERIES: usize = 1024;
/// Overflow route label when series caps are reached.
const OVERFLOW_ROUTE: &str = "other";

#[derive(Debug, Default)]
struct ListenerConnCounters {
    active: AtomicU64,
    accepted: AtomicU64,
    tls_failed: AtomicU64,
}

#[derive(Debug, Clone, Default)]
struct LatencyHistogram {
    buckets: [u64; 11],
    count: u64,
    sum_secs: f64,
}

impl LatencyHistogram {
    fn observe(&mut self, secs: f64) {
        let secs = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        for (idx, &bound) in LATENCY_BUCKETS.iter().enumerate() {
            if secs <= bound {
                self.buckets[idx] = self.buckets[idx].saturating_add(1);
            }
        }
        self.count = self.count.saturating_add(1);
        self.sum_secs += secs;
    }
}

#[derive(Debug, Default)]
struct HttpMetrics {
    requests: BTreeMap<(ListenerKind, &'static str, String, &'static str), u64>,
    durations: BTreeMap<(ListenerKind, &'static str, String), LatencyHistogram>,
}

/// Shared runtime metrics registry attached to every listener of a
/// [`crate::server::RunningServer`].
pub struct MetricsRegistry {
    started_at_secs: i64,
    admin_conns: ListenerConnCounters,
    agent_conns: ListenerConnCounters,
    metrics_conns: ListenerConnCounters,
    tls_cert_not_after_secs: AtomicI64,
    tls_reloads_ok: AtomicU64,
    tls_reloads_err: AtomicU64,
    tls_last_reload_secs: AtomicI64,
    http: Mutex<HttpMetrics>,
    database: RwLock<Option<Database>>,
}

impl std::fmt::Debug for MetricsRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsRegistry")
            .field("started_at_secs", &self.started_at_secs)
            .field(
                "tls_cert_not_after_secs",
                &self.tls_cert_not_after_secs.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new(current_unix_secs())
    }
}

impl MetricsRegistry {
    /// Creates a new registry anchored at process start timestamp `started_at_secs`.
    #[must_use]
    pub fn new(started_at_secs: i64) -> Self {
        Self {
            started_at_secs,
            admin_conns: ListenerConnCounters::default(),
            agent_conns: ListenerConnCounters::default(),
            metrics_conns: ListenerConnCounters::default(),
            tls_cert_not_after_secs: AtomicI64::new(0),
            tls_reloads_ok: AtomicU64::new(0),
            tls_reloads_err: AtomicU64::new(0),
            tls_last_reload_secs: AtomicI64::new(0),
            http: Mutex::new(HttpMetrics::default()),
            database: RwLock::new(None),
        }
    }

    fn conn_counters(&self, kind: ListenerKind) -> &ListenerConnCounters {
        match kind {
            ListenerKind::Admin => &self.admin_conns,
            ListenerKind::Agent => &self.agent_conns,
            ListenerKind::Metrics => &self.metrics_conns,
        }
    }

    /// Attaches the runtime PostgreSQL pool so `/metrics` reports pool gauges.
    pub fn attach_database(&self, db: Database) {
        *self
            .database
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(db);
    }

    /// Records the active server leaf certificate's `notAfter` Unix timestamp
    /// in seconds (or clears it when `None`).
    pub fn set_tls_cert_not_after(&self, not_after_secs: Option<i64>) {
        self.tls_cert_not_after_secs
            .store(not_after_secs.unwrap_or(0), Ordering::Relaxed);
    }

    /// Records one TLS certificate reload attempt.
    pub fn record_tls_reload(&self, ok: bool, now_secs: i64) {
        if ok {
            self.tls_reloads_ok.fetch_add(1, Ordering::Relaxed);
            self.tls_last_reload_secs.store(now_secs, Ordering::Relaxed);
        } else {
            self.tls_reloads_err.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Tracks one accepted TCP connection on `kind`, incrementing active and
    /// accepted counters until the returned guard is dropped.
    #[must_use]
    pub fn track_connection(self: &Arc<Self>, kind: ListenerKind) -> ActiveConnGuard {
        let c = self.conn_counters(kind);
        c.accepted.fetch_add(1, Ordering::Relaxed);
        c.active.fetch_add(1, Ordering::Relaxed);
        ActiveConnGuard {
            registry: Arc::clone(self),
            kind,
        }
    }

    /// Records one failed or timed-out TLS handshake on `kind`.
    pub fn record_tls_handshake_failed(&self, kind: ListenerKind) {
        self.conn_counters(kind)
            .tls_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one completed HTTP request on `listener`.
    ///
    /// `route` must be a bounded template (`MatchedPath` or `"unmatched"`),
    /// never a raw request URI.
    pub fn record_http_request(
        &self,
        listener: ListenerKind,
        method: &str,
        route: &str,
        status: u16,
        duration: Duration,
    ) {
        let norm_method = normalise_method(method);
        let status_class = status_class(status);
        let mut guard = self.http.lock().unwrap_or_else(PoisonError::into_inner);

        let counter_key = (listener, norm_method, route.to_owned(), status_class);
        if guard.requests.contains_key(&counter_key) || guard.requests.len() < MAX_COUNTER_SERIES {
            *guard.requests.entry(counter_key).or_insert(0) += 1;
        } else {
            let overflow = (
                listener,
                norm_method,
                OVERFLOW_ROUTE.to_owned(),
                status_class,
            );
            *guard.requests.entry(overflow).or_insert(0) += 1;
        }

        let hist_key = (listener, norm_method, route.to_owned());
        let secs = duration.as_secs_f64();
        if guard.durations.contains_key(&hist_key) || guard.durations.len() < MAX_HISTOGRAM_SERIES {
            guard.durations.entry(hist_key).or_default().observe(secs);
        } else {
            let overflow = (listener, norm_method, OVERFLOW_ROUTE.to_owned());
            guard.durations.entry(overflow).or_default().observe(secs);
        }
    }

    /// Renders all current metrics in Prometheus text 0.0.4 (default) or
    /// OpenMetrics 1.0.0 format (`openmetrics = true`).
    #[must_use]
    pub fn render(&self, health: &Health, now_secs: i64, openmetrics: bool) -> String {
        let mut out = String::with_capacity(4096);

        let counter_suffix = if openmetrics { "" } else { "_total" };

        // Build & process metadata
        if openmetrics {
            let _ = writeln!(
                out,
                "# HELP palisade_build Build and version metadata for palisade-server."
            );
            let _ = writeln!(out, "# TYPE palisade_build info");
        } else {
            let _ = writeln!(
                out,
                "# HELP palisade_build_info Build and version metadata for palisade-server."
            );
            let _ = writeln!(out, "# TYPE palisade_build_info gauge");
        }
        let _ = writeln!(
            out,
            "palisade_build_info{{version=\"{}\",schema_version=\"{}\"}} 1",
            escape_label(env!("CARGO_PKG_VERSION")),
            escape_label(&palisade_proto::events::CURRENT.to_string()),
        );

        let _ = writeln!(
            out,
            "# HELP palisade_process_start_time_seconds Process start time since Unix epoch in seconds."
        );
        let _ = writeln!(out, "# TYPE palisade_process_start_time_seconds gauge");
        let _ = writeln!(
            out,
            "palisade_process_start_time_seconds {}",
            self.started_at_secs
        );

        // Readiness & listeners
        let readiness = health.readiness();
        let _ = writeln!(
            out,
            "# HELP palisade_ready Whether the server is ready to serve traffic (1 = ready, 0 = not ready)."
        );
        let _ = writeln!(out, "# TYPE palisade_ready gauge");
        let _ = writeln!(out, "palisade_ready {}", u8::from(readiness.ready));

        let configured: Vec<(ListenerKind, crate::health::ListenerHealth)> = [
            ListenerKind::Admin,
            ListenerKind::Agent,
            ListenerKind::Metrics,
        ]
        .into_iter()
        .filter_map(|k| health.listener(k).map(|st| (k, st)))
        .collect();

        if !configured.is_empty() {
            let _ = writeln!(
                out,
                "# HELP palisade_listener_bound Whether each configured listener is fully bound (1 = bound, 0 = unbound)."
            );
            let _ = writeln!(out, "# TYPE palisade_listener_bound gauge");
            for (kind, st) in &configured {
                let _ = writeln!(
                    out,
                    "palisade_listener_bound{{listener=\"{}\"}} {}",
                    kind.name(),
                    u8::from(!st.unbound)
                );
            }

            let _ = writeln!(
                out,
                "# HELP palisade_listener_bound_addresses Number of bound socket addresses per listener."
            );
            let _ = writeln!(out, "# TYPE palisade_listener_bound_addresses gauge");
            for (kind, st) in &configured {
                let _ = writeln!(
                    out,
                    "palisade_listener_bound_addresses{{listener=\"{}\"}} {}",
                    kind.name(),
                    st.bound.len()
                );
            }
        }

        // Connections & TLS handshakes
        let _ = writeln!(
            out,
            "# HELP palisade_connections_active Currently active TCP/TLS connections per listener."
        );
        let _ = writeln!(out, "# TYPE palisade_connections_active gauge");
        for kind in [
            ListenerKind::Admin,
            ListenerKind::Agent,
            ListenerKind::Metrics,
        ] {
            let val = self.conn_counters(kind).active.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "palisade_connections_active{{listener=\"{}\"}} {val}",
                kind.name()
            );
        }

        let _ = writeln!(
            out,
            "# HELP palisade_connections_accepted{counter_suffix} Total accepted TCP connections per listener."
        );
        let _ = writeln!(
            out,
            "# TYPE palisade_connections_accepted{counter_suffix} counter"
        );
        for kind in [
            ListenerKind::Admin,
            ListenerKind::Agent,
            ListenerKind::Metrics,
        ] {
            let val = self.conn_counters(kind).accepted.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "palisade_connections_accepted_total{{listener=\"{}\"}} {val}",
                kind.name()
            );
        }

        let _ = writeln!(
            out,
            "# HELP palisade_tls_handshakes_failed{counter_suffix} Total failed or timed-out TLS handshakes per listener."
        );
        let _ = writeln!(
            out,
            "# TYPE palisade_tls_handshakes_failed{counter_suffix} counter"
        );
        for kind in [
            ListenerKind::Admin,
            ListenerKind::Agent,
            ListenerKind::Metrics,
        ] {
            let val = self.conn_counters(kind).tls_failed.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "palisade_tls_handshakes_failed_total{{listener=\"{}\"}} {val}",
                kind.name()
            );
        }

        // TLS certificate expiry & hot-reload counters
        let not_after = self.tls_cert_not_after_secs.load(Ordering::Relaxed);
        if not_after > 0 {
            let _ = writeln!(
                out,
                "# HELP palisade_tls_cert_not_after_timestamp_seconds Active server TLS leaf certificate expiry as Unix epoch seconds."
            );
            let _ = writeln!(
                out,
                "# TYPE palisade_tls_cert_not_after_timestamp_seconds gauge"
            );
            let _ = writeln!(
                out,
                "palisade_tls_cert_not_after_timestamp_seconds {not_after}"
            );

            let remaining = not_after.saturating_sub(now_secs);
            let _ = writeln!(
                out,
                "# HELP palisade_tls_cert_remaining_seconds Seconds remaining until the active server TLS leaf certificate expires."
            );
            let _ = writeln!(out, "# TYPE palisade_tls_cert_remaining_seconds gauge");
            let _ = writeln!(out, "palisade_tls_cert_remaining_seconds {remaining}");
        }

        let _ = writeln!(
            out,
            "# HELP palisade_tls_reloads{counter_suffix} Total TLS certificate and client-CA hot-reload attempts by outcome."
        );
        let _ = writeln!(out, "# TYPE palisade_tls_reloads{counter_suffix} counter");
        let _ = writeln!(
            out,
            "palisade_tls_reloads_total{{result=\"ok\"}} {}",
            self.tls_reloads_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "palisade_tls_reloads_total{{result=\"error\"}} {}",
            self.tls_reloads_err.load(Ordering::Relaxed)
        );

        let last_reload = self.tls_last_reload_secs.load(Ordering::Relaxed);
        if last_reload > 0 {
            let _ = writeln!(
                out,
                "# HELP palisade_tls_last_reload_timestamp_seconds Unix timestamp of the last successful TLS certificate hot reload."
            );
            let _ = writeln!(
                out,
                "# TYPE palisade_tls_last_reload_timestamp_seconds gauge"
            );
            let _ = writeln!(
                out,
                "palisade_tls_last_reload_timestamp_seconds {last_reload}"
            );
        }

        // Database readiness & pool gauges
        if let Some(db_health) = health.database() {
            let up = u8::from(db_health == DatabaseHealth::Up);
            let _ = writeln!(
                out,
                "# HELP palisade_database_up Whether the runtime database health check is passing (1 = up, 0 = unhealthy)."
            );
            let _ = writeln!(out, "# TYPE palisade_database_up gauge");
            let _ = writeln!(out, "palisade_database_up {up}");
        }
        if let Some(db) = self
            .database
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            let total = db.pool().size();
            let idle = u32::try_from(db.pool().num_idle()).unwrap_or(u32::MAX);
            let active = total.saturating_sub(idle);
            let _ = writeln!(
                out,
                "# HELP palisade_db_pool_connections Total connections currently held by the runtime database pool."
            );
            let _ = writeln!(out, "# TYPE palisade_db_pool_connections gauge");
            let _ = writeln!(out, "palisade_db_pool_connections {total}");
            let _ = writeln!(
                out,
                "# HELP palisade_db_pool_connections_idle Idle connections currently available in the runtime database pool."
            );
            let _ = writeln!(out, "# TYPE palisade_db_pool_connections_idle gauge");
            let _ = writeln!(out, "palisade_db_pool_connections_idle {idle}");
            let _ = writeln!(
                out,
                "# HELP palisade_db_pool_connections_active Active connections currently checked out from the runtime database pool."
            );
            let _ = writeln!(out, "# TYPE palisade_db_pool_connections_active gauge");
            let _ = writeln!(out, "palisade_db_pool_connections_active {active}");
        }

        // NTP clock offset
        if let Some(ClockHealth::Synced { offset_micros } | ClockHealth::Skewed { offset_micros }) =
            health.clock()
        {
            let secs = offset_micros as f64 / 1_000_000.0;
            let _ = writeln!(
                out,
                "# HELP palisade_clock_offset_seconds Measured NTP clock offset in seconds (positive when local clock is behind)."
            );
            let _ = writeln!(out, "# TYPE palisade_clock_offset_seconds gauge");
            let _ = writeln!(out, "palisade_clock_offset_seconds {secs:.6}");
        }

        // HTTP request counters & duration histograms
        let http = self.http.lock().unwrap_or_else(PoisonError::into_inner);
        if !http.requests.is_empty() {
            let _ = writeln!(
                out,
                "# HELP palisade_http_requests{counter_suffix} Total HTTP requests handled, keyed by listener, method, matched route, and status class."
            );
            let _ = writeln!(out, "# TYPE palisade_http_requests{counter_suffix} counter");
            for ((listener, method, route, class), count) in &http.requests {
                let _ = writeln!(
                    out,
                    "palisade_http_requests_total{{listener=\"{}\",method=\"{method}\",route=\"{}\",status_class=\"{class}\"}} {count}",
                    listener.name(),
                    escape_label(route),
                );
            }
        }

        if !http.durations.is_empty() {
            let _ = writeln!(
                out,
                "# HELP palisade_http_request_duration_seconds HTTP request duration in seconds."
            );
            let _ = writeln!(
                out,
                "# TYPE palisade_http_request_duration_seconds histogram"
            );
            for ((listener, method, route), hist) in &http.durations {
                let esc_route = escape_label(route);
                let lname = listener.name();
                for (idx, &bound) in LATENCY_BUCKETS.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "palisade_http_request_duration_seconds_bucket{{listener=\"{lname}\",method=\"{method}\",route=\"{esc_route}\",le=\"{bound}\"}} {}",
                        hist.buckets[idx]
                    );
                }
                let _ = writeln!(
                    out,
                    "palisade_http_request_duration_seconds_bucket{{listener=\"{lname}\",method=\"{method}\",route=\"{esc_route}\",le=\"+Inf\"}} {}",
                    hist.count
                );
                let _ = writeln!(
                    out,
                    "palisade_http_request_duration_seconds_sum{{listener=\"{lname}\",method=\"{method}\",route=\"{esc_route}\"}} {:.6}",
                    hist.sum_secs
                );
                let _ = writeln!(
                    out,
                    "palisade_http_request_duration_seconds_count{{listener=\"{lname}\",method=\"{method}\",route=\"{esc_route}\"}} {}",
                    hist.count
                );
            }
        }
        drop(http);

        if openmetrics {
            let _ = writeln!(out, "# EOF");
        }
        out
    }
}

/// RAII guard tracking an active connection on one listener.
pub struct ActiveConnGuard {
    registry: Arc<MetricsRegistry>,
    kind: ListenerKind,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        // `track_connection` added one for this guard, so this cannot wrap.
        self.registry
            .conn_counters(self.kind)
            .active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Current Unix epoch time in seconds.
#[must_use]
pub fn current_unix_secs() -> i64 {
    SystemClock.now().unix_micros().div_euclid(1_000_000)
}

/// Returns `true` if one or more HTTP `Accept` headers prefer OpenMetrics text
/// exposition over standard Prometheus `text/plain` (respecting `q=` weights).
#[must_use]
pub fn wants_openmetrics_headers<'a>(accept_headers: impl IntoIterator<Item = &'a str>) -> bool {
    let mut om_q: Option<f32> = None;
    let mut plain_q: Option<f32> = None;
    for raw in accept_headers {
        for part in raw.split(',') {
            let mut params = part.split(';');
            let mime = params.next().unwrap_or("").trim();
            if mime.is_empty() {
                continue;
            }
            let Some(q) = parse_quality(params) else {
                continue;
            };
            if mime.eq_ignore_ascii_case("application/openmetrics-text") {
                om_q = Some(om_q.map_or(q, |prev| prev.max(q)));
            } else if mime.eq_ignore_ascii_case("text/plain") {
                plain_q = Some(plain_q.map_or(q, |prev| prev.max(q)));
            }
        }
    }
    match om_q {
        Some(q) if q > 0.0 => q >= plain_q.unwrap_or(0.0),
        _ => false,
    }
}

/// Returns `true` if an HTTP `Accept` header prefers OpenMetrics text format.
#[must_use]
pub fn wants_openmetrics(accept_header: Option<&str>) -> bool {
    wants_openmetrics_headers(accept_header)
}

fn parse_quality<'a>(params: impl Iterator<Item = &'a str>) -> Option<f32> {
    let mut q = 1.0_f32;
    for param in params {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("q") {
            let parsed: f32 = v.trim().parse().ok()?;
            if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
                return None;
            }
            q = parsed;
        }
    }
    Some(q)
}

fn normalise_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

const fn status_class(status: u16) -> &'static str {
    match status {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::ListenerHealth;

    #[test]
    fn renders_prometheus_and_openmetrics_with_escaped_labels_and_histograms() {
        let reg = Arc::new(MetricsRegistry::new(1_700_000_000));
        reg.set_tls_cert_not_after(Some(1_700_086_400));
        reg.record_tls_reload(true, 1_700_000_100);
        reg.record_tls_reload(false, 1_700_000_200);
        reg.record_tls_handshake_failed(ListenerKind::Agent);
        let guard = reg.track_connection(ListenerKind::Admin);
        reg.record_http_request(
            ListenerKind::Admin,
            "GET",
            "/api/v1/computers/{id}",
            200,
            Duration::from_millis(12),
        );
        reg.record_http_request(
            ListenerKind::Admin,
            "PROPFIND",
            "unmatched",
            405,
            Duration::from_millis(2),
        );

        let health = Health::new([ListenerKind::Admin, ListenerKind::Metrics]);
        health.set_listener(ListenerKind::Admin, ListenerHealth::default());
        health.set_listener(ListenerKind::Metrics, ListenerHealth::default());
        health.set_database(DatabaseHealth::Up);
        health.set_clock(ClockHealth::Synced {
            offset_micros: -15_000,
        });

        let prom = reg.render(&health, 1_700_000_400, false);
        assert!(prom.contains("palisade_build_info{version="), "{prom}");
        assert!(prom.contains("palisade_ready 1\n"), "{prom}");
        assert!(
            prom.contains("palisade_connections_active{listener=\"admin\"} 1\n"),
            "{prom}"
        );
        assert!(
            prom.contains("palisade_tls_cert_remaining_seconds 86000\n"),
            "{prom}"
        );
        assert!(
            prom.contains("palisade_tls_reloads_total{result=\"ok\"} 1\n"),
            "{prom}"
        );
        assert!(
            prom.contains("palisade_tls_reloads_total{result=\"error\"} 1\n"),
            "{prom}"
        );
        assert!(prom.contains("palisade_database_up 1\n"), "{prom}");
        assert!(
            prom.contains("palisade_clock_offset_seconds -0.015000\n"),
            "{prom}"
        );
        assert!(
            prom.contains(
                "palisade_http_requests_total{listener=\"admin\",method=\"GET\",route=\"/api/v1/computers/{id}\",status_class=\"2xx\"} 1\n"
            ),
            "{prom}"
        );
        assert!(
            prom.contains(
                "palisade_http_requests_total{listener=\"admin\",method=\"OTHER\",route=\"unmatched\",status_class=\"4xx\"} 1\n"
            ),
            "{prom}"
        );
        assert!(
            prom.contains(
                "palisade_http_request_duration_seconds_bucket{listener=\"admin\",method=\"GET\",route=\"/api/v1/computers/{id}\",le=\"0.025\"} 1\n"
            ),
            "{prom}"
        );
        assert!(!prom.ends_with("# EOF\n"));

        drop(guard);
        let om = reg.render(&health, 1_700_000_400, true);
        assert!(om.contains("# TYPE palisade_build info\n"), "{om}");
        assert!(
            om.contains("# TYPE palisade_http_requests counter\n"),
            "{om}"
        );
        assert!(om.contains("# TYPE palisade_tls_reloads counter\n"), "{om}");
        assert!(
            om.contains("palisade_connections_active{listener=\"admin\"} 0\n"),
            "{om}"
        );
        assert!(om.ends_with("# EOF\n"));
    }

    #[test]
    fn label_escaping_and_openmetrics_negotiation() {
        assert_eq!(escape_label("a\"b\\c\r\nd"), "a\\\"b\\\\c\\nd");
        assert!(wants_openmetrics(Some(
            "application/openmetrics-text; version=1.0.0, text/plain;q=0.5"
        )));
        assert!(!wants_openmetrics(Some(
            "application/openmetrics-text;q=0, text/plain;q=1"
        )));
        assert!(!wants_openmetrics(Some(
            "application/openmetrics-text;q=0.4, text/plain;q=0.8"
        )));
        assert!(wants_openmetrics_headers([
            "text/plain;q=0.5",
            "application/openmetrics-text; version=1.0.0; q=0.9",
        ]));
        assert!(!wants_openmetrics(Some("text/plain; version=0.0.4")));
        assert!(!wants_openmetrics(None));
    }
}
