//! Central logging and retention evaluators (#217).
//!
//! These prove the logging controls are met, from a [`LoggingMetrics`]
//! snapshot the server collects:
//!
//! - allowed and blocked events are centrally logged from every in-scope
//!   host (ISM-1660);
//! - they arrive promptly (ISM-1983) and encrypted in transit (ISM-1984);
//! - they are protected from modification and deletion (ISM-1815, ISM-1985);
//! - they carry the required fields in a consistent structure (ISM-0585,
//!   ISM-1959) and accurate time (ISM-0988);
//! - they are retained and searchable for at least 12 months (ISM-1988) and
//!   archived (ISM-1989) in a central facility (ISM-1405);
//! - host logs are forwarded (ISM-1623, ISM-1889, ISM-1509, ISM-1650);
//! - alerts are analysed in a timely manner (ISM-1906, ISM-1907, ISM-0109,
//!   ISM-1228), as far as Palisade can see.
//!
//! External SIEM receipt cannot be observed directly, so a destination
//! counts as delivering when it acknowledges (HTTP 2xx or a completed TCP or
//! TLS write). [`report`] assembles the evidence and seals it with a
//! tamper-evident attestation.

pub mod integrity;
pub mod latency;
pub mod report;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use palisade_proto::events::{Event, Outcome as EventOutcome, Timestamp};
use serde::{Deserialize, Serialize};

use super::super::{ControlResult, Outcome};
use integrity::IntegrityStatus;
use latency::{LatencySample, percentile};

pub(crate) const MICROS_PER_MS: i64 = 1_000;
pub(crate) const MICROS_PER_HOUR: i64 = 3_600_000_000;
pub(crate) const MICROS_PER_DAY: i64 = 86_400_000_000;
const MS_PER_HOUR: i64 = 3_600_000;

/// Thresholds the evaluators use. [`Default`] gives the issue's defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    /// The evaluation window, in days.
    pub window_days: u32,
    /// The largest passing p95 delivery latency, in milliseconds.
    pub p95_latency_ms: i64,
    /// A host whose oldest undelivered event is older than this, in
    /// milliseconds, is listed as backlogged.
    pub backlog_ms: i64,
    /// The largest passing absolute clock skew, in milliseconds.
    pub max_skew_ms: i64,
    /// The smallest passing share of hosts with an accurate clock, in percent.
    pub min_synced_percent: u8,
    /// The required searchable retention, in days.
    pub retention_days: u32,
    /// The largest passing age of the last verified archive, in days.
    pub archive_max_age_days: u32,
    /// The central facility must have received an event this recently, in
    /// hours.
    pub receiving_max_age_hours: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            window_days: 7,
            p95_latency_ms: 5 * 60 * 1_000,
            backlog_ms: 24 * MS_PER_HOUR,
            max_skew_ms: 5_000,
            min_synced_percent: 95,
            retention_days: 365,
            archive_max_age_days: 7,
            receiving_max_age_hours: 24,
        }
    }
}

/// How a policy reports allowed events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedEventMode {
    /// No allowed events are reported.
    Off,
    /// Allowed events are aggregated into periodic summaries.
    Summary,
    /// Every allowed event is reported.
    Full,
}

/// A policy's allowed-event reporting setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLogging {
    /// The policy name.
    pub policy: String,
    /// Its allowed-event mode.
    pub allowed_events: AllowedEventMode,
}

/// A host log source the agent forwards (#207, #210).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedSource {
    /// Whether the host has this logging enabled.
    pub enabled: bool,
    /// Events from this source received centrally in the window.
    pub events_seen: u64,
}

/// What the server knows about one in-scope host over the window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostLogStats {
    /// The device ID.
    pub host_id: String,
    /// The host name, when known.
    pub host_name: Option<String>,
    /// The host class, for example `workstation` or `server`.
    pub host_class: String,
    /// Allowed events received centrally.
    pub allowed: u64,
    /// Blocked events received centrally.
    pub blocked: u64,
    /// Audited (would-block) events received centrally.
    pub audited: u64,
    /// The host's latest `clock_synced`.
    pub clock_synced: Option<bool>,
    /// The host's latest measured skew, `local - server`, in milliseconds.
    pub clock_skew_ms: Option<i64>,
    /// The `ts` of the oldest event the agent reports still queued.
    pub backlog_oldest: Option<Timestamp>,
    /// Whether the local event channel's ACL and clear protection are
    /// active (#179, #200). `None` when not reported.
    pub local_channel_protected: Option<bool>,
    /// The agent connection's negotiated TLS version, for example `1.3`.
    pub tls_version: Option<String>,
    /// Script-host (PowerShell) logging (ISM-1623).
    pub script_logging: ForwardedSource,
    /// Process-creation command-line auditing (ISM-1889).
    pub process_creation: ForwardedSource,
    /// Privileged-access and group-management auditing (ISM-1509, ISM-1650).
    pub privileged_access: ForwardedSource,
}

impl HostLogStats {
    /// The host name, or its ID.
    #[must_use]
    pub fn label(&self) -> &str {
        self.host_name.as_deref().unwrap_or(&self.host_id)
    }
}

/// How events reach an outbound destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// Syslog over UDP. Never encrypted.
    SyslogUdp,
    /// Syslog over plain TCP.
    SyslogTcp,
    /// Syslog over TLS (RFC 5425).
    SyslogTls,
    /// Plain HTTP (HTTP event collector, webhook, OTLP/HTTP).
    Http,
    /// HTTPS.
    Https,
    /// gRPC over TLS (OTLP/gRPC).
    GrpcTls,
    /// A local file export; nothing travels on the network.
    File,
}

impl Transport {
    /// Whether the transport encrypts in transit. `None` for local files.
    #[must_use]
    pub const fn encrypted(self) -> Option<bool> {
        match self {
            Self::SyslogUdp | Self::SyslogTcp | Self::Http => Some(false),
            Self::SyslogTls | Self::Https | Self::GrpcTls => Some(true),
            Self::File => None,
        }
    }

    /// The display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SyslogUdp => "syslog/UDP",
            Self::SyslogTcp => "syslog/TCP",
            Self::SyslogTls => "syslog/TLS",
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::GrpcTls => "gRPC/TLS",
            Self::File => "file",
        }
    }
}

/// One configured outbound SIEM destination and its delivery health.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Destination {
    /// The destination's name.
    pub name: String,
    /// The transport.
    pub transport: Transport,
    /// Whether it is enabled.
    pub enabled: bool,
    /// The last acknowledged delivery (HTTP 2xx, TCP or TLS write success).
    pub last_ack: Option<Timestamp>,
    /// Deliveries that failed in a row since the last acknowledgement.
    pub consecutive_failures: u32,
    /// The last delivery error.
    pub last_error: Option<String>,
}

/// One database role's privileges on the event store.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbRoleGrant {
    /// The role.
    pub role: String,
    /// Whether it can update stored events.
    pub update: bool,
    /// Whether it can delete or truncate stored events.
    pub delete: bool,
}

/// The server's own time source (ISM-0988).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTime {
    /// Whether the server's clock is synchronised.
    pub synced: bool,
    /// The time source, for example an NTP server.
    pub source: Option<String>,
    /// The measured offset, in milliseconds.
    pub offset_ms: Option<i64>,
}

/// What happens when the event store reaches a volume cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapPolicy {
    /// There is no volume cap.
    #[default]
    Uncapped,
    /// New events are refused and an alert raised; nothing is deleted.
    RejectAndAlert,
    /// The oldest events are archived and verified before they are pruned.
    ArchiveThenPrune,
    /// The oldest events are deleted without an archive.
    DeleteOldest,
}

/// The tenant's retention settings and state (ISM-1988).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// How long events stay searchable, in days.
    pub searchable_days: u32,
    /// When the tenant was created.
    pub tenant_created: Timestamp,
    /// The oldest event that is still searchable.
    pub oldest_searchable: Option<Timestamp>,
    /// The volume cap behaviour.
    pub cap_policy: CapPolicy,
    /// Events removed without an archive, ever.
    pub unarchived_deletions: u64,
}

/// One archive run (ISM-1989).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRun {
    /// When it finished.
    pub at: Timestamp,
    /// Events archived.
    pub events: u64,
    /// Whether it succeeded.
    pub succeeded: bool,
    /// Whether the archive was read back and its digests verified.
    pub verified: bool,
}

/// The tenant's archival settings and history (ISM-1989).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Archival {
    /// Whether archival is enabled.
    pub enabled: bool,
    /// The archive destination.
    pub destination: Option<String>,
    /// How many years archives are kept.
    pub retain_years: u32,
    /// Archive runs, any order.
    pub history: Vec<ArchiveRun>,
}

impl Archival {
    /// The latest successful and verified run.
    #[must_use]
    pub fn last_verified(&self) -> Option<&ArchiveRun> {
        self.history
            .iter()
            .filter(|r| r.succeeded && r.verified)
            .max_by_key(|r| r.at)
    }
}

/// Alerting and acknowledgement state (ISM-1906, ISM-1907, ISM-0109, ISM-1228).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alerting {
    /// Whether alerting is enabled.
    pub enabled: bool,
    /// Whether acknowledgements are tracked.
    pub acknowledgements_tracked: bool,
    /// Enabled built-in detections by host class (#201).
    pub rule_coverage: BTreeMap<String, Vec<String>>,
    /// Time to acknowledge each alert acknowledged in the window, in
    /// milliseconds.
    pub ack_times_ms: Vec<i64>,
    /// Ages of open alerts, in milliseconds.
    pub open_alert_ages_ms: Vec<i64>,
    /// The acknowledgement SLA, in milliseconds.
    pub sla_ms: i64,
}

/// Everything the logging evaluators read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LoggingMetrics {
    /// When the snapshot was taken, on the server's clock.
    pub now: Timestamp,
    /// The tenant.
    pub tenant_id: String,
    /// The in-scope hosts.
    pub hosts: Vec<HostLogStats>,
    /// The allowed-event setting of each assigned policy.
    pub policies: Vec<PolicyLogging>,
    /// The last test-harness run in the window that produced blocked events
    /// centrally, which backs a "no blocks occurred" condition.
    pub harness_blocked_run: Option<Timestamp>,
    /// Delivery timing samples from the window.
    pub latency: Vec<LatencySample>,
    /// Outbound destinations.
    pub destinations: Vec<Destination>,
    /// Event-store integrity verification over the window.
    pub integrity: IntegrityStatus,
    /// Application database roles' privileges on the event store.
    pub db_roles: Vec<DbRoleGrant>,
    /// Whether event read access is enforced through RBAC.
    pub rbac_enforced: bool,
    /// Principals holding `event.view`.
    pub events_read_principals: Vec<String>,
    /// Sampled stored events.
    pub samples: Vec<Event>,
    /// Events schema-checked at ingest in the window.
    pub schema_checked: u64,
    /// Events that failed the schema check at ingest in the window.
    pub schema_failed: u64,
    /// The server's time source.
    pub server_time: ServerTime,
    /// Retention settings and state.
    pub retention: Retention,
    /// Archival settings and history.
    pub archival: Archival,
    /// The latest event the server ingested.
    pub last_ingest: Option<Timestamp>,
    /// Alerting state.
    pub alerting: Alerting,
}

impl LoggingMetrics {
    fn class_of(&self, host_id: &str) -> Option<&str> {
        self.hosts
            .iter()
            .find(|h| h.host_id == host_id)
            .map(|h| h.host_class.as_str())
    }

    fn age_ms(&self, at: Timestamp) -> i64 {
        self.now.unix_micros().saturating_sub(at.unix_micros()) / MICROS_PER_MS
    }

    fn active_destinations(&self) -> impl Iterator<Item = &Destination> {
        self.destinations.iter().filter(|d| d.enabled)
    }

    /// Whether at least one enabled network destination acknowledged within
    /// `max_age_ms`.
    fn siem_receiving(&self, max_age_ms: i64) -> bool {
        self.active_destinations().any(|d| {
            d.transport != Transport::File
                && d.last_ack.is_some_and(|at| self.age_ms(at) <= max_age_ms)
        })
    }
}

fn join(items: &[String]) -> String {
    items.join(", ")
}

fn fmt_ms(ms: i64) -> String {
    if ms.abs() >= MS_PER_HOUR {
        format!("{:.1} h", ms_f64(ms) / 3_600_000.0)
    } else if ms.abs() >= 60_000 {
        format!("{:.1} min", ms_f64(ms) / 60_000.0)
    } else {
        format!("{:.1} s", ms_f64(ms) / 1_000.0)
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "display only; millisecond counts are far below 2^52"
)]
fn ms_f64(ms: i64) -> f64 {
    ms as f64
}

/// ISM-1660: allowed and blocked events are centrally logged from every
/// in-scope host.
#[must_use]
pub fn evaluate_central_logging(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1660"], "Allowed and blocked events centrally logged");
    if m.hosts.is_empty() {
        r.degrade(Outcome::NoVisibility, "no in-scope hosts");
        return r;
    }
    for p in &m.policies {
        match p.allowed_events {
            AllowedEventMode::Off => r.fail(format!(
                "policy `{}` does not report allowed events (mode off)",
                p.policy
            )),
            AllowedEventMode::Summary => r.note(format!(
                "policy `{}` reports allowed events as summaries",
                p.policy
            )),
            AllowedEventMode::Full => {}
        }
    }
    let window_start = m
        .now
        .unix_micros()
        .saturating_sub(i64::from(t.window_days).saturating_mul(MICROS_PER_DAY));
    let harness = m
        .harness_blocked_run
        .filter(|at| at.unix_micros() >= window_start);
    let mut no_allowed = Vec::new();
    let mut no_blocked = Vec::new();
    let mut harness_backed = Vec::new();
    for h in &m.hosts {
        if h.allowed == 0 {
            no_allowed.push(h.label().to_owned());
        }
        if h.blocked.saturating_add(h.audited) == 0 {
            if harness.is_some() {
                harness_backed.push(h.label().to_owned());
            } else {
                no_blocked.push(h.label().to_owned());
            }
        }
    }
    if !no_allowed.is_empty() {
        r.fail(format!(
            "no allowed events received centrally in {} days from: {}",
            t.window_days,
            join(&no_allowed)
        ));
    }
    if !no_blocked.is_empty() {
        r.fail(format!(
            "no blocked or audited events received centrally in {} days, and no harness run backs a \"no blocks occurred\" condition, from: {}",
            t.window_days,
            join(&no_blocked)
        ));
    }
    if let Some(at) = harness
        && !harness_backed.is_empty()
    {
        r.note(format!(
            "no blocks occurred on {}; the harness run at {at} produced blocked events centrally",
            join(&harness_backed)
        ));
    }
    r
}

/// ISM-1983: events are delivered promptly.
#[must_use]
pub fn evaluate_prompt_delivery(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1983"], "Prompt delivery");
    let mut by_class: BTreeMap<&str, Vec<i64>> = BTreeMap::new();
    for s in &m.latency {
        by_class
            .entry(m.class_of(&s.host_id).unwrap_or("unknown"))
            .or_default()
            .push(s.latency_ms());
    }
    if by_class.is_empty() {
        r.degrade(Outcome::NoVisibility, "no delivered events in the window");
    }
    for (class, values) in &by_class {
        let Some(p95) = percentile(values, 95) else {
            continue;
        };
        if p95 > t.p95_latency_ms {
            r.fail(format!(
                "host class `{class}` p95 delivery latency {} exceeds {}",
                fmt_ms(p95),
                fmt_ms(t.p95_latency_ms)
            ));
        } else {
            r.note(format!(
                "host class `{class}` p95 delivery latency {} over {} events",
                fmt_ms(p95),
                values.len()
            ));
        }
    }
    let backlogged: Vec<String> = m
        .hosts
        .iter()
        .filter_map(|h| {
            let age = m.age_ms(h.backlog_oldest?);
            (age > t.backlog_ms).then(|| format!("{} ({})", h.label(), fmt_ms(age)))
        })
        .collect();
    if !backlogged.is_empty() {
        r.fail(format!(
            "hosts with a delivery backlog older than {}: {}",
            fmt_ms(t.backlog_ms),
            join(&backlogged)
        ));
    }
    r
}

/// Whether a negotiated TLS version is 1.2 or later.
fn tls_at_least_1_2(version: &str) -> bool {
    let v = version
        .trim()
        .trim_start_matches("TLSv")
        .trim_start_matches("TLS")
        .trim();
    let mut parts = v.split('.');
    let major = parts.next().and_then(|p| p.trim().parse::<u32>().ok());
    let minor = parts.next().and_then(|p| p.trim().parse::<u32>().ok());
    matches!((major, minor), (Some(1), Some(n)) if n >= 2) || matches!(major, Some(n) if n >= 2)
}

/// ISM-1984: events are encrypted in transit.
#[must_use]
pub fn evaluate_encrypted_transit(m: &LoggingMetrics) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1984"], "Encrypted in transit");
    let weak: Vec<String> = m
        .hosts
        .iter()
        .filter(|h| !h.tls_version.as_deref().is_some_and(tls_at_least_1_2))
        .map(|h| {
            format!(
                "{} ({})",
                h.label(),
                h.tls_version.as_deref().unwrap_or("no TLS reported")
            )
        })
        .collect();
    if !weak.is_empty() {
        r.fail(format!("agent connections below TLS 1.2: {}", join(&weak)));
    }
    for d in m.active_destinations() {
        match d.transport.encrypted() {
            Some(false) => r.fail(format!(
                "destination `{}` sends events unencrypted over {}",
                d.name,
                d.transport.label()
            )),
            Some(true) => r.note(format!(
                "destination `{}` uses {}",
                d.name,
                d.transport.label()
            )),
            None => {}
        }
    }
    r
}

/// ISM-1815 and ISM-1985: event logs are protected from modification,
/// deletion and unauthorised access.
#[must_use]
pub fn evaluate_protection(m: &LoggingMetrics) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1815", "ISM-1985"], "Event log protection");
    if m.integrity.chains.is_empty() {
        r.degrade(
            Outcome::NoVisibility,
            "event-store integrity verification has not run over the window",
        );
    } else {
        let mut by_kind: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for f in m.integrity.faults() {
            let at = if f.missing > 0 {
                format!("{} seq {} ({} missing)", f.device_id, f.seq, f.missing)
            } else {
                format!("{} seq {}", f.device_id, f.seq)
            };
            by_kind.entry(f.kind.label()).or_default().push(at);
        }
        for (kind, at) in &by_kind {
            r.fail(format!(
                "integrity verification failed ({kind}): {}",
                join(at)
            ));
        }
        if by_kind.is_empty() {
            r.note(format!(
                "integrity verification passed over {} events on {} devices",
                m.integrity.checked(),
                m.integrity.chains.len()
            ));
        }
    }
    if m.integrity.anchors_verified == Some(false) {
        r.fail("external anchors do not match the stored chain heads");
    }
    for g in &m.db_roles {
        let mut rights = Vec::new();
        if g.update {
            rights.push("update");
        }
        if g.delete {
            rights.push("delete");
        }
        if !rights.is_empty() {
            r.fail(format!(
                "database role `{}` can {} stored events",
                g.role,
                rights.join(" and ")
            ));
        }
    }
    if m.rbac_enforced {
        r.note(format!(
            "principals with `event.view`: {}",
            if m.events_read_principals.is_empty() {
                "none".to_owned()
            } else {
                join(&m.events_read_principals)
            }
        ));
    } else {
        r.fail("event read access is not restricted by RBAC");
    }
    let unprotected: Vec<String> = m
        .hosts
        .iter()
        .filter(|h| h.local_channel_protected == Some(false))
        .map(|h| h.label().to_owned())
        .collect();
    if !unprotected.is_empty() {
        r.fail(format!(
            "local event channel ACL or clear protection is off on: {}",
            join(&unprotected)
        ));
    }
    let unknown = m
        .hosts
        .iter()
        .filter(|h| h.local_channel_protected.is_none())
        .count();
    if unknown > 0 {
        r.note(format!(
            "{unknown} hosts did not report local event channel protection"
        ));
    }
    if m.active_destinations()
        .any(|d| d.transport != Transport::File)
    {
        r.note("events are also forwarded to an external SIEM (SIEM or equivalent)");
    }
    r
}

/// The ISM-0585 fields a decision event lacks.
#[must_use]
pub fn missing_content(event: &Event) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if event.description.as_str().trim().is_empty() {
        missing.push("description");
    }
    let has_user = event
        .user
        .as_ref()
        .is_some_and(|u| u.name.is_some() || u.sid.is_some() || u.upn.is_some());
    let has_process = event.process.as_ref().is_some_and(|p| {
        p.image_path.is_some() || p.image_path_normalised.is_some() || p.pid.is_some()
    });
    if !has_user && !has_process {
        missing.push("user or process");
    }
    let has_file = event
        .file
        .as_ref()
        .is_some_and(|f| f.path.is_some() || f.path_normalised.is_some())
        || event
            .process
            .as_ref()
            .is_some_and(|p| p.image_path.is_some() || p.image_path_normalised.is_some());
    if !has_file {
        missing.push("filename");
    }
    missing
}

fn is_decision(event: &Event) -> bool {
    matches!(
        event.outcome,
        EventOutcome::Allowed | EventOutcome::Blocked | EventOutcome::Audited
    )
}

/// ISM-0585 and ISM-1959: event content and structure.
#[must_use]
pub fn evaluate_content(m: &LoggingMetrics) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-0585", "ISM-1959"], "Event content and structure");
    if m.samples.is_empty() && m.schema_checked == 0 {
        r.degrade(Outcome::NoVisibility, "no events sampled in the window");
        return r;
    }
    let invalid = m.samples.iter().filter(|e| e.validate().is_err()).count();
    let checked = m
        .schema_checked
        .saturating_add(u64::try_from(m.samples.len()).unwrap_or(u64::MAX));
    let failed = m
        .schema_failed
        .saturating_add(u64::try_from(invalid).unwrap_or(u64::MAX));
    if failed > 0 {
        r.fail(format!(
            "schema validation pass rate below 100%: {failed} of {checked} events failed"
        ));
    } else {
        r.note(format!("schema validation passed for {checked} events"));
    }
    let mut lacking: BTreeMap<&str, u64> = BTreeMap::new();
    for e in m.samples.iter().filter(|e| is_decision(e)) {
        for field in missing_content(e) {
            *lacking.entry(field).or_default() += 1;
        }
    }
    for (field, n) in lacking {
        r.fail(format!("{n} sampled decision events lack {field}"));
    }
    r
}

/// ISM-0988: accurate time source.
#[must_use]
pub fn evaluate_time(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-0988"], "Accurate time source");
    let reporting: Vec<&HostLogStats> = m
        .hosts
        .iter()
        .filter(|h| h.clock_synced.is_some())
        .collect();
    if reporting.is_empty() {
        r.degrade(Outcome::NoVisibility, "no hosts reported clock state");
    } else {
        let accurate = reporting
            .iter()
            .filter(|h| {
                h.clock_synced == Some(true)
                    && h.clock_skew_ms.unwrap_or(0).saturating_abs() < t.max_skew_ms
            })
            .count();
        let percent = accurate.saturating_mul(100) / reporting.len();
        let summary = format!(
            "{accurate} of {} hosts ({percent}%) are synchronised with skew under {}",
            reporting.len(),
            fmt_ms(t.max_skew_ms)
        );
        if percent < usize::from(t.min_synced_percent) {
            r.fail(format!(
                "{summary}; at least {}% required",
                t.min_synced_percent
            ));
        } else {
            r.note(summary);
        }
    }
    let source = m.server_time.source.as_deref().unwrap_or("unknown source");
    if m.server_time.synced {
        r.note(format!(
            "server clock synchronised to {source}{}",
            m.server_time
                .offset_ms
                .map(|o| format!(", offset {o} ms"))
                .unwrap_or_default()
        ));
    } else {
        r.fail(format!("server clock is not synchronised ({source})"));
    }
    r
}

/// ISM-1988: events are retained and searchable for at least 12 months.
#[must_use]
pub fn evaluate_retention(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1988"], "12-month retention");
    let ret = &m.retention;
    let required_micros = i64::from(t.retention_days).saturating_mul(MICROS_PER_DAY);
    if ret.searchable_days < t.retention_days {
        r.fail(format!(
            "searchable retention is {} days; at least {} required",
            ret.searchable_days, t.retention_days
        ));
    }
    if ret.cap_policy == CapPolicy::DeleteOldest {
        r.fail("the volume cap deletes the oldest events without archiving them");
    }
    if ret.unarchived_deletions > 0 {
        r.fail(format!(
            "{} events were deleted without an archive",
            ret.unarchived_deletions
        ));
    }
    let tenant_age = m
        .now
        .unix_micros()
        .saturating_sub(ret.tenant_created.unix_micros());
    let oldest_age = ret
        .oldest_searchable
        .map(|o| m.now.unix_micros().saturating_sub(o.unix_micros()));
    match oldest_age {
        Some(age) if age >= required_micros => r.note(format!(
            "oldest searchable event is {} days old",
            age / MICROS_PER_DAY
        )),
        _ if tenant_age < required_micros => r.degrade(
            Outcome::OnTrack,
            format!(
                "the tenant is {} days old; retention will be provable at {} days",
                tenant_age / MICROS_PER_DAY,
                t.retention_days
            ),
        ),
        Some(age) => r.fail(format!(
            "oldest searchable event is only {} days old, but the tenant is {} days old",
            age / MICROS_PER_DAY,
            tenant_age / MICROS_PER_DAY
        )),
        None => r.fail("no searchable events, but the tenant is older than the retention period"),
    }
    r
}

/// ISM-1989: event logs are archived.
#[must_use]
pub fn evaluate_archival(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1989"], "Archival");
    let a = &m.archival;
    if !a.enabled {
        r.fail("archival is not enabled");
        return r;
    }
    match &a.destination {
        Some(d) if !d.trim().is_empty() => r.note(format!("archive destination: {d}")),
        _ => r.fail("archival has no destination"),
    }
    r.note(format!("archives are kept for {} years", a.retain_years));
    match a.last_verified() {
        Some(run) => {
            let age = m.age_ms(run.at);
            let max = i64::from(t.archive_max_age_days).saturating_mul(24 * MS_PER_HOUR);
            if age > max {
                r.fail(format!(
                    "the last verified archive ({}) is older than {} days",
                    run.at, t.archive_max_age_days
                ));
            } else {
                r.note(format!(
                    "last verified archive at {} ({} events)",
                    run.at, run.events
                ));
            }
        }
        None => r.fail("no successful, verified archive is recorded"),
    }
    r
}

/// ISM-1405: a central event logging facility is configured and receiving.
#[must_use]
pub fn evaluate_central_facility(m: &LoggingMetrics, t: &Thresholds) -> ControlResult {
    let mut r = ControlResult::new(&["ISM-1405"], "Central logging facility");
    let max_age = i64::from(t.receiving_max_age_hours).saturating_mul(MS_PER_HOUR);
    let server = m.last_ingest.is_some_and(|at| m.age_ms(at) <= max_age);
    let siem = m.siem_receiving(max_age);
    if server {
        r.note("the Palisade server is receiving events");
    }
    if siem {
        r.note("an external SIEM is acknowledging deliveries");
    }
    if !server && !siem {
        r.fail(format!(
            "neither the Palisade server nor an external SIEM received events in {} hours",
            t.receiving_max_age_hours
        ));
    }
    r
}

fn evaluate_forwarding(
    m: &LoggingMetrics,
    controls: &[&str],
    title: &str,
    what: &str,
    source: impl Fn(&HostLogStats) -> ForwardedSource,
) -> ControlResult {
    let mut r = ControlResult::new(controls, title);
    let enabled: Vec<&HostLogStats> = m.hosts.iter().filter(|h| source(h).enabled).collect();
    if enabled.is_empty() {
        r.degrade(
            Outcome::NoVisibility,
            format!("no host reports {what} enabled"),
        );
        return r;
    }
    let silent: Vec<String> = enabled
        .iter()
        .filter(|h| source(h).events_seen == 0)
        .map(|h| h.label().to_owned())
        .collect();
    if silent.is_empty() {
        r.note(format!(
            "{what} events received centrally from all {} enabled hosts",
            enabled.len()
        ));
    } else {
        r.fail(format!(
            "{what} is enabled but no events were received centrally from: {}",
            join(&silent)
        ));
    }
    let disabled = m.hosts.len() - enabled.len();
    if disabled > 0 {
        r.note(format!("{disabled} hosts do not have {what} enabled"));
    }
    r
}

/// ISM-1623: script-host logs are forwarded centrally.
#[must_use]
pub fn evaluate_script_forwarding(m: &LoggingMetrics) -> ControlResult {
    evaluate_forwarding(
        m,
        &["ISM-1623"],
        "PowerShell logs forwarded",
        "PowerShell logging",
        |h| h.script_logging,
    )
}

/// ISM-1889: process-creation command-line events are forwarded centrally.
#[must_use]
pub fn evaluate_process_creation_forwarding(m: &LoggingMetrics) -> ControlResult {
    evaluate_forwarding(
        m,
        &["ISM-1889"],
        "Process-creation command lines forwarded",
        "process-creation command-line auditing",
        |h| h.process_creation,
    )
}

/// ISM-1509 and ISM-1650: privileged-access and group-management events are
/// forwarded centrally.
#[must_use]
pub fn evaluate_privileged_forwarding(m: &LoggingMetrics) -> ControlResult {
    evaluate_forwarding(
        m,
        &["ISM-1509", "ISM-1650"],
        "Privileged-access and group-management events forwarded",
        "privileged-access auditing",
        |h| h.privileged_access,
    )
}

/// ISM-1906, ISM-1907, ISM-0109 and ISM-1228: timely analysis. Palisade can
/// only see its own alerting, so the outcome is "No visibility" unless
/// alerting is on and acknowledgements are tracked.
#[must_use]
pub fn evaluate_analysis(m: &LoggingMetrics) -> ControlResult {
    let mut r = ControlResult::new(
        &["ISM-1906", "ISM-1907", "ISM-0109", "ISM-1228"],
        "Timely analysis of events",
    );
    let a = &m.alerting;
    for (class, rules) in &a.rule_coverage {
        r.note(format!(
            "host class `{class}`: {} detections enabled",
            rules.len()
        ));
    }
    if !a.enabled || !a.acknowledgements_tracked {
        r.degrade(
            Outcome::NoVisibility,
            "alerting with tracked acknowledgements is not enabled; analysis happens outside Palisade",
        );
        return r;
    }
    if let (Some(p50), Some(p95)) = (
        percentile(&a.ack_times_ms, 50),
        percentile(&a.ack_times_ms, 95),
    ) {
        r.note(format!(
            "alert acknowledgement median {}, p95 {}",
            fmt_ms(p50),
            fmt_ms(p95)
        ));
    }
    let overdue = a
        .open_alert_ages_ms
        .iter()
        .filter(|&&age| age > a.sla_ms)
        .count();
    if overdue > 0 {
        r.fail(format!(
            "{overdue} open alerts are older than the {} SLA",
            fmt_ms(a.sla_ms)
        ));
    }
    r
}

/// Runs every logging evaluator.
#[must_use]
pub fn evaluate_all(m: &LoggingMetrics, t: &Thresholds) -> Vec<ControlResult> {
    vec![
        evaluate_central_logging(m, t),
        evaluate_prompt_delivery(m, t),
        evaluate_encrypted_transit(m),
        evaluate_protection(m),
        evaluate_content(m),
        evaluate_time(m, t),
        evaluate_retention(m, t),
        evaluate_archival(m, t),
        evaluate_central_facility(m, t),
        evaluate_script_forwarding(m),
        evaluate_process_creation_forwarding(m),
        evaluate_privileged_forwarding(m),
        evaluate_analysis(m),
    ]
}
