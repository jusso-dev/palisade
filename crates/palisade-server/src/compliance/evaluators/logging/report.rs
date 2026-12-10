//! The logging evidence report and its tamper-evident attestation (#217).
//!
//! The report gathers what an assessor asks to see: per host class, the
//! latest allowed and blocked event rendered as a record card; a delivery
//! latency chart; the destination list with TLS state; integrity
//! verification output; retention settings and the actual oldest event;
//! archive history; and clock sync statistics, together with every
//! evaluator's outcome.
//!
//! [`seal`] attests the report: the SHA-256 of its canonical JSON body, and
//! an HMAC-SHA256 of that digest under a server-held key. Changing any byte
//! of the body, or the attestation itself, fails [`verify`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use palisade_proto::events::{Event, Outcome as EventOutcome, Sha256Hex, Timestamp};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::integrity::ChainFault;
use super::latency::{HourlyLatency, hourly_rollups};
use super::{ArchiveRun, CapPolicy, LoggingMetrics, MICROS_PER_DAY, Thresholds, evaluate_all};
use crate::compliance::{ControlResult, Outcome};

/// The report format version.
pub const REPORT_VERSION: u32 = 1;

/// The HMAC algorithm label recorded in the attestation.
pub const ATTESTATION_ALGORITHM: &str = "hmac-sha256";

/// The latest allowed and blocked samples for one host class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassSamples {
    /// The host class.
    pub host_class: String,
    /// The latest allowed event, rendered.
    pub allowed: Option<String>,
    /// The latest blocked (or, failing that, audited) event, rendered.
    pub blocked: Option<String>,
}

/// One destination's row in the report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationRow {
    /// The destination.
    pub name: String,
    /// The transport label.
    pub transport: String,
    /// `encrypted`, `unencrypted` or `local`.
    pub tls: String,
    /// Whether it is enabled.
    pub enabled: bool,
    /// The last acknowledged delivery.
    pub last_ack: Option<Timestamp>,
    /// `healthy`, `failing` or `never delivered`.
    pub health: String,
}

/// Integrity verification output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegritySection {
    /// Devices verified.
    pub devices: u64,
    /// Events verified.
    pub events: u64,
    /// Every fault found.
    pub faults: Vec<ChainFault>,
    /// Whether external anchors matched, when configured.
    pub anchors_verified: Option<bool>,
}

/// Retention settings and state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionSection {
    /// Configured searchable retention, in days.
    pub searchable_days: u32,
    /// The oldest searchable event.
    pub oldest_searchable: Option<Timestamp>,
    /// Its age in days.
    pub oldest_age_days: Option<i64>,
    /// The tenant's age in days.
    pub tenant_age_days: i64,
    /// The volume cap behaviour.
    pub cap_policy: CapPolicy,
    /// Events removed without an archive.
    pub unarchived_deletions: u64,
}

/// Archival settings and history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveSection {
    /// Whether archival is enabled.
    pub enabled: bool,
    /// The destination.
    pub destination: Option<String>,
    /// Years archives are kept.
    pub retain_years: u32,
    /// Runs, newest first.
    pub history: Vec<ArchiveRun>,
}

/// Clock sync statistics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSection {
    /// Hosts that reported clock state.
    pub reporting: u64,
    /// Hosts synchronised with skew under the threshold.
    pub accurate: u64,
    /// The worst absolute skew, in milliseconds.
    pub max_abs_skew_ms: Option<i64>,
    /// Whether the server clock is synchronised.
    pub server_synced: bool,
    /// The server's time source.
    pub server_source: Option<String>,
}

/// The report body: everything the attestation covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportBody {
    /// The report format version.
    pub version: u32,
    /// The tenant.
    pub tenant_id: String,
    /// When the report was generated.
    pub generated_at: Timestamp,
    /// The evaluation window, in days.
    pub window_days: u32,
    /// The worst outcome across all controls.
    pub overall: Outcome,
    /// Every control result.
    pub controls: Vec<ControlResult>,
    /// The latest allowed and blocked samples, by host class.
    pub samples: Vec<ClassSamples>,
    /// Hourly delivery latency by host class.
    pub latency: Vec<HourlyLatency>,
    /// The latency chart, as text.
    pub latency_chart: String,
    /// Destinations with their TLS state.
    pub destinations: Vec<DestinationRow>,
    /// Integrity verification output.
    pub integrity: IntegritySection,
    /// Retention settings and the actual oldest event.
    pub retention: RetentionSection,
    /// Archive history.
    pub archive: ArchiveSection,
    /// Clock sync statistics.
    pub clock: ClockSection,
}

/// The tamper-evident attestation over a [`ReportBody`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation {
    /// The algorithm, [`ATTESTATION_ALGORITHM`].
    pub algorithm: String,
    /// The ID of the key that sealed it.
    pub key_id: String,
    /// The SHA-256 of the body's canonical JSON.
    pub body_sha256: Sha256Hex,
    /// The HMAC of `body_sha256`, hex encoded.
    pub mac: String,
}

/// A sealed logging evidence report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceReport {
    /// The report body.
    pub body: ReportBody,
    /// Its attestation.
    pub attestation: Attestation,
}

/// Why a report failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationError {
    /// The body did not serialise.
    Encode,
    /// The algorithm or key ID is not the one expected.
    Algorithm,
    /// The body does not hash to the attested digest.
    Digest,
    /// The MAC does not verify under the key.
    Mac,
}

impl std::fmt::Display for AttestationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Encode => "the report body did not serialise",
            Self::Algorithm => "the attestation algorithm or key is not the one expected",
            Self::Digest => "the report body does not match the attested digest",
            Self::Mac => "the attestation MAC does not verify",
        })
    }
}

impl std::error::Error for AttestationError {}

/// The key that seals reports.
pub struct AttestationKey {
    id: String,
    key: hmac::Key,
}

impl AttestationKey {
    /// A key with ID `id` from `secret`.
    #[must_use]
    pub fn new(id: &str, secret: &[u8]) -> Self {
        Self {
            id: id.to_owned(),
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
        }
    }

    /// The key ID.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl std::fmt::Debug for AttestationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestationKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|p| u8::from_str_radix(p, 16).ok()))
        .collect()
}

fn body_digest(body: &ReportBody) -> Result<[u8; 32], AttestationError> {
    let canonical = serde_json::to_vec(body).map_err(|_| AttestationError::Encode)?;
    Ok(Sha256::digest(&canonical).into())
}

/// Seals `body` under `key`.
///
/// # Errors
///
/// The body did not serialise.
pub fn seal(body: ReportBody, key: &AttestationKey) -> Result<EvidenceReport, AttestationError> {
    let digest = body_digest(&body)?;
    let mac = hmac::sign(&key.key, &digest);
    Ok(EvidenceReport {
        body,
        attestation: Attestation {
            algorithm: ATTESTATION_ALGORITHM.to_owned(),
            key_id: key.id.clone(),
            body_sha256: Sha256Hex::from_bytes(digest),
            mac: hex(mac.as_ref()),
        },
    })
}

/// Verifies `report`'s attestation under `key`.
///
/// # Errors
///
/// The body or attestation was changed after sealing, or was sealed under
/// another key.
pub fn verify(report: &EvidenceReport, key: &AttestationKey) -> Result<(), AttestationError> {
    let a = &report.attestation;
    if a.algorithm != ATTESTATION_ALGORITHM || a.key_id != key.id {
        return Err(AttestationError::Algorithm);
    }
    let digest = body_digest(&report.body)?;
    if Sha256Hex::from_bytes(digest) != a.body_sha256 {
        return Err(AttestationError::Digest);
    }
    let mac = unhex(&a.mac).ok_or(AttestationError::Mac)?;
    hmac::verify(&key.key, &digest, &mac).map_err(|_| AttestationError::Mac)
}

/// Renders an event as a record card: the screenshot-equivalent view an
/// assessor asks for (ISM-1660).
#[must_use]
pub fn render_event(e: &Event) -> String {
    let mut out = String::new();
    let mut line = |k: &str, v: &str| {
        let _ = writeln!(out, "{k:<12} {v}");
    };
    line("Time", &e.ts.to_string());
    line(
        "Host",
        e.host
            .name
            .as_ref()
            .map_or_else(|| e.host.id.0.to_string(), |n| n.as_str().to_owned())
            .as_str(),
    );
    line("Event", e.event_type.as_str());
    line("Outcome", outcome_label(e.outcome));
    if let Some(mode) = e.mode {
        line("Mode", &format!("{mode:?}").to_ascii_lowercase());
    }
    if let Some(u) = &e.user
        && let Some(name) = u.name.as_ref().or(u.upn.as_ref())
    {
        line("User", name.as_str());
    }
    if let Some(p) = &e.process
        && let Some(path) = p.image_path_normalised.as_ref().or(p.image_path.as_ref())
    {
        line("Process", path.as_str());
    }
    if let Some(f) = &e.file
        && let Some(path) = f.path_normalised.as_ref().or(f.path.as_ref())
    {
        line("File", path.as_str());
    }
    if let Some(p) = &e.policy
        && let Some(rule) = &p.rule_id
    {
        line("Rule", &rule.to_string());
    }
    line("Description", e.description.as_str());
    line("Event ID", &e.event_id.to_string());
    out
}

const fn outcome_label(o: EventOutcome) -> &'static str {
    match o {
        EventOutcome::Allowed => "allowed",
        EventOutcome::Blocked => "blocked",
        EventOutcome::Audited => "audited",
        EventOutcome::Elevated => "elevated",
        EventOutcome::Cancelled => "cancelled",
        EventOutcome::Failed => "failed",
        EventOutcome::Info => "info",
    }
}

/// The latest allowed, blocked and audited event of one host class.
type Latest<'a> = (Option<&'a Event>, Option<&'a Event>, Option<&'a Event>);

fn class_samples(m: &LoggingMetrics) -> Vec<ClassSamples> {
    let mut latest: BTreeMap<String, Latest<'_>> = BTreeMap::new();
    for h in &m.hosts {
        latest.entry(h.host_class.clone()).or_default();
    }
    fn newer<'a>(slot: &mut Option<&'a Event>, e: &'a Event) {
        if slot.is_none_or(|s| s.ts < e.ts) {
            *slot = Some(e);
        }
    }
    for e in &m.samples {
        let class = m
            .class_of(&e.host.id.0.to_string())
            .unwrap_or("unknown")
            .to_owned();
        let slots = latest.entry(class).or_default();
        match e.outcome {
            EventOutcome::Allowed => newer(&mut slots.0, e),
            EventOutcome::Blocked => newer(&mut slots.1, e),
            EventOutcome::Audited => newer(&mut slots.2, e),
            _ => {}
        }
    }
    latest
        .into_iter()
        .map(|(host_class, (allowed, blocked, audited))| ClassSamples {
            host_class,
            allowed: allowed.map(render_event),
            blocked: blocked.or(audited).map(render_event),
        })
        .collect()
}

/// Renders hourly p95 latency per host class as a text bar chart.
#[must_use]
pub fn latency_chart(rollups: &[HourlyLatency]) -> String {
    const WIDTH: i64 = 40;
    let max = rollups.iter().map(|r| r.p95_ms).max().unwrap_or(0).max(1);
    let mut out = String::new();
    let mut class = "";
    for r in rollups {
        if r.host_class != class {
            class = &r.host_class;
            let _ = writeln!(out, "{class} (p95 delivery latency per hour)");
        }
        let len = usize::try_from(r.p95_ms.saturating_mul(WIDTH) / max).unwrap_or(0);
        let hour = r.hour_start.to_string();
        let _ = writeln!(
            out,
            "  {} {:<40} {} ms (n={})",
            hour.get(..16).unwrap_or(&hour),
            "#".repeat(len),
            r.p95_ms,
            r.count
        );
    }
    out
}

fn destination_rows(m: &LoggingMetrics, t: &Thresholds) -> Vec<DestinationRow> {
    let max_age = i64::from(t.receiving_max_age_hours).saturating_mul(3_600_000);
    m.destinations
        .iter()
        .map(|d| DestinationRow {
            name: d.name.clone(),
            transport: d.transport.label().to_owned(),
            tls: match d.transport.encrypted() {
                Some(true) => "encrypted",
                Some(false) => "unencrypted",
                None => "local",
            }
            .to_owned(),
            enabled: d.enabled,
            last_ack: d.last_ack,
            health: match d.last_ack {
                None => "never delivered",
                Some(at) if d.consecutive_failures == 0 && m.age_ms(at) <= max_age => "healthy",
                Some(_) => "failing",
            }
            .to_owned(),
        })
        .collect()
}

fn worst(controls: &[ControlResult]) -> Outcome {
    let rank = |o: Outcome| match o {
        Outcome::Effective => 0,
        Outcome::OnTrack => 1,
        Outcome::NoVisibility => 2,
        Outcome::Ineffective => 3,
    };
    controls
        .iter()
        .map(|c| c.outcome)
        .max_by_key(|o| rank(*o))
        .unwrap_or(Outcome::NoVisibility)
}

/// Builds the report body from `m`.
#[must_use]
pub fn build(m: &LoggingMetrics, t: &Thresholds) -> ReportBody {
    let controls = evaluate_all(m, t);
    let rollups = hourly_rollups(&m.latency, |h| m.class_of(h));
    let now = m.now.unix_micros();
    let reporting: Vec<_> = m
        .hosts
        .iter()
        .filter(|h| h.clock_synced.is_some())
        .collect();
    let mut history = m.archival.history.clone();
    history.sort_by_key(|r| std::cmp::Reverse(r.at));
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    ReportBody {
        version: REPORT_VERSION,
        tenant_id: m.tenant_id.clone(),
        generated_at: m.now,
        window_days: t.window_days,
        overall: worst(&controls),
        controls,
        samples: class_samples(m),
        latency_chart: latency_chart(&rollups),
        latency: rollups,
        destinations: destination_rows(m, t),
        integrity: IntegritySection {
            devices: count(m.integrity.chains.len()),
            events: m.integrity.checked(),
            faults: m.integrity.faults().cloned().collect(),
            anchors_verified: m.integrity.anchors_verified,
        },
        retention: RetentionSection {
            searchable_days: m.retention.searchable_days,
            oldest_searchable: m.retention.oldest_searchable,
            oldest_age_days: m
                .retention
                .oldest_searchable
                .map(|o| now.saturating_sub(o.unix_micros()) / MICROS_PER_DAY),
            tenant_age_days: now.saturating_sub(m.retention.tenant_created.unix_micros())
                / MICROS_PER_DAY,
            cap_policy: m.retention.cap_policy,
            unarchived_deletions: m.retention.unarchived_deletions,
        },
        archive: ArchiveSection {
            enabled: m.archival.enabled,
            destination: m.archival.destination.clone(),
            retain_years: m.archival.retain_years,
            history,
        },
        clock: ClockSection {
            reporting: count(reporting.len()),
            accurate: count(
                reporting
                    .iter()
                    .filter(|h| {
                        h.clock_synced == Some(true)
                            && h.clock_skew_ms.unwrap_or(0).saturating_abs() < t.max_skew_ms
                    })
                    .count(),
            ),
            max_abs_skew_ms: reporting
                .iter()
                .filter_map(|h| h.clock_skew_ms.map(i64::saturating_abs))
                .max(),
            server_synced: m.server_time.synced,
            server_source: m.server_time.source.clone(),
        },
    }
}

/// Builds and seals the logging evidence report.
///
/// # Errors
///
/// The body did not serialise.
pub fn generate(
    m: &LoggingMetrics,
    t: &Thresholds,
    key: &AttestationKey,
) -> Result<EvidenceReport, AttestationError> {
    seal(build(m, t), key)
}

/// Renders the report as plain text for print or export.
#[must_use]
pub fn render_text(report: &EvidenceReport) -> String {
    let b = &report.body;
    let mut out = String::new();
    let _ = writeln!(out, "Logging evidence report (v{})", b.version);
    let _ = writeln!(out, "Tenant: {}", b.tenant_id);
    let _ = writeln!(out, "Generated: {}", b.generated_at);
    let _ = writeln!(out, "Window: {} days", b.window_days);
    let _ = writeln!(out, "Overall: {}\n", b.overall.label());
    let _ = writeln!(out, "== Controls ==");
    for c in &b.controls {
        let _ = writeln!(
            out,
            "[{}] {} - {}",
            c.outcome.label(),
            c.controls.join("/"),
            c.title
        );
        for r in &c.reasons {
            let _ = writeln!(out, "    reason: {r}");
        }
        for n in &c.notes {
            let _ = writeln!(out, "    note: {n}");
        }
    }
    let _ = writeln!(out, "\n== Samples by host class ==");
    for s in &b.samples {
        let _ = writeln!(out, "-- {} --", s.host_class);
        let _ = writeln!(out, "Latest allowed:");
        let _ = writeln!(out, "{}", s.allowed.as_deref().unwrap_or("  (none)\n"));
        let _ = writeln!(out, "Latest blocked:");
        let _ = writeln!(out, "{}", s.blocked.as_deref().unwrap_or("  (none)\n"));
    }
    let _ = writeln!(out, "== Delivery latency ==\n{}", b.latency_chart);
    let _ = writeln!(out, "== Destinations ==");
    for d in &b.destinations {
        let _ = writeln!(
            out,
            "{} {} {} {} last ack {}",
            d.name,
            d.transport,
            d.tls,
            if d.enabled {
                d.health.as_str()
            } else {
                "disabled"
            },
            d.last_ack
                .map_or_else(|| "never".to_owned(), |t| t.to_string())
        );
    }
    let i = &b.integrity;
    let _ = writeln!(
        out,
        "\n== Integrity ==\n{} events on {} devices, {} faults, anchors {}",
        i.events,
        i.devices,
        i.faults.len(),
        match i.anchors_verified {
            Some(true) => "verified",
            Some(false) => "MISMATCH",
            None => "not configured",
        }
    );
    for f in &i.faults {
        let _ = writeln!(out, "  {} seq {}: {}", f.device_id, f.seq, f.kind.label());
    }
    let r = &b.retention;
    let _ = writeln!(
        out,
        "\n== Retention ==\nsearchable {} days, oldest event {}, tenant age {} days, cap {:?}",
        r.searchable_days,
        r.oldest_searchable
            .map_or_else(|| "none".to_owned(), |t| t.to_string()),
        r.tenant_age_days,
        r.cap_policy
    );
    let a = &b.archive;
    let _ = writeln!(
        out,
        "\n== Archive ==\n{} to {}, kept {} years",
        if a.enabled { "enabled" } else { "disabled" },
        a.destination.as_deref().unwrap_or("(none)"),
        a.retain_years
    );
    for run in &a.history {
        let _ = writeln!(
            out,
            "  {} {} events {}{}",
            run.at,
            run.events,
            if run.succeeded { "ok" } else { "FAILED" },
            if run.verified { ", verified" } else { "" }
        );
    }
    let c = &b.clock;
    let _ = writeln!(
        out,
        "\n== Clock ==\n{} of {} hosts accurate, worst skew {} ms, server {} ({})",
        c.accurate,
        c.reporting,
        c.max_abs_skew_ms.unwrap_or(0),
        if c.server_synced {
            "synchronised"
        } else {
            "NOT synchronised"
        },
        c.server_source.as_deref().unwrap_or("unknown")
    );
    let at = &report.attestation;
    let _ = writeln!(
        out,
        "\n== Attestation ==\n{} key {} body sha256 {}\nmac {}",
        at.algorithm, at.key_id, at.body_sha256, at.mac
    );
    out
}
