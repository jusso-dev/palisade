//! Tamper-evident, append-only elevation event log with monthly partitions
//! and audited retention (#162).
//!
//! Each tenant has its own hash chain: every stored event commits to the
//! previous event's hash, its sequence number, the tenant and its receive
//! time (ISM-1815). Events are partitioned by the month they were received,
//! so dropping whole partitions only ever removes a prefix of the chain; the
//! last dropped event becomes the chain's anchor and verification continues
//! from it.
//!
//! The default retention is 365 days (ISM-1988). Tenants may keep events
//! longer but never shorter, and partitions are removed only by
//! [`ElevationAuditStore::run_retention`], which records every drop.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, PoisonError};

use palisade_proto::elevation_events::{
    ConformanceError, ElevationEvent, PseudonymKey, PseudonymKeyError, validate,
};
use ring::digest;
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The default and minimum retention in days (ISM-1988: 12 months).
pub const DEFAULT_RETENTION_DAYS: u32 = 365;
/// The longest retention a tenant may configure (ten years).
pub const MAX_RETENTION_DAYS: u32 = 3650;
/// The previous hash of a tenant's first event.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SECS_PER_DAY: i64 = 86_400;

/// One stored event and its chain link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StoredEvent {
    /// Position in the tenant's chain, from 1.
    pub seq: u64,
    /// When the server received it (Unix seconds).
    pub received_at: i64,
    /// The event's own `ts` (Unix seconds).
    pub ts_secs: i64,
    /// The partition (`YYYY-MM` of `received_at`).
    pub partition: String,
    /// The previous event's hash.
    pub prev_hash: String,
    /// This event's hash.
    pub hash: String,
    /// The event, after pseudonymisation.
    pub event: ElevationEvent,
}

/// Where verification starts after partitions were dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAnchor {
    /// The last dropped sequence number (0 before any drop).
    pub seq: u64,
    /// Its hash ([`GENESIS_HASH`] before any drop).
    pub hash: String,
}

impl Default for ChainAnchor {
    fn default() -> Self {
        Self {
            seq: 0,
            hash: GENESIS_HASH.to_owned(),
        }
    }
}

/// A record of one retention run that dropped partitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionDropRecord {
    /// Who or what ran the job.
    pub actor: String,
    /// When it ran (Unix seconds).
    pub run_at: i64,
    /// The retention in force.
    pub retention_days: u32,
    /// Events received before this time were eligible (Unix seconds).
    pub cutoff: i64,
    /// The partitions removed.
    pub partitions: Vec<String>,
    /// How many events were removed.
    pub events_dropped: u64,
    /// The chain anchor after the drop.
    pub anchor: ChainAnchor,
}

/// The result of verifying a tenant's chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChainReport {
    /// The tenant.
    pub tenant_id: String,
    /// Whether every link checked out.
    pub valid: bool,
    /// How many events were checked.
    pub checked: u64,
    /// Where verification started.
    pub anchor: ChainAnchor,
    /// The newest hash.
    pub head_hash: String,
    /// The first sequence number that failed, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_broken_seq: Option<u64>,
    /// Why it failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ChainReport {
    /// A report on a chain that nothing is wrong with so far.
    pub(super) fn start(tenant_id: &str, anchor: ChainAnchor, head_hash: &str) -> Self {
        Self {
            tenant_id: tenant_id.to_owned(),
            valid: true,
            checked: 0,
            anchor,
            head_hash: head_hash.to_owned(),
            first_broken_seq: None,
            error: None,
        }
    }

    pub(super) fn fail(&mut self, seq: u64, why: String) {
        self.valid = false;
        self.first_broken_seq = Some(seq);
        self.error = Some(why);
    }
}

/// An event ready to be chained.
pub(super) struct Prepared {
    pub event: ElevationEvent,
    /// The tenant's pseudonym secret, if this event needed the first one.
    pub new_key: Option<Zeroizing<Vec<u8>>>,
}

/// Pseudonymises an anonymous event with the tenant's `secret`, making one if
/// there is none, and validates it.
pub(super) fn prepare(
    tenant_id: &str,
    mut event: ElevationEvent,
    secret: Option<Zeroizing<Vec<u8>>>,
) -> Result<Prepared, AppendError> {
    let mut new_key = None;
    if event.audit_level == palisade_proto::elevation_events::AuditLevel::Anonymous {
        let secret = match secret {
            Some(s) => s,
            None => {
                let mut fresh = Zeroizing::new(vec![0_u8; 32]);
                SystemRandom::new()
                    .fill(&mut fresh)
                    .map_err(|_| AppendError::Random)?;
                new_key = Some(fresh.clone());
                fresh
            }
        };
        PseudonymKey::new(tenant_id, &secret)
            .map_err(AppendError::Key)?
            .anonymise(&mut event);
    }
    validate(&event).map_err(AppendError::Conformance)?;
    Ok(Prepared { event, new_key })
}

/// Chains a prepared event to `prev_hash`.
pub(super) fn link(
    tenant_id: &str,
    seq: u64,
    prev_hash: &str,
    received_at: i64,
    event: ElevationEvent,
) -> StoredEvent {
    StoredEvent {
        seq,
        received_at,
        // `prepare` checked the timestamp.
        ts_secs: parse_ts(&event.ts).unwrap_or(received_at),
        partition: month_key(received_at),
        prev_hash: prev_hash.to_owned(),
        hash: link_hash(tenant_id, seq, prev_hash, received_at, &event),
        event,
    }
}

/// Checks that `e` continues a chain at `expected_seq` after `prev`.
pub(super) fn check_link(
    tenant_id: &str,
    expected_seq: u64,
    prev: &str,
    e: &StoredEvent,
) -> Result<(), String> {
    if e.seq != expected_seq {
        return Err(format!(
            "sequence gap: expected {expected_seq}, found {}",
            e.seq
        ));
    }
    if e.prev_hash != prev {
        return Err(format!("seq {} prev_hash mismatch", e.seq));
    }
    if link_hash(tenant_id, e.seq, prev, e.received_at, &e.event) != e.hash {
        return Err(format!("seq {} content hash mismatch", e.seq));
    }
    Ok(())
}

/// Events received before this are older than the retention.
pub(super) fn retention_cutoff(now: i64, days: u32) -> i64 {
    now.saturating_sub(i64::from(days) * SECS_PER_DAY)
}

/// Whether a tenant may keep events for `days`.
pub(super) fn check_retention(days: u32) -> Result<(), RetentionError> {
    if days < DEFAULT_RETENTION_DAYS {
        return Err(RetentionError::TooShort);
    }
    if days > MAX_RETENTION_DAYS {
        return Err(RetentionError::TooLong);
    }
    Ok(())
}

/// One partition's extent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PartitionInfo {
    /// `YYYY-MM`.
    pub month: String,
    /// Events in it.
    pub events: u64,
    /// The first sequence number.
    pub first_seq: u64,
    /// The last sequence number.
    pub last_seq: u64,
}

/// Why an event was not stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendError {
    /// The event failed schema conformance.
    Conformance(Vec<ConformanceError>),
    /// The tenant's pseudonym key could not be created.
    Key(PseudonymKeyError),
    /// The system random source failed.
    Random,
}

impl std::fmt::Display for AppendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conformance(errs) => {
                f.write_str("event fails schema conformance: ")?;
                for (i, e) in errs.iter().enumerate() {
                    if i > 0 {
                        f.write_str("; ")?;
                    }
                    write!(f, "{e}")?;
                }
                Ok(())
            }
            Self::Key(e) => write!(f, "{e}"),
            Self::Random => f.write_str("system random source failed"),
        }
    }
}

impl std::error::Error for AppendError {}

/// Why a retention setting was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionError {
    /// Shorter than [`DEFAULT_RETENTION_DAYS`] (ISM-1988).
    TooShort,
    /// Longer than [`MAX_RETENTION_DAYS`].
    TooLong,
}

impl std::fmt::Display for RetentionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(
                f,
                "retention must be at least {DEFAULT_RETENTION_DAYS} days (ISM-1988)"
            ),
            Self::TooLong => write!(f, "retention must be at most {MAX_RETENTION_DAYS} days"),
        }
    }
}

impl std::error::Error for RetentionError {}

#[derive(Debug)]
struct TenantLog {
    events: Vec<StoredEvent>,
    next_seq: u64,
    head_hash: String,
    anchor: ChainAnchor,
    retention_days: u32,
    drops: Vec<RetentionDropRecord>,
    secret: Option<Zeroizing<Vec<u8>>>,
}

impl Default for TenantLog {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            next_seq: 1,
            head_hash: GENESIS_HASH.to_owned(),
            anchor: ChainAnchor::default(),
            retention_days: DEFAULT_RETENTION_DAYS,
            drops: Vec::new(),
            secret: None,
        }
    }
}

/// Per-tenant elevation event logs of this process, for when there is no
/// database. [`super::ElevationAuditService`] chooses.
#[derive(Debug, Default)]
pub struct ElevationAuditStore {
    tenants: Mutex<BTreeMap<String, TenantLog>>,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The chain hash of one event.
#[must_use]
pub fn link_hash(
    tenant_id: &str,
    seq: u64,
    prev_hash: &str,
    received_at: i64,
    event: &ElevationEvent,
) -> String {
    let body = serde_json::to_vec(event).unwrap_or_default();
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"palisade.elevation.v1\n");
    ctx.update(tenant_id.as_bytes());
    ctx.update(b"\n");
    ctx.update(seq.to_string().as_bytes());
    ctx.update(b"\n");
    ctx.update(prev_hash.as_bytes());
    ctx.update(b"\n");
    ctx.update(received_at.to_string().as_bytes());
    ctx.update(b"\n");
    ctx.update(&body);
    hex(ctx.finish().as_ref())
}

/// `YYYY-MM` (UTC) for a Unix time.
#[must_use]
pub fn month_key(secs: i64) -> String {
    jiff::Timestamp::from_second(secs).map_or_else(
        |_| "0000-00".to_owned(),
        |t| {
            let z = t.to_zoned_datetime(jiff::tz::TimeZone::UTC);
            format!("{:04}-{:02}", z.year(), z.month())
        },
    )
}

/// Parses an RFC 3339 timestamp to Unix seconds.
#[must_use]
pub fn parse_ts(ts: &str) -> Option<i64> {
    ts.parse::<jiff::Timestamp>().ok().map(|t| t.as_second())
}

impl ElevationAuditStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, TenantLog>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets a tenant's pseudonym key (normally generated on first use).
    ///
    /// # Errors
    ///
    /// The key is too short.
    pub fn set_pseudonym_key(
        &self,
        tenant_id: &str,
        secret: &[u8],
    ) -> Result<(), PseudonymKeyError> {
        PseudonymKey::new(tenant_id, secret)?;
        self.lock().entry(tenant_id.to_owned()).or_default().secret =
            Some(Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    /// Validates, pseudonymises (for anonymous events) and appends an event
    /// to the tenant's chain.
    ///
    /// # Errors
    ///
    /// The event fails conformance, or a pseudonym key could not be made.
    pub fn append(
        &self,
        tenant_id: &str,
        event: ElevationEvent,
        received_at: i64,
    ) -> Result<StoredEvent, AppendError> {
        let mut tenants = self.lock();
        let log = tenants.entry(tenant_id.to_owned()).or_default();
        let prepared = prepare(tenant_id, event, log.secret.clone())?;
        if prepared.new_key.is_some() {
            log.secret = prepared.new_key;
        }
        let stored = link(
            tenant_id,
            log.next_seq,
            &log.head_hash,
            received_at,
            prepared.event,
        );
        log.events.push(stored.clone());
        log.next_seq += 1;
        log.head_hash.clone_from(&stored.hash);
        Ok(stored)
    }

    /// Runs `f` over the tenant's stored events, oldest first.
    pub fn with_events<R>(&self, tenant_id: &str, f: impl FnOnce(&[StoredEvent]) -> R) -> R {
        let tenants = self.lock();
        f(tenants.get(tenant_id).map_or(&[], |l| l.events.as_slice()))
    }

    /// The tenant's events, oldest first.
    #[must_use]
    pub fn events(&self, tenant_id: &str) -> Vec<StoredEvent> {
        self.with_events(tenant_id, <[StoredEvent]>::to_vec)
    }

    /// The tenant's retention in days.
    #[must_use]
    pub fn retention_days(&self, tenant_id: &str) -> u32 {
        self.lock()
            .get(tenant_id)
            .map_or(DEFAULT_RETENTION_DAYS, |l| l.retention_days)
    }

    /// Sets the tenant's retention. Returns the previous value.
    ///
    /// # Errors
    ///
    /// Shorter than 365 days or longer than ten years.
    pub fn set_retention_days(&self, tenant_id: &str, days: u32) -> Result<u32, RetentionError> {
        check_retention(days)?;
        let mut tenants = self.lock();
        let log = tenants.entry(tenant_id.to_owned()).or_default();
        Ok(std::mem::replace(&mut log.retention_days, days))
    }

    /// The tenant's partitions, oldest first.
    #[must_use]
    pub fn partitions(&self, tenant_id: &str) -> Vec<PartitionInfo> {
        self.with_events(tenant_id, |events| {
            let mut out: Vec<PartitionInfo> = Vec::new();
            for e in events {
                match out.last_mut() {
                    Some(p) if p.month == e.partition => {
                        p.events += 1;
                        p.last_seq = e.seq;
                    }
                    _ => out.push(PartitionInfo {
                        month: e.partition.clone(),
                        events: 1,
                        first_seq: e.seq,
                        last_seq: e.seq,
                    }),
                }
            }
            out
        })
    }

    /// Every retention drop recorded for the tenant.
    #[must_use]
    pub fn retention_log(&self, tenant_id: &str) -> Vec<RetentionDropRecord> {
        self.lock()
            .get(tenant_id)
            .map(|l| l.drops.clone())
            .unwrap_or_default()
    }

    /// Drops every partition whose month ended before `now - retention`.
    /// This is the only way events leave the log. Returns the drop record
    /// (also kept in [`Self::retention_log`]), or `None` when nothing was
    /// old enough.
    pub fn run_retention(
        &self,
        tenant_id: &str,
        now: i64,
        actor: &str,
    ) -> Option<RetentionDropRecord> {
        let mut tenants = self.lock();
        let log = tenants.get_mut(tenant_id)?;
        let cutoff = retention_cutoff(now, log.retention_days);
        // A partition is droppable when its whole month is before the
        // cutoff's month, so retention is never shorter than configured.
        let cutoff_month = month_key(cutoff);
        let keep_from = log
            .events
            .iter()
            .position(|e| e.partition >= cutoff_month)
            .unwrap_or(log.events.len());
        if keep_from == 0 {
            return None;
        }
        let dropped: Vec<StoredEvent> = log.events.drain(..keep_from).collect();
        let mut partitions: Vec<String> = dropped.iter().map(|e| e.partition.clone()).collect();
        partitions.dedup();
        let last = dropped.last()?;
        log.anchor = ChainAnchor {
            seq: last.seq,
            hash: last.hash.clone(),
        };
        let record = RetentionDropRecord {
            actor: actor.to_owned(),
            run_at: now,
            retention_days: log.retention_days,
            cutoff,
            partitions,
            events_dropped: u64::try_from(dropped.len()).unwrap_or(u64::MAX),
            anchor: log.anchor.clone(),
        };
        log.drops.push(record.clone());
        Some(record)
    }

    /// Verifies the tenant's chain from its anchor to its head.
    #[must_use]
    pub fn verify(&self, tenant_id: &str) -> ChainReport {
        let tenants = self.lock();
        let Some(log) = tenants.get(tenant_id) else {
            return ChainReport::start(tenant_id, ChainAnchor::default(), GENESIS_HASH);
        };
        let mut report = ChainReport::start(tenant_id, log.anchor.clone(), &log.head_hash);
        if log.drops.last().is_some_and(|d| d.anchor != log.anchor) {
            report.fail(
                log.anchor.seq,
                "chain anchor does not match the last retention drop".to_owned(),
            );
            return report;
        }
        let mut expected_seq = log.anchor.seq + 1;
        let mut prev = log.anchor.hash.clone();
        for e in &log.events {
            if let Err(why) = check_link(tenant_id, expected_seq, &prev, e) {
                report.fail(e.seq.min(expected_seq), why);
                return report;
            }
            prev.clone_from(&e.hash);
            expected_seq += 1;
            report.checked += 1;
        }
        if prev != log.head_hash {
            report.fail(
                expected_seq,
                "newest event does not match the chain head".to_owned(),
            );
        }
        report
    }

    #[cfg(test)]
    pub(crate) fn tamper(&self, tenant_id: &str, f: impl FnOnce(&mut Vec<StoredEvent>)) {
        if let Some(log) = self.lock().get_mut(tenant_id) {
            f(&mut log.events);
        }
    }
}

/// The CSV export columns.
pub const CSV_COLUMNS: &[&str] = &[
    "seq",
    "ts",
    "event_id",
    "kind",
    "outcome",
    "device_id",
    "hostname",
    "user_sid",
    "user_name",
    "session_type",
    "process_path",
    "sha256",
    "signer",
    "product",
    "version",
    "rule_id",
    "elevation_id",
    "grant_id",
    "ticket_ref",
    "e8_compliant",
    "mode",
    "audit_level",
    "via_inheritance",
    "hash",
];

/// Renders events as RFC 4180 CSV with formula-safe fields.
#[must_use]
pub fn export_csv<'a>(events: impl IntoIterator<Item = &'a StoredEvent>) -> String {
    use crate::siem_export::bulk_export::csv_field;
    let mut out = CSV_COLUMNS.join(",");
    out.push_str("\r\n");
    for s in events {
        let e = &s.event;
        let p = e.process.as_ref();
        let opt = |v: Option<&str>| v.unwrap_or_default().to_owned();
        let row = [
            s.seq.to_string(),
            e.ts.clone(),
            e.event_log_id().to_string(),
            e.kind.as_str().to_owned(),
            opt(e.outcome.map(|o| o.as_str())),
            e.device.id.clone(),
            opt(e.device.hostname.as_deref()),
            opt(e.user.sid.as_deref()),
            opt(e.user.name.as_deref()),
            opt(e.session.session_type.as_deref()),
            opt(p.map(|p| p.path.as_str())),
            opt(p.and_then(|p| p.sha256.as_deref())),
            opt(p.and_then(|p| p.signer.as_deref())),
            opt(p.and_then(|p| p.product.as_deref())),
            opt(p.and_then(|p| p.version.as_deref())),
            opt(e.rule.as_ref().map(|r| r.id.as_str())),
            opt(e.elevation_id.as_deref()),
            opt(e.grant_id.as_deref()),
            opt(e.ticket_ref.as_deref()),
            e.e8_compliant.to_string(),
            e.mode.as_str().to_owned(),
            match e.audit_level {
                palisade_proto::elevation_events::AuditLevel::Full => "full".to_owned(),
                palisade_proto::elevation_events::AuditLevel::Anonymous => "anonymous".to_owned(),
            },
            e.via_inheritance().to_string(),
            s.hash.clone(),
        ];
        let cells: Vec<String> = row.iter().map(|c| csv_field(c)).collect();
        out.push_str(&cells.join(","));
        out.push_str("\r\n");
    }
    out
}
