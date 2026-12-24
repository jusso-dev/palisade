//! The pipeline itself: one event in, spooled events out (#63, #197).
//!
//! [`Pipeline::submit`] takes a canonical event from a producer and:
//!
//! 1. stamps the envelope the agent owns ([`Identity`]: tenant, host,
//!    event ID, monotonic time, clock state);
//! 2. classifies it ([`classify`]) and asks the [`Throttle`];
//! 3. passes it through the [`Aggregator`] (summary, first-seen or
//!    de-duplication), which may hold it in an aggregate;
//! 4. numbers and chains what is kept ([`Chainer`]) and appends it to the
//!    [`Spool`]. Priority appends sync immediately. Bulk appends sync after
//!    500 records or on the next [`Pipeline::tick`] (250 ms budget).
//!    Events waiting in the producer queues are still volatile.
//!
//! Every loss (a full producer queue, the throttle, the spool's caps or a
//! failed write) is counted per class and reason and reported by
//! [`Pipeline::tick`] as an `agent.dropped` event with `agent.losses`,
//! which is itself security class and so never evicted while there is room.
//! Throttle changes are reported as `agent.throttled`. A loss is never
//! silent (ADR 0018).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;

use palisade_core::platform::TimeSyncStatus;
use palisade_policy::model::PolicyDocument;
use palisade_proto::events::{
    AgentInfo, BoundedVec, ChainReset, Description, Event, EventType, Host, Loss, LossClass,
    LossReason, Outcome, TenantId, TimeSource, Timestamp, Token, Uuid7,
};
use palisade_proto::pki::leaf_key::LeafKey;

use super::aggregate::{AggregateSettings, Aggregator, AllowedMode, Disposition, classify};
use super::chain::Chainer;
use super::file_sink::LocalEventSink;
use super::filter::{
    EventFilter, RedactionProfile, RuleHitCounts, RuleHits, aggregate_settings_from_policy,
};
use super::mirror::Mirror;
use super::seen_hashes::{SeenHashTracker, event_object_hash};
use super::segment::{Class, StoredRecord};
use super::spool::{DropReason, Dropped, Recovery, Spool, SpoolStats};
use super::throttle::{Admit, Throttle, ThrottleSettings, Transition};

/// Bulk record count that triggers a segment sync between timed ticks (#63).
pub(crate) const SYNC_BATCH_RECORDS: u64 = 500;

/// Maximum tolerated difference between local wall clock and server check-in
/// time before marking `clock_synced = false` and raising `agent.clock_unsynced`
/// (5 minutes, #62 / #220).
pub const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// Threshold of measured server clock skew above which events carry
/// `time_source = server_corrected` with both `local_ts` and server-corrected
/// `ts` (2 minutes, #63).
pub const SERVER_CORRECTED_SKEW_MS: i64 = 2 * 60 * 1000;

/// Maximum tolerated OS time-service drift before raising
/// `agent.clock_unsynced` (5 seconds, #197).
pub const OS_TIME_DRIFT_THRESHOLD_MS: i64 = 5 * 1000;

/// Ownership captured before an event enters the queue or its hash chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EventOwner {
    /// Tenant from the enrolled identity.
    pub tenant: TenantId,
    /// Device from the same identity.
    pub device: palisade_proto::events::HostId,
}

impl EventOwner {
    /// Reserved pair for observations produced before the agent had a device certificate.
    pub const UNENROLLED: Self = Self {
        tenant: TenantId(super::fixed_uuid(0)),
        device: palisade_proto::events::HostId(super::fixed_uuid(0)),
    };

    pub(crate) fn of(event: &Event) -> Self {
        Self {
            tenant: event.tenant_id,
            device: event.host.id,
        }
    }
}

/// What the agent stamps on every event it produces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The tenant, from enrolment.
    pub tenant: TenantId,
    /// The device, from enrolment.
    pub host: Host,
}

impl Identity {
    /// The identity before enrolment (#62): the nil-like tenant and host
    /// IDs `…7000-8000-000000000000`. Their canonical records retain this
    /// pair. They cannot be uploaded as observations of an enrolled device.
    #[must_use]
    pub fn unenrolled() -> Self {
        let id = super::fixed_uuid(0);
        Self {
            tenant: TenantId(id),
            host: Host {
                id: palisade_proto::events::HostId(id),
                name: None,
                fqdn: None,
                domain: None,
                os: None,
                os_build: None,
                arch: None,
                agent_version: palisade_proto::events::Name::new(env!("CARGO_PKG_VERSION")).ok(),
                ips: BoundedVec::default(),
                groups: BoundedVec::default(),
            },
        }
    }
}

/// Event IDs: UUIDv7 from the time, a per-boot random prefix and a
/// counter, so IDs are unique without a random number per event.
#[derive(Clone, Debug)]
pub struct EventIds {
    salt: [u8; 4],
    counter: u32,
}

impl EventIds {
    /// IDs salted with `salt` (random per agent start).
    #[must_use]
    pub const fn new(salt: [u8; 4]) -> Self {
        Self { salt, counter: 0 }
    }

    /// The next ID, for an event at `ts`.
    pub fn next(&mut self, ts: Timestamp) -> Uuid7 {
        self.counter = self.counter.wrapping_add(1);
        let millis = u64::try_from(ts.unix_micros().div_euclid(1000)).unwrap_or(0);
        let mut b = [0u8; 16];
        let m = millis.to_be_bytes();
        b[..6].copy_from_slice(&m[2..]);
        let c = self.counter.to_be_bytes();
        b[6] = 0x70 | (c[0] & 0x0f);
        b[7] = c[1];
        b[8] = 0x80 | (c[2] & 0x3f);
        b[9] = c[3];
        b[10..14].copy_from_slice(&self.salt);
        b[14] = c[0] >> 4;
        b[15] = c[2] >> 6;
        // Version 7 and the RFC 9562 variant are set above, so this always
        // succeeds; the fallback only keeps the code panic-free.
        Uuid7::from_bytes(b).unwrap_or(super::fixed_uuid(0))
    }
}

/// The clock state stamped on events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockState {
    /// Whether the wall clock is believed synchronised. `false` after a
    /// detected jump until the next server check-in corrects it.
    pub synced: bool,
    /// The last measured offset to the server, in milliseconds.
    pub skew_ms: Option<i64>,
}

impl ClockState {
    /// Computes the clock state from local wall time vs server check-in time
    /// (`skew_ms = local_ms - server_ms`), marking `synced = false` if
    /// `|skew_ms| > MAX_CLOCK_SKEW_MS` (5 minutes; #62, #220).
    #[must_use]
    pub fn from_server_time(local: Timestamp, server: Timestamp) -> Self {
        let skew_ms = (local.unix_micros().saturating_sub(server.unix_micros())) / 1000;
        Self {
            synced: skew_ms.abs() <= MAX_CLOCK_SKEW_MS,
            skew_ms: Some(skew_ms),
        }
    }
}

/// Pipeline settings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipelineSettings {
    /// Summaries and de-duplication.
    pub aggregate: AggregateSettings,
    /// The per-agent quota.
    pub throttle: ThrottleSettings,
}

/// Counters for health and metrics (#63).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PipelineStats {
    /// Events submitted, per class.
    pub submitted: BTreeMap<Class, u64>,
    /// Events spooled.
    pub spooled: u64,
    /// Local losses across all classes since start. For spool eviction this
    /// counts discarded records without confirmation that they were handled.
    /// A lost transport reply can leave their remote disposition unknown.
    pub lost: u64,
    /// Events not reported because allowed mode is `off`.
    pub suppressed: u64,
    /// Non-security events excluded by configured event/extension filters.
    pub filtered: u64,
    /// Whether the throttle is above its high watermark.
    pub throttling: bool,
    /// Spool errors since start.
    pub spool_errors: u64,
    /// Canonical records skipped by the optional local mirror at enqueue.
    pub mirror_skipped: u64,
    /// The last spool error.
    pub last_error: Option<String>,
}

fn loss_class(class: Class) -> LossClass {
    match class {
        Class::Diagnostic => LossClass::Diagnostic,
        Class::Summary => LossClass::Summary,
        Class::Allowed => LossClass::Allowed,
        Class::Info => LossClass::Info,
        Class::Audit => LossClass::Audit,
        Class::Blocked => LossClass::Blocked,
        Class::Security => LossClass::Security,
    }
}

const fn loss_reason(reason: DropReason) -> LossReason {
    match reason {
        DropReason::SpoolFull => LossReason::SpoolFull,
        DropReason::Expired => LossReason::Expired,
        DropReason::Corrupt => LossReason::Corrupt,
    }
}

/// Losses waiting to be reported, merged by class and reason.
#[derive(Clone, Debug, Default)]
struct Losses(BTreeMap<(Class, LossReasonKey), Pending>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LossReasonKey {
    QueueFull,
    Throttled,
    SpoolFull,
    Expired,
    Corrupt,
}

impl LossReasonKey {
    const fn of(reason: LossReason) -> Self {
        match reason {
            LossReason::QueueFull => Self::QueueFull,
            LossReason::Throttled => Self::Throttled,
            LossReason::SpoolFull => Self::SpoolFull,
            LossReason::Expired => Self::Expired,
            LossReason::Corrupt => Self::Corrupt,
        }
    }

    const fn reason(self) -> LossReason {
        match self {
            Self::QueueFull => LossReason::QueueFull,
            Self::Throttled => LossReason::Throttled,
            Self::SpoolFull => LossReason::SpoolFull,
            Self::Expired => LossReason::Expired,
            Self::Corrupt => LossReason::Corrupt,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Pending {
    count: u64,
    seqs: Option<(u64, u64)>,
}

impl Losses {
    fn add(&mut self, class: Class, reason: LossReason, count: u64, seqs: Option<(u64, u64)>) {
        if count == 0 {
            return;
        }
        let p = self
            .0
            .entry((class, LossReasonKey::of(reason)))
            .or_default();
        p.count = p.count.saturating_add(count);
        if let Some((from, to)) = seqs {
            p.seqs = Some(p.seqs.map_or((from, to), |(f, t)| (f.min(from), t.max(to))));
        }
    }

    fn total(&self) -> u64 {
        self.0.values().map(|p| p.count).sum()
    }

    /// Up to 16 entries for `agent.losses`, merging the rest into the last.
    fn take(&mut self) -> Vec<Loss> {
        let mut out: Vec<Loss> = Vec::new();
        for ((class, reason), p) in std::mem::take(&mut self.0) {
            let Some(count) = NonZeroU64::new(p.count) else {
                continue;
            };
            out.push(Loss {
                class: loss_class(class),
                reason: reason.reason(),
                count,
                from_seq: p.seqs.map(|s| s.0),
                to_seq: p.seqs.map(|s| s.1),
            });
        }
        // 7 classes × 5 reasons can exceed 16: keep the highest classes
        // apart, and report the lowest ones' counts in what is kept.
        while out.len() > 16 {
            if let Some(extra) = out.first().cloned() {
                out.remove(0);
                if let Some(first) = out.first_mut() {
                    first.count = first.count.saturating_add(extra.count.get());
                    first.from_seq = None;
                    first.to_seq = None;
                }
            }
        }
        out
    }
}

/// A new event of `ty` with no field sets: the envelope is completed by
/// the pipeline. `None` if `action` or `description` is not valid.
#[must_use]
pub fn new_event(
    ty: EventType,
    outcome: Outcome,
    action: &str,
    description: &str,
    ts: Timestamp,
) -> Option<Event> {
    let identity = Identity::unenrolled();
    Some(Event {
        schema_version: palisade_proto::events::CURRENT,
        event_id: super::fixed_uuid(0),
        event_type: ty,
        category: ty.category(),
        action: action.parse::<Token>().ok()?,
        outcome,
        severity: ty.default_severity(),
        mode: None,
        description: Description::new(description).ok()?,
        ts,
        ts_agent_monotonic: None,
        clock_synced: true,
        clock_skew_ms: None,
        tenant_id: identity.tenant,
        host: identity.host,
        user: None,
        policy: None,
        seq: 0,
        prev_hash: None,
        labels: palisade_proto::events::Labels::default(),
        source: None,
        process: None,
        file: None,
        script: None,
        native: None,
        agent: None,
        network: None,
        device: None,
        registry: None,
        elevation: None,
        approval: None,
        admin: None,
        identity: None,
        audit_policy: None,
        restriction: None,
        probe: None,
        fim: None,
        aggregate: None,
        learning: None,
        mode_change: None,
        time_source: None,
        local_ts: None,
    })
}

/// The pipeline.
pub struct Pipeline {
    identity: Identity,
    ids: EventIds,
    clock: ClockState,
    /// The wall clock jumped, and no check-in has measured it since.
    clock_jumped: bool,
    redaction: RedactionProfile,
    filter: EventFilter,
    rule_hits: RuleHitCounts,
    first_seen_ever_full: bool,
    seen_hashes: Option<SeenHashTracker>,
    local_sink: Option<Arc<dyn LocalEventSink>>,
    mirror: Option<Mirror>,
    aggregator: Aggregator,
    throttle: Throttle,
    chainer: Chainer,
    spool: Box<dyn Spool>,
    losses: Losses,
    stats: PipelineStats,
}

impl std::fmt::Debug for Pipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pipeline")
            .field("head", &self.chainer.head().map(|h| h.0))
            .field("first_seen_ever_full", &self.first_seen_ever_full)
            .field("has_local_sink", &self.local_sink.is_some())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// What is left to do for a native record that was prepared earlier.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NativeHandoff {
    /// It follows the chain head, or is the head: commit it.
    Due,
    /// The spool holds it, and other events follow it.
    Stored,
    /// Its number belongs to another event: it needs a new one.
    Superseded,
}

impl Pipeline {
    /// A pipeline over `spool`, which was opened with `recovery`. Damage
    /// the spool found is reported as a loss (and a tamper finding when
    /// the state was damaged) at the first tick.
    #[must_use]
    pub fn new(
        identity: Identity,
        settings: PipelineSettings,
        spool: Box<dyn Spool>,
        recovery: &Recovery,
        salt: [u8; 4],
    ) -> Self {
        let mut pipeline = Self {
            identity,
            ids: EventIds::new(salt),
            clock: ClockState {
                synced: true,
                skew_ms: None,
            },
            clock_jumped: false,
            redaction: RedactionProfile::default(),
            filter: EventFilter::default(),
            rule_hits: RuleHitCounts::default(),
            first_seen_ever_full: false,
            seen_hashes: None,
            local_sink: None,
            mirror: None,
            aggregator: Aggregator::new(settings.aggregate),
            throttle: Throttle::new(settings.throttle),
            chainer: Chainer::resume(spool.head()),
            spool,
            losses: Losses::default(),
            stats: PipelineStats::default(),
        };
        for d in &recovery.damaged {
            // The records cut off are unknown in number: at least one.
            pipeline.losses.add(
                d.segment.class,
                LossReason::Corrupt,
                1,
                d.last_kept
                    .map(|s| (s.saturating_add(1), s.saturating_add(1))),
            );
        }
        pipeline
    }

    /// Changes the settings (a new policy). Open aggregates are flushed
    /// into the spool first.
    pub fn reconfigure(&mut self, settings: PipelineSettings, now: Timestamp, monotonic: u64) {
        for e in self.aggregator.reconfigure(settings.aggregate) {
            let e = self.envelope(e, monotonic);
            self.keep(e, now);
        }
        self.throttle = Throttle::new(settings.throttle);
    }

    /// Sets the clock state stamped on later events.
    pub fn set_clock(&mut self, clock: ClockState) {
        self.clock = clock;
        self.clock_jumped = false;
    }

    /// Notes that the wall clock moved by `moved_ms` more than the time that
    /// passed. A known offset to the server moves with it. Without one, the
    /// move does not say which of the two times was right, so later events
    /// keep the local time and are only marked unsynchronised.
    pub fn apply_clock_jump(&mut self, moved_ms: i64) {
        self.clock = ClockState {
            synced: false,
            skew_ms: self.clock.skew_ms.map(|skew| skew.saturating_add(moved_ms)),
        };
        self.clock_jumped = true;
    }

    /// Updates clock state from an authenticated server check-in timestamp
    /// (`#62`, `#220`). Emits `agent.clock_unsynced` if the skew exceeds
    /// [`MAX_CLOCK_SKEW_MS`] (5 minutes) and the clock was previously synced.
    /// Returns the updated [`ClockState`].
    pub fn apply_server_time(
        &mut self,
        local_now: Timestamp,
        server_time: Timestamp,
        monotonic: u64,
    ) -> ClockState {
        let was_synced = self.clock.synced;
        let next = ClockState::from_server_time(local_now, server_time);
        self.set_clock(next);
        if was_synced && !next.synced {
            let skew_ms = next.skew_ms.unwrap_or(0);
            let desc = format!(
                "Local wall clock differs from server check-in time by {skew_ms} ms (threshold {} ms).",
                MAX_CLOCK_SKEW_MS
            );
            if let Some(mut e) = self.agent_event(
                EventType::AgentClockUnsynced,
                local_now,
                &desc,
                AgentInfo::default(),
            ) {
                e.clock_skew_ms = Some(skew_ms);
                let e = self.envelope(e, monotonic);
                self.keep(e, local_now);
            }
        }
        next
    }

    /// Attaches a durable per-host seen-hash tracker and enables
    /// `first_seen_ever_full` mode (#197): the first execution on this host
    /// of a previously unseen SHA-256 emits a full event before subsequent
    /// runs collapse into summaries.
    #[must_use]
    pub fn with_seen_hashes(mut self, tracker: SeenHashTracker) -> Self {
        self.seen_hashes = Some(tracker);
        self.first_seen_ever_full = true;
        self
    }

    /// Toggles `first_seen_ever_full` emission when a [`SeenHashTracker`] is
    /// attached (#197).
    pub fn set_first_seen_ever_full(&mut self, enabled: bool) {
        self.first_seen_ever_full = enabled;
    }

    /// Attaches a local fallback JSON-lines sink (such as [`super::file_sink::FileSink`])
    /// for best-effort delivery of kept canonical events independent of
    /// server reachability (#197).
    #[must_use]
    pub fn with_local_sink(mut self, sink: Arc<dyn LocalEventSink>) -> Self {
        self.set_local_sink(Some(sink));
        self
    }

    /// Installs or removes the local fallback event sink (#197).
    pub fn set_local_sink(&mut self, sink: Option<Arc<dyn LocalEventSink>>) {
        if let Some(mirror) = &self.mirror {
            mirror.flush();
        } else if sink.is_some() {
            match Mirror::start() {
                Ok(mirror) => self.mirror = Some(mirror),
                Err(error) => tracing::warn!(%error, "could not start local event mirror"),
            }
        }
        self.local_sink = sink;
    }

    /// Applies signed policy `settings.events` (allowed mode, windows,
    /// `first_seen_ever_full`, exclusion filters, per-rule `log_allowed`, and
    /// privacy/redaction controls) to the live pipeline (#63, #197).
    pub fn apply_policy(
        &mut self,
        doc: &PolicyDocument,
        username_salt: String,
        now: Timestamp,
        monotonic: u64,
    ) {
        let (agg, first_seen_ever_full) = aggregate_settings_from_policy(doc);
        self.first_seen_ever_full = first_seen_ever_full;
        self.filter = EventFilter::from_policy(doc);
        self.redaction = RedactionProfile::from_policy(doc, username_salt);
        if agg != self.aggregator.settings() {
            for e in self.aggregator.reconfigure(agg) {
                let e = self.envelope(e, monotonic);
                self.keep(e, now);
            }
        }
    }

    /// Updates clock state from an OS time-service health probe (`w32tm` on
    /// Windows, #197). Emits `agent.clock_unsynced` on transition into an
    /// unsynced state or when measured drift exceeds
    /// [`OS_TIME_DRIFT_THRESHOLD_MS`] (5 seconds). Returns `true` when the OS
    /// time service is healthy.
    pub fn apply_os_time_sync(
        &mut self,
        status: &TimeSyncStatus,
        now: Timestamp,
        monotonic: u64,
    ) -> bool {
        let healthy = status.synced
            && status
                .drift_ms
                .is_none_or(|drift| drift.abs() <= OS_TIME_DRIFT_THRESHOLD_MS);
        let was_synced = self.clock.synced;
        if !healthy {
            self.clock.synced = false;
            if self.clock.skew_ms.is_none() {
                self.clock.skew_ms = status.drift_ms;
            }
            if was_synced {
                let detail = match (status.drift_ms, status.source.as_deref()) {
                    (Some(drift), Some(src)) => format!(
                        "OS time service ({src}) reports unsynced clock or drift of {drift} ms (threshold {} ms).",
                        OS_TIME_DRIFT_THRESHOLD_MS
                    ),
                    (Some(drift), None) => format!(
                        "OS time service reports drift of {drift} ms (threshold {} ms).",
                        OS_TIME_DRIFT_THRESHOLD_MS
                    ),
                    (None, Some(src)) => {
                        format!("OS time service ({src}) reports unsynchronised system clock.")
                    }
                    (None, None) => "OS time service reports unsynchronised system clock.".into(),
                };
                if let Some(mut e) = self.agent_event(
                    EventType::AgentClockUnsynced,
                    now,
                    &detail,
                    AgentInfo::default(),
                ) {
                    e.clock_skew_ms = status.drift_ms.or(self.clock.skew_ms);
                    let e = self.envelope(e, monotonic);
                    self.keep(e, now);
                }
            }
        } else if !self.clock_jumped
            && self
                .clock
                .skew_ms
                .is_none_or(|s| s.abs() <= MAX_CLOCK_SKEW_MS)
        {
            self.clock.synced = true;
        }
        healthy
    }

    /// The current hash-chain head `(seq, digest)`, or `None` if no event has
    /// been chained yet.
    #[must_use]
    pub const fn chainer_head(&self) -> Option<(u64, [u8; 32])> {
        self.chainer.head()
    }

    /// The identity currently stamped on pipeline-generated events.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Emits a signed `agent.chain_reset` attestation event (#63, #197) when
    /// initialising a fresh hash chain (for example after reinstall or spool
    /// reset). The signature binds `(tenant, device, seq, reason, previous_seq, ts)`
    /// under the device's [`LeafKey`].
    ///
    /// # Errors
    ///
    /// Returns an error message if `reason` is not a valid token, if signing
    /// fails, or if the event cannot be constructed.
    pub fn emit_chain_reset(
        &mut self,
        reason: &str,
        previous_seq: Option<u64>,
        key: &LeafKey,
        now: Timestamp,
        monotonic: u64,
    ) -> Result<(), String> {
        self.emit_chain_reset_with(reason, previous_seq, key, now, monotonic)
    }

    /// Emits a signed `agent.chain_reset` attestation event (#63, #197) using
    /// any [`palisade_proto::pki::leaf_key::DeviceSigner`] (software [`LeafKey`]
    /// or hardware TPM 2.0 key).
    ///
    /// # Errors
    ///
    /// Returns an error message if `reason` is not a valid token, if signing
    /// fails, or if the event cannot be constructed.
    pub fn emit_chain_reset_with(
        &mut self,
        reason: &str,
        previous_seq: Option<u64>,
        key: &dyn palisade_proto::pki::leaf_key::DeviceSigner,
        now: Timestamp,
        monotonic: u64,
    ) -> Result<(), String> {
        let reason_token: Token = reason
            .parse()
            .map_err(|e| format!("invalid chain_reset reason '{reason}': {e}"))?;
        let next_seq = self.chainer.head().map_or(0, |(s, _)| s.saturating_add(1));
        let desc = match previous_seq {
            Some(prev) => format!("Event hash chain reset ({reason}; previous seq {prev})."),
            None => format!("Event hash chain initialised ({reason})."),
        };
        let base = self
            .agent_event(EventType::AgentChainReset, now, &desc, AgentInfo::default())
            .ok_or_else(|| "failed to build agent.chain_reset event".to_owned())?;
        let mut event = self.envelope(base, monotonic);
        let reset = ChainReset::sign_with(
            key,
            event.tenant_id,
            event.host.id,
            next_seq,
            reason_token,
            previous_seq,
            event.ts,
        )
        .map_err(|e| format!("signing chain_reset failed: {e}"))?;
        event.agent = Some(AgentInfo {
            chain_reset: Some(reset),
            ..AgentInfo::default()
        });
        event.schema_version = event.schema_version.max(event.min_version());
        self.keep(event, now);
        Ok(())
    }

    /// Installs the privacy/redaction profile applied before spooling (#63).
    pub fn set_redaction(&mut self, redaction: RedactionProfile) {
        self.redaction = redaction;
    }

    /// Installs event-type, file-extension, and per-rule `log_allowed` filters
    /// (#63, #197).
    pub fn set_filter(&mut self, filter: EventFilter) {
        self.filter = filter;
    }

    /// Snapshot of accumulated per-rule hit counts (#63).
    #[must_use]
    pub const fn rule_hit_counts(&self) -> &RuleHitCounts {
        &self.rule_hits
    }

    /// Drains and returns accumulated per-rule hit counts for check-in upload.
    pub fn take_rule_hit_counts(&mut self) -> BTreeMap<palisade_proto::events::RuleId, RuleHits> {
        self.rule_hits.take()
    }

    /// Sets the identity stamped on later events (enrolment, #62).
    pub fn set_identity(&mut self, identity: Identity) {
        self.set_owner(EventOwner {
            tenant: identity.tenant,
            device: identity.host.id,
        });
        self.identity = identity;
    }

    /// Records losses that happened before the pipeline: a producer whose
    /// queue was full.
    pub fn record_queue_loss(&mut self, class: Class, count: u64) {
        self.losses.add(class, LossReason::QueueFull, count, None);
        self.stats.lost = self.stats.lost.saturating_add(count);
    }

    /// The local time `at` on the server's clock, when the measured skew is
    /// large enough that events are dated by it.
    fn corrected(&self, at: Timestamp) -> Option<Timestamp> {
        let skew_ms = self
            .clock
            .skew_ms
            .filter(|skew| skew.abs() > SERVER_CORRECTED_SKEW_MS)?;
        Timestamp::from_unix_micros(
            at.unix_micros()
                .saturating_sub(skew_ms.saturating_mul(1000)),
        )
    }

    /// Stamps what the agent owns on `event`.
    fn envelope(&mut self, mut event: Event, monotonic: u64) -> Event {
        if event.time_source.is_none()
            && let Some(corrected) = self.corrected(event.ts)
        {
            event.local_ts = Some(event.ts);
            event.ts = corrected;
            event.time_source = Some(TimeSource::ServerCorrected);
        }
        event.event_id = self.ids.next(event.ts);
        event.ts_agent_monotonic = Some(monotonic);
        event.clock_synced = self.clock.synced;
        event.clock_skew_ms = self.clock.skew_ms;
        event.schema_version = event.schema_version.max(event.min_version());
        event
    }

    /// Sets the owner for diagnostics generated by the worker itself.
    pub(crate) fn set_owner(&mut self, owner: EventOwner) {
        if self.identity.tenant != owner.tenant || self.identity.host.id != owner.device {
            self.rule_hits = RuleHitCounts::default();
            self.identity.tenant = owner.tenant;
            self.identity.host.id = owner.device;
        }
    }

    /// Submits a locally produced event under the configured identity.
    pub fn submit(&mut self, mut event: Event, monotonic: u64) {
        event.tenant_id = self.identity.tenant;
        // Keep what the producer knew about the host only where the
        // agent's own identity has nothing.
        let host = self.identity.host.clone();
        event.host = Host {
            name: host.name.or(event.host.name),
            fqdn: host.fqdn.or(event.host.fqdn),
            domain: host.domain.or(event.host.domain),
            os: host.os.or(event.host.os),
            os_build: host.os_build.or(event.host.os_build),
            arch: host.arch.or(event.host.arch),
            agent_version: host.agent_version.or(event.host.agent_version),
            ..host
        };
        self.submit_captured(event, monotonic);
    }

    /// A queued event already carries its owner, even across enrolment changes.
    pub(crate) fn submit_captured(&mut self, event: Event, monotonic: u64) {
        let Ok((event, mut allowed_override)) = self.admit_captured(event, monotonic) else {
            return;
        };
        let throttling = self.throttle.is_throttling();
        if self.first_seen_ever_full
            && !throttling
            && classify(&event) == Class::Allowed
            && event.outcome == Outcome::Allowed
        {
            let effective_mode = allowed_override.unwrap_or(self.aggregator.settings().allowed);
            if matches!(
                effective_mode,
                AllowedMode::Summary | AllowedMode::FirstSeen
            ) && let Some(hash) = event_object_hash(&event)
                && let Some(tracker) = &mut self.seen_hashes
                && tracker.observe(hash)
            {
                // First execution of this hash ever seen on this host:
                // emit this sighting in full; subsequent runs collapse.
                allowed_override = Some(AllowedMode::Complete);
            }
        }
        let ts = event.ts;
        match self
            .aggregator
            .offer_with_override(event, throttling, allowed_override)
        {
            Disposition::Forward(event) => self.keep(*event, ts),
            Disposition::Folded => {}
            Disposition::Suppressed => {
                self.stats.suppressed = self.stats.suppressed.saturating_add(1);
            }
        }
    }

    fn admit_captured(
        &mut self,
        event: Event,
        monotonic: u64,
    ) -> Result<(Event, Option<super::aggregate::AllowedMode>), &'static str> {
        let mut event = self.envelope(event, monotonic);
        if event.tenant_id == self.identity.tenant && event.host.id == self.identity.host.id {
            self.rule_hits.record(&event);
        }
        let class = classify(&event);
        *self.stats.submitted.entry(class).or_default() += 1;
        if self.filter.should_drop(&event, class) {
            self.stats.filtered = self.stats.filtered.saturating_add(1);
            return Err("native records filtered by policy");
        }
        let allowed_override = self.filter.allowed_mode_override(&event);
        let tenant = event.tenant_id;
        self.redaction.apply(&mut event, tenant);
        // The quota is about the arrival rate, which a wall clock that is set
        // back would stop from ever falling.
        let arrived = i64::try_from(monotonic).unwrap_or(i64::MAX);
        if self.throttle.admit(class, arrived) == Admit::Drop {
            self.losses.add(class, LossReason::Throttled, 1, None);
            self.stats.lost = self.stats.lost.saturating_add(1);
            return Err("rate-limited pipeline events");
        }
        Ok((event, allowed_override))
    }

    /// Prepare a durable single-record handoff. Flush a one-record summary for
    /// summary-mode decisions so acknowledging this source never depends on an
    /// in-memory aggregation window surviving a crash.
    #[cfg(any(windows, test))]
    pub(crate) fn prepare_native(
        &mut self,
        event: Event,
        monotonic: u64,
    ) -> std::io::Result<Result<StoredRecord, &'static str>> {
        let (event, mode) = match self.admit_captured(event, monotonic) {
            Ok(parts) => parts,
            Err(reason) => return Ok(Err(reason)),
        };
        let mut aggregate = self.aggregator.empty_with_same_settings();
        let event = match aggregate.offer_with_override(event, self.throttle.is_throttling(), mode)
        {
            Disposition::Forward(event) => *event,
            Disposition::Folded => aggregate
                .flush_all()
                .pop()
                .ok_or_else(|| std::io::Error::other("native summary missing"))?,
            Disposition::Suppressed => {
                self.stats.suppressed = self.stats.suppressed.saturating_add(1);
                return Ok(Err("native records suppressed by policy"));
            }
        };
        // The journal makes this record durable now, before the spool holds it.
        // The records it is chained to must be durable first, or a power loss
        // could leave it with nothing to follow.
        self.spool.sync().map_err(std::io::Error::other)?;
        let mut chainer = self.chainer;
        let stamped = chainer.stamp(event).map_err(std::io::Error::other)?;
        Ok(Ok(StoredRecord {
            seq: stamped.event.seq,
            class: classify(&stamped.event),
            time: stamped.event.ts.unix_micros(),
            chain: stamped.chain,
            payload: stamped.canonical,
        }))
    }

    /// Where the spool stands with a record prepared earlier. Another event can
    /// follow it, or take its number, when the journal could not be updated
    /// after the append or the spool was started again.
    #[cfg(any(windows, test))]
    pub(crate) fn native_handoff(
        &mut self,
        record: &StoredRecord,
        event: &Event,
    ) -> std::io::Result<NativeHandoff> {
        let head = self.spool.head();
        if head == Some((record.seq, record.chain))
            || super::chain::verify(head, std::slice::from_ref(event))
        {
            return Ok(NativeHandoff::Due);
        }
        let stored = self
            .spool
            .pending(record.class, record.seq.checked_sub(1), 1, usize::MAX)
            .map_err(std::io::Error::other)?;
        Ok(if stored.first() == Some(record) {
            // The journal forgets the record next, and a failed sync may be
            // why it is still there.
            self.spool.sync().map_err(std::io::Error::other)?;
            NativeHandoff::Stored
        } else {
            NativeHandoff::Superseded
        })
    }

    /// Complete the exact prepared record, including a restart between file
    /// sync and journal acknowledgement. The worker serializes other appends
    /// and uploads until this handoff completes.
    #[cfg(any(windows, test))]
    pub(crate) fn commit_native(&mut self, record: StoredRecord) -> std::io::Result<bool> {
        let err = std::io::Error::other;
        if self.spool.head() == Some((record.seq, record.chain)) {
            self.spool.sync().map_err(err)?;
            let pending = self
                .spool
                .pending(record.class, record.seq.checked_sub(1), 1, usize::MAX)
                .map_err(err)?;
            return match pending.first() {
                Some(existing) if existing.seq == record.seq && existing != &record => Err(
                    std::io::Error::other("native prepared bytes differ from the stored sequence"),
                ),
                Some(existing) => Ok(existing == &record),
                None => Ok(false),
            };
        }
        let e =
            Event::from_json(std::str::from_utf8(&record.payload).map_err(std::io::Error::other)?)
                .map_err(std::io::Error::other)?;
        if !super::chain::verify(self.spool.head(), std::slice::from_ref(&e)) {
            return Err(std::io::Error::other(
                "native journal and canonical spool chain disagree",
            ));
        }
        let payload = self.local_sink.is_some().then(|| record.payload.clone());
        let appended = self.spool.append(record).map_err(err)?;
        if let Some(payload) = payload {
            self.mirror_locally(&payload);
        }
        self.chainer = Chainer::resume(self.spool.head());
        for d in &appended.dropped {
            self.spool_dropped(d);
        }
        self.spool.sync().map_err(err)?;
        if appended.stored {
            self.stats.spooled = self.stats.spooled.saturating_add(1);
        }
        Ok(appended.stored)
    }

    /// Writes one event to the local sink, if there is one. Events from the OS
    /// logs go there too: with an OS-native policy, a block is one of them.
    fn mirror_locally(&mut self, payload: &[u8]) {
        if let Some(sink) = &self.local_sink
            && !self.mirror.as_ref().is_some_and(|m| m.offer(sink, payload))
        {
            self.stats.mirror_skipped = self.stats.mirror_skipped.saturating_add(1);
            if self.stats.mirror_skipped.is_power_of_two() {
                tracing::warn!(
                    skipped = self.stats.mirror_skipped,
                    "local event mirror skipped records"
                );
            }
        }
    }

    /// Numbers, chains and spools one event.
    fn keep(&mut self, event: Event, now: Timestamp) {
        let class = classify(&event);
        let mut chainer = self.chainer;
        let stamped = match chainer.stamp(event) {
            Ok(s) => s,
            Err(e) => {
                self.spool_error(class, &e.to_string());
                return;
            }
        };
        let record = StoredRecord {
            seq: stamped.event.seq,
            class,
            time: now.unix_micros(),
            chain: stamped.chain,
            payload: stamped.canonical,
        };
        self.mirror_locally(&record.payload);
        match self.spool.append(record) {
            Ok(appended) => {
                // The number is issued even when the record was refused.
                self.chainer = chainer;
                for d in &appended.dropped {
                    self.spool_dropped(d);
                }
                if appended.stored {
                    self.stats.spooled = self.stats.spooled.saturating_add(1);
                    if (class.is_priority() || self.spool.unsynced() >= SYNC_BATCH_RECORDS)
                        && let Err(e) = self.spool.sync()
                    {
                        self.spool_error(class, &e.to_string());
                    }
                }
            }
            Err(e) => {
                // Not stored and not issued: the next event takes the
                // number, so the chain has no gap.
                self.spool_error(class, &e.to_string());
            }
        }
    }

    pub(super) fn spool_dropped(&mut self, d: &Dropped) {
        self.losses.add(
            d.class,
            loss_reason(d.reason),
            d.count,
            Some((d.from_seq, d.to_seq)),
        );
        self.stats.lost = self.stats.lost.saturating_add(d.count);
    }

    fn spool_error(&mut self, class: Class, error: &str) {
        self.losses.add(class, LossReason::Corrupt, 1, None);
        self.stats.lost = self.stats.lost.saturating_add(1);
        self.stats.spool_errors = self.stats.spool_errors.saturating_add(1);
        if self.stats.last_error.as_deref() != Some(error) {
            tracing::error!(
                error,
                ?class,
                "the event spool failed; the event is lost and reported"
            );
        }
        self.stats.last_error = Some(error.to_owned());
    }

    /// An agent event the pipeline raises itself.
    fn agent_event(
        &self,
        ty: EventType,
        now: Timestamp,
        description: &str,
        agent: AgentInfo,
    ) -> Option<Event> {
        let mut event = new_event(ty, Outcome::Info, "report", description, now)?;
        event.clock_synced = self.clock.synced;
        event.tenant_id = self.identity.tenant;
        event.host = self.identity.host.clone();
        event.agent = Some(agent);
        Some(event)
    }

    /// Periodic work at wall time `now` and monotonic time `monotonic`:
    /// emits due aggregates, reports throttle changes and losses, expires
    /// old events and syncs the spool.
    pub fn tick(&mut self, now: Timestamp, monotonic: u64) {
        // Windows and record ages are measured from the times on the events.
        let event_now = self.corrected(now).unwrap_or(now);
        for e in self.aggregator.tick(event_now.unix_micros()) {
            let e = self.envelope(e, monotonic);
            self.keep(e, now);
        }
        // Records kept before the skew was known have the local time, so the
        // earlier of the two never expires one early.
        match self.spool.expire(now.min(event_now).unix_micros()) {
            Ok(dropped) => {
                for d in &dropped {
                    self.spool_dropped(d);
                }
            }
            Err(e) => self.spool_error(Class::Diagnostic, &e.to_string()),
        }
        // Throttle drops are counted per event in `submit`.
        let _ = self.throttle.take_dropped();
        for t in self.throttle.take_transitions() {
            let (text, throttled) = match t {
                Transition::Throttling => (
                    "The event rate crossed the high watermark; allowed events are summarised.",
                    Some(self.throttle.count_last_hour()),
                ),
                Transition::Normal => ("The event rate is back below the low watermark.", Some(0)),
                Transition::Exceeded => (
                    "The event quota was exceeded by events that are never dropped; they are kept.",
                    Some(self.throttle.count_last_hour()),
                ),
            };
            let agent = AgentInfo {
                throttled_count: throttled,
                ..AgentInfo::default()
            };
            if let Some(e) = self.agent_event(EventType::AgentThrottled, now, text, agent) {
                let e = self.envelope(e, monotonic);
                self.keep(e, now);
            }
        }
        self.stats.throttling = self.throttle.is_throttling();
        self.report_losses(now, monotonic);
        if let Some(tracker) = &mut self.seen_hashes
            && let Err(error) = tracker.sync()
        {
            tracing::warn!(%error, "seen-hash store sync failed");
        }
        if let Some(mirror) = &self.mirror {
            mirror.flush();
        }
        if let Err(e) = self.spool.sync() {
            self.spool_error(Class::Diagnostic, &e.to_string());
        }
    }

    fn report_losses(&mut self, now: Timestamp, monotonic: u64) {
        // A loss report that is itself lost is folded into the next one,
        // so the loop ends: at most two attempts per tick.
        for _ in 0..2 {
            let total = self.losses.total();
            if total == 0 {
                return;
            }
            let losses = self.losses.take();
            let agent = AgentInfo {
                dropped_count: Some(total),
                losses: BoundedVec::new(losses).unwrap_or_default(),
                ..AgentInfo::default()
            };
            let text = format!("The agent discarded {total} events; see agent.losses.");
            if let Some(e) = self.agent_event(EventType::AgentDropped, now, &text, agent) {
                let e = self.envelope(e, monotonic);
                self.keep(e, now);
            }
        }
    }

    /// Emits every open aggregate and syncs, as on shutdown.
    pub fn flush(&mut self, now: Timestamp, monotonic: u64) {
        for e in self.aggregator.flush_all() {
            let e = self.envelope(e, monotonic);
            self.keep(e, now);
        }
        self.tick(now, monotonic);
    }

    /// Losses still awaiting a durable report after the final flush.
    pub(super) fn unreported_losses(&self) -> u64 {
        self.losses.total()
    }

    /// The spool, for delivery.
    pub fn spool_mut(&mut self) -> &mut dyn Spool {
        self.spool.as_mut()
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> &PipelineStats {
        &self.stats
    }

    /// The spool's counters.
    #[must_use]
    pub fn spool_stats(&self) -> SpoolStats {
        self.spool.stats()
    }

    /// The aggregator's counters.
    #[must_use]
    pub fn aggregate_stats(&self) -> super::aggregate::AggregateStats {
        self.aggregator.stats()
    }
}

#[cfg(test)]
mod tests;
