//! The event-log ingest chain (#58).
//!
//! Each rendered record goes through these steps:
//!
//! 1. The [`RateLimiter`] admits 2,000 records a second by default, before
//!    parsing untrusted XML. It counts all refused records.
//! 2. [`decode`] turns admitted XML into a mapping `Record` and counts errors.
//! 3. The [`Correlator`] for its source: decisions wait for their
//!    per-signature records.
//! 4. The policy [`PolicyInventory`] sees every activation.
//! 5. `palisade_proto::mapping`: the canonical event. A record with no
//!    mapping is counted as unmapped; one that fails to map is counted.
//! 6. If the event names a process (`process.pid`) and the #59 process
//!    tree knew a process with that ID at the record's time, its process
//!    key, parent, grandparent and command line are added. The OS log's
//!    own process name is kept.
//! 7. The event goes to an [`EventSink`]; a refused event is counted.
//!
//! The canonical envelope (event ID, sequence number, hash chain) belongs
//! to the event pipeline (#63, #197). Until it exists, an
//! [`EnvelopeSource`] supplies it.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::Arc;

use palisade_core::platform::UtcTime;
use palisade_proto::events::{
    AgentInfo, Category, Description, Event, EventType, HealthStatus, Name, Outcome, Process,
    Sha256Hex, Source as EventSource, SourceKind, Timestamp, Token,
};
use palisade_proto::mapping::{Envelope, MapError, MappingSet};

use super::Source;
use super::correlate::{
    CODE_INTEGRITY, Correlator, DEFAULT_RATE, DEFAULT_WAIT, Group, RateLimiter, SCRIPT_HOSTS,
};
use super::decode::decode;
use super::inventory::PolicyInventory;
use super::script_block::{DEFAULT_SCRIPT_WAIT_MICROS, ScriptBlockAssembler};
use crate::telemetry::output::process_fields;
use crate::telemetry::tree::ProcessTree;

/// Window within which an OS-native decision matching a Palisade engine
/// decision `(pid, sha256)` is suppressed as a duplicate (#207): ±2 seconds.
pub const DUPLICATE_WINDOW_MICROS: i64 = 2_000_000;
/// Maximum number of recent engine decisions kept for duplicate suppression.
const MAX_RECENT_ENGINE_DECISIONS: usize = 4096;

/// Supplies the envelope of each new event.
pub trait EnvelopeSource {
    /// The envelope for the next event.
    fn next(&mut self) -> Envelope;
}

/// Where mapped events go. Implementations must not block.
pub trait EventSink {
    /// Offers an event; `false` if it was not accepted.
    fn offer(&mut self, event: Event) -> bool;
}

/// What the chain has counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestStats {
    /// Records that did not decode.
    pub undecoded: u64,
    /// Records over the rate limit.
    pub rate_limited: u64,
    /// Records with no mapping for their event ID.
    pub unmapped: u64,
    /// Records whose mapping failed.
    pub map_failed: u64,
    /// Malformed source fields omitted by otherwise successful mappings.
    pub dropped_fields: u64,
    /// Events the sink refused.
    pub sink_refused: u64,
    /// Events emitted.
    pub emitted: u64,
    /// Events emitted with signature records missing.
    pub incomplete: u64,
    /// OS-native decision events suppressed because Palisade's own engine
    /// already produced a decision for the same launch within 2 s (#207).
    pub suppressed_duplicates: u64,
    /// Isolated OS Code Integrity event 3114 records downgraded from `blocked`
    /// to `info` as likely false positives (#109).
    pub isolated_3114_downgraded: u64,
}

#[derive(Clone, Debug)]
struct EngineDecisionKey {
    pid: u32,
    sha256: Sha256Hex,
    at_utc_micros: i64,
}

/// Thread-safe bounded feed forwarding Palisade engine decisions from
/// [`crate::telemetry::eval::ExecutionEvaluator`] into [`Ingest`] so matching
/// OS-native log decisions within ±2 s are deduplicated or linked (#207).
#[derive(Debug, Default)]
pub struct EngineDecisionFeed {
    pending: std::sync::Mutex<VecDeque<EngineDecisionKey>>,
}

impl EngineDecisionFeed {
    /// Records an engine decision `(pid, sha256, at_utc_micros)` without
    /// blocking; oldest entries are dropped if the bounded buffer is full.
    pub fn record(&self, pid: u32, sha256: Sha256Hex, at_utc_micros: i64) {
        let mut guard = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_RECENT_ENGINE_DECISIONS {
            guard.pop_front();
        }
        guard.push_back(EngineDecisionKey {
            pid,
            sha256,
            at_utc_micros,
        });
    }

    /// Drains all buffered engine decisions into `ingest`.
    pub fn drain_into(&self, ingest: &mut Ingest) {
        let drained: Vec<EngineDecisionKey> = {
            let mut guard = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.drain(..).collect()
        };
        for item in drained {
            ingest.record_engine_decision(item.pid, item.sha256, item.at_utc_micros);
        }
    }
}

struct PendingEmit {
    kind: SourceKind,
    group: Group,
    script_sha256: Option<Sha256Hex>,
}

#[derive(Clone, Debug)]
struct Pending3114 {
    pid: u32,
    assembly_key: String,
    ts_micros: i64,
    record_id: Option<u64>,
    tag: crate::enforce::dotnet::Event3114Tag,
    downgraded: bool,
}

/// The ingest chain.
pub struct Ingest {
    mappings: MappingSet,
    limiter: RateLimiter,
    code_integrity: Correlator,
    script_hosts: Correlator,
    script_blocks: ScriptBlockAssembler,
    inventory: PolicyInventory,
    recent_engine: VecDeque<EngineDecisionKey>,
    dedup_retain_micros: i64,
    keep_os_duplicates: bool,
    tamper_sink: Option<Arc<dyn crate::tamper::TamperSink>>,
    native_rules: Option<Arc<crate::native::events::NativeRules>>,
    dynamic_code_3114: crate::enforce::dotnet::DynamicCode3114Deduplicator,
    stage_3114_commits: bool,
    staged_3114: Vec<Pending3114>,
    stats: IngestStats,
}

impl std::fmt::Debug for Ingest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ingest")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

/// The context one record is ingested in.
pub struct Context<'a> {
    /// The monotonic time, in microseconds.
    pub now: u64,
    /// The process tree, if the process monitor runs.
    pub tree: Option<&'a ProcessTree>,
    /// The envelope source.
    pub envelopes: &'a mut dyn EnvelopeSource,
    /// The sink.
    pub sink: &'a mut dyn EventSink,
}

impl Ingest {
    /// A chain with the shipped mappings, the default rate and the default
    /// correlation wait.
    ///
    /// # Errors
    ///
    /// The shipped mappings do not load (a build defect; CI loads them).
    pub fn new() -> Result<Self, palisade_proto::mapping::LoadError> {
        Ok(Self::with(
            MappingSet::builtin()?,
            DEFAULT_RATE,
            DEFAULT_WAIT,
        ))
    }

    /// A chain with `mappings`, `rate` records a second and a correlation
    /// wait of `wait` microseconds.
    #[must_use]
    pub fn with(mappings: MappingSet, rate: u32, wait: u64) -> Self {
        let dedup_retain_micros = i64::try_from(wait)
            .unwrap_or(i64::MAX)
            .saturating_add(DUPLICATE_WINDOW_MICROS);
        Self {
            mappings,
            limiter: RateLimiter::new(rate),
            code_integrity: Correlator::new(CODE_INTEGRITY, wait),
            script_hosts: Correlator::new(SCRIPT_HOSTS, wait),
            script_blocks: ScriptBlockAssembler::new(DEFAULT_SCRIPT_WAIT_MICROS),
            inventory: PolicyInventory::default(),
            recent_engine: VecDeque::new(),
            dedup_retain_micros,
            keep_os_duplicates: false,
            tamper_sink: None,
            native_rules: None,
            dynamic_code_3114: crate::enforce::dotnet::DynamicCode3114Deduplicator::new(),
            stage_3114_commits: false,
            staged_3114: Vec::new(),
            stats: IngestStats::default(),
        }
    }

    /// Attributes decisions of the OS-native policies the agent deployed to
    /// the Palisade policy and rule they came from (#90).
    #[must_use]
    pub fn with_native_rules(mut self, rules: Arc<crate::native::events::NativeRules>) -> Self {
        self.native_rules = Some(rules);
        self
    }

    /// Attaches a tamper sink so Security 1102 and System / Palisade-Agent 104
    /// event-log clear records also emit priority `agent.tamper`
    /// (`tamper.eventlog.cleared`) alerts (#220).
    #[must_use]
    pub fn with_tamper_sink(mut self, sink: Arc<dyn crate::tamper::TamperSink>) -> Self {
        self.tamper_sink = Some(sink);
        self
    }

    /// Configures whether OS-native decisions matching a recent Palisade engine
    /// decision recorded via [`Self::record_engine_decision`] are kept (`true`)
    /// or suppressed (`false`, the default; #207).
    ///
    /// Note: callers are responsible for forwarding Palisade engine decisions
    /// into [`Self::record_engine_decision`]; live agent wiring from the
    /// execution evaluator is tracked separately.
    pub const fn set_keep_os_duplicates(&mut self, keep: bool) {
        self.keep_os_duplicates = keep;
    }

    /// Records a decision produced by Palisade's own engine so matching
    /// OS-native log decisions arriving within [`DUPLICATE_WINDOW_MICROS`] (2 s)
    /// can be suppressed (#207).
    ///
    /// Entries are retained for the correlation wait plus
    /// [`DUPLICATE_WINDOW_MICROS`] (capped at `4096`) so OS records buffered in
    /// the correlator can still match when released.
    pub fn record_engine_decision(&mut self, pid: u32, sha256: Sha256Hex, at_utc_micros: i64) {
        while let Some(front) = self.recent_engine.front() {
            if at_utc_micros.saturating_sub(front.at_utc_micros) > self.dedup_retain_micros {
                self.recent_engine.pop_front();
            } else {
                break;
            }
        }
        if self.recent_engine.len() >= MAX_RECENT_ENGINE_DECISIONS {
            self.recent_engine.pop_front();
        }
        self.recent_engine.push_back(EngineDecisionKey {
            pid,
            sha256,
            at_utc_micros,
        });
    }

    /// What has been counted.
    #[must_use]
    pub const fn stats(&self) -> IngestStats {
        let mut s = self.stats;
        s.rate_limited = self.limiter.dropped();
        s
    }

    /// The policy inventory.
    #[must_use]
    pub const fn inventory(&self) -> &PolicyInventory {
        &self.inventory
    }

    /// The correlators' drop counters, code integrity first.
    #[must_use]
    pub const fn correlator_stats(&self) -> [super::correlate::CorrelatorStats; 2] {
        [self.code_integrity.stats(), self.script_hosts.stats()]
    }

    /// The PowerShell 4104 script-block assembler's counters.
    #[must_use]
    pub const fn script_block_stats(&self) -> super::script_block::ScriptBlockStats {
        self.script_blocks.stats()
    }

    /// Ingests one rendered record from a channel of `source`.
    pub fn push(&mut self, source: Source, xml: &[u8], ctx: &mut Context<'_>) {
        let groups = self.expire(ctx.now);
        self.emit_all(groups, ctx);
        if !self.limiter.allow(ctx.now) {
            return;
        }
        self.admitted(source, xml, ctx);
    }

    /// Durable native capture already admitted these records through the shared
    /// token bucket. Replaying a committed observation never consumes its quota twice.
    pub(super) fn admitted(&mut self, source: Source, xml: &[u8], ctx: &mut Context<'_>) {
        let decoded = match decode(xml) {
            Ok(d) => d,
            Err(e) => {
                self.stats.undecoded = self.stats.undecoded.saturating_add(1);
                tracing::debug!(error = %e, "event-log record skipped");
                return;
            }
        };
        if let Some(tamper_sink) = &self.tamper_sink {
            let channel = decoded.record.channel.as_deref().unwrap_or(match source {
                Source::Security => "Security",
                Source::System => "System",
                Source::CodeIntegrity | Source::RuleCollection | Source::PowerShell => "",
            });
            let _ = crate::tamper::checks::handle_event_log_record(
                channel,
                decoded.record.event_id,
                tamper_sink.as_ref(),
                &crate::platform::SystemClock,
            );
        }
        if source == Source::CodeIntegrity {
            self.inventory.observe(&decoded.record);
        }
        let kind = source_kind(source);
        let items: Vec<PendingEmit> = match source {
            Source::CodeIntegrity => self
                .code_integrity
                .push(decoded.record, ctx.now)
                .into_iter()
                .map(|group| PendingEmit {
                    kind,
                    group,
                    script_sha256: None,
                })
                .collect(),
            Source::RuleCollection => self
                .script_hosts
                .push(decoded.record, ctx.now)
                .into_iter()
                .map(|group| PendingEmit {
                    kind,
                    group,
                    script_sha256: None,
                })
                .collect(),
            Source::PowerShell => self
                .script_blocks
                .push(decoded.record, ctx.now)
                .into_iter()
                .map(|blk| PendingEmit {
                    kind,
                    group: Group {
                        record: blk.record,
                        signatures: Vec::new(),
                        incomplete: blk.incomplete,
                    },
                    script_sha256: blk.content_sha256,
                })
                .collect(),
            Source::Security | Source::System => vec![PendingEmit {
                kind,
                group: Group {
                    record: decoded.record,
                    signatures: Vec::new(),
                    incomplete: false,
                },
                script_sha256: None,
            }],
        };
        self.emit_all(items, ctx);
    }

    /// Begins staging `3114` correlation commits for a transactional journal projection.
    ///
    /// Commits staged during projection take effect only when [`Self::commit_projection`]
    /// is called after the transaction commits; [`Self::abort_projection`] discards them
    /// so failed projections remain cleanly retryable.
    #[cfg(any(windows, test))]
    pub(super) fn begin_projection(&mut self) {
        self.stage_3114_commits = true;
        self.staged_3114.clear();
    }

    /// Commits all `3114` observations staged during a successful journal projection.
    #[cfg(any(windows, test))]
    pub(super) fn commit_projection(&mut self) {
        let staged = std::mem::take(&mut self.staged_3114);
        self.stage_3114_commits = false;
        for pending in staged {
            self.record_3114_commit(pending);
        }
    }

    /// Discards staged `3114` observations after a failed journal projection.
    #[cfg(any(windows, test))]
    pub(super) fn abort_projection(&mut self) {
        self.staged_3114.clear();
        self.stage_3114_commits = false;
    }

    fn finalize_3114(&mut self, pending: Pending3114) {
        if self.stage_3114_commits {
            self.staged_3114.push(pending);
        } else {
            self.record_3114_commit(pending);
        }
    }

    fn record_3114_commit(&mut self, pending: Pending3114) {
        if pending.downgraded {
            self.stats.isolated_3114_downgraded =
                self.stats.isolated_3114_downgraded.saturating_add(1);
        }
        if !pending.assembly_key.is_empty() {
            self.dynamic_code_3114.commit_record(
                pending.pid,
                &pending.assembly_key,
                pending.ts_micros,
                pending.record_id,
                pending.tag,
            );
        }
    }

    /// Releases groups whose correlation wait has ended.
    pub fn tick(&mut self, ctx: &mut Context<'_>) {
        let groups = self.expire(ctx.now);
        self.emit_all(groups, ctx);
    }

    /// Releases every waiting group (on shutdown).
    pub fn flush(&mut self, ctx: &mut Context<'_>) {
        let mut items: Vec<PendingEmit> = self
            .code_integrity
            .flush()
            .into_iter()
            .map(|group| PendingEmit {
                kind: SourceKind::OsCodeIntegrity,
                group,
                script_sha256: None,
            })
            .collect();
        items.extend(
            self.script_hosts
                .flush()
                .into_iter()
                .map(|group| PendingEmit {
                    kind: SourceKind::OsLegacyRuleCollection,
                    group,
                    script_sha256: None,
                }),
        );
        items.extend(
            self.script_blocks
                .flush()
                .into_iter()
                .map(|blk| PendingEmit {
                    kind: SourceKind::OsPowershell,
                    group: Group {
                        record: blk.record,
                        signatures: Vec::new(),
                        incomplete: blk.incomplete,
                    },
                    script_sha256: blk.content_sha256,
                }),
        );
        self.emit_all(items, ctx);
    }

    fn expire(&mut self, now: u64) -> Vec<PendingEmit> {
        let mut out: Vec<PendingEmit> = self
            .code_integrity
            .expire(now)
            .into_iter()
            .map(|group| PendingEmit {
                kind: SourceKind::OsCodeIntegrity,
                group,
                script_sha256: None,
            })
            .collect();
        out.extend(
            self.script_hosts
                .expire(now)
                .into_iter()
                .map(|group| PendingEmit {
                    kind: SourceKind::OsLegacyRuleCollection,
                    group,
                    script_sha256: None,
                }),
        );
        out.extend(
            self.script_blocks
                .expire(now)
                .into_iter()
                .map(|blk| PendingEmit {
                    kind: SourceKind::OsPowershell,
                    group: Group {
                        record: blk.record,
                        signatures: Vec::new(),
                        incomplete: blk.incomplete,
                    },
                    script_sha256: blk.content_sha256,
                }),
        );
        out
    }

    fn emit_all(&mut self, items: Vec<PendingEmit>, ctx: &mut Context<'_>) {
        for item in items {
            self.emit(&item, ctx);
        }
    }

    fn is_engine_duplicate(&self, event: &Event) -> bool {
        if self.keep_os_duplicates
            || !matches!(
                event.event_type,
                EventType::ExecDecision
                    | EventType::LibraryDecision
                    | EventType::DriverDecision
                    | EventType::ScriptDecision
                    | EventType::InstallerDecision
            )
        {
            return false;
        }
        let Some(pid) = event.process.as_ref().and_then(|p| p.pid) else {
            return false;
        };
        let Some(sha256) = event.file.as_ref().and_then(|f| f.hashes.sha256.as_ref()) else {
            return false;
        };
        let ts = event.ts.unix_micros();
        self.recent_engine.iter().any(|entry| {
            entry.pid == pid
                && &entry.sha256 == sha256
                && ts.abs_diff(entry.at_utc_micros)
                    <= u64::try_from(DUPLICATE_WINDOW_MICROS).unwrap_or(0)
        })
    }

    fn emit(&mut self, item: &PendingEmit, ctx: &mut Context<'_>) {
        let envelope = ctx.envelopes.next();
        let mapped = match self.mappings.map(
            item.kind,
            &item.group.record,
            &item.group.signatures,
            &envelope,
        ) {
            Ok(m) => m,
            Err(MapError::Unmapped { .. }) => {
                self.stats.unmapped = self.stats.unmapped.saturating_add(1);
                return;
            }
            Err(e) => {
                self.stats.map_failed = self.stats.map_failed.saturating_add(1);
                tracing::debug!(error = %e, event_id = item.group.record.event_id, "event-log record not mapped");
                return;
            }
        };
        self.stats.dropped_fields = self
            .stats
            .dropped_fields
            .saturating_add(u64::try_from(mapped.dropped.len()).unwrap_or(u64::MAX));
        let mut event = mapped.event;
        if let Some(sha) = &item.script_sha256
            && let Some(script) = event.script.as_mut()
            && script.content_sha256.is_none()
        {
            script.content_sha256 = Some(*sha);
        }
        if let Some(tree) = ctx.tree {
            enrich(&mut event, tree);
        }
        if let Some(rules) = &self.native_rules {
            rules.attribute(&mut event);
        }
        // Classify OS Code Integrity dynamic-code event 3114 before publishing a
        // blocked outcome (#109): an isolated 3114 is downgraded to Info (likely false
        // positive), while a second distinct 3114 with a non-empty assembly key within
        // 1 s confirms the block. Correlation commits at the projection success boundary
        // (including valid observations suppressed as engine duplicates) and is staged
        // during transactional journal projections so failed projections remain retryable.
        let pending_3114 =
            if item.kind == SourceKind::OsCodeIntegrity && item.group.record.event_id == 3114 {
                let pid = event.process.as_ref().and_then(|p| p.pid).unwrap_or(0);
                let assembly_key = event
                    .file
                    .as_ref()
                    .and_then(|f| {
                        f.path_normalised
                            .as_ref()
                            .or(f.path.as_ref())
                            .map(|p| p.as_str())
                    })
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                let ts_micros = event.ts.unix_micros();
                let record_id = item.group.record.record_id;
                let tag = if assembly_key.is_empty() {
                    crate::enforce::dotnet::Event3114Tag::LikelyFalsePositive
                } else {
                    self.dynamic_code_3114
                        .classify_record(pid, &assembly_key, ts_micros, record_id)
                };
                match tag {
                    crate::enforce::dotnet::Event3114Tag::LikelyFalsePositive => {
                        event.outcome = Outcome::Info;
                        let updated = format!(
                            "{} [isolated event 3114; likely false positive]",
                            event.description.as_str()
                        );
                        if let Ok(desc) =
                            Description::new(updated.chars().take(1024).collect::<String>())
                        {
                            event.description = desc;
                        }
                    }
                    crate::enforce::dotnet::Event3114Tag::Confirmed => {
                        let updated =
                            format!("{} [event 3114 confirmed pair]", event.description.as_str());
                        if let Ok(desc) =
                            Description::new(updated.chars().take(1024).collect::<String>())
                        {
                            event.description = desc;
                        }
                    }
                }
                Some(Pending3114 {
                    pid,
                    assembly_key,
                    ts_micros,
                    record_id,
                    tag,
                    downgraded: tag == crate::enforce::dotnet::Event3114Tag::LikelyFalsePositive,
                })
            } else {
                None
            };
        if self.is_engine_duplicate(&event) {
            self.stats.suppressed_duplicates = self.stats.suppressed_duplicates.saturating_add(1);
            // Valid suppressed 3114 observations still participate in pair correlation
            // at the projection success boundary without being published.
            if let Some(mut pending) = pending_3114 {
                pending.downgraded = false;
                self.finalize_3114(pending);
            }
            return;
        }
        if item.group.incomplete || mapped.signatures_incomplete.is_some() {
            self.stats.incomplete = self.stats.incomplete.saturating_add(1);
        }
        if ctx.sink.offer(event) {
            self.stats.emitted = self.stats.emitted.saturating_add(1);
            if let Some(pending) = pending_3114 {
                self.finalize_3114(pending);
            }
        } else {
            self.stats.sink_refused = self.stats.sink_refused.saturating_add(1);
        }
    }
}

const fn source_kind(source: Source) -> SourceKind {
    match source {
        Source::CodeIntegrity => SourceKind::OsCodeIntegrity,
        Source::RuleCollection => SourceKind::OsLegacyRuleCollection,
        Source::PowerShell => SourceKind::OsPowershell,
        Source::Security => SourceKind::OsSecurity,
        Source::System => SourceKind::OsSystem,
    }
}

/// Thresholds controlling `agent.ingest.lagging` backpressure alerts (#207).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LagThresholds {
    /// Emit `agent.ingest.lagging` when pending raw + outbox depth reaches this count.
    pub max_queue_depth: u64,
    /// Emit `agent.ingest.lagging` when bookmark lag reaches this many records.
    pub max_bookmark_lag: u64,
    /// Minimum monotonic interval between consecutive `agent.ingest.lagging`
    /// emissions (microseconds), preventing alert floods under sustained load.
    pub cooldown_micros: u64,
}

impl Default for LagThresholds {
    fn default() -> Self {
        Self {
            max_queue_depth: 2_048,
            max_bookmark_lag: 5_000,
            cooldown_micros: 60_000_000,
        }
    }
}

/// Point-in-time observation of event-log ingest backpressure (#207).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LagSample<'a> {
    /// Lagging channel name, if a specific channel is identified.
    pub channel: Option<&'a str>,
    /// Source kind associated with the lagging channel, if any.
    pub source: Option<Source>,
    /// Pending queue depth (raw + outbox records awaiting projection/delivery).
    pub queue_depth: u64,
    /// Estimated bookmark lag in records behind the channel head.
    pub bookmark_lag_records: u64,
    /// Current monotonic timestamp in microseconds.
    pub now_monotonic_micros: u64,
    /// Current UTC timestamp (from the agent clock).
    pub now_utc: Timestamp,
}

/// Tracks event-log ingest backpressure and emits rate-limited
/// `agent.ingest.lagging` events when bookmark lag or queue depth crosses
/// configured thresholds (#207).
#[derive(Clone, Debug)]
pub struct LagMonitor {
    thresholds: LagThresholds,
    last_emitted_monotonic: Option<u64>,
    emitted: u64,
}

impl Default for LagMonitor {
    fn default() -> Self {
        Self::new(LagThresholds::default())
    }
}

impl LagMonitor {
    /// Creates a lag monitor with the given thresholds.
    #[must_use]
    pub const fn new(thresholds: LagThresholds) -> Self {
        Self {
            thresholds,
            last_emitted_monotonic: None,
            emitted: 0,
        }
    }

    /// Number of `agent.ingest.lagging` events accepted by the sink.
    #[must_use]
    pub const fn emitted(&self) -> u64 {
        self.emitted
    }

    /// Evaluates `sample` against thresholds and cooldown. When lagging and not
    /// in cooldown, constructs a canonical `agent.ingest.lagging` [`Event`] and
    /// offers it to `sink`. Returns `true` if an event was emitted and accepted.
    pub fn check(
        &mut self,
        sample: &LagSample<'_>,
        envelopes: &mut dyn EnvelopeSource,
        sink: &mut dyn EventSink,
    ) -> bool {
        let Some(event) = self.build_if_lagging(sample, envelopes) else {
            return false;
        };
        if sink.offer(event) {
            self.last_emitted_monotonic = Some(sample.now_monotonic_micros);
            self.emitted = self.emitted.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Evaluates `sample` against thresholds and cooldown, returning the
    /// canonical `agent.ingest.lagging` [`Event`] without mutating emission
    /// state until [`Self::record_emitted`] is called (or via [`Self::check`]).
    #[must_use]
    pub fn build_if_lagging(
        &self,
        sample: &LagSample<'_>,
        envelopes: &mut dyn EnvelopeSource,
    ) -> Option<Event> {
        let queue_exceeded = self.thresholds.max_queue_depth > 0
            && sample.queue_depth >= self.thresholds.max_queue_depth;
        let lag_exceeded = self.thresholds.max_bookmark_lag > 0
            && sample.bookmark_lag_records >= self.thresholds.max_bookmark_lag;
        if !queue_exceeded && !lag_exceeded {
            return None;
        }
        if let Some(prev) = self.last_emitted_monotonic
            && sample.now_monotonic_micros.saturating_sub(prev) < self.thresholds.cooldown_micros
        {
            return None;
        }
        let envelope = envelopes.next();
        build_lagging_event(sample, envelope)
    }

    /// Marks an `agent.ingest.lagging` event emitted at `now_monotonic_micros`.
    pub const fn record_emitted(&mut self, now_monotonic_micros: u64) {
        self.last_emitted_monotonic = Some(now_monotonic_micros);
        self.emitted = self.emitted.saturating_add(1);
    }
}

fn build_lagging_event(sample: &LagSample<'_>, envelope: Envelope) -> Option<Event> {
    let channel_note = sample.channel.unwrap_or("eventlog");
    let desc_text = format!(
        "event-log ingest lagging on {channel_note} (queue_depth={}, bookmark_lag_records={})",
        sample.queue_depth, sample.bookmark_lag_records
    );
    let description = Description::new(desc_text.chars().take(1024).collect::<String>()).ok()?;
    let action = "lagging".parse::<Token>().ok()?;
    let source = sample.source.map(|src| EventSource {
        kind: source_kind(src),
        event_id: None,
        record_id: None,
        channel: sample
            .channel
            .and_then(|c| Name::new(c.chars().take(256).collect::<String>()).ok()),
        activity_id: None,
        format: None,
        rule_name: None,
    });
    Some(Event {
        schema_version: palisade_proto::events::CURRENT,
        event_id: envelope.event_id,
        event_type: EventType::AgentIngestLagging,
        category: Category::Agent,
        action,
        outcome: Outcome::Info,
        severity: EventType::AgentIngestLagging.default_severity(),
        mode: None,
        description,
        ts: sample.now_utc,
        ts_agent_monotonic: envelope.ts_agent_monotonic,
        clock_synced: envelope.clock_synced,
        clock_skew_ms: envelope.clock_skew_ms,
        time_source: None,
        local_ts: None,
        tenant_id: envelope.tenant_id,
        host: envelope.host,
        user: None,
        policy: None,
        seq: envelope.seq,
        prev_hash: envelope.prev_hash,
        labels: envelope.labels,
        source,
        process: None,
        file: None,
        script: None,
        native: None,
        agent: Some(AgentInfo {
            health: Some(HealthStatus::Degraded),
            ingest_lag_records: Some(sample.bookmark_lag_records),
            ingest_queue_depth: Some(sample.queue_depth),
            ..Default::default()
        }),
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
    })
}

/// Adds what the process tree knows about the event's process, keeping
/// every value the OS log supplied.
fn enrich(event: &mut Event, tree: &ProcessTree) {
    let Some(pid) = event.process.as_ref().and_then(|p| p.pid) else {
        return;
    };
    let at = UtcTime(event.ts.unix_micros());
    let Some(known) = tree.alive_at(pid, at) else {
        return;
    };
    let Some(from_tree) = process_fields(tree, known.key) else {
        return;
    };
    let own = event.process.get_or_insert_with(Process::default);
    own.process_key = own.process_key.take().or(from_tree.process_key);
    own.image_path = own.image_path.take().or(from_tree.image_path);
    own.image_path_normalised = own
        .image_path_normalised
        .take()
        .or(from_tree.image_path_normalised);
    own.cmdline = own.cmdline.take().or(from_tree.cmdline);
    own.integrity_level = own.integrity_level.or(from_tree.integrity_level);
    own.token_elevation_type = own.token_elevation_type.or(from_tree.token_elevation_type);
    own.owner_sid = own.owner_sid.take().or(from_tree.owner_sid);
    own.parent = own.parent.take().or(from_tree.parent);
    own.grandparent = own.grandparent.take().or(from_tree.grandparent);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use palisade_core::platform::ProcessKey;
    use palisade_proto::events::{
        EventType, Host, HostId, Labels, Outcome, TenantId, Timestamp, Uuid7,
    };

    use super::*;
    use crate::eventlog::os_ids::EVENT_NS;
    use crate::telemetry::tree::{CommandLine, ProcInfo};

    /// A rendered code integrity record.
    fn ci_xml(event_id: u32, activity: &str, data: &[(&str, &str)]) -> String {
        let data: String = data
            .iter()
            .map(|(k, v)| format!("<Data Name=\"{k}\">{v}</Data>"))
            .collect();
        format!(
            "<Event xmlns=\"{EVENT_NS}\"><System>\
             <Provider Name=\"X-Windows-CodeIntegrity\" Guid=\"{{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}}\"/>\
             <EventID>{event_id}</EventID><Version>5</Version>\
             <TimeCreated SystemTime=\"2026-11-24T03:15:22.1234567Z\"/>\
             <EventRecordID>42</EventRecordID>\
             <Correlation ActivityID=\"{activity}\"/>\
             <Execution ProcessID=\"4\" ThreadID=\"8\"/>\
             <Channel>X-Windows-CodeIntegrity/Operational</Channel>\
             <Security UserID=\"S-1-5-18\"/>\
             </System><EventData>{data}</EventData></Event>"
        )
    }

    struct Envelopes(u64);
    impl EnvelopeSource for Envelopes {
        fn next(&mut self) -> Envelope {
            self.0 += 1;
            let id = |n: u64| {
                let mut b = [0_u8; 16];
                b[8..].copy_from_slice(&n.to_be_bytes());
                b[6] = 0x70;
                b[8] = 0x80;
                Uuid7::from_bytes(b).unwrap()
            };
            Envelope {
                event_id: id(self.0),
                tenant_id: TenantId(id(1_000_000)),
                host: Host {
                    id: HostId(id(2_000_000)),
                    ..serde_json::from_value(serde_json::json!({"id": id(2_000_000)})).unwrap()
                },
                seq: 0,
                prev_hash: None,
                clock_synced: true,
                ts_agent_monotonic: None,
                clock_skew_ms: None,
                labels: Labels::default(),
            }
        }
    }

    #[derive(Default)]
    struct Sink(Vec<Event>, bool);
    impl EventSink for Sink {
        fn offer(&mut self, event: Event) -> bool {
            if self.1 {
                return false;
            }
            self.0.push(event);
            true
        }
    }

    const ACT: &str = "{A244370E-44C9-4C06-B551-F6016E563076}";

    fn audit_3076(count: &str) -> String {
        ci_xml(
            3076,
            ACT,
            &[
                ("File Name", "\\Device\\HarddiskVolume3\\Temp\\a.exe"),
                (
                    "Process Name",
                    "\\Device\\HarddiskVolume3\\Windows\\explorer.exe",
                ),
                ("Requested Signing Level", "2"),
                ("Validated Signing Level", "1"),
                ("Status", "0xc0e90002"),
                (
                    "SHA256 Flat Hash",
                    "1111111111111111111111111111111111111111111111111111111111111111",
                ),
                ("PolicyName", "Audit policy"),
                ("SI Signing Scenario", "1"),
                ("TotalSignatureCount", count),
            ],
        )
    }

    fn sig_3089(index: &str) -> String {
        ci_xml(
            3089,
            ACT,
            &[
                ("TotalSignatureCount", "1"),
                ("Signature", index),
                ("PublisherName", "Test Publisher"),
                ("SignatureType", "1"),
                ("VerificationError", "7"),
            ],
        )
    }

    fn run(
        ingest: &mut Ingest,
        tree: Option<&ProcessTree>,
        steps: &[(Source, String, u64)],
    ) -> Sink {
        let mut sink = Sink::default();
        let mut env = Envelopes(0);
        for (source, xml, now) in steps {
            let mut ctx = Context {
                now: *now,
                tree,
                envelopes: &mut env,
                sink: &mut sink,
            };
            ingest.push(*source, xml.as_bytes(), &mut ctx);
        }
        sink
    }

    #[test]
    fn an_audit_block_and_its_signature_become_one_event() {
        let mut ingest = Ingest::new().unwrap();
        let sink = run(
            &mut ingest,
            None,
            &[
                (Source::CodeIntegrity, audit_3076("1"), 0),
                (Source::CodeIntegrity, sig_3089("0"), 10),
            ],
        );
        assert_eq!(sink.0.len(), 1, "{:?}", ingest.stats());
        let e = &sink.0[0];
        assert_eq!(e.event_type, EventType::ExecDecision);
        assert_eq!(e.outcome, Outcome::Audited);
        let file = e.file.as_ref().unwrap();
        assert_eq!(file.signers.len(), 1);
        assert!(file.hashes.sha256.is_some());
        assert_eq!(ingest.stats().emitted, 1);
        assert_eq!(ingest.stats().incomplete, 0);
    }

    #[test]
    fn a_late_signature_is_waited_for_then_released_incomplete() {
        let mut ingest = Ingest::with(MappingSet::builtin().unwrap(), 100, 1000);
        let mut sink = run(
            &mut ingest,
            None,
            &[(Source::CodeIntegrity, audit_3076("2"), 0)],
        );
        assert!(sink.0.is_empty());
        let mut env = Envelopes(0);
        ingest.tick(&mut Context {
            now: 1000,
            tree: None,
            envelopes: &mut env,
            sink: &mut sink,
        });
        assert_eq!(sink.0.len(), 1);
        assert_eq!(ingest.stats().incomplete, 1);
        // Flush releases anything still waiting.
        run(
            &mut ingest,
            None,
            &[(Source::CodeIntegrity, audit_3076("1"), 2000)],
        );
        ingest.flush(&mut Context {
            now: 2001,
            tree: None,
            envelopes: &mut env,
            sink: &mut sink,
        });
        assert_eq!(sink.0.len(), 2);
    }

    #[test]
    fn the_process_tree_adds_parent_and_command_line() {
        let mut tree = ProcessTree::new(10, Duration::from_secs(600));
        let at = Timestamp::parse_utc("2026-11-24T03:15:22.123456Z")
            .unwrap()
            .unix_micros();
        let parent = ProcInfo::new(
            ProcessKey {
                pid: 3,
                created: UtcTime(at - 100),
            },
            0,
            "C:\\Windows\\explorer.exe".into(),
        );
        tree.insert(parent);
        let mut p = ProcInfo::new(
            ProcessKey {
                pid: 4,
                created: UtcTime(at - 10),
            },
            3,
            "C:\\Windows\\System32\\a.exe".into(),
        );
        p.parent = Some(ProcessKey {
            pid: 3,
            created: UtcTime(at - 100),
        });
        p.command_line = CommandLine::Captured {
            text: "a.exe /x".into(),
            truncated: false,
        };
        tree.insert(p);
        let mut ingest = Ingest::new().unwrap();
        let sink = run(
            &mut ingest,
            Some(&tree),
            &[
                (Source::CodeIntegrity, audit_3076("1"), 0),
                (Source::CodeIntegrity, sig_3089("0"), 1),
            ],
        );
        let proc = sink.0[0].process.as_ref().unwrap();
        assert_eq!(proc.pid, Some(4));
        assert_eq!(proc.cmdline.as_ref().unwrap().as_str(), "a.exe /x");
        assert_eq!(proc.parent.as_ref().unwrap().pid, Some(3));
        // The OS log's own image path is kept.
        assert!(
            proc.image_path
                .as_ref()
                .unwrap()
                .as_str()
                .contains("explorer.exe")
        );
        // A PID the tree does not know adds nothing.
        let empty = ProcessTree::new(1, Duration::from_secs(1));
        let mut ingest = Ingest::new().unwrap();
        let sink = run(
            &mut ingest,
            Some(&empty),
            &[
                (Source::CodeIntegrity, audit_3076("1"), 0),
                (Source::CodeIntegrity, sig_3089("0"), 1),
            ],
        );
        assert!(sink.0[0].process.as_ref().unwrap().cmdline.is_none());
    }

    #[test]
    fn policy_activations_fill_the_inventory() {
        let mut ingest = Ingest::new().unwrap();
        let x = ci_xml(
            3099,
            ACT,
            &[
                ("PolicyNameBuffer", "Base"),
                ("PolicyIdBuffer", "Base"),
                ("PolicyGUID", ACT),
                ("Options", "65540"),
                ("Status", "0x0"),
            ],
        );
        let other = run(&mut ingest, None, &[(Source::RuleCollection, x.clone(), 0)]);
        assert!(other.0.is_empty());
        assert_eq!(ingest.inventory().policies().count(), 0);
        let sink = run(&mut ingest, None, &[(Source::CodeIntegrity, x, 1)]);
        assert_eq!(sink.0.len(), 1);
        assert_eq!(sink.0[0].event_type, EventType::PolicyActivated);
        let p = ingest.inventory().policies().next().unwrap();
        assert_eq!(p.option_names(), ["UMCI", "Audit"]);
    }

    #[test]
    fn every_failure_is_counted() {
        let mut ingest = Ingest::with(MappingSet::builtin().unwrap(), 3, DEFAULT_WAIT);
        let unmapped = ci_xml(3999, ACT, &[]);
        let ps = format!(
            "<Event xmlns=\"{}\"><System><EventID>16387</EventID>\
             <TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System></Event>",
            EVENT_NS
        );
        let sink = run(
            &mut ingest,
            None,
            &[
                (Source::CodeIntegrity, "<bad".into(), 0),
                (Source::CodeIntegrity, unmapped, 0),
                (Source::PowerShell, ps.clone(), 0),
                (Source::PowerShell, ps, 0),
                (Source::CodeIntegrity, "<bad".into(), 0),
            ],
        );
        let s = ingest.stats();
        assert_eq!(s.undecoded, 1);
        assert_eq!(s.unmapped, 1);
        // The first malformed record is decoded. Over the cap, malformed XML
        // costs one token attempt and no parsing work, just like valid input.
        assert_eq!(s.rate_limited, 2);
        assert_eq!(s.emitted + s.map_failed, 1);
        assert_eq!(sink.0.len(), usize::try_from(s.emitted).unwrap());
        assert_eq!(ingest.correlator_stats()[0], Default::default());
        assert!(format!("{ingest:?}").contains("Ingest"));

        // A refusing sink is counted.
        let mut ingest = Ingest::new().unwrap();
        let mut sink = Sink(Vec::new(), true);
        let mut env = Envelopes(0);
        ingest.push(
            Source::CodeIntegrity,
            audit_3076("0").as_bytes(),
            &mut Context {
                now: 0,
                tree: None,
                envelopes: &mut env,
                sink: &mut sink,
            },
        );
        assert_eq!(ingest.stats().sink_refused, 1);
    }

    #[test]
    fn a_record_that_cannot_map_is_counted() {
        let mut ingest = Ingest::new().unwrap();
        // A 3077 kernel-mode block with no file name has nothing to fill
        // its required `file` field set from.
        let x = ci_xml(
            3077,
            ACT,
            &[("SI Signing Scenario", "0"), ("TotalSignatureCount", "0")],
        );
        let sink = run(&mut ingest, None, &[(Source::CodeIntegrity, x, 0)]);
        assert!(sink.0.is_empty());
        assert_eq!(ingest.stats().map_failed, 1);
    }

    #[test]
    fn malformed_optional_fields_are_counted_without_losing_the_audit_decision() {
        let mut ingest = Ingest::new().unwrap();
        let xml = audit_3076("0").replace(&"1".repeat(64), "invalid-hash");
        let sink = run(&mut ingest, None, &[(Source::CodeIntegrity, xml, 0)]);
        assert_eq!(sink.0.len(), 1);
        assert!(sink.0[0].file.as_ref().unwrap().hashes.sha256.is_none());
        assert_eq!(ingest.stats().dropped_fields, 1);
        assert_eq!(ingest.stats().map_failed, 0);
    }

    #[test]
    fn rendered_rule_collection_user_data_retains_its_collection_and_target() {
        // The RuleAndFileData layout from the shared XML decoder fixture.
        let xml = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>8004</EventID>
            <TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System>
            <UserData><RuleAndFileData xmlns="urn:x"><PolicyName>DLL</PolicyName>
            <RuleName>Example library</RuleName><FilePath>%OSDRIVE%\t\a.dll</FilePath>
            <FullFilePath>C:\t\a.dll</FullFilePath></RuleAndFileData></UserData></Event>"#
        );
        let mut ingest = Ingest::new().unwrap();
        let sink = run(&mut ingest, None, &[(Source::RuleCollection, xml, 0)]);
        let [event] = sink.0.as_slice() else {
            panic!("expected the library decision")
        };
        assert_eq!(event.event_type, EventType::LibraryDecision);
        let native = event.native.as_ref().unwrap();
        assert_eq!(
            native.rule_name.as_ref().unwrap().as_str(),
            "Example library"
        );
        assert_eq!(native.policy_name.as_ref().unwrap().as_str(), "DLL");
        let file = event.file.as_ref().unwrap();
        assert_eq!(
            file.path_normalised.as_ref().unwrap().as_str(),
            r"%OSDRIVE%\t\a.dll"
        );
        assert_eq!(file.path.as_ref().unwrap().as_str(), r"C:\t\a.dll");
    }

    #[test]
    fn script_host_records_go_through_the_rule_collection_mapping() {
        let mut ingest = Ingest::new().unwrap();
        let x = format!(
            "<Event xmlns=\"{}\"><System><EventID>8004</EventID>\
             <TimeCreated SystemTime=\"2026-11-24T03:15:22Z\"/></System>\
             <UserData><RuleAndFileData><PolicyNameBuffer>EXE</PolicyNameBuffer>\
             <FullFilePathBuffer>C:\\t\\a.exe</FullFilePathBuffer>\
             <TargetUser>S-1-5-21-1-2-3-1001</TargetUser>\
             <TargetProcessId>77</TargetProcessId></RuleAndFileData></UserData></Event>",
            EVENT_NS
        );
        let sink = run(&mut ingest, None, &[(Source::RuleCollection, x, 0)]);
        assert_eq!(sink.0.len(), 1, "{:?}", ingest.stats());
        assert_eq!(sink.0[0].outcome, Outcome::Blocked);
    }

    #[test]
    fn security_channel_maps_process_logon_group_and_log_clear() {
        let mut ingest = Ingest::new().unwrap();
        let sec = |event_id: u32, data: &[(&str, &str)]| {
            let body: String = data
                .iter()
                .map(|(k, v)| format!("<Data Name=\"{k}\">{v}</Data>"))
                .collect();
            format!(
                "<Event xmlns=\"{EVENT_NS}\"><System>\
                 <Provider Name=\"X-Windows-Security-Auditing\"/>\
                 <EventID>{event_id}</EventID>\
                 <TimeCreated SystemTime=\"2026-11-30T10:00:00Z\"/>\
                 <EventRecordID>{event_id}</EventRecordID>\
                 <Channel>Security</Channel>\
                 </System><EventData>{body}</EventData></Event>"
            )
        };

        let e4688 = sec(
            4688,
            &[
                ("SubjectUserSid", "S-1-5-21-1-2-3-1001"),
                ("SubjectUserName", "alice"),
                ("SubjectDomainName", "CORP"),
                ("NewProcessId", "0x4d2"),
                ("NewProcessName", r"C:\Windows\System32\cmd.exe"),
                ("CommandLine", "cmd.exe /c whoami"),
                ("ProcessId", "0x100"),
                ("ParentProcessName", r"C:\Windows\explorer.exe"),
            ],
        );
        let e4624 = sec(
            4624,
            &[
                ("TargetUserSid", "S-1-5-21-1-2-3-1001"),
                ("TargetUserName", "alice"),
                ("TargetDomainName", "CORP"),
                ("LogonType", "2"),
                ("ElevatedToken", "%%1842"),
                ("IpAddress", "10.0.0.5"),
                ("IpPort", "51234"),
            ],
        );
        let e4732 = sec(
            4732,
            &[
                ("SubjectUserSid", "S-1-5-21-1-2-3-500"),
                ("SubjectUserName", "admin"),
                ("MemberSid", "S-1-5-21-1-2-3-1001"),
                ("TargetUserName", "Administrators"),
                ("TargetSid", "S-1-5-32-544"),
            ],
        );
        let e1102 = format!(
            "<Event xmlns=\"{EVENT_NS}\"><System>\
             <Provider Name=\"X-Windows-Eventlog\"/>\
             <EventID>1102</EventID>\
             <TimeCreated SystemTime=\"2026-11-30T10:00:01Z\"/>\
             <EventRecordID>1102</EventRecordID>\
             <Channel>Security</Channel>\
             </System><UserData><LogFileCleared>\
             <SubjectUserSid>S-1-5-21-1-2-3-500</SubjectUserSid>\
             <SubjectUserName>admin</SubjectUserName>\
             </LogFileCleared></UserData></Event>"
        );

        let sink = run(
            &mut ingest,
            None,
            &[
                (Source::Security, e4688, 0),
                (Source::Security, e4624, 1),
                (Source::Security, e4732, 2),
                (Source::Security, e1102, 3),
            ],
        );
        assert_eq!(sink.0.len(), 4, "{:?}", ingest.stats());
        assert_eq!(sink.0[0].event_type, EventType::ProcessCreated);
        assert_eq!(
            sink.0[0]
                .process
                .as_ref()
                .and_then(|p| p.cmdline.as_ref().map(|t| t.as_str())),
            Some("cmd.exe /c whoami")
        );
        assert_eq!(sink.0[1].event_type, EventType::IdentityLogon);
        assert_eq!(sink.0[2].event_type, EventType::IdentityLocalGroupChanged);
        assert_eq!(sink.0[3].event_type, EventType::DetectionLogCleared);
        for ev in &sink.0 {
            assert!(ev.validate().is_ok(), "invalid event: {ev:?}");
        }
    }

    #[test]
    fn multipart_powershell_4104_reassembles_and_sets_content_sha256() {
        let mut ingest = Ingest::new().unwrap();
        let part = |num: u32, total: u32, text: &str| {
            format!(
                "<Event xmlns=\"{EVENT_NS}\"><System>\
                 <Provider Name=\"X-Windows-PowerShell\"/>\
                 <EventID>4104</EventID>\
                 <TimeCreated SystemTime=\"2026-11-30T10:05:00Z\"/>\
                 <EventRecordID>{num}</EventRecordID>\
                 <Execution ProcessID=\"4242\" ThreadID=\"1\"/>\
                 <Channel>X-Windows-PowerShell/Operational</Channel>\
                 <Security UserID=\"S-1-5-21-1-2-3-1001\"/>\
                 </System><EventData>\
                 <Data Name=\"MessageNumber\">{num}</Data>\
                 <Data Name=\"MessageTotal\">{total}</Data>\
                 <Data Name=\"ScriptBlockId\">11111111-2222-3333-4444-555555555555</Data>\
                 <Data Name=\"ScriptBlockText\">{text}</Data>\
                 <Data Name=\"Path\">C:\\Scripts\\audit.ps1</Data>\
                 </EventData></Event>"
            )
        };

        let sink = run(
            &mut ingest,
            None,
            &[
                (Source::PowerShell, part(2, 2, "Get-Process"), 10),
                (Source::PowerShell, part(1, 2, "$a = 1;"), 20),
            ],
        );
        assert_eq!(sink.0.len(), 1, "{:?}", ingest.stats());
        let ev = &sink.0[0];
        assert_eq!(ev.event_type, EventType::ScriptBlockLogged);
        let script = ev.script.as_ref().unwrap();
        assert_eq!(
            script.text.as_ref().map(|t| t.as_str()),
            Some("$a = 1;Get-Process")
        );
        assert_eq!(
            script.content_sha256,
            Some(palisade_proto::secrets::sha256_hex(b"$a = 1;Get-Process"))
        );
        assert!(ev.validate().is_ok());
    }

    #[test]
    fn duplicate_os_decision_within_two_seconds_is_suppressed_unless_kept() {
        let mut ingest = Ingest::new().unwrap();
        let sha_hex = "a".repeat(64);
        let sha: Sha256Hex = sha_hex.parse().unwrap();
        let ci_at = Timestamp::parse_utc("2026-11-24T03:15:22.1234567Z")
            .unwrap()
            .unix_micros();

        // Record an engine decision 500 ms before the OS CI event for PID 4.
        ingest.record_engine_decision(4, sha, ci_at - 500_000);
        let ci_with_hash = ci_xml(
            3076,
            ACT,
            &[
                ("File Name", r"\Device\HarddiskVolume3\app\tool.exe"),
                (
                    "Process Name",
                    r"\Device\HarddiskVolume3\Windows\explorer.exe",
                ),
                ("SI Signing Scenario", "1"),
                ("TotalSignatureCount", "0"),
                ("SHA256 Flat Hash", &sha_hex),
            ],
        );
        let sink = run(
            &mut ingest,
            None,
            &[(Source::CodeIntegrity, ci_with_hash.clone(), 0)],
        );
        assert!(sink.0.is_empty());
        assert_eq!(ingest.stats().suppressed_duplicates, 1);

        // When `keep_os_duplicates = true`, the same OS event is emitted.
        ingest.set_keep_os_duplicates(true);
        let sink = run(
            &mut ingest,
            None,
            &[(Source::CodeIntegrity, ci_with_hash, 100)],
        );
        assert_eq!(sink.0.len(), 1);
    }

    #[test]
    fn retains_engine_decision_while_os_record_is_buffered_in_correlator() {
        let mut ingest = Ingest::new().unwrap();
        let sha_hex = "b".repeat(64);
        let sha: Sha256Hex = sha_hex.parse().unwrap();
        let other_sha: Sha256Hex = "c".repeat(64).parse().unwrap();
        let ci_at = Timestamp::parse_utc("2026-11-24T03:15:22.1234567Z")
            .unwrap()
            .unix_micros();

        // Record engine decision for PID 4 at T, then a later decision at T + 2.5 s
        // while a CI record with TotalSignatureCount=1 is still waiting for correlation.
        ingest.record_engine_decision(4, sha, ci_at);
        let ci_pending = ci_xml(
            3076,
            ACT,
            &[
                ("File Name", r"\Device\HarddiskVolume3\app\tool.exe"),
                (
                    "Process Name",
                    r"\Device\HarddiskVolume3\Windows\explorer.exe",
                ),
                ("SI Signing Scenario", "1"),
                ("TotalSignatureCount", "1"),
                ("SHA256 Flat Hash", &sha_hex),
            ],
        );
        let mut env = Envelopes(0);
        let mut sink = Sink::default();
        ingest.push(
            Source::CodeIntegrity,
            ci_pending.as_bytes(),
            &mut Context {
                now: 0,
                tree: None,
                envelopes: &mut env,
                sink: &mut sink,
            },
        );
        assert!(sink.0.is_empty());

        // Another engine decision arrives >2 s later, before correlation expires at 5 s.
        ingest.record_engine_decision(99, other_sha, ci_at + 2_500_000);

        // Flush/expire the buffered CI record: it must still match and be suppressed.
        ingest.flush(&mut Context {
            now: DEFAULT_WAIT + 1,
            tree: None,
            envelopes: &mut env,
            sink: &mut sink,
        });
        assert!(sink.0.is_empty());
        assert_eq!(ingest.stats().suppressed_duplicates, 1);
    }

    #[test]
    fn lag_monitor_emits_validated_backpressure_event_with_cooldown() {
        let mut monitor = LagMonitor::new(LagThresholds {
            max_queue_depth: 100,
            max_bookmark_lag: 500,
            cooldown_micros: 10_000_000,
        });
        let mut env = Envelopes(0);
        let mut sink = Sink::default();
        let ts = Timestamp::parse_utc("2026-11-24T03:15:22Z").unwrap();

        // Below both thresholds -> no event.
        assert!(!monitor.check(
            &LagSample {
                channel: Some("Security"),
                source: Some(Source::Security),
                queue_depth: 99,
                bookmark_lag_records: 499,
                now_monotonic_micros: 1_000_000,
                now_utc: ts,
            },
            &mut env,
            &mut sink,
        ));
        assert!(sink.0.is_empty());

        // Crosses queue depth threshold -> emits canonical agent.ingest.lagging.
        assert!(monitor.check(
            &LagSample {
                channel: Some("Security"),
                source: Some(Source::Security),
                queue_depth: 120,
                bookmark_lag_records: 25,
                now_monotonic_micros: 2_000_000,
                now_utc: ts,
            },
            &mut env,
            &mut sink,
        ));
        assert_eq!(sink.0.len(), 1);
        assert_eq!(monitor.emitted(), 1);
        let ev = &sink.0[0];
        assert_eq!(ev.event_type, EventType::AgentIngestLagging);
        assert_eq!(ev.category, Category::Agent);
        assert_eq!(ev.outcome, Outcome::Info);
        assert!(
            ev.validate().is_ok(),
            "validation failed: {:?}",
            ev.validate()
        );
        let agent = ev.agent.as_ref().unwrap();
        assert_eq!(agent.health, Some(HealthStatus::Degraded));
        assert_eq!(agent.ingest_queue_depth, Some(120));
        assert_eq!(agent.ingest_lag_records, Some(25));
        assert_eq!(
            ev.source
                .as_ref()
                .and_then(|s| s.channel.as_ref())
                .map(Name::as_str),
            Some("Security")
        );

        // Within cooldown -> suppressed even if bookmark lag spikes.
        assert!(!monitor.check(
            &LagSample {
                channel: Some("Security"),
                source: Some(Source::Security),
                queue_depth: 50,
                bookmark_lag_records: 6_000,
                now_monotonic_micros: 11_999_999,
                now_utc: ts,
            },
            &mut env,
            &mut sink,
        ));
        assert_eq!(sink.0.len(), 1);

        // After cooldown expires -> bookmark lag emits second alert.
        assert!(monitor.check(
            &LagSample {
                channel: Some("System"),
                source: Some(Source::System),
                queue_depth: 50,
                bookmark_lag_records: 6_000,
                now_monotonic_micros: 12_000_000,
                now_utc: ts,
            },
            &mut env,
            &mut sink,
        ));
        assert_eq!(sink.0.len(), 2);
        assert_eq!(monitor.emitted(), 2);
        assert_eq!(
            sink.0[1].agent.as_ref().unwrap().ingest_lag_records,
            Some(6_000)
        );
    }

    #[test]
    fn event_log_clear_emits_tamper_event_when_sink_attached() {
        let tamper_sink = Arc::new(crate::tamper::events::BoundedTamperSink::default());
        let mut ingest = Ingest::new()
            .unwrap()
            .with_tamper_sink(Arc::clone(&tamper_sink) as Arc<dyn crate::tamper::TamperSink>);
        let mut env = Envelopes(0);
        let mut out = Sink(Vec::new(), true);
        let mut ctx = Context {
            now: 1,
            tree: None,
            envelopes: &mut env,
            sink: &mut out,
        };
        let sec_1102 = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>1102</EventID><EventRecordID>1</EventRecordID><Channel>Security</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/></System><UserData><LogFileCleared><SubjectUserName>admin</SubjectUserName></LogFileCleared></UserData></Event>"#
        );
        let sys_104 = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>104</EventID><EventRecordID>2</EventRecordID><Channel>System</Channel><TimeCreated SystemTime="2026-11-24T03:15:23Z"/></System><UserData><LogFileCleared><Channel>System</Channel></LogFileCleared></UserData></Event>"#
        );
        ingest.push(Source::Security, sec_1102.as_bytes(), &mut ctx);
        ingest.push(Source::System, sys_104.as_bytes(), &mut ctx);

        let tamper_events = tamper_sink.drain();
        assert_eq!(tamper_events.len(), 2);
        assert_eq!(
            tamper_events[0].kind,
            crate::tamper::TamperEventKind::EventLogCleared { event_id: 1102 }
        );
        assert_eq!(
            tamper_events[1].kind,
            crate::tamper::TamperEventKind::EventLogCleared { event_id: 104 }
        );
    }

    #[test]
    fn engine_decision_feed_drains_into_ingest_and_suppresses_matching_os_duplicate() {
        let feed = EngineDecisionFeed::default();
        let sha: Sha256Hex = "a".repeat(64).parse().unwrap();
        // Matches 2026-11-24T03:15:22Z (1795403722_000_000 micros).
        let at_micros = Timestamp::parse_utc("2026-11-24T03:15:22Z")
            .unwrap()
            .unix_micros();
        feed.record(4242, sha, at_micros);

        let ci_3076 = format!(
            r#"<Event xmlns="{EVENT_NS}"><System><EventID>3076</EventID><EventRecordID>10</EventRecordID><Channel>X-Windows-CodeIntegrity/Operational</Channel><TimeCreated SystemTime="2026-11-24T03:15:22Z"/><Execution ProcessID="4242" ThreadID="1"/></System><EventData><Data Name="File Name">\Device\HarddiskVolume3\Temp\tool.exe</Data><Data Name="Process Name">\Device\HarddiskVolume3\Windows\explorer.exe</Data><Data Name="SHA256 Flat Hash">{}</Data></EventData></Event>"#,
            "A".repeat(64),
        );

        let mut ingest = Ingest::new().unwrap();
        feed.drain_into(&mut ingest);
        let mut env = Envelopes(0);
        let mut out = Sink(Vec::new(), true);
        let mut ctx = Context {
            now: 1,
            tree: None,
            envelopes: &mut env,
            sink: &mut out,
        };
        ingest.push(Source::CodeIntegrity, ci_3076.as_bytes(), &mut ctx);
        ingest.flush(&mut ctx);
        assert_eq!(ingest.stats().suppressed_duplicates, 1);
        assert!(out.0.is_empty());
    }

    #[test]
    fn code_integrity_3114_downgrades_isolated_and_confirms_paired_event_at_sink() {
        let make_3114 = |record_id: u64, time: &str| {
            format!(
                r#"<Event xmlns="{EVENT_NS}"><System><Provider Name="X-Windows-CodeIntegrity" Guid="{{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}}"/><EventID>3114</EventID><EventRecordID>{record_id}</EventRecordID><Channel>X-Windows-CodeIntegrity/Operational</Channel><TimeCreated SystemTime="{time}"/><Execution ProcessID="5150" ThreadID="2"/><Security UserID="S-1-5-21-1111111111-2222222222-3333333333-1001"/></System><EventData><Data Name="FileName">\Device\HarddiskVolume3\Apps\Dynamic.dll</Data><Data Name="ProcessName">\Device\HarddiskVolume3\Apps\host.exe</Data><Data Name="Status">0xC0E90002</Data><Data Name="SHA256FlatHash">{}</Data></EventData></Event>"#,
                "5".repeat(64),
            )
        };

        let mut ingest = Ingest::new().unwrap();
        let mut env = Envelopes(0);
        let mut out = Sink(Vec::new(), false);

        // First isolated 3114 -> downgraded to Info (likely false positive).
        let r1 = make_3114(101, "2026-11-24T03:15:22.0000000Z");
        // Second distinct 3114 within 1 s -> confirmed Blocked.
        let r2 = make_3114(102, "2026-11-24T03:15:22.4000000Z");
        // Third 3114 > 1 s later -> isolated Info again.
        let r3 = make_3114(103, "2026-11-24T03:15:25.0000000Z");

        // Simulate sink refusal on first attempt of r1 followed by retry: r1 must NOT
        // confirm itself when re-projected after a refusal.
        out.1 = true;
        {
            let mut refused_ctx = Context {
                now: 1,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.push(Source::CodeIntegrity, r1.as_bytes(), &mut refused_ctx);
            ingest.flush(&mut refused_ctx);
        }
        assert_eq!(ingest.stats().sink_refused, 1);
        assert!(out.0.is_empty());

        out.1 = false;
        let mut ctx = Context {
            now: 2,
            tree: None,
            envelopes: &mut env,
            sink: &mut out,
        };
        ingest.push(Source::CodeIntegrity, r1.as_bytes(), &mut ctx);
        ingest.push(Source::CodeIntegrity, r2.as_bytes(), &mut ctx);
        ingest.push(Source::CodeIntegrity, r3.as_bytes(), &mut ctx);
        ingest.flush(&mut ctx);

        assert_eq!(out.0.len(), 3, "stats={:?}", ingest.stats());
        assert_eq!(out.0[0].outcome, Outcome::Info);
        assert!(
            out.0[0]
                .description
                .as_str()
                .contains("likely false positive")
        );
        assert_eq!(out.0[1].outcome, Outcome::Blocked);
        assert!(out.0[1].description.as_str().contains("confirmed pair"));
        assert_eq!(out.0[2].outcome, Outcome::Info);
        assert_eq!(ingest.stats().isolated_3114_downgraded, 2);
    }

    #[test]
    fn code_integrity_3114_empty_key_suppressed_duplicate_and_staged_projection() {
        let make_3114 = |record_id: u64, time: &str, file_name: &str, sha_char: &str| {
            format!(
                r#"<Event xmlns="{EVENT_NS}"><System><Provider Name="X-Windows-CodeIntegrity" Guid="{{4ee76bd8-3cf4-44a0-a0ac-3937643e37a3}}"/><EventID>3114</EventID><EventRecordID>{record_id}</EventRecordID><Channel>X-Windows-CodeIntegrity/Operational</Channel><TimeCreated SystemTime="{time}"/><Execution ProcessID="5150" ThreadID="2"/><Security UserID="S-1-5-21-1111111111-2222222222-3333333333-1001"/></System><EventData><Data Name="FileName">{file_name}</Data><Data Name="ProcessName">\Device\HarddiskVolume3\Apps\host.exe</Data><Data Name="Status">0xC0E90002</Data><Data Name="SHA256FlatHash">{}</Data></EventData></Event>"#,
                sha_char.repeat(64),
            )
        };

        let mut ingest = Ingest::new().unwrap();
        let mut env = Envelopes(0);
        let mut out = Sink(Vec::new(), false);

        // 1. Two 3114 events with empty assembly key must NEVER confirm a pair.
        let empty1 = make_3114(201, "2026-11-24T03:20:00.0000000Z", "", "1");
        let empty2 = make_3114(202, "2026-11-24T03:20:00.2000000Z", "   ", "2");
        {
            let mut ctx = Context {
                now: 1,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.push(Source::CodeIntegrity, empty1.as_bytes(), &mut ctx);
            ingest.push(Source::CodeIntegrity, empty2.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        assert_eq!(out.0.len(), 2);
        assert_eq!(out.0[0].outcome, Outcome::Info);
        assert_eq!(out.0[1].outcome, Outcome::Info);
        out.0.clear();

        // 2. Engine-duplicate-suppressed first 3114 is NOT published, but still commits
        //    correlation so a second non-suppressed 3114 within 1 s confirms as Blocked.
        let sha1: Sha256Hex = "a".repeat(64).parse().unwrap();
        let at_micros = Timestamp::parse_utc("2026-11-24T03:25:00Z")
            .unwrap()
            .unix_micros();
        let feed = EngineDecisionFeed::default();
        feed.record(5150, sha1, at_micros);
        feed.drain_into(&mut ingest);

        let dup1 = make_3114(
            301,
            "2026-11-24T03:25:00.0000000Z",
            r"\Device\HarddiskVolume3\Apps\Suppressed.dll",
            "a",
        );
        let pair2 = make_3114(
            302,
            "2026-11-24T03:25:00.3000000Z",
            r"\Device\HarddiskVolume3\Apps\Suppressed.dll",
            "b",
        );
        {
            let mut ctx = Context {
                now: 2,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.push(Source::CodeIntegrity, dup1.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        assert_eq!(ingest.stats().suppressed_duplicates, 1);
        assert!(
            out.0.is_empty(),
            "suppressed duplicate must not be published"
        );
        {
            let mut ctx = Context {
                now: 2,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.push(Source::CodeIntegrity, pair2.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        assert_eq!(out.0.len(), 1);
        assert_eq!(out.0[0].outcome, Outcome::Blocked);
        assert!(out.0[0].description.as_str().contains("confirmed pair"));
        out.0.clear();

        // 3. Staged projection that aborts does not commit correlation; retry stays Info
        //    until committed, after which the next distinct record confirms.
        let staged1 = make_3114(
            401,
            "2026-11-24T03:30:00.0000000Z",
            r"\Device\HarddiskVolume3\Apps\Staged.dll",
            "c",
        );
        let staged2 = make_3114(
            402,
            "2026-11-24T03:30:00.3000000Z",
            r"\Device\HarddiskVolume3\Apps\Staged.dll",
            "d",
        );
        ingest.begin_projection();
        {
            let mut ctx = Context {
                now: 3,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.admitted(Source::CodeIntegrity, staged1.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        ingest.abort_projection();
        out.0.clear();

        // Retrying staged1 after abort commits on success and remains Info (not self-confirmed).
        ingest.begin_projection();
        {
            let mut ctx = Context {
                now: 4,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.admitted(Source::CodeIntegrity, staged1.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        ingest.commit_projection();
        assert_eq!(out.0.len(), 1);
        assert_eq!(out.0[0].outcome, Outcome::Info);

        // Next distinct record within 1 s confirms.
        ingest.begin_projection();
        {
            let mut ctx = Context {
                now: 5,
                tree: None,
                envelopes: &mut env,
                sink: &mut out,
            };
            ingest.admitted(Source::CodeIntegrity, staged2.as_bytes(), &mut ctx);
            ingest.flush(&mut ctx);
        }
        ingest.commit_projection();
        assert_eq!(out.0.len(), 2);
        assert_eq!(out.0[1].outcome, Outcome::Blocked);
    }
}
