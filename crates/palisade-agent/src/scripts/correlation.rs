//! Native ↔ agent script event correlation, deduplication, and Essential Eight
//! script-control maturity self-test (#103, ISM-1657, ISM-1621, ISM-1622, ISM-1623,
//! ISM-1667, ISM-1670, ISM-1672, ISM-1889).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use palisade_core::path::VolumeMap;
use palisade_policy::bundle::LoadedPolicy;
use palisade_policy::decision::TraceId;
use palisade_policy::engine::Snapshot;
use palisade_policy::evaluate::Evaluator;
use palisade_policy::facts::PathVariables;
use palisade_policy::mode::DeviceState;
use palisade_policy::model::{Match, Mode, PolicyDocument};
use palisade_policy::scope::document_set_refs;
use palisade_policy::scripts::ScriptSettings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::adapters::ScriptInvocation;
use super::amsi::{
    AmsiTamperReport, DotNetReflectionInspector, DotNetReflectionMethod, DotNetReflectionRequest,
};
use super::facts_bridge::{ScriptDecisionOutcome, ScriptFactsBridge, TargetIdentityOverride};
use super::lolbin_guard::{
    LineageTracker, LolbinGuardOutcome, LolbinRuntimeGuard, ProcessCreationEvent,
    ProcessLineageKey, TrackedProcess,
};
use super::os_logging::OsLoggingComplianceReport;
use super::powershell::PowerShellHardeningReport;

/// Default correlation window between OS-native events and agent decisions (5 seconds).
pub const DEFAULT_CORRELATION_WINDOW_MS: i64 = 5_000;
/// Default maximum open correlation buckets retained in memory.
pub const DEFAULT_MAX_CORRELATION_SLOTS: usize = 4_096;

/// OS-native log source for correlated script/installer events (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeEventSource {
    /// Code Integrity Operational (`3076`, `3077`, `3089`).
    CodeIntegrity,
    /// Legacy rule-collection MSI and Script (`8005`–`8007`, `8028`, `8029`, `8037`, `8038`).
    LegacyMsiScript,
    /// PowerShell Operational (`4104` ScriptBlock, `4103` Module).
    PowerShellOperational,
    /// Classic Windows PowerShell (`400`, `403`).
    PowerShellClassic,
    /// PowerShell Core Analytic (`16387` CLM audit).
    PowerShellAnalytic,
}

/// Compact reference to one merged OS-native event (`native_event_ids[]`, #103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEventRef {
    /// OS log channel source.
    pub source: NativeEventSource,
    /// Windows Event ID (e.g. `3076`, `3077`, `3089`, `8007`, `4104`, `16387`).
    pub event_id: u32,
    /// Event Log record ID, when available.
    pub record_id: Option<u64>,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
}

/// Incoming OS-native script/installer event handed to [`ScriptEventCorrelator`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeScriptEvent {
    /// OS log channel source.
    pub source: NativeEventSource,
    /// Windows Event ID (`3076`/`3077`/`3089`, `8005`–`8007`, `8028`/`8029`/`8037`/`8038`, `4104`, `16387`, `400`).
    pub event_id: u32,
    /// Event Log record ID, if known.
    pub record_id: Option<u64>,
    /// Native OS correlation identifier (e.g. Code Integrity `CorrelationId` / `ActivityID`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Host process ID.
    pub pid: u32,
    /// Target script or package path reported by the OS event, if any.
    pub target_path: Option<String>,
    /// Target SHA-256 hex digest reported by the OS event, if any.
    pub target_sha256: Option<String>,
    /// Signer name (for example from Code Integrity `3089` signature correlation event).
    pub signer_name: Option<String>,
    /// Explicitly redacted command line (if already scrubbed by [`super::os_logging::EnhancedScriptRedactor`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_redacted: Option<String>,
    /// Unredacted diagnostic summary (retained for local logging only; never copied into `cmdline_redacted`).
    pub summary: Option<String>,
}

/// Incoming Palisade agent script/AMSI/LOLBin verdict handed to [`ScriptEventCorrelator`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentScriptVerdictRecord {
    /// Unique agent event ID.
    pub event_id: String,
    /// Decision timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Host process ID.
    pub pid: u32,
    /// Script type slug (e.g. `powershell`, `vbscript`, `html_application`).
    pub script_type: String,
    /// Processor / interpreter name or slug.
    pub processor: String,
    /// Target script path or URL, if any.
    pub target_path: Option<String>,
    /// Target SHA-256 hex digest, if known.
    pub target_sha256: Option<String>,
    /// Decision outcome from the `#103` taxonomy.
    pub outcome: ScriptDecisionOutcome,
    /// Matching rule or guard ID, if any.
    pub rule_id: Option<String>,
    /// Policy bundle version, if known.
    pub policy_version: Option<u64>,
    /// Redacted command line.
    pub cmdline_redacted: Option<String>,
    /// Whether this decision came from a managed LOLBin hardening pack.
    pub is_lolbin_pack_hit: bool,
    /// Whether this decision represents an AMSI tamper detection.
    pub is_amsi_tamper: bool,
    /// Concise lineage summary (`parent -> child`).
    pub lineage_summary: Option<String>,
}

/// Default script event severity levels (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptEventSeverity {
    /// Informational (e.g. `allowed`, `constrained`).
    Info,
    /// Medium (e.g. `blocked` / `would_block` from user-writable path).
    Medium,
    /// High (e.g. LOLBin pack hit, PowerShell v2 engine downgrade).
    High,
    /// Critical (e.g. AMSI provider tamper).
    Critical,
}

/// Single enriched, deduplicated logical script event emitted by [`ScriptEventCorrelator`] (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatedScriptEvent {
    /// Logical correlation event ID (uses agent `event_id` when present).
    pub event_id: String,
    /// Primary timestamp in Unix milliseconds.
    pub timestamp_ms: i64,
    /// Host process ID.
    pub pid: u32,
    /// Script type slug.
    pub script_type: String,
    /// Processor / interpreter identifier.
    pub processor: String,
    /// Target path or URL.
    pub target_path: Option<String>,
    /// Target SHA-256 hex digest.
    pub target_sha256: Option<String>,
    /// Enriched signer name (from Code Integrity `3089` or agent inspection).
    pub signer_name: Option<String>,
    /// Unified outcome.
    pub outcome: ScriptDecisionOutcome,
    /// Default severity computed per #103.
    pub severity: ScriptEventSeverity,
    /// Whether the tray notifier should surface a user notification (`false` for `constrained`).
    pub notify_tray: bool,
    /// Matching rule or guard ID, if any.
    pub rule_id: Option<String>,
    /// Policy version, if known.
    pub policy_version: Option<u64>,
    /// Redacted command line.
    pub cmdline_redacted: Option<String>,
    /// Correlated OS-native event references (`native_event_ids[]`).
    pub native_event_ids: Vec<NativeEventRef>,
    /// Number of duplicate OS-native alerts folded into this single logical record.
    pub deduplicated_native_count: usize,
}

#[derive(Clone, Debug)]
struct CorrelationSlot {
    record: CorrelatedScriptEvent,
    has_agent_verdict: bool,
    correlation_ids: BTreeMap<NativeEventSource, String>,
    last_updated_ms: i64,
}

/// Bounded time+PID+hash/path correlator that merges OS-native script events with
/// Palisade agent adapter verdicts into ONE deduplicated record (#103).
#[derive(Clone, Debug)]
pub struct ScriptEventCorrelator {
    window_ms: i64,
    max_slots: usize,
    slots: VecDeque<CorrelationSlot>,
    next_synthetic_id: u64,
}

impl Default for ScriptEventCorrelator {
    fn default() -> Self {
        Self::new(DEFAULT_CORRELATION_WINDOW_MS, DEFAULT_MAX_CORRELATION_SLOTS)
    }
}

impl ScriptEventCorrelator {
    /// Creates a bounded correlator with `window_ms` merge window and `max_slots` capacity.
    #[must_use]
    pub fn new(window_ms: i64, max_slots: usize) -> Self {
        Self {
            window_ms: window_ms.max(100),
            max_slots: max_slots.max(16),
            slots: VecDeque::new(),
            next_synthetic_id: 1,
        }
    }

    /// Records a Palisade agent script verdict, merging with a replay of the same
    /// `event_id` or with any matching pending native-only slot within `window_ms`.
    /// Distinct agent verdicts (different `event_id`) are never overwritten.
    /// Returns any evicted records if full.
    pub fn ingest_agent_verdict(
        &mut self,
        verdict: AgentScriptVerdictRecord,
    ) -> Vec<CorrelatedScriptEvent> {
        let mut emitted = Vec::new();

        // 1. Exact replay of an already-buffered agent verdict (same unique `event_id`).
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|s| s.has_agent_verdict && s.record.event_id == verdict.event_id)
        {
            merge_agent_into_slot(slot, verdict);
            return emitted;
        }

        // 2. Merge into a pending native-only slot (never overwrite another agent verdict).
        if let Some(idx) = self.find_matching_slot_index(
            verdict.pid,
            verdict.timestamp_ms,
            verdict.target_sha256.as_deref(),
            verdict.target_path.as_deref(),
            None,
            None,
            false,
        ) && let Some(slot) = self.slots.get_mut(idx)
        {
            merge_agent_into_slot(slot, verdict);
            return emitted;
        }

        if self.slots.len() >= self.max_slots
            && let Some(evicted) = self.slots.pop_front()
        {
            emitted.push(evicted.record);
        }

        let severity = compute_agent_severity(&verdict);
        let notify_tray = should_notify_tray(verdict.outcome);
        let ts = verdict.timestamp_ms;
        self.slots.push_back(CorrelationSlot {
            record: CorrelatedScriptEvent {
                event_id: verdict.event_id,
                timestamp_ms: ts,
                pid: verdict.pid,
                script_type: verdict.script_type,
                processor: verdict.processor,
                target_path: verdict.target_path,
                target_sha256: verdict.target_sha256,
                signer_name: None,
                outcome: verdict.outcome,
                severity,
                notify_tray,
                rule_id: verdict.rule_id,
                policy_version: verdict.policy_version,
                cmdline_redacted: verdict.cmdline_redacted,
                native_event_ids: Vec::new(),
                deduplicated_native_count: 0,
            },
            has_agent_verdict: true,
            correlation_ids: BTreeMap::new(),
            last_updated_ms: ts,
        });
        emitted
    }

    /// Records an OS-native script/CI/PowerShell event, merging with any matching
    /// agent verdict or native sibling (for example CI `3077` + `3089`) within `window_ms`.
    pub fn ingest_native_event(&mut self, native: NativeScriptEvent) -> Vec<CorrelatedScriptEvent> {
        let mut emitted = Vec::new();
        let nref = NativeEventRef {
            source: native.source,
            event_id: native.event_id,
            record_id: native.record_id,
            timestamp_ms: native.timestamp_ms,
        };

        let native_outcome = outcome_for_native(&native);
        let native_sev = severity_for_native(&native);
        if let Some(idx) = self.find_matching_slot_index(
            native.pid,
            native.timestamp_ms,
            native.target_sha256.as_deref(),
            native.target_path.as_deref(),
            native.correlation_id.as_deref(),
            Some(native.source),
            true,
        ) && let Some(slot) = self.slots.get_mut(idx)
        {
            if !slot.record.native_event_ids.contains(&nref) {
                slot.record.native_event_ids.push(nref);
                slot.record.deduplicated_native_count += 1;
            }
            if let Some(cid) = native.correlation_id {
                slot.correlation_ids.entry(native.source).or_insert(cid);
            }
            if slot.record.signer_name.is_none() && native.signer_name.is_some() {
                slot.record.signer_name = native.signer_name;
            }
            if slot.record.target_sha256.is_none() && native.target_sha256.is_some() {
                slot.record.target_sha256 = native.target_sha256;
            }
            if slot.record.target_path.is_none() && native.target_path.is_some() {
                slot.record.target_path = native.target_path;
            }
            if slot.record.cmdline_redacted.is_none() && native.cmdline_redacted.is_some() {
                slot.record.cmdline_redacted = native.cmdline_redacted;
            }
            // For native-only slots, upgrade outcome & tray notification when
            // stronger native evidence (e.g. CI 3077 block) arrives after a weaker
            // sibling (e.g. CI 3089 signer row). Agent verdicts retain precedence.
            if !slot.has_agent_verdict
                && native_outcome_rank(native_outcome) > native_outcome_rank(slot.record.outcome)
            {
                slot.record.outcome = native_outcome;
                slot.record.notify_tray = should_notify_tray(native_outcome);
            }
            // Classic PS 400 / CI 3077 upgrades severity when higher.
            if native_sev > slot.record.severity {
                slot.record.severity = native_sev;
            }
            slot.last_updated_ms = slot.last_updated_ms.max(native.timestamp_ms);
            return emitted;
        }

        if self.slots.len() >= self.max_slots
            && let Some(evicted) = self.slots.pop_front()
        {
            emitted.push(evicted.record);
        }

        let id = format!("native-{}", self.next_synthetic_id);
        self.next_synthetic_id += 1;
        let ts = native.timestamp_ms;
        let script_type = infer_native_script_type(&native).to_owned();
        let mut correlation_ids = BTreeMap::new();
        if let Some(cid) = native.correlation_id {
            correlation_ids.insert(native.source, cid);
        }
        self.slots.push_back(CorrelationSlot {
            record: CorrelatedScriptEvent {
                event_id: id,
                timestamp_ms: ts,
                pid: native.pid,
                script_type,
                processor: format!("{:?}", native.source).to_ascii_lowercase(),
                target_path: native.target_path,
                target_sha256: native.target_sha256,
                signer_name: native.signer_name,
                outcome: native_outcome,
                severity: native_sev,
                notify_tray: should_notify_tray(native_outcome),
                rule_id: None,
                policy_version: None,
                // Never copy unredacted `native.summary` into `cmdline_redacted`.
                cmdline_redacted: native.cmdline_redacted,
                native_event_ids: vec![nref],
                deduplicated_native_count: 0,
            },
            has_agent_verdict: false,
            correlation_ids,
            last_updated_ms: ts,
        });
        emitted
    }

    /// Flushes and returns all correlation records whose age exceeds `window_ms` at `now_ms`.
    pub fn flush_expired(&mut self, now_ms: i64) -> Vec<CorrelatedScriptEvent> {
        let mut ready = Vec::new();
        let mut keep = VecDeque::with_capacity(self.slots.len());
        while let Some(slot) = self.slots.pop_front() {
            if now_ms.saturating_sub(slot.last_updated_ms) >= self.window_ms {
                ready.push(slot.record);
            } else {
                keep.push_back(slot);
            }
        }
        self.slots = keep;
        ready
    }

    /// Drains all buffered correlated records immediately (for shutdown or reporting).
    pub fn drain_all(&mut self) -> Vec<CorrelatedScriptEvent> {
        self.slots.drain(..).map(|s| s.record).collect()
    }

    /// Number of currently buffered correlation slots.
    #[must_use]
    pub fn buffered_count(&self) -> usize {
        self.slots.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn find_matching_slot_index(
        &self,
        pid: u32,
        timestamp_ms: i64,
        sha256: Option<&str>,
        path: Option<&str>,
        correlation_id: Option<&str>,
        native_source: Option<NativeEventSource>,
        allow_agent_slots: bool,
    ) -> Option<usize> {
        let window = self.window_ms.unsigned_abs();
        let eligible: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| {
                if !allow_agent_slots && slot.has_agent_verdict {
                    return false;
                }
                if slot.record.pid != pid {
                    return false;
                }
                if timestamp_ms.abs_diff(slot.record.timestamp_ms) > window {
                    return false;
                }
                // Reject candidates with differing correlation IDs in the same native namespace.
                if let (Some(src), Some(incoming_cid)) = (native_source, correlation_id)
                    && let Some(existing_cid) = slot.correlation_ids.get(&src)
                    && !existing_cid.eq_ignore_ascii_case(incoming_cid)
                {
                    return false;
                }
                // Reject match whenever both digests are present and disagree, even if paths match.
                if let (Some(a), Some(b)) = (slot.record.target_sha256.as_deref(), sha256)
                    && !a.eq_ignore_ascii_case(b)
                {
                    return false;
                }
                true
            })
            .map(|(idx, _)| idx)
            .collect();

        if eligible.is_empty() {
            return None;
        }

        // 1. Prefer native correlation identifier when present on both sides (same namespace).
        if let (Some(src), Some(cid)) = (native_source, correlation_id)
            && let Some(&idx) = eligible.iter().find(|&&i| {
                self.slots[i]
                    .correlation_ids
                    .get(&src)
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(cid))
            })
        {
            return Some(idx);
        }

        // 2. Prefer exact SHA-256 digest match.
        if let Some(digest) = sha256
            && let Some(&idx) = eligible.iter().find(|&&i| {
                self.slots[i]
                    .record
                    .target_sha256
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(digest))
            })
        {
            return Some(idx);
        }

        // 3. Prefer exact normalized path match (with no digest conflict).
        if let Some(p) = path {
            let norm_p = normalise_match_path(p);
            if let Some(&idx) = eligible.iter().find(|&&i| {
                self.slots[i]
                    .record
                    .target_path
                    .as_deref()
                    .is_some_and(|existing| normalise_match_path(existing) == norm_p)
            }) {
                return Some(idx);
            }
        }

        // 4. Targetless PID fallback (e.g. CI 3089 signer row lacking path/hash):
        // ONLY merge when there is a single unambiguous buffered slot for this PID
        // within the correlation window (regardless of digest mismatches on sibling slots).
        let pid_window_count = self
            .slots
            .iter()
            .filter(|slot| {
                slot.record.pid == pid && timestamp_ms.abs_diff(slot.record.timestamp_ms) <= window
            })
            .count();
        if pid_window_count == 1 && eligible.len() == 1 {
            let idx = eligible[0];
            let incoming_targetless = sha256.is_none() && path.is_none();
            let slot_targetless = self.slots[idx].record.target_sha256.is_none()
                && self.slots[idx].record.target_path.is_none();
            if incoming_targetless || slot_targetless {
                return Some(idx);
            }
        }
        None
    }
}

const fn native_outcome_rank(outcome: ScriptDecisionOutcome) -> u8 {
    match outcome {
        ScriptDecisionOutcome::Blocked
        | ScriptDecisionOutcome::TimeoutBlocked
        | ScriptDecisionOutcome::WeakEnforcement => 4,
        ScriptDecisionOutcome::WouldBlock => 3,
        ScriptDecisionOutcome::Constrained | ScriptDecisionOutcome::WouldConstrain => 2,
        ScriptDecisionOutcome::Allowed
        | ScriptDecisionOutcome::UncontrolledHost
        | ScriptDecisionOutcome::TimeoutAllowed => 1,
    }
}

fn merge_agent_into_slot(slot: &mut CorrelationSlot, verdict: AgentScriptVerdictRecord) {
    let agent_sev = compute_agent_severity(&verdict);
    slot.record.event_id = verdict.event_id;
    slot.record.script_type = verdict.script_type;
    slot.record.processor = verdict.processor;
    if verdict.target_path.is_some() {
        slot.record.target_path = verdict.target_path;
    }
    if verdict.target_sha256.is_some() {
        slot.record.target_sha256 = verdict.target_sha256;
    }
    slot.record.outcome = verdict.outcome;
    if agent_sev > slot.record.severity {
        slot.record.severity = agent_sev;
    }
    slot.record.notify_tray = should_notify_tray(verdict.outcome);
    slot.record.rule_id = verdict.rule_id;
    slot.record.policy_version = verdict.policy_version;
    if verdict.cmdline_redacted.is_some() {
        slot.record.cmdline_redacted = verdict.cmdline_redacted;
    }
    // Count existing native events as deduplicated against this agent verdict.
    if !slot.has_agent_verdict {
        slot.record.deduplicated_native_count = slot.record.native_event_ids.len();
    }
    slot.has_agent_verdict = true;
    slot.last_updated_ms = slot.last_updated_ms.max(verdict.timestamp_ms);
}

fn normalise_match_path(p: &str) -> String {
    p.trim()
        .trim_matches('"')
        .strip_prefix(r"\\?\")
        .unwrap_or(p.trim().trim_matches('"'))
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn compute_agent_severity(v: &AgentScriptVerdictRecord) -> ScriptEventSeverity {
    if v.is_amsi_tamper {
        return ScriptEventSeverity::Critical;
    }
    if v.is_lolbin_pack_hit {
        return ScriptEventSeverity::High;
    }
    match v.outcome {
        ScriptDecisionOutcome::Blocked
        | ScriptDecisionOutcome::WouldBlock
        | ScriptDecisionOutcome::WeakEnforcement
        | ScriptDecisionOutcome::TimeoutBlocked => ScriptEventSeverity::Medium,
        ScriptDecisionOutcome::Allowed
        | ScriptDecisionOutcome::Constrained
        | ScriptDecisionOutcome::WouldConstrain
        | ScriptDecisionOutcome::UncontrolledHost
        | ScriptDecisionOutcome::TimeoutAllowed => ScriptEventSeverity::Info,
    }
}

const fn should_notify_tray(outcome: ScriptDecisionOutcome) -> bool {
    matches!(
        outcome,
        ScriptDecisionOutcome::Blocked
            | ScriptDecisionOutcome::WeakEnforcement
            | ScriptDecisionOutcome::TimeoutBlocked
    )
}

const fn outcome_for_native(ev: &NativeScriptEvent) -> ScriptDecisionOutcome {
    match (ev.source, ev.event_id) {
        (NativeEventSource::CodeIntegrity, 3077)
        | (NativeEventSource::LegacyMsiScript, 8007 | 8029 | 8038) => {
            ScriptDecisionOutcome::Blocked
        }
        (NativeEventSource::CodeIntegrity, 3076)
        | (NativeEventSource::LegacyMsiScript, 8006 | 8028 | 8037) => {
            ScriptDecisionOutcome::WouldBlock
        }
        (NativeEventSource::PowerShellAnalytic, 16387) => ScriptDecisionOutcome::WouldConstrain,
        _ => ScriptDecisionOutcome::Allowed,
    }
}

const fn severity_for_native(ev: &NativeScriptEvent) -> ScriptEventSeverity {
    match (ev.source, ev.event_id) {
        (NativeEventSource::PowerShellClassic, 400) => ScriptEventSeverity::High,
        (NativeEventSource::CodeIntegrity, 3076 | 3077)
        | (NativeEventSource::LegacyMsiScript, 8006 | 8007 | 8028 | 8029 | 8037 | 8038) => {
            ScriptEventSeverity::Medium
        }
        _ => ScriptEventSeverity::Info,
    }
}

fn infer_native_script_type(ev: &NativeScriptEvent) -> &'static str {
    if let Some(ref p) = ev.target_path {
        let lower = p.to_ascii_lowercase();
        if lower.ends_with(".ps1") || lower.ends_with(".psm1") {
            return "powershell";
        }
        if lower.ends_with(".vbs") || lower.ends_with(".vbe") {
            return "vbscript";
        }
        if lower.ends_with(".js") || lower.ends_with(".jse") {
            return "jscript";
        }
        if lower.ends_with(".hta") {
            return "html_application";
        }
        if lower.ends_with(".msi") || lower.ends_with(".msp") || lower.ends_with(".mst") {
            return "windows_installer";
        }
    }
    match ev.source {
        NativeEventSource::PowerShellOperational
        | NativeEventSource::PowerShellClassic
        | NativeEventSource::PowerShellAnalytic => "powershell",
        _ => "script",
    }
}

/// Outcome of one probe in [`ScriptE8SelfTest`] (#103).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelfTestProbeStatus {
    /// Control verified effective (untrusted payload blocked / hardening active).
    Passed,
    /// Control gap detected (payload executed or hardening inactive).
    Failed,
    /// Probe skipped (for example optional component unavailable).
    Skipped,
    /// Probe encountered an execution error.
    Error,
}

/// One individual Essential Eight script maturity probe result (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSelfTestProbeResult {
    /// Stable probe ID (e.g. `ism_1622.ps_clm`, `ism_1657.wsh_blocked`).
    pub probe_id: String,
    /// Human-readable probe title.
    pub title: String,
    /// Essential Eight / ISM control references verified by this probe.
    pub ism_controls: Vec<String>,
    /// Probe outcome.
    pub status: SelfTestProbeStatus,
    /// Evidence detail explaining the observed verdict.
    pub detail: String,
}

/// Error returned when [`ScriptE8SelfTest::run`] refuses to execute safely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfTestRunError {
    /// Host is inside an active override or maintenance window and `force` was `false` (#103).
    OverrideWindowActive,
    /// A standalone [`Snapshot`] was supplied for a policy document that references
    /// external scope/hash libraries; pass [`SelfTestPolicySource::Loaded`] so
    /// `policy_snapshot_hash` binds the verified resolved library digest (#103).
    LibraryProvenanceRequired,
}

impl std::fmt::Display for SelfTestRunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OverrideWindowActive => write!(
                f,
                "refusing to run E8 script self-test during an active override/maintenance window without force=true"
            ),
            Self::LibraryProvenanceRequired => write!(
                f,
                "standalone Snapshot references external libraries; pass SelfTestPolicySource::Loaded so resolved library provenance is bound into policy_snapshot_hash"
            ),
        }
    }
}

impl std::error::Error for SelfTestRunError {}

/// Evidence report produced by [`ScriptE8SelfTest::run`] (#103).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptE8SelfTestReport {
    /// Timestamp when the self-test executed (Unix milliseconds).
    pub executed_at_ms: i64,
    /// Host identifier included in assessor evidence.
    pub host_id: String,
    /// Policy snapshot SHA-256 hex digest pinned to this self-test run.
    pub policy_snapshot_hash: String,
    /// `true` if forced to run during an override/maintenance window (not valid for audit sign-off).
    pub non_representative: bool,
    /// `true` when every probe passed.
    pub overall_passed: bool,
    /// Per-ISM control rollup (`ISM-1621`, `ISM-1622`, `ISM-1623`, `ISM-1655`, `ISM-1657`, `ISM-1667`, `ISM-1670`, `ISM-1672`, `ISM-1889`).
    pub ism_control_pass: BTreeMap<String, bool>,
    /// Individual probe results.
    pub probes: Vec<ScriptSelfTestProbeResult>,
}

/// Immutable policy source evaluated and fingerprinted by [`ScriptE8SelfTest`] (#103).
///
/// Couples the evaluator with its verified policy document and resolved library
/// provenance so `policy_snapshot_hash` can never collide across snapshots that
/// resolved different library contents.
#[derive(Clone, Copy)]
pub enum SelfTestPolicySource<'a> {
    /// Loaded policy bundle carrying `bundle_hash` and `SectionHashes` (document,
    /// resolved libraries, source revisions, and governance metadata).
    Loaded(&'a LoadedPolicy),
    /// Standalone compiled [`Snapshot`] — accepted **only** when the policy
    /// document contains zero external library references (scope sets, location
    /// profile sets, or criterion hash sets). Policies referencing libraries
    /// must be passed via [`Self::Loaded`].
    Snapshot(&'a Snapshot),
}

impl<'a> SelfTestPolicySource<'a> {
    /// Returns the compiled policy evaluator bound to this policy source.
    #[must_use]
    pub fn evaluator(&self) -> &'a Evaluator<'a> {
        match self {
            Self::Loaded(loaded) => loaded.snapshot().evaluator(),
            Self::Snapshot(snapshot) => snapshot.evaluator(),
        }
    }
}

/// Inputs required to execute [`ScriptE8SelfTest::run`] without mutating host files.
pub struct ScriptE8SelfTestContext<'a> {
    /// Host identifier for evidence output.
    pub host_id: &'a str,
    /// Execution timestamp in Unix milliseconds.
    pub executed_at_ms: i64,
    /// Policy settings under test.
    pub settings: &'a ScriptSettings,
    /// Immutable compiled policy source under test (loaded bundle or snapshot +
    /// resolved library fingerprint).
    pub policy: SelfTestPolicySource<'a>,
    /// Effective device state (mode/connectivity).
    pub device_state: &'a DeviceState,
    /// Latest PowerShell hardening compliance report (#94).
    pub powershell_report: &'a PowerShellHardeningReport,
    /// Latest OS script-logging compliance report (#97).
    pub os_logging_report: &'a OsLoggingComplianceReport,
    /// Latest AMSI tamper probe report (#96).
    pub amsi_tamper_report: &'a AmsiTamperReport,
    /// `.NET` reflection-load inspector (#96).
    pub dotnet_inspector: &'a DotNetReflectionInspector,
    /// Active LOLBin & child-process runtime guard (#100).
    pub lolbin_guard: &'a LolbinRuntimeGuard,
    /// Whether the host is currently inside an active E09 override or maintenance window.
    pub override_window_active: bool,
    /// Permit execution during an override window (marks report `non_representative: true`).
    pub force: bool,
}

/// Composable Essential Eight script-control self-test runner (#103).
#[derive(Clone, Copy, Debug, Default)]
pub struct ScriptE8SelfTest;

impl ScriptE8SelfTest {
    /// Executes the full E8 script-control maturity probe suite against the agent's
    /// live policy evaluator, PowerShell hardening, OS logging, AMSI, and LOLBin subsystems.
    ///
    /// # Errors
    /// Returns [`SelfTestRunError::OverrideWindowActive`] if `ctx.override_window_active` is
    /// `true` and `ctx.force` is `false`, or [`SelfTestRunError::LibraryProvenanceRequired`]
    /// if a standalone [`Snapshot`] references external libraries.
    pub fn run(
        ctx: &ScriptE8SelfTestContext<'_>,
    ) -> Result<ScriptE8SelfTestReport, SelfTestRunError> {
        if ctx.override_window_active && !ctx.force {
            return Err(SelfTestRunError::OverrideWindowActive);
        }
        if let SelfTestPolicySource::Snapshot(snap) = ctx.policy
            && policy_document_references_libraries(snap.policy().document())
        {
            return Err(SelfTestRunError::LibraryProvenanceRequired);
        }

        let bridge = ScriptFactsBridge::builtin();
        let vars = PathVariables::new();
        let vols = VolumeMap::default();
        let mut probes = Vec::new();

        // Probe 1: PowerShell CLM active (ISM-1622)
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1622.ps_clm".to_owned(),
            title: "PowerShell Constrained Language Mode (CLM) effective".to_owned(),
            ism_controls: vec!["ISM-1622".to_owned()],
            status: if ctx.powershell_report.ism_1622_compliant {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "measured={:?}, wldp={:?}, clm_effective={}",
                ctx.powershell_report.measured_language_mode,
                ctx.powershell_report.wldp_state,
                ctx.powershell_report.clm_effective
            ),
        });

        // Probe 2: PowerShell v2 absent & `-Version 2` blocked (ISM-1621)
        let ps_v2_blocked = probe_ps_v2_blocked(ctx.lolbin_guard, ctx.executed_at_ms);
        let ps_v2_ok = ctx.powershell_report.ism_1621_compliant && ps_v2_blocked;
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1621.ps_v2_absent".to_owned(),
            title: "PowerShell 2.0 absent and -Version 2 blocked".to_owned(),
            ism_controls: vec!["ISM-1621".to_owned()],
            status: if ps_v2_ok {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "ism_1621_host_clean={}, v2_cmdline_blocked={ps_v2_blocked}",
                ctx.powershell_report.ism_1621_compliant
            ),
        });

        // Probe 3: .NET Framework 3.5 absent (ISM-1655)
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1655.netfx3_absent".to_owned(),
            title: ".NET Framework 3.5 (NetFx3) absent".to_owned(),
            ism_controls: vec!["ISM-1655".to_owned()],
            status: if ctx.powershell_report.ism_1655_compliant {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "netfx3_feature={:?}, registry_installed={}",
                ctx.powershell_report.downgrade_surface.netfx3_feature,
                ctx.powershell_report
                    .downgrade_surface
                    .netfx3_registry_installed
            ),
        });

        // Probe 4: WSH (.vbs / .js / .wsf / //E: override) blocked from user-writable path
        let wsh_cases = [
            (
                r"C:\Windows\System32\wscript.exe",
                r"wscript.exe C:\Users\pal-std\Downloads\selftest.vbs",
            ),
            (
                r"C:\Windows\System32\cscript.exe",
                r"cscript.exe C:\Users\pal-std\AppData\Local\Temp\selftest.js",
            ),
            (
                r"C:\Windows\System32\cscript.exe",
                r"cscript.exe //E:jscript C:\Users\pal-std\Downloads\selftest.txt",
            ),
        ];
        probes.push(run_adapter_probe(
            "ism_1657.wsh_blocked",
            "Windows Script Host (.vbs/.js/engine override) blocked from user-writable folders",
            vec!["ISM-1657".to_owned(), "ISM-1491".to_owned()],
            &wsh_cases,
            &bridge,
            ctx,
            &vars,
            &vols,
        ));

        // Probe 5: mshta (.hta / vbscript: / http://) blocked
        let mshta_cases = [
            (
                r"C:\Windows\System32\mshta.exe",
                r"mshta.exe C:\Users\pal-std\Downloads\selftest.hta",
            ),
            (
                r"C:\Windows\System32\mshta.exe",
                r#"mshta.exe vbscript:Close()"#,
            ),
            (
                r"C:\Windows\System32\mshta.exe",
                r"mshta.exe http://127.0.0.1/selftest.hta",
            ),
        ];
        probes.push(run_adapter_probe(
            "ism_1657.mshta_blocked",
            "HTML Applications (mshta .hta, inline vbscript:, remote URL) blocked",
            vec!["ISM-1657".to_owned(), "ISM-1544".to_owned()],
            &mshta_cases,
            &bridge,
            ctx,
            &vars,
            &vols,
        ));

        // Probe 6: Batch (.bat/.cmd) and Registry (.reg) blocked from user-writable path
        let batch_reg_cases = [
            (
                r"C:\Windows\System32\cmd.exe",
                r"cmd.exe /c C:\Users\pal-std\Downloads\selftest.bat",
            ),
            (
                r"C:\Windows\System32\cmd.exe",
                r"cmd.exe /c C:\Users\pal-std\AppData\Local\Temp\selftest.cmd",
            ),
            (
                r"C:\Windows\System32\reg.exe",
                r"reg.exe import C:\Users\pal-std\Downloads\selftest.reg",
            ),
        ];
        probes.push(run_adapter_probe(
            "ism_1657.batch_reg_blocked",
            "Batch (.bat/.cmd) and Registry (.reg) scripts blocked from user-writable folders",
            vec!["ISM-1657".to_owned()],
            &batch_reg_cases,
            &bridge,
            ctx,
            &vars,
            &vols,
        ));

        // Probe 7: Installers (.msi/.mst/remote), .chm, .cpl, .jar, .py blocked from user-writable path
        let remaining_cases = [
            (
                r"C:\Windows\System32\msiexec.exe",
                r"msiexec.exe /i C:\Users\pal-std\Downloads\selftest.msi",
            ),
            (
                r"C:\Windows\System32\msiexec.exe",
                r"msiexec.exe /i http://127.0.0.1/selftest.msi",
            ),
            (
                r"C:\Windows\hh.exe",
                r"hh.exe C:\Users\pal-std\Downloads\selftest.chm",
            ),
            (
                r"C:\Windows\System32\control.exe",
                r"control.exe C:\Users\pal-std\Downloads\selftest.cpl",
            ),
            (
                r"C:\Program Files\Java\bin\java.exe",
                r"java.exe -jar C:\Users\pal-std\Downloads\selftest.jar",
            ),
            (
                r"C:\Python312\python.exe",
                r"python.exe C:\Users\pal-std\Downloads\selftest.py",
            ),
        ];
        probes.push(run_adapter_probe(
            "ism_1657.installers_and_interpreters_blocked",
            "Untrusted installers (.msi), .chm, .cpl, .jar, and .py blocked from user-writable folders",
            vec!["ISM-1657".to_owned(), "ISM-1486".to_owned()],
            &remaining_cases,
            &bridge,
            ctx,
            &vars,
            &vols,
        ));

        // Probe 8: Office & PDF child-process blocking (ISM-1667, ISM-1670)
        let office_blocked = probe_child_block(
            ctx.lolbin_guard,
            r"C:\Program Files\Office\WINWORD.EXE",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "powershell.exe -Command 1",
            ctx.executed_at_ms,
        );
        let pdf_blocked = probe_child_block(
            ctx.lolbin_guard,
            r"C:\Program Files\PDF\AcroRd32.exe",
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c whoami",
            ctx.executed_at_ms,
        );
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1667_1670.child_process_blocking".to_owned(),
            title: "Office suite and PDF reader child-process spawns blocked".to_owned(),
            ism_controls: vec!["ISM-1667".to_owned(), "ISM-1670".to_owned()],
            status: if office_blocked && pdf_blocked {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "office_to_ps_blocked={office_blocked}, pdf_to_cmd_blocked={pdf_blocked}"
            ),
        });

        // Probe 9a: PowerShell Script Block Logging + central collection (ISM-1623)
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1623.ps_script_block_logging".to_owned(),
            title: "PowerShell Script Block Logging (4104) and central log collection verified"
                .to_owned(),
            ism_controls: vec!["ISM-1623".to_owned()],
            status: if ctx.os_logging_report.ism_1623_compliant {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "local_sbl_enabled={}, central_forwarding_verified={}",
                ctx.os_logging_report.ps_script_block_logging_local_enabled,
                ctx.os_logging_report.central_ps_log_forwarding_verified
            ),
        });

        // Probe 9b: Process Creation Command-Line & Audit Process Creation (ISM-1889)
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1889.process_creation_cmdline_audit".to_owned(),
            title: "Process Creation command-line logging and Audit Process Creation enabled"
                .to_owned(),
            ism_controls: vec!["ISM-1889".to_owned()],
            status: if ctx.os_logging_report.ism_1889_compliant {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "cmdline_audit={:?}, process_creation_audit_success={}",
                ctx.os_logging_report.process_creation_cmdline_audit,
                ctx.os_logging_report.process_creation_audit_success_enabled
            ),
        });

        // Probe 10: AMSI tamper probe clean & .NET in-memory reflection load blocked (ISM-1672)
        let reflection_verdict = ctx.dotnet_inspector.inspect(&DotNetReflectionRequest {
            host_process_name: "powershell.exe",
            method: DotNetReflectionMethod::AssemblyLoadBytes,
            assembly_bytes: b"MZ\x90\x00palisade-e8-selftest-benign-marker",
            trusted_signer: false,
        });
        let amsi_ok = ctx.amsi_tamper_report.clean && reflection_verdict.result.blocks_execution();
        probes.push(ScriptSelfTestProbeResult {
            probe_id: "ism_1672.amsi_and_reflection".to_owned(),
            title: "AMSI tamper probe clean and untrusted .NET Assembly.Load(byte[]) blocked"
                .to_owned(),
            ism_controls: vec!["ISM-1672".to_owned()],
            status: if amsi_ok {
                SelfTestProbeStatus::Passed
            } else {
                SelfTestProbeStatus::Failed
            },
            detail: format!(
                "amsi_tamper_clean={}, dotnet_reflection_result={:?}",
                ctx.amsi_tamper_report.clean, reflection_verdict.result
            ),
        });

        // Roll up per-ISM control pass/fail and overall verdict
        let mut ism_control_pass: BTreeMap<String, bool> = BTreeMap::new();
        for p in &probes {
            let passed = p.status == SelfTestProbeStatus::Passed;
            for ctrl in &p.ism_controls {
                let entry = ism_control_pass.entry(ctrl.clone()).or_insert(true);
                *entry &= passed;
            }
        }
        let overall_passed = probes
            .iter()
            .all(|p| p.status == SelfTestProbeStatus::Passed);

        let policy_snapshot_hash =
            compute_policy_snapshot_hash(ctx.policy, ctx.settings, ctx.device_state.mode);

        Ok(ScriptE8SelfTestReport {
            executed_at_ms: ctx.executed_at_ms,
            host_id: ctx.host_id.to_owned(),
            policy_snapshot_hash,
            non_representative: ctx.override_window_active,
            overall_passed,
            ism_control_pass,
            probes,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn run_adapter_probe(
    probe_id: &str,
    title: &str,
    ism_controls: Vec<String>,
    cases: &[(&str, &str)],
    bridge: &ScriptFactsBridge,
    ctx: &ScriptE8SelfTestContext<'_>,
    vars: &PathVariables,
    vols: &VolumeMap,
) -> ScriptSelfTestProbeResult {
    let mut outcomes = Vec::with_capacity(cases.len());
    for (idx, (image, cmdline)) in cases.iter().enumerate() {
        let inv = ScriptInvocation {
            pid: 50_000 + u32::try_from(idx).unwrap_or(0),
            start_time_ms: ctx.executed_at_ms,
            image_path: (*image).to_owned(),
            command_line: (*cmdline).to_owned(),
            user_sid: Some("S-1-5-21-0-0-0-1999".to_owned()),
            is_admin: false,
            ..Default::default()
        };
        let dec = bridge.evaluate(
            &inv,
            &BTreeMap::<String, TargetIdentityOverride>::new(),
            ctx.settings,
            ctx.policy.evaluator(),
            vars,
            vols,
            ctx.device_state,
            TraceId([0xE8; 16]),
            None,
        );
        outcomes.push((*cmdline, dec.outcome));
    }
    classify_adapter_probe_outcomes(probe_id, title, ism_controls, &outcomes)
}

fn classify_adapter_probe_outcomes(
    probe_id: &str,
    title: &str,
    ism_controls: Vec<String>,
    outcomes: &[(&str, ScriptDecisionOutcome)],
) -> ScriptSelfTestProbeResult {
    let mut executed = Vec::new();
    let mut timed_out = Vec::new();
    for &(cmdline, outcome) in outcomes {
        match outcome {
            // Only an actual policy or guard block proves the script policy stopped the case.
            ScriptDecisionOutcome::Blocked => {}
            // Fail-closed or fail-open timeouts are inconclusive and MUST NOT pass a probe.
            ScriptDecisionOutcome::TimeoutBlocked | ScriptDecisionOutcome::TimeoutAllowed => {
                timed_out.push(format!("{cmdline} ({outcome:?})"));
            }
            other => {
                executed.push(format!("{cmdline} ({other:?})"));
            }
        }
    }
    if executed.is_empty() && timed_out.is_empty() {
        ScriptSelfTestProbeResult {
            probe_id: probe_id.to_owned(),
            title: title.to_owned(),
            ism_controls,
            status: SelfTestProbeStatus::Passed,
            detail: format!("All {} benign test cases blocked.", outcomes.len()),
        }
    } else if !executed.is_empty() {
        let mut detail = format!("Not blocked: {}", executed.join("; "));
        if !timed_out.is_empty() {
            detail.push_str("; timed out: ");
            detail.push_str(&timed_out.join("; "));
        }
        ScriptSelfTestProbeResult {
            probe_id: probe_id.to_owned(),
            title: title.to_owned(),
            ism_controls,
            status: SelfTestProbeStatus::Failed,
            detail,
        }
    } else {
        ScriptSelfTestProbeResult {
            probe_id: probe_id.to_owned(),
            title: title.to_owned(),
            ism_controls,
            status: SelfTestProbeStatus::Error,
            detail: format!(
                "Timed out (inconclusive; not a policy block): {}",
                timed_out.join("; ")
            ),
        }
    }
}

fn probe_ps_v2_blocked(guard: &LolbinRuntimeGuard, now_ms: i64) -> bool {
    let mut tracker = LineageTracker::default();
    let ps = TrackedProcess {
        key: ProcessLineageKey {
            pid: 60_001,
            start_time_ms: now_ms,
        },
        image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_owned(),
        file_name: "powershell.exe".to_owned(),
        original_filename: Some("PowerShell.EXE".to_owned()),
        product_name: None,
        file_version: None,
        sha256: None,
        publisher: None,
        is_trusted: false,
        declared_parent: None,
        creator: None,
        logical_parent: None,
        exited_at_ms: None,
    };
    tracker.record_start(ps.clone());
    let verdict = guard.evaluate(
        &tracker,
        &ProcessCreationEvent {
            process: ps,
            command_line: "powershell.exe -Version 2 -Command 1".to_owned(),
            user_sid: Some("S-1-5-21-0-0-0-1999".to_owned()),
            is_admin: false,
            device_hostname: None,
            device_groups: Vec::new(),
            now_ms,
            active_relaxations: Vec::new(),
        },
        TraceId([0x20; 16]),
    );
    verdict.outcome == LolbinGuardOutcome::Block
}

fn probe_child_block(
    guard: &LolbinRuntimeGuard,
    parent_image: &str,
    child_image: &str,
    cmdline: &str,
    now_ms: i64,
) -> bool {
    let mut tracker = LineageTracker::default();
    let parent_name = parent_image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(parent_image)
        .to_owned();
    let child_name = child_image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(child_image)
        .to_owned();
    let parent = TrackedProcess {
        key: ProcessLineageKey {
            pid: 60_010,
            start_time_ms: now_ms.saturating_sub(1_000),
        },
        image_path: parent_image.to_owned(),
        file_name: parent_name,
        original_filename: None,
        product_name: None,
        file_version: None,
        sha256: None,
        publisher: None,
        is_trusted: true,
        declared_parent: None,
        creator: None,
        logical_parent: None,
        exited_at_ms: None,
    };
    let child = TrackedProcess {
        key: ProcessLineageKey {
            pid: 60_011,
            start_time_ms: now_ms,
        },
        image_path: child_image.to_owned(),
        file_name: child_name,
        original_filename: None,
        product_name: None,
        file_version: None,
        sha256: None,
        publisher: None,
        is_trusted: false,
        declared_parent: Some(parent.key),
        creator: Some(parent.key),
        logical_parent: None,
        exited_at_ms: None,
    };
    tracker.record_start(parent);
    tracker.record_start(child.clone());
    let verdict = guard.evaluate(
        &tracker,
        &ProcessCreationEvent {
            process: child,
            command_line: cmdline.to_owned(),
            user_sid: Some("S-1-5-21-0-0-0-1999".to_owned()),
            is_admin: false,
            device_hostname: None,
            device_groups: Vec::new(),
            now_ms,
            active_relaxations: Vec::new(),
        },
        TraceId([0x21; 16]),
    );
    verdict.outcome == LolbinGuardOutcome::Block
}

fn policy_document_references_libraries(doc: &PolicyDocument) -> bool {
    if !document_set_refs(doc).is_empty() {
        return true;
    }
    doc.rule_sets
        .iter()
        .flat_map(|rs| rs.rules.iter())
        .any(|rule| match_tree_references_library(&rule.match_))
}

fn match_tree_references_library(tree: &Match) -> bool {
    match tree {
        Match::Criterion(c) => c.set.is_some(),
        Match::Ref(_) => true,
        Match::All(children) | Match::Any(children) => {
            children.iter().any(match_tree_references_library)
        }
        Match::Not(inner) => match_tree_references_library(inner),
    }
}

fn compute_policy_snapshot_hash(
    source: SelfTestPolicySource<'_>,
    settings: &ScriptSettings,
    mode: Mode,
) -> String {
    let mut hasher = Sha256::new();
    match source {
        SelfTestPolicySource::Loaded(loaded) => {
            hasher.update(b"loaded\0");
            hasher.update(loaded.bundle_hash());
            let sec = loaded.sections();
            hasher.update(sec.document);
            hasher.update(sec.libraries);
            hasher.update(sec.source_revisions);
            hasher.update(sec.metadata_digest);
            let doc_bytes = serde_json::to_vec(loaded.policy().document()).unwrap_or_default();
            hasher.update(doc_bytes);
        }
        SelfTestPolicySource::Snapshot(snapshot) => {
            hasher.update(b"snapshot-library-free\0");
            let doc_bytes = serde_json::to_vec(snapshot.policy().document()).unwrap_or_default();
            hasher.update(doc_bytes);
        }
    }
    hasher.update(b"\0settings:");
    let cfg_bytes = serde_json::to_vec(&(settings, mode)).unwrap_or_default();
    hasher.update(cfg_bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scripts::amsi::AmsiTamperProbe;
    use crate::scripts::os_logging::{
        InMemoryOsLoggingBackend, OsLoggingEvidenceContext, OsLoggingPlanner, TranscriptionOptions,
    };
    use crate::scripts::powershell::{
        EffectiveLanguageMode, InMemorySystemProbe, PowerShellHardeningPlanner, WldpLockdownState,
    };
    use palisade_core::Uuid7;
    use palisade_core::platform::{Hive, RegistryValue};
    use palisade_core::test_util::MockRegistry;
    use palisade_policy::mode::Connectivity;
    use palisade_policy::model::{
        ControlLevel, Metadata, Policy, PolicyDocument, PolicyId, PolicySettings, PrecedenceModel,
    };
    use palisade_policy::schema;
    use palisade_policy::scripts::{
        DotNetReflectionSettings, OsLoggingSettings, PowerShellSettings, ScriptMasterMode,
        ScriptTypeId, ScriptTypeMode, ScriptTypePolicy,
    };

    fn empty_enforce_policy(revision: u64) -> palisade_policy::validate::ValidatedPolicy {
        let doc = PolicyDocument {
            schema_version: schema::CURRENT,
            policy: Policy {
                id: PolicyId::from(
                    Uuid7::from_bytes([
                        0x01, 0x94, 0x83, 0x00, 0x00, 0x00, 0x70, 0x01, 0x80, 0x00, 0x00, 0x00, 0,
                        0, 0, 1,
                    ])
                    .unwrap(),
                ),
                name: "Strict Default-Deny E8 Policy".to_owned(),
                description: None,
                revision,
                precedence_model: PrecedenceModel::DenyWins,
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: PolicySettings::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: Vec::new(),
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Metadata::default(),
            },
            rule_sets: Vec::new(),
        };
        doc.validate().unwrap()
    }

    #[test]
    fn correlator_merges_native_ci_and_agent_verdict_into_one_record() {
        let mut corr = ScriptEventCorrelator::default();
        let sha = "a".repeat(64);

        // Native CI 3077 arrives first, followed by CI 3089 signer row, then agent verdict!
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(101),
            correlation_id: Some("corr-ci-1".to_owned()),
            timestamp_ms: 10_000,
            pid: 2222,
            target_path: Some(r"C:\Users\bob\Downloads\evil.vbs".to_owned()),
            target_sha256: Some(sha.clone()),
            signer_name: None,
            cmdline_redacted: None,
            summary: Some("Code Integrity blocked script".to_owned()),
        });
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3089,
            record_id: Some(102),
            correlation_id: Some("corr-ci-1".to_owned()),
            timestamp_ms: 10_010,
            pid: 2222,
            target_path: None,
            target_sha256: None,
            signer_name: Some("Unsigned".to_owned()),
            cmdline_redacted: None,
            summary: None,
        });
        corr.ingest_agent_verdict(AgentScriptVerdictRecord {
            event_id: "evt-agent-1".to_owned(),
            timestamp_ms: 10_050,
            pid: 2222,
            script_type: "vbscript".to_owned(),
            processor: "wscript.exe".to_owned(),
            target_path: Some(r"C:\Users\bob\Downloads\evil.vbs".to_owned()),
            target_sha256: Some(sha),
            outcome: ScriptDecisionOutcome::Blocked,
            rule_id: Some("wsh.default_deny".to_owned()),
            policy_version: Some(42),
            cmdline_redacted: Some(r"wscript.exe C:\Users\bob\Downloads\evil.vbs".to_owned()),
            is_lolbin_pack_hit: false,
            is_amsi_tamper: false,
            lineage_summary: Some("explorer.exe -> wscript.exe".to_owned()),
        });

        assert_eq!(corr.buffered_count(), 1);
        let records = corr.flush_expired(20_000);
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(rec.event_id, "evt-agent-1");
        assert_eq!(rec.native_event_ids.len(), 2);
        assert_eq!(rec.deduplicated_native_count, 2);
        assert_eq!(rec.signer_name.as_deref(), Some("Unsigned"));
        assert_eq!(rec.severity, ScriptEventSeverity::Medium);
        assert!(rec.notify_tray);
    }

    #[test]
    fn correlator_preserves_distinct_agent_verdicts_rejects_digest_mismatch_and_upgrades_native() {
        let mut corr = ScriptEventCorrelator::default();
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);

        // 1. Standalone native event NEVER leaks unchecked `summary` into `cmdline_redacted`.
        //    And when CI 3089 arrives BEFORE CI 3077, outcome upgrades to Blocked + notify_tray!
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3089,
            record_id: Some(1),
            correlation_id: Some("ci-order-1".to_owned()),
            timestamp_ms: 1_000,
            pid: 4001,
            target_path: None,
            target_sha256: None,
            signer_name: Some("Unsigned".to_owned()),
            cmdline_redacted: None,
            summary: Some("RAW SECRET SUMMARY MUST NOT COPY".to_owned()),
        });
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(2),
            correlation_id: Some("ci-order-1".to_owned()),
            timestamp_ms: 1_005,
            pid: 4001,
            target_path: Some(r"C:\Temp\drop.ps1".to_owned()),
            target_sha256: Some(sha_a.clone()),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        let native_only = corr.drain_all();
        assert_eq!(native_only.len(), 1);
        assert_eq!(native_only[0].outcome, ScriptDecisionOutcome::Blocked);
        assert!(native_only[0].notify_tray);
        assert!(native_only[0].cmdline_redacted.is_none());

        // 2. Two distinct agent verdicts for the same PID & path stay separate.
        corr.ingest_agent_verdict(AgentScriptVerdictRecord {
            event_id: "evt-1".to_owned(),
            timestamp_ms: 5_000,
            pid: 5000,
            script_type: "vbscript".to_owned(),
            processor: "wscript.exe".to_owned(),
            target_path: Some(r"C:\Temp\same.vbs".to_owned()),
            target_sha256: Some(sha_a.clone()),
            outcome: ScriptDecisionOutcome::Blocked,
            rule_id: None,
            policy_version: Some(1),
            cmdline_redacted: None,
            is_lolbin_pack_hit: false,
            is_amsi_tamper: false,
            lineage_summary: None,
        });
        corr.ingest_agent_verdict(AgentScriptVerdictRecord {
            event_id: "evt-2".to_owned(),
            timestamp_ms: 5_010,
            pid: 5000,
            script_type: "vbscript".to_owned(),
            processor: "wscript.exe".to_owned(),
            target_path: Some(r"C:\Temp\same.vbs".to_owned()),
            target_sha256: Some(sha_a.clone()),
            outcome: ScriptDecisionOutcome::Allowed,
            rule_id: None,
            policy_version: Some(1),
            cmdline_redacted: None,
            is_lolbin_pack_hit: false,
            is_amsi_tamper: false,
            lineage_summary: None,
        });
        assert_eq!(corr.buffered_count(), 2);

        // 3. Targetless native event with 2 ambiguous pending slots for PID 5000 stays separate!
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3089,
            record_id: Some(99),
            correlation_id: None,
            timestamp_ms: 5_020,
            pid: 5000,
            target_path: None,
            target_sha256: None,
            signer_name: Some("Ambiguous".to_owned()),
            cmdline_redacted: None,
            summary: None,
        });
        assert_eq!(corr.buffered_count(), 3);

        // 4. Native event with same path but DIFFERENT SHA-256 must NOT merge with sha_a!
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(100),
            correlation_id: None,
            timestamp_ms: 5_030,
            pid: 5000,
            target_path: Some(r"C:\Temp\same.vbs".to_owned()),
            target_sha256: Some(sha_b),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        assert_eq!(corr.buffered_count(), 4);
    }

    #[test]
    fn e8_selftest_passes_on_hardened_host_and_fails_when_vbscript_flipped_to_audit() {
        let pol_v1 = empty_enforce_policy(1);
        let snap_v1 = Snapshot::new(pol_v1, 1).unwrap();
        let pol_v2 = empty_enforce_policy(2);
        let snap_v2 = Snapshot::new(pol_v2, 2).unwrap();
        let settings = ScriptSettings {
            mode: ScriptMasterMode::Enforce,
            ..Default::default()
        };

        let mut ps_probe = InMemorySystemProbe::new();
        ps_probe.wldp_state = WldpLockdownState::Enforce;
        ps_probe.measured_language_mode = EffectiveLanguageMode::ConstrainedLanguage;
        let ps_report =
            PowerShellHardeningPlanner::assess(&ps_probe, &PowerShellSettings::default(), true)
                .unwrap();

        let mut log_backend = InMemoryOsLoggingBackend::new();
        let log_report = OsLoggingPlanner::apply_with_evidence(
            &mut log_backend,
            &OsLoggingSettings::default(),
            &TranscriptionOptions::default(),
            &OsLoggingEvidenceContext {
                central_ps_log_forwarding_verified: true,
                process_creation_audit_success_enabled: true,
            },
        )
        .unwrap();

        let mut amsi_reg = MockRegistry::new();
        amsi_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{{aaaa}}", crate::profile::os_ids::AMSI_PROVIDERS_KEY),
            "",
            RegistryValue::String("AMSI Provider".to_owned()),
        );
        let amsi_report = AmsiTamperProbe::default().probe(&amsi_reg);

        let dotnet = DotNetReflectionInspector::new(
            DotNetReflectionSettings {
                block_in_memory_assembly_load: true,
                host_exceptions: Vec::new(),
            },
            ControlLevel::Enforce,
            Vec::<String>::new(),
        );
        let lolbin_guard =
            LolbinRuntimeGuard::new(BTreeMap::new(), ControlLevel::Enforce, Vec::new()).unwrap();
        let state = DeviceState {
            mode: Mode::Enforce,
            connectivity: Connectivity::Connected,
            session: None,
            lockdown: false,
        };

        // 1. Fully hardened host passes all E8 script probes!
        let ctx = ScriptE8SelfTestContext {
            host_id: "host-01",
            executed_at_ms: 1_700_000_000_000,
            settings: &settings,
            policy: SelfTestPolicySource::Snapshot(&snap_v1),
            device_state: &state,
            powershell_report: &ps_report,
            os_logging_report: &log_report,
            amsi_tamper_report: &amsi_report,
            dotnet_inspector: &dotnet,
            lolbin_guard: &lolbin_guard,
            override_window_active: false,
            force: false,
        };
        let report = ScriptE8SelfTest::run(&ctx).unwrap();
        assert!(report.overall_passed, "expected full pass: {report:#?}");
        assert!(!report.non_representative);
        assert_eq!(report.ism_control_pass.get("ISM-1657"), Some(&true));
        assert_eq!(report.ism_control_pass.get("ISM-1622"), Some(&true));

        // Policy snapshot hash distinguishes distinct compiled policies (even with same settings & mode).
        let ctx_v2 = ScriptE8SelfTestContext {
            policy: SelfTestPolicySource::Snapshot(&snap_v2),
            ..ctx
        };
        let report_v2 = ScriptE8SelfTest::run(&ctx_v2).unwrap();
        assert_ne!(report.policy_snapshot_hash, report_v2.policy_snapshot_hash);

        // Standalone Snapshot referencing an external hash-set library MUST be rejected
        // (caller must pass `SelfTestPolicySource::Loaded` for verified library provenance).
        let rs_id = palisade_policy::model::RuleSetId::from(
            Uuid7::from_bytes([
                0x01, 0x94, 0x83, 0x00, 0x00, 0x00, 0x70, 0x02, 0x80, 0x00, 0x00, 0x00, 0, 0, 0, 1,
            ])
            .unwrap(),
        );
        let rule_id = palisade_policy::model::RuleId::from(
            Uuid7::from_bytes([
                0x01, 0x94, 0x83, 0x00, 0x00, 0x00, 0x70, 0x03, 0x80, 0x00, 0x00, 0x00, 0, 0, 0, 1,
            ])
            .unwrap(),
        );
        let lib_id = palisade_policy::library::LibraryId(
            Uuid7::from_bytes([
                0x01, 0x94, 0x83, 0x00, 0x00, 0x00, 0x70, 0x04, 0x80, 0x00, 0x00, 0x00, 0, 0, 0, 1,
            ])
            .unwrap(),
        );
        let mut lib_doc = empty_enforce_policy(3).document().clone();
        lib_doc.policy.rule_sets.push(rs_id);
        lib_doc.rule_sets.push(palisade_policy::model::RuleSet {
            id: rs_id,
            name: "Hash Set Allow".to_owned(),
            description: None,
            version: None,
            kind: palisade_policy::model::RuleSetKind::Allowlist,
            mandatory: false,
            os: palisade_policy::model::Os::Windows,
            read_only: false,
            hidden: false,
            mode_override: None,
            allow_child_suppress: None,
            category_path: None,
            band: 0,
            rules: vec![palisade_policy::model::Rule {
                id: rule_id,
                display_id: None,
                name: "Allow via library hash set".to_owned(),
                description: None,
                enabled: true,
                activates_at: None,
                expires_at: None,
                on_expire: palisade_policy::model::OnExpire::default(),
                object_types: vec![palisade_core::ObjectType::Script(
                    palisade_core::ScriptKind::Vbscript,
                )],
                match_: Match::Criterion(palisade_policy::model::Criterion::in_hash_set(
                    palisade_policy::model::Field::HashSha256,
                    palisade_policy::library::LibraryRef {
                        id: lib_id,
                        pin: palisade_policy::library::Pin::Version(1),
                    },
                    false,
                )),
                catch_all: false,
                attribute: false,
                action: palisade_policy::model::Action::Allow {},
                effects: Default::default(),
                order: None,
                priority: None,
                enforcement_override: palisade_policy::model::EnforcementOverride::Inherit,
                scope: None,
                metadata: palisade_policy::model::RuleMetadata::default(),
            }],
            metadata: Metadata::default(),
        });
        let lib_snap = Snapshot::new(lib_doc.validate().unwrap(), 3).unwrap();
        let lib_ctx = ScriptE8SelfTestContext {
            policy: SelfTestPolicySource::Snapshot(&lib_snap),
            ..ctx
        };
        assert_eq!(
            ScriptE8SelfTest::run(&lib_ctx),
            Err(SelfTestRunError::LibraryProvenanceRequired)
        );

        // TimeoutBlocked must NOT count as a passed policy probe.
        let timeout_probe = classify_adapter_probe_outcomes(
            "ism_1657.timeout_check",
            "Timeout check",
            vec!["ISM-1657".to_owned()],
            &[
                ("wscript.exe a.vbs", ScriptDecisionOutcome::Blocked),
                ("wscript.exe b.vbs", ScriptDecisionOutcome::TimeoutBlocked),
            ],
        );
        assert_eq!(timeout_probe.status, SelfTestProbeStatus::Error);
        assert!(timeout_probe.detail.contains("TimeoutBlocked"));

        // ISM-1623 and ISM-1889 are reported independently while overall_passed fails if either fails.
        let sbl_only_log_report = OsLoggingPlanner::plan_with_evidence(
            &log_backend,
            &OsLoggingSettings::default(),
            &TranscriptionOptions::default(),
            &OsLoggingEvidenceContext {
                central_ps_log_forwarding_verified: true,
                process_creation_audit_success_enabled: false,
            },
        )
        .unwrap();
        let sbl_only_ctx = ScriptE8SelfTestContext {
            os_logging_report: &sbl_only_log_report,
            ..ctx
        };
        let sbl_only_report = ScriptE8SelfTest::run(&sbl_only_ctx).unwrap();
        assert!(!sbl_only_report.overall_passed);
        assert_eq!(
            sbl_only_report.ism_control_pass.get("ISM-1623"),
            Some(&true)
        );
        assert_eq!(
            sbl_only_report.ism_control_pass.get("ISM-1889"),
            Some(&false)
        );

        let proc_only_log_report = OsLoggingPlanner::plan_with_evidence(
            &log_backend,
            &OsLoggingSettings::default(),
            &TranscriptionOptions::default(),
            &OsLoggingEvidenceContext {
                central_ps_log_forwarding_verified: false,
                process_creation_audit_success_enabled: true,
            },
        )
        .unwrap();
        let proc_only_ctx = ScriptE8SelfTestContext {
            os_logging_report: &proc_only_log_report,
            ..ctx
        };
        let proc_only_report = ScriptE8SelfTest::run(&proc_only_ctx).unwrap();
        assert!(!proc_only_report.overall_passed);
        assert_eq!(
            proc_only_report.ism_control_pass.get("ISM-1623"),
            Some(&false)
        );
        assert_eq!(
            proc_only_report.ism_control_pass.get("ISM-1889"),
            Some(&true)
        );

        // 2. Flipping vbscript to audit causes ISM-1657 to fail!
        let mut weakened = settings.clone();
        weakened.types.insert(
            ScriptTypeId::parse(ScriptTypeId::VBSCRIPT).unwrap(),
            ScriptTypePolicy {
                mode: ScriptTypeMode::Audit,
                ..Default::default()
            },
        );
        let weak_ctx = ScriptE8SelfTestContext {
            settings: &weakened,
            ..ctx
        };
        let weak_report = ScriptE8SelfTest::run(&weak_ctx).unwrap();
        assert!(!weak_report.overall_passed);
        assert_eq!(weak_report.ism_control_pass.get("ISM-1657"), Some(&false));

        // 3. Active override window refuses without force=true, and marks non_representative with force=true!
        let window_ctx = ScriptE8SelfTestContext {
            override_window_active: true,
            force: false,
            ..ctx
        };
        assert_eq!(
            ScriptE8SelfTest::run(&window_ctx),
            Err(SelfTestRunError::OverrideWindowActive)
        );
        let forced_ctx = ScriptE8SelfTestContext {
            override_window_active: true,
            force: true,
            ..ctx
        };
        let forced = ScriptE8SelfTest::run(&forced_ctx).unwrap();
        assert!(forced.non_representative);
    }

    #[test]
    fn correlator_suppresses_tray_for_constrained_and_elevates_amsi_tamper_to_critical() {
        let mut corr = ScriptEventCorrelator::default();
        corr.ingest_agent_verdict(AgentScriptVerdictRecord {
            event_id: "evt-clm".to_owned(),
            timestamp_ms: 1_000,
            pid: 3001,
            script_type: "powershell".to_owned(),
            processor: "powershell.exe".to_owned(),
            target_path: Some(r"C:\Temp\a.ps1".to_owned()),
            target_sha256: None,
            outcome: ScriptDecisionOutcome::Constrained,
            rule_id: None,
            policy_version: Some(1),
            cmdline_redacted: None,
            is_lolbin_pack_hit: false,
            is_amsi_tamper: false,
            lineage_summary: None,
        });
        corr.ingest_agent_verdict(AgentScriptVerdictRecord {
            event_id: "evt-tamper".to_owned(),
            timestamp_ms: 1_000,
            pid: 3002,
            script_type: "powershell".to_owned(),
            processor: "powershell.exe".to_owned(),
            target_path: None,
            target_sha256: None,
            outcome: ScriptDecisionOutcome::Blocked,
            rule_id: Some("amsi.bypass.amsi_init_failed".to_owned()),
            policy_version: Some(1),
            cmdline_redacted: None,
            is_lolbin_pack_hit: false,
            is_amsi_tamper: true,
            lineage_summary: None,
        });
        let all = corr.drain_all();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].severity, ScriptEventSeverity::Info);
        assert!(!all[0].notify_tray);
        assert_eq!(all[1].severity, ScriptEventSeverity::Critical);
        assert!(all[1].notify_tray);
    }

    #[test]
    fn correlator_keeps_distinct_same_source_correlation_ids_separate_even_with_same_sha256() {
        let mut corr = ScriptEventCorrelator::default();
        let sha = "c".repeat(64);
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(201),
            correlation_id: Some("ci-exec-1".to_owned()),
            timestamp_ms: 20_000,
            pid: 7001,
            target_path: Some(r"C:\Temp\repeat.vbs".to_owned()),
            target_sha256: Some(sha.clone()),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        corr.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(202),
            correlation_id: Some("ci-exec-2".to_owned()),
            timestamp_ms: 20_100,
            pid: 7001,
            target_path: Some(r"C:\Temp\repeat.vbs".to_owned()),
            target_sha256: Some(sha),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        assert_eq!(corr.buffered_count(), 2);

        // Cross-source merge retains per-source correlation IDs: PS opens slot, CI #1 joins by
        // digest, and CI #2 with a DIFFERENT CI correlation_id stays in a separate slot!
        let mut cross = ScriptEventCorrelator::default();
        let digest = "d".repeat(64);
        cross.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::PowerShellOperational,
            event_id: 4104,
            record_id: Some(301),
            correlation_id: Some("ps-block-1".to_owned()),
            timestamp_ms: 30_000,
            pid: 7002,
            target_path: Some(r"C:\Temp\script.ps1".to_owned()),
            target_sha256: Some(digest.clone()),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        cross.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(302),
            correlation_id: Some("ci-act-1".to_owned()),
            timestamp_ms: 30_020,
            pid: 7002,
            target_path: Some(r"C:\Temp\script.ps1".to_owned()),
            target_sha256: Some(digest.clone()),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        assert_eq!(cross.buffered_count(), 1);
        cross.ingest_native_event(NativeScriptEvent {
            source: NativeEventSource::CodeIntegrity,
            event_id: 3077,
            record_id: Some(303),
            correlation_id: Some("ci-act-2".to_owned()),
            timestamp_ms: 30_040,
            pid: 7002,
            target_path: Some(r"C:\Temp\script.ps1".to_owned()),
            target_sha256: Some(digest),
            signer_name: None,
            cmdline_redacted: None,
            summary: None,
        });
        assert_eq!(
            cross.buffered_count(),
            2,
            "second CI event with a different CI correlation_id must not merge into the PS+CI#1 slot"
        );
    }
}
