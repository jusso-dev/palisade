//! Pure-Rust AMSI content engine, session aggregator, `.NET` reflection-load
//! inspector, and AMSI provider registration tamper probe (#96, ISM-1672).
//!
//! This module implements the full cross-platform inspection core:
//! - [`AmsiContentNormaliser`]: bounded non-executing de-obfuscation (backticks,
//!   carets, string concatenation, `[char]` arrays, UTF-16LE/UTF-8 Base64,
//!   compressed-payload detection, evasion scoring).
//! - [`AmsiRuleEngine`]: evaluates normalised buffers against the built-in
//!   dynamic-code pack, credential-dumping / tamper primitives, and
//!   policy-configured [`ContentRule`]s.
//! - [`AmsiSessionAggregator`]: bounded LRU correlating split-across-statement
//!   fragments per `(pid, session_id)` (16 fragments / 1 MiB cap per session).
//! - [`DotNetReflectionInspector`]: inspects `.NET` in-memory assembly byte
//!   buffers and all 9 reflection load methods against [`DotNetReflectionSettings`].
//! - [`AmsiTamperProbe`]: inspects AMSI provider registry registrations,
//!   `CLSID\InprocServer32` integrity, `AmsiEnable` policy state, and in-buffer
//!   AMSI bypass attempts.
//!
//! See `docs/security/amsi-provider-scope.md` for the explicit scope boundary
//! between this pure-Rust engine and an Authenticode-signed Windows COM
//! `IAntimalwareProvider` DLL (`palisade_amsi.dll`).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, VecDeque};

use palisade_core::platform::{ErrorKind, Hive, Registry, RegistryValue};
use palisade_policy::context::EvaluationContext;
use palisade_policy::context::cmdline::{
    decode_base64_utf8, decode_base64_utf16le, normalize_dashes, strip_cmd_obfuscation,
};
use palisade_policy::facts::{ObjectFacts, PathVariables};
use palisade_policy::model::{ActionKind, ControlLevel, Criterion, Field, Operator};
use palisade_policy::ops::{CompiledCriterion, EvalContext, Tri};
use palisade_policy::scripts::{
    AmsiAppScope, AmsiSettings, ContentRule, ContentRuleAction, ContentRuleMatch,
    DotNetReflectionSettings, builtin_dynamic_code_pack,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::profile::os_ids;

/// Maximum recursive Base64 decode passes performed by [`AmsiContentNormaliser`].
pub const MAX_NORMALISATION_DEPTH: usize = 4;
/// Default maximum fragments retained per `(pid, session_id)` (#96).
pub const DEFAULT_MAX_SESSION_FRAGMENTS: usize = 16;
/// Default maximum aggregated bytes retained per `(pid, session_id)` (1 MiB, #96).
pub const DEFAULT_MAX_SESSION_BYTES: usize = 1024 * 1024;
/// Default maximum concurrent sessions tracked in [`AmsiSessionAggregator`].
pub const DEFAULT_MAX_SESSIONS: usize = 512;

/// Windows `AMSI_RESULT` numeric result codes (#96).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum AmsiScanResult {
    /// Known good / explicitly allowed (`AMSI_RESULT_CLEAN = 0`).
    Clean = 0,
    /// No threat detected, or audit-only match (`AMSI_RESULT_NOT_DETECTED = 1`).
    NotDetected = 1,
    /// Blocked by administrator policy (`AMSI_RESULT_BLOCKED_BY_ADMIN_START = 16384`).
    BlockedByAdmin = 16_384,
    /// Malicious / blocked dynamic code (`AMSI_RESULT_DETECTED = 32768`).
    Detected = 32_768,
}

impl AmsiScanResult {
    /// Returns the numeric Windows `AMSI_RESULT` value.
    #[must_use]
    pub const fn as_raw(self) -> u32 {
        self as u32
    }

    /// Returns `true` when this result blocks script execution.
    #[must_use]
    pub const fn blocks_execution(self) -> bool {
        matches!(self, Self::BlockedByAdmin | Self::Detected)
    }
}

/// Specific obfuscation or evasion technique observed during AMSI normalisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvasionIndicator {
    /// PowerShell backtick character-splitting obfuscation.
    BacktickObfuscation,
    /// `cmd.exe` caret (`^`) or empty-quote (`""`) obfuscation.
    CaretOrQuoteObfuscation,
    /// String literal concatenation (`'I'+'E'+'X'`).
    StringConcatenation,
    /// Character codepoint array construction (`[char]73+[char]69+[char]88`).
    CharCodeConstruction,
    /// Embedded Base64 UTF-16LE or UTF-8 payload decoded.
    Base64EncodedPayload,
    /// Multi-layer / nested Base64 encoding (depth >= 2).
    MultiStageEncoding,
    /// Compressed stream wrapper (`GZipStream` / `DeflateStream` / gzip header).
    CompressedPayload,
    /// Input exceeded configured byte cap and was truncated before scanning.
    BufferTruncated,
}

/// Output of [`AmsiContentNormaliser::normalise`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalisedAmsiContent {
    /// Final normalised, lowercased text evaluated by [`AmsiRuleEngine`].
    pub normalised_text: String,
    /// Lowercase hex SHA-256 of `normalised_text`.
    pub normalised_sha256: String,
    /// Number of decoding / de-obfuscation layers peeled (0 = clean plain script).
    pub normalisation_depth: usize,
    /// Distinct evasion indicators detected.
    pub evasion_indicators: Vec<EvasionIndicator>,
    /// Heuristic evasion score `0..=100`.
    pub evasion_score: u32,
    /// Decoded intermediate payloads extracted from Base64 stages.
    pub decoded_stages: Vec<String>,
    /// Whether the raw buffer exceeded `max_bytes` and was truncated.
    pub truncated: bool,
}

/// Bounded, non-executing AMSI script content normaliser (#96).
#[derive(Clone, Copy, Debug)]
pub struct AmsiContentNormaliser {
    max_bytes: usize,
}

impl Default for AmsiContentNormaliser {
    fn default() -> Self {
        Self {
            max_bytes: 256 * 1024,
        }
    }
}

impl AmsiContentNormaliser {
    /// Creates a normaliser bounded to `max_kib` KiB (clamped to `16..=4096`).
    #[must_use]
    pub fn with_max_kib(max_kib: u32) -> Self {
        let kib = usize::try_from(max_kib.clamp(16, 4096)).unwrap_or(256);
        Self {
            max_bytes: kib.saturating_mul(1024),
        }
    }

    /// Normalises `raw` content without executing any code.
    #[must_use]
    pub fn normalise(&self, raw: &str) -> NormalisedAmsiContent {
        let mut indicators = BTreeSet::new();
        let (bounded, truncated) = truncate_utf8_flag(raw, self.max_bytes);
        if truncated {
            indicators.insert(EvasionIndicator::BufferTruncated);
        }

        let mut depth = 0usize;

        // Layer 1: Unicode dash + cmd caret/empty-quote stripping.
        let dashed = normalize_dashes(bounded);
        let de_cmd = strip_cmd_obfuscation(&dashed);
        if de_cmd != dashed {
            indicators.insert(EvasionIndicator::CaretOrQuoteObfuscation);
            depth += 1;
        }

        // Layer 2: Detect backtick obfuscation and string concatenation prior to PS normaliser.
        if has_non_escape_backticks(&de_cmd) {
            indicators.insert(EvasionIndicator::BacktickObfuscation);
            depth += 1;
        }
        if has_string_concat_pattern(&de_cmd) {
            indicators.insert(EvasionIndicator::StringConcatenation);
            depth += 1;
        }

        // Layer 3: Fold simple `[char]NN` sequences (e.g. `[char]73+[char]69+[char]88` -> `IEX`).
        let (char_folded, had_char_codes) = fold_char_code_sequences(&de_cmd);
        if had_char_codes {
            indicators.insert(EvasionIndicator::CharCodeConstruction);
            depth += 1;
        }

        // Layer 4: Full-budget PowerShell normalisation (honors `max_buffer_kib` up to 4096 KiB
        // without clipping at `palisade_policy`'s 256 KiB cap). Keep the case-preserved
        // de-obfuscated text so Base64 extraction runs on backtick-stripped + concat-folded input.
        let deobf = deobfuscate_ps_preserving_case(&char_folded);
        let mut normalised = collapse_and_lower(&deobf);

        // Layer 5: Detect compressed payload wrappers (`GZipStream` / `DeflateStream`).
        if normalised.contains("gzipstream")
            || normalised.contains("deflatestream")
            || normalised.contains("io.compression")
        {
            indicators.insert(EvasionIndicator::CompressedPayload);
        }

        // Layer 6: Iteratively peel nested Base64 payloads (`-enc` / `-encodedcommand` / `frombase64string`)
        // from the backtick-stripped + concat-folded frontier (preserving Base64 case).
        let mut decoded_stages = Vec::new();
        let mut frontier = deobf;
        let mut decode_rounds = 0usize;
        let mut decoded_bytes = 0usize;
        while decode_rounds < MAX_NORMALISATION_DEPTH && decoded_bytes < self.max_bytes {
            let candidates = extract_base64_candidates(&frontier);
            if candidates.is_empty() {
                break;
            }
            let mut next_frontier = String::new();
            let mut decoded_any = false;
            for cand in candidates {
                if decoded_bytes >= self.max_bytes {
                    break;
                }
                if looks_like_gzip_or_zlib_b64(&cand) {
                    indicators.insert(EvasionIndicator::CompressedPayload);
                }
                if let Some(decoded) =
                    decode_base64_utf16le(&cand).or_else(|| decode_base64_utf8(&cand))
                {
                    decoded_any = true;
                    indicators.insert(EvasionIndicator::Base64EncodedPayload);
                    let stage_dashed = normalize_dashes(&decoded);
                    let stage_de_cmd = strip_cmd_obfuscation(&stage_dashed);
                    let (stage_char_folded, _) = fold_char_code_sequences(&stage_de_cmd);
                    let stage_deobf = deobfuscate_ps_preserving_case(&stage_char_folded);
                    let norm_stage = collapse_and_lower(&stage_deobf);
                    if !norm_stage.is_empty() && !normalised.contains(&norm_stage) {
                        let remaining = self.max_bytes.saturating_sub(decoded_bytes);
                        let (bounded_stage, _) = truncate_utf8_flag(&norm_stage, remaining);
                        if !bounded_stage.is_empty() {
                            decoded_bytes = decoded_bytes.saturating_add(bounded_stage.len());
                            normalised.push(' ');
                            normalised.push_str(bounded_stage);
                        }
                    }
                    decoded_stages.push(decoded);
                    if next_frontier.len() < self.max_bytes {
                        next_frontier.push(' ');
                        let remaining = self.max_bytes.saturating_sub(next_frontier.len());
                        let (bounded_next, _) = truncate_utf8_flag(&stage_deobf, remaining);
                        next_frontier.push_str(bounded_next);
                    }
                }
            }
            if !decoded_any {
                break;
            }
            decode_rounds += 1;
            if decode_rounds >= 2 {
                indicators.insert(EvasionIndicator::MultiStageEncoding);
            }
            frontier = next_frontier;
        }
        depth = depth.saturating_add(decode_rounds);

        let evasion_score = compute_evasion_score(&indicators);
        let normalised_sha256 = sha256_hex(normalised.as_bytes());

        NormalisedAmsiContent {
            normalised_text: normalised,
            normalised_sha256,
            normalisation_depth: depth,
            evasion_indicators: indicators.into_iter().collect(),
            evasion_score,
            decoded_stages,
            truncated,
        }
    }
}

/// Request handed to [`AmsiRuleEngine::scan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmsiScanRequest<'a> {
    /// AMSI `AMSI_ATTRIBUTE_APP_NAME` (e.g. `PowerShell_C:\...`, `VBScript`, `DotNet`, `Office_VBA`).
    pub app_name: &'a str,
    /// Optional `AMSI_ATTRIBUTE_CONTENT_NAME` (script file path or document name).
    pub content_name: Option<&'a str>,
    /// Host process ID.
    pub pid: u32,
    /// Optional AMSI session handle / ID for multi-chunk correlation.
    pub session_id: Option<u64>,
    /// Raw script content buffer.
    pub content: &'a str,
}

/// Structured verdict returned by [`AmsiRuleEngine::scan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiScanVerdict {
    /// Windows `AMSI_RESULT` numeric outcome.
    pub result: AmsiScanResult,
    /// Highest-precedence matched rule action (`block` > `audit` > `allow`), if any.
    pub matched_action: Option<ContentRuleAction>,
    /// IDs of all matching content rules.
    pub matched_rule_ids: Vec<String>,
    /// Deduplicated MITRE ATT&CK tags from matching rules.
    pub mitre_tags: Vec<String>,
    /// `true` if any matched rule indicates an AMSI bypass / tamper attempt (`amsi_tamper`).
    pub is_tamper_indicator: bool,
    /// Normalisation depth applied.
    pub normalisation_depth: usize,
    /// Heuristic evasion score `0..=100`.
    pub evasion_score: u32,
    /// Evasion indicators observed.
    pub evasion_indicators: Vec<EvasionIndicator>,
    /// SHA-256 hex digest of the normalised buffer.
    pub normalised_sha256: String,
    /// `true` when AMSI failed open (for example engine disabled or rules unavailable).
    pub failed_open: bool,
}

/// Pure-Rust AMSI content rule engine (#96).
#[derive(Clone, Debug)]
pub struct AmsiRuleEngine {
    mode: ControlLevel,
    normaliser: AmsiContentNormaliser,
    rules: Vec<ContentRule>,
}

impl AmsiRuleEngine {
    /// Constructs an [`AmsiRuleEngine`] from policy [`AmsiSettings`].
    #[must_use]
    pub fn from_settings(settings: &AmsiSettings) -> Self {
        let mut rules = Vec::new();
        if settings.builtin_dynamic_code_pack {
            rules.extend(builtin_dynamic_code_pack().rules);
            rules.extend(extra_builtin_amsi_rules());
        }
        rules.extend(settings.content_rules.iter().cloned());
        Self {
            mode: settings.mode,
            normaliser: AmsiContentNormaliser::with_max_kib(settings.max_buffer_kib),
            rules,
        }
    }

    /// Returns a fail-open verdict when the AMSI rule set cannot be reached (#96).
    #[must_use]
    pub fn fail_open_verdict(content: &str) -> AmsiScanVerdict {
        AmsiScanVerdict {
            result: AmsiScanResult::NotDetected,
            matched_action: None,
            matched_rule_ids: Vec::new(),
            mitre_tags: Vec::new(),
            is_tamper_indicator: false,
            normalisation_depth: 0,
            evasion_score: 0,
            evasion_indicators: Vec::new(),
            normalised_sha256: sha256_hex(content.as_bytes()),
            failed_open: true,
        }
    }

    /// Scans a single AMSI buffer.
    #[must_use]
    pub fn scan(&self, req: &AmsiScanRequest<'_>) -> AmsiScanVerdict {
        if self.mode == ControlLevel::Off {
            return Self::fail_open_verdict(req.content);
        }

        let norm = self.normaliser.normalise(req.content);
        let (mut matched_action, matched_indices) = evaluate_rules_prenormalised(
            req.app_name,
            &norm.normalised_text,
            &norm.normalised_sha256,
            &self.rules,
        );

        let mut matched_rule_ids = Vec::with_capacity(matched_indices.len());
        let mut mitre = BTreeSet::new();
        let mut is_tamper = false;
        for idx in matched_indices {
            let rule = &self.rules[idx];
            if rule.id.starts_with("amsi.bypass.") {
                is_tamper = true;
            }
            matched_rule_ids.push(rule.id.clone());
            for tag in &rule.mitre_tags {
                mitre.insert(tag.clone());
            }
        }

        // Fail closed when content exceeded the scan budget and was truncated:
        // padding past `max_bytes` cannot hide a payload after the cut.
        if norm.truncated {
            matched_rule_ids.push("amsi.buffer_truncated".to_owned());
            matched_action = match self.mode {
                ControlLevel::Enforce => Some(ContentRuleAction::Block),
                ControlLevel::Audit => Some(match matched_action {
                    Some(ContentRuleAction::Block) => ContentRuleAction::Block,
                    _ => ContentRuleAction::Audit,
                }),
                ControlLevel::Off => matched_action,
            };
        }

        let result = match (self.mode, matched_action) {
            (ControlLevel::Enforce, Some(ContentRuleAction::Block)) => AmsiScanResult::Detected,
            (ControlLevel::Enforce, Some(ContentRuleAction::Allow)) => AmsiScanResult::Clean,
            (ControlLevel::Audit, Some(ContentRuleAction::Block | ContentRuleAction::Audit)) => {
                AmsiScanResult::NotDetected
            }
            (_, Some(ContentRuleAction::Allow)) => AmsiScanResult::Clean,
            _ => AmsiScanResult::NotDetected,
        };

        AmsiScanVerdict {
            result,
            matched_action,
            matched_rule_ids,
            mitre_tags: mitre.into_iter().collect(),
            is_tamper_indicator: is_tamper,
            normalisation_depth: norm.normalisation_depth,
            evasion_score: norm.evasion_score,
            evasion_indicators: norm.evasion_indicators,
            normalised_sha256: norm.normalised_sha256,
            failed_open: false,
        }
    }

    /// Scans a fragment in the context of an [`AmsiSessionAggregator`], evaluating
    /// BOTH the individual fragment and the newest aggregated session fragments that
    /// fit within the engine's configured scan budget so split-across-statements
    /// evasion is caught without truncating the newest fragments (#96).
    #[must_use]
    pub fn scan_with_session(
        &self,
        req: &AmsiScanRequest<'_>,
        aggregator: &mut AmsiSessionAggregator,
    ) -> AmsiScanVerdict {
        let single = self.scan(req);
        let Some(session_id) = req.session_id else {
            return single;
        };
        let _ = aggregator.record_fragment(req.pid, session_id, req.content);
        if single.matched_action == Some(ContentRuleAction::Block)
            || single
                .evasion_indicators
                .contains(&EvasionIndicator::BufferTruncated)
        {
            return single;
        }
        let Some(combined) =
            aggregator.recent_within_budget(req.pid, session_id, self.normaliser.max_bytes)
        else {
            // Preserve standalone scan when the single fragment exceeds the scan budget.
            return single;
        };
        let combined_req = AmsiScanRequest {
            app_name: req.app_name,
            content_name: req.content_name,
            pid: req.pid,
            session_id: Some(session_id),
            content: &combined,
        };
        let agg_verdict = self.scan(&combined_req);
        if agg_verdict.matched_rule_ids.len() > single.matched_rule_ids.len()
            || agg_verdict.matched_action == Some(ContentRuleAction::Block)
        {
            agg_verdict
        } else {
            single
        }
    }
}

/// Bounded LRU session aggregator correlating multi-chunk script fragments per
/// `(pid, session_id)` (#96: last N = 16 fragments or 1 MiB per session).
#[derive(Clone, Debug)]
pub struct AmsiSessionAggregator {
    max_sessions: usize,
    max_fragments: usize,
    max_bytes_per_session: usize,
    lru_order: VecDeque<(u32, u64)>,
    sessions: HashMap<(u32, u64), SessionBuffer>,
}

#[derive(Clone, Debug, Default)]
struct SessionBuffer {
    fragments: VecDeque<String>,
    total_bytes: usize,
}

impl Default for AmsiSessionAggregator {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_SESSIONS,
            DEFAULT_MAX_SESSION_FRAGMENTS,
            DEFAULT_MAX_SESSION_BYTES,
        )
    }
}

impl AmsiSessionAggregator {
    /// Creates a bounded session aggregator.
    #[must_use]
    pub fn new(max_sessions: usize, max_fragments: usize, max_bytes_per_session: usize) -> Self {
        Self {
            max_sessions: max_sessions.max(1),
            max_fragments: max_fragments.max(1),
            max_bytes_per_session: max_bytes_per_session.max(1024),
            lru_order: VecDeque::new(),
            sessions: HashMap::new(),
        }
    }

    /// Appends `fragment` to `(pid, session_id)` and returns the concatenated session buffer.
    pub fn record_fragment(&mut self, pid: u32, session_id: u64, fragment: &str) -> String {
        let key = (pid, session_id);
        if !self.sessions.contains_key(&key) {
            while self.sessions.len() >= self.max_sessions {
                if let Some(oldest) = self.lru_order.pop_front() {
                    self.sessions.remove(&oldest);
                } else {
                    break;
                }
            }
            self.lru_order.push_back(key);
            self.sessions.insert(key, SessionBuffer::default());
        } else {
            // Refresh recency in LRU queue.
            if let Some(pos) = self.lru_order.iter().position(|k| *k == key) {
                self.lru_order.remove(pos);
            }
            self.lru_order.push_back(key);
        }

        let (bounded_frag, _) = truncate_utf8_flag(fragment, self.max_bytes_per_session);
        if let Some(buf) = self.sessions.get_mut(&key) {
            buf.total_bytes = buf.total_bytes.saturating_add(bounded_frag.len());
            buf.fragments.push_back(bounded_frag.to_owned());
            while buf.fragments.len() > self.max_fragments
                || buf.total_bytes > self.max_bytes_per_session
            {
                if let Some(evicted) = buf.fragments.pop_front() {
                    buf.total_bytes = buf.total_bytes.saturating_sub(evicted.len());
                } else {
                    break;
                }
            }
            buf.fragments
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            bounded_frag.to_owned()
        }
    }

    /// Closes and removes a session when the host process exits or closes its AMSI session.
    pub fn close_session(&mut self, pid: u32, session_id: u64) {
        let key = (pid, session_id);
        self.sessions.remove(&key);
        if let Some(pos) = self.lru_order.iter().position(|k| *k == key) {
            self.lru_order.remove(pos);
        }
    }

    /// Selects the newest fragments for `(pid, session_id)` that fit within `max_bytes`
    /// (counting `\n` separators), returning `None` if the newest single fragment alone
    /// exceeds `max_bytes` (so the caller preserves the standalone scan).
    #[must_use]
    pub fn recent_within_budget(
        &self,
        pid: u32,
        session_id: u64,
        max_bytes: usize,
    ) -> Option<String> {
        let buf = self.sessions.get(&(pid, session_id))?;
        let mut selected: Vec<&str> = Vec::new();
        let mut used = 0usize;
        for frag in buf.fragments.iter().rev() {
            let sep = usize::from(!selected.is_empty());
            let needed = frag.len().saturating_add(sep);
            if used.saturating_add(needed) > max_bytes {
                break;
            }
            used = used.saturating_add(needed);
            selected.push(frag.as_str());
        }
        if selected.is_empty() {
            return None;
        }
        selected.reverse();
        Some(selected.join("\n"))
    }

    /// Current number of active tracked sessions.
    #[must_use]
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }
}

/// One of the 9 `.NET` reflection load methods covered by #96.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotNetReflectionMethod {
    /// `Assembly.Load(byte[])`.
    AssemblyLoadBytes,
    /// `Assembly.Load(byte[], byte[])` (with PDB symbols).
    AssemblyLoadBytesWithSymbols,
    /// `AppDomain.Load(byte[])`.
    AppDomainLoadBytes,
    /// `Assembly.LoadFile(path)` (e.g. from temp path).
    AssemblyLoadFile,
    /// `Assembly.UnsafeLoadFrom(path)`.
    AssemblyUnsafeLoadFrom,
    /// `Assembly.LoadFrom(url)`.
    AssemblyLoadFromUrl,
    /// Dynamic `AssemblyBuilder` / `DefineDynamicAssembly` (observe).
    DynamicAssemblyBuilder,
    /// PowerShell `Add-Type` dynamic compilation (observe / allowlist).
    PowerShellAddType,
    /// `System.Reflection.Emit` dynamic IL generation (observe).
    ReflectionEmit,
}

impl DotNetReflectionMethod {
    /// Returns `true` for in-memory byte-array or remote/unsafe assembly loads subject
    /// to `dotnet.block_in_memory_assembly_load`.
    #[must_use]
    pub const fn is_blocking_load_method(self) -> bool {
        matches!(
            self,
            Self::AssemblyLoadBytes
                | Self::AssemblyLoadBytesWithSymbols
                | Self::AppDomainLoadBytes
                | Self::AssemblyUnsafeLoadFrom
                | Self::AssemblyLoadFromUrl
        )
    }
}

/// Input describing a `.NET` reflection assembly load event inspected by [`DotNetReflectionInspector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotNetReflectionRequest<'a> {
    /// Host process image name (e.g. `powershell.exe`, `msbuild.exe`).
    pub host_process_name: &'a str,
    /// Reflection API method observed.
    pub method: DotNetReflectionMethod,
    /// Raw assembly bytes passed to AMSI `DotNet` scan (when byte-array load).
    pub assembly_bytes: &'a [u8],
    /// Whether the assembly carries a valid trusted Authenticode signature.
    pub trusted_signer: bool,
}

/// Verdict from [`DotNetReflectionInspector::inspect`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotNetReflectionVerdict {
    /// Resulting `AMSI_RESULT`.
    pub result: AmsiScanResult,
    /// SHA-256 hex digest of the assembly byte buffer.
    pub assembly_sha256: String,
    /// Whether the buffer begins with a PE `MZ` header.
    pub looks_like_pe: bool,
    /// Reflection method classified.
    pub method: DotNetReflectionMethod,
    /// Explanation for telemetry.
    pub reason: String,
}

/// `.NET` in-memory reflection-load inspector (#96).
#[derive(Clone, Debug)]
pub struct DotNetReflectionInspector {
    settings: DotNetReflectionSettings,
    control_level: ControlLevel,
    allowlisted_hashes: BTreeSet<String>,
}

impl Default for DotNetReflectionInspector {
    fn default() -> Self {
        Self {
            settings: DotNetReflectionSettings::default(),
            control_level: ControlLevel::Audit,
            allowlisted_hashes: BTreeSet::new(),
        }
    }
}

impl DotNetReflectionInspector {
    /// Creates an inspector from [`DotNetReflectionSettings`], enforcement [`ControlLevel`],
    /// and allowlisted assembly SHA-256 hashes.
    #[must_use]
    pub fn new(
        settings: DotNetReflectionSettings,
        control_level: ControlLevel,
        allowlisted_hashes: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            settings,
            control_level,
            allowlisted_hashes: allowlisted_hashes
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Inspects a `.NET` reflection load request.
    #[must_use]
    pub fn inspect(&self, req: &DotNetReflectionRequest<'_>) -> DotNetReflectionVerdict {
        let sha256 = sha256_hex(req.assembly_bytes);
        let looks_like_pe = req.assembly_bytes.starts_with(b"MZ");

        if self.control_level == ControlLevel::Off || !self.settings.block_in_memory_assembly_load {
            return DotNetReflectionVerdict {
                result: AmsiScanResult::NotDetected,
                assembly_sha256: sha256,
                looks_like_pe,
                method: req.method,
                reason: "In-memory .NET reflection load prevention is disabled.".to_owned(),
            };
        }

        if self
            .settings
            .host_exceptions
            .iter()
            .any(|h| h.eq_ignore_ascii_case(req.host_process_name))
        {
            return DotNetReflectionVerdict {
                result: AmsiScanResult::Clean,
                assembly_sha256: sha256,
                looks_like_pe,
                method: req.method,
                reason: format!(
                    "Host process `{}` is exempted in dotnet_reflection.host_exceptions.",
                    req.host_process_name
                ),
            };
        }

        if req.trusted_signer || self.allowlisted_hashes.contains(&sha256) {
            return DotNetReflectionVerdict {
                result: AmsiScanResult::Clean,
                assembly_sha256: sha256,
                looks_like_pe,
                method: req.method,
                reason: "Assembly is trusted by signer or allowlisted SHA-256 hash.".to_owned(),
            };
        }

        if !req.method.is_blocking_load_method() {
            return DotNetReflectionVerdict {
                result: AmsiScanResult::NotDetected,
                assembly_sha256: sha256,
                looks_like_pe,
                method: req.method,
                reason: format!(
                    "Observed non-blocking reflection primitive `{:?}`.",
                    req.method
                ),
            };
        }

        let result = match self.control_level {
            ControlLevel::Enforce => AmsiScanResult::Detected,
            ControlLevel::Audit | ControlLevel::Off => AmsiScanResult::NotDetected,
        };
        DotNetReflectionVerdict {
            result,
            assembly_sha256: sha256,
            looks_like_pe,
            method: req.method,
            reason: format!(
                "Unsigned, non-allowlisted in-memory .NET assembly load via `{:?}` ({:?}).",
                req.method, self.control_level
            ),
        }
    }
}

/// One integrity finding from [`AmsiTamperProbe`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiTamperFinding {
    /// Stable tamper code (e.g. `amsi.provider_deregistered`, `amsi.wsh_disabled`).
    pub code: String,
    /// Human-readable description.
    pub detail: String,
}

/// Complete AMSI provider registration & integrity probe report (#96).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmsiTamperReport {
    /// Expected CLSID checked (when configured).
    pub expected_clsid: Option<String>,
    /// Expected provider DLL path (when configured).
    pub expected_dll_path: Option<String>,
    /// Registered 64-bit provider CLSIDs found under `HKLM\...\AMSI\Providers`.
    pub registered_providers_64: Vec<String>,
    /// Registered 32-bit provider CLSIDs found under `WOW6432Node\...\AMSI\Providers`.
    pub registered_providers_32: Vec<String>,
    /// Observed `AmsiEnable` registry value under Windows Script Settings (`None` = default enabled).
    pub wsh_amsi_enable: Option<u32>,
    /// `true` when zero tamper indicators and zero registry read errors occurred.
    pub clean: bool,
    /// `true` when one or more registry queries failed with a non-NotFound error
    /// (access denied / I/O failure), making integrity indeterminate.
    #[serde(default)]
    pub indeterminate: bool,
    /// Critical tamper findings requiring immediate alerting.
    pub findings: Vec<AmsiTamperFinding>,
}

/// Probes HKLM AMSI provider registration, `CLSID\InprocServer32` integrity,
/// and `AmsiEnable` policy state via [`Registry`] (#96).
#[derive(Clone, Debug, Default)]
pub struct AmsiTamperProbe {
    /// Optional expected Palisade COM provider CLSID (e.g. `{...}`).
    pub expected_clsid: Option<String>,
    /// Optional expected `InprocServer32` DLL path for `expected_clsid`.
    pub expected_dll_path: Option<String>,
}

impl AmsiTamperProbe {
    /// Creates a probe checking global AMSI health plus an optional expected COM provider CLSID.
    #[must_use]
    pub fn new(expected_clsid: Option<String>, expected_dll_path: Option<String>) -> Self {
        Self {
            expected_clsid,
            expected_dll_path,
        }
    }

    /// Runs the registry integrity probe against `registry`.
    #[must_use]
    pub fn probe(&self, registry: &dyn Registry) -> AmsiTamperReport {
        let mut findings = Vec::new();
        let mut indeterminate = false;

        let (registered_providers_64, read_64_ok) =
            match registry.subkeys(Hive::LocalMachine, os_ids::AMSI_PROVIDERS_KEY) {
                Ok(keys) => (keys, true),
                Err(e) if e.kind() == ErrorKind::NotFound => (Vec::new(), true),
                Err(e) => {
                    indeterminate = true;
                    findings.push(AmsiTamperFinding {
                        code: "amsi.registry_read_error".to_owned(),
                        detail: format!("Failed to enumerate 64-bit HKLM AMSI\\Providers: {e}"),
                    });
                    (Vec::new(), false)
                }
            };

        let registered_providers_32 = match registry
            .subkeys(Hive::LocalMachine, os_ids::AMSI_PROVIDERS_WOW64_KEY)
        {
            Ok(keys) => keys,
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                indeterminate = true;
                findings.push(AmsiTamperFinding {
                    code: "amsi.registry_read_error".to_owned(),
                    detail: format!("Failed to enumerate 32-bit WOW6432Node AMSI\\Providers: {e}"),
                });
                Vec::new()
            }
        };

        // Check WSH `AmsiEnable` registry kill-switch (0 disables AMSI for WSH; absent = enabled).
        let wsh_amsi_enable = match registry.value(
            Hive::LocalMachine,
            os_ids::AMSI_WSH_SETTINGS_KEY,
            "AmsiEnable",
        ) {
            Ok(Some(RegistryValue::Dword(v))) => Some(v),
            Ok(None) => None,
            Ok(Some(_)) => {
                indeterminate = true;
                findings.push(AmsiTamperFinding {
                    code: "amsi.registry_read_error".to_owned(),
                    detail: "HKLM Windows Script Settings\\AmsiEnable has unexpected registry value type."
                        .to_owned(),
                });
                None
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                indeterminate = true;
                findings.push(AmsiTamperFinding {
                    code: "amsi.registry_read_error".to_owned(),
                    detail: format!("Failed to read HKLM Windows Script Settings\\AmsiEnable: {e}"),
                });
                None
            }
        };
        if wsh_amsi_enable == Some(0) {
            findings.push(AmsiTamperFinding {
                code: "amsi.wsh_disabled".to_owned(),
                detail:
                    "HKLM Windows Script Settings\\AmsiEnable is set to 0 (AMSI disabled for WSH)."
                        .to_owned(),
            });
        }

        if read_64_ok && registered_providers_64.is_empty() {
            findings.push(AmsiTamperFinding {
                code: "amsi.no_providers_registered".to_owned(),
                detail: "No 64-bit AMSI providers are registered under HKLM AMSI\\Providers."
                    .to_owned(),
            });
        }

        if let Some(ref clsid) = self.expected_clsid {
            let present_64 = registered_providers_64
                .iter()
                .any(|c| c.eq_ignore_ascii_case(clsid));
            if read_64_ok && !present_64 {
                findings.push(AmsiTamperFinding {
                    code: "amsi.provider_deregistered".to_owned(),
                    detail: format!(
                        "Expected AMSI provider CLSID `{clsid}` is missing from HKLM AMSI\\Providers."
                    ),
                });
            }

            let inproc_key = format!("{}\\{clsid}\\InprocServer32", os_ids::CLSID_ROOT_KEY);
            match registry.value(Hive::LocalMachine, &inproc_key, "") {
                Ok(Some(RegistryValue::String(path) | RegistryValue::ExpandString(path))) => {
                    if let Some(ref want) = self.expected_dll_path
                        && !path.eq_ignore_ascii_case(want)
                    {
                        findings.push(AmsiTamperFinding {
                            code: "amsi.clsid_path_hijacked".to_owned(),
                            detail: format!(
                                "AMSI provider CLSID `{clsid}` points to `{path}`, expected `{want}`."
                            ),
                        });
                    }
                }
                Ok(_) => {
                    findings.push(AmsiTamperFinding {
                        code: "amsi.clsid_inproc_missing".to_owned(),
                        detail: format!(
                            "COM InprocServer32 registration missing for AMSI provider `{clsid}`."
                        ),
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    findings.push(AmsiTamperFinding {
                        code: "amsi.clsid_inproc_missing".to_owned(),
                        detail: format!(
                            "COM InprocServer32 registration missing for AMSI provider `{clsid}`."
                        ),
                    });
                }
                Err(e) => {
                    indeterminate = true;
                    findings.push(AmsiTamperFinding {
                        code: "amsi.registry_read_error".to_owned(),
                        detail: format!("Failed to read InprocServer32 for `{clsid}`: {e}"),
                    });
                }
            }
            match registry.value(Hive::LocalMachine, &inproc_key, "ThreadingModel") {
                Ok(Some(RegistryValue::String(tm))) if tm.eq_ignore_ascii_case("Both") => {}
                Ok(Some(RegistryValue::String(other))) => {
                    findings.push(AmsiTamperFinding {
                        code: "amsi.clsid_threading_model_tampered".to_owned(),
                        detail: format!(
                            "AMSI provider `{clsid}` ThreadingModel is `{other}` (expected `Both`)."
                        ),
                    });
                }
                Ok(_) => {
                    findings.push(AmsiTamperFinding {
                        code: "amsi.clsid_threading_model_missing".to_owned(),
                        detail: format!(
                            "AMSI provider `{clsid}` InprocServer32 ThreadingModel value is missing."
                        ),
                    });
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    findings.push(AmsiTamperFinding {
                        code: "amsi.clsid_threading_model_missing".to_owned(),
                        detail: format!(
                            "AMSI provider `{clsid}` InprocServer32 ThreadingModel value is missing."
                        ),
                    });
                }
                Err(e) => {
                    indeterminate = true;
                    findings.push(AmsiTamperFinding {
                        code: "amsi.registry_read_error".to_owned(),
                        detail: format!("Failed to read ThreadingModel for `{clsid}`: {e}"),
                    });
                }
            }
        }

        let clean = findings.is_empty() && !indeterminate;
        AmsiTamperReport {
            expected_clsid: self.expected_clsid.clone(),
            expected_dll_path: self.expected_dll_path.clone(),
            registered_providers_64,
            registered_providers_32,
            wsh_amsi_enable,
            clean,
            indeterminate,
            findings,
        }
    }
}

fn deobfuscate_ps_preserving_case(input: &str) -> String {
    let de_ticked = strip_ps_backticks(input);
    fold_adjacent_string_concat(&de_ticked)
}

fn collapse_and_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = true;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn strip_ps_backticks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if c == '\'' && !in_double {
            in_single = !in_single;
            out.push(c);
        } else if c == '"' && !in_single {
            in_double = !in_double;
            out.push(c);
        } else if c == '`' && !in_single {
            if let Some(&next) = chars.peek() {
                match next {
                    'n' | 'r' | 't' | '0' | 'a' | 'b' | 'f' | 'v' if in_double => {
                        out.push(' ');
                        chars.next();
                    }
                    other => {
                        out.push(other);
                        chars.next();
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn fold_adjacent_string_concat(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'\'' || q == b'"' {
            let start_quote = q;
            let mut j = i + 1;
            let mut acc = String::new();
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == start_quote {
                    closed = true;
                    j += 1;
                    break;
                }
                if let Some(ch) = input[j..].chars().next() {
                    acc.push(ch);
                    j += ch.len_utf8();
                } else {
                    break;
                }
            }
            if closed {
                let mut cur = j;
                loop {
                    let mut k = cur;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < bytes.len() && bytes[k] == b'+' {
                        k += 1;
                        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                            k += 1;
                        }
                        if k < bytes.len() && (bytes[k] == b'\'' || bytes[k] == b'"') {
                            let next_q = bytes[k];
                            let mut m = k + 1;
                            let mut next_seg = String::new();
                            let mut next_closed = false;
                            while m < bytes.len() {
                                if bytes[m] == next_q {
                                    next_closed = true;
                                    m += 1;
                                    break;
                                }
                                if let Some(ch) = input[m..].chars().next() {
                                    next_seg.push(ch);
                                    m += ch.len_utf8();
                                } else {
                                    break;
                                }
                            }
                            if next_closed {
                                acc.push_str(&next_seg);
                                cur = m;
                                continue;
                            }
                        }
                    }
                    break;
                }
                out.push(char::from(start_quote));
                out.push_str(&acc);
                out.push(char::from(start_quote));
                i = cur;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Evaluates `rules` directly against the already-normalised text and its exact
/// `normalised_sha256` without re-normalising, returning matched rule **indices**
/// so rules are tracked by instance rather than by `rule.id`.
///
/// Regex rules are evaluated over the full normalised buffer via
/// `palisade_policy::ops::CompiledCriterion` (bounded linear-time RE2 engine
/// with `backtrack(false)` and `anchored(false)`), so anchors (`^`/`$`) match
/// only the true buffer boundaries and cross-chunk matches are never missed.
fn evaluate_rules_prenormalised(
    app_name: &str,
    normalised: &str,
    normalised_sha256: &str,
    rules: &[ContentRule],
) -> (Option<ContentRuleAction>, Vec<usize>) {
    let mut matched = Vec::new();
    let mut has_block = false;
    let mut has_audit = false;
    let mut has_allow = false;

    let has_regex = rules
        .iter()
        .any(|r| r.enabled && matches!(r.matcher, ContentRuleMatch::Regex { .. }));
    let regex_facts =
        has_regex.then(|| ObjectFacts::new().with(Field::MetaFileDescription, normalised));
    let vars = PathVariables::new();
    let eval_ctx = EvaluationContext::new();
    let ops_ctx = EvalContext {
        action: ActionKind::Deny,
        variables: &vars,
        context: &eval_ctx,
    };

    for (idx, rule) in rules.iter().enumerate() {
        if !rule.enabled || !rule.scope.matches_app_name(app_name) {
            continue;
        }
        let is_hit = match &rule.matcher {
            ContentRuleMatch::Sha256 { digest } => {
                normalised_sha256.eq_ignore_ascii_case(digest.trim())
            }
            ContentRuleMatch::Literal { needle } => {
                let lower = needle.to_ascii_lowercase();
                !lower.is_empty() && normalised.contains(&lower)
            }
            ContentRuleMatch::TokenSequence { tokens } => {
                token_sequence_matches(normalised, tokens)
            }
            ContentRuleMatch::Regex { pattern } => regex_facts
                .as_ref()
                .is_some_and(|facts| regex_matches_full_buffer(pattern, facts, &ops_ctx)),
        };
        if is_hit {
            record_rule_match(
                idx,
                rule.action,
                &mut matched,
                &mut has_block,
                &mut has_audit,
                &mut has_allow,
            );
        }
    }

    let action = if has_block {
        Some(ContentRuleAction::Block)
    } else if has_audit {
        Some(ContentRuleAction::Audit)
    } else if has_allow {
        Some(ContentRuleAction::Allow)
    } else {
        None
    };
    (action, matched)
}

fn regex_matches_full_buffer(pattern: &str, facts: &ObjectFacts, ctx: &EvalContext<'_>) -> bool {
    let mut crit = Criterion::new(
        Field::MetaFileDescription,
        Operator::Regex,
        [pattern.to_owned()],
    );
    crit.anchored = Some(false);
    crit.case_sensitive = Some(false);
    CompiledCriterion::compile(&crit)
        .is_ok_and(|compiled| compiled.eval(facts, ctx).result == Tri::Match)
}

fn record_rule_match(
    idx: usize,
    action: ContentRuleAction,
    matched: &mut Vec<usize>,
    has_block: &mut bool,
    has_audit: &mut bool,
    has_allow: &mut bool,
) {
    matched.push(idx);
    match action {
        ContentRuleAction::Block => *has_block = true,
        ContentRuleAction::Audit => *has_audit = true,
        ContentRuleAction::Allow => *has_allow = true,
    }
}

fn token_sequence_matches(haystack: &str, tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let mut cursor = 0usize;
    for tok in tokens {
        let lower = tok.to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        let Some(rel) = haystack[cursor..].find(&lower) else {
            return false;
        };
        cursor += rel + lower.len();
    }
    true
}

fn extra_builtin_amsi_rules() -> Vec<ContentRule> {
    vec![
        ContentRule {
            id: "amsi.cred.lsass_dump_primitive".to_owned(),
            name: "Credential-dumping primitive targeting LSASS memory".to_owned(),
            scope: AmsiAppScope::Any,
            matcher: ContentRuleMatch::Regex {
                pattern: r"(sekurlsa|lsadump|minidumpwritedump|comsvcs\.dll.{0,40}minidump)"
                    .to_owned(),
            },
            action: ContentRuleAction::Block,
            mitre_tags: vec!["T1003.001".to_owned()],
            enabled: true,
        },
        ContentRule {
            id: "amsi.ps.reflection_dynamic_assembly".to_owned(),
            name: "Dynamic .NET AssemblyBuilder / DefineDynamicAssembly observation".to_owned(),
            scope: AmsiAppScope::PowerShell,
            matcher: ContentRuleMatch::Literal {
                needle: "definedynamicassembly".to_owned(),
            },
            action: ContentRuleAction::Audit,
            mitre_tags: vec!["T1620".to_owned()],
            enabled: true,
        },
        ContentRule {
            id: "amsi.ps.compressed_memory_stream_iex".to_owned(),
            name: "Compressed MemoryStream payload piped into Invoke-Expression".to_owned(),
            scope: AmsiAppScope::PowerShell,
            matcher: ContentRuleMatch::TokenSequence {
                tokens: vec!["io.compression".to_owned(), "frombase64string".to_owned()],
            },
            action: ContentRuleAction::Block,
            mitre_tags: vec!["T1027".to_owned(), "T1059.001".to_owned()],
            enabled: true,
        },
    ]
}

fn truncate_utf8_flag(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

fn has_non_escape_backticks(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '`'
            && let Some(&next) = chars.peek()
            && !matches!(next, 'n' | 'r' | 't' | '0' | 'a' | 'b' | 'f' | 'v' | '`')
        {
            return true;
        }
    }
    false
}

fn has_string_concat_pattern(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'+' {
            let left = s[..i].trim_end();
            let right = s[i + 1..].trim_start();
            let left_q = left.ends_with('\'') || left.ends_with('"');
            let right_q = right.starts_with('\'') || right.starts_with('"');
            if left_q && right_q {
                return true;
            }
        }
    }
    false
}

/// Folds simple sequences like `[char]73+[char]69+[char]88` into their ASCII string (`IEX`).
fn fold_char_code_sequences(input: &str) -> (String, bool) {
    let lower = input.to_ascii_lowercase();
    if !lower.contains("[char]") {
        return (input.to_owned(), false);
    }
    let mut out = String::with_capacity(input.len());
    let mut decoded_chars = String::new();
    let mut found_any = false;
    let mut i = 0usize;
    let bytes = lower.as_bytes();

    while i < bytes.len() {
        if lower[i..].starts_with("[char]") {
            let mut j = i + 6;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let num_start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > num_start
                && let Ok(code) = lower[num_start..j].parse::<u8>()
                && (0x20..=0x7e).contains(&code)
            {
                found_any = true;
                decoded_chars.push(char::from(code));
                out.push(char::from(code));
                // Skip optional `+` and whitespace connecting consecutive `[char]` entries.
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'+' {
                    k += 1;
                    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if lower[k..].starts_with("[char]") {
                        i = k;
                        continue;
                    }
                }
                i = j;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    let _ = decoded_chars;
    (out, found_any)
}

/// Maximum Base64 candidates extracted per normalisation round.
const MAX_BASE64_CANDIDATES: usize = 64;
/// Maximum `FromBase64String` marker occurrences inspected per round.
const MAX_BASE64_SCANS: usize = 256;

fn is_encoded_command_flag(flag: &str) -> bool {
    let Some(name) = flag.strip_prefix(['-', '/']) else {
        return false;
    };
    name == "ec" || (!name.is_empty() && "encodedcommand".starts_with(name))
}

fn extract_base64_candidates(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();

    // 1. FromBase64String('...') / FromBase64String ("...") with optional whitespace before `(`.
    let marker = "frombase64string";
    let mut pos = 0usize;
    let mut scanned = 0usize;
    while out.len() < MAX_BASE64_CANDIDATES && scanned < MAX_BASE64_SCANS {
        let Some(rel) = lower[pos..].find(marker) else {
            break;
        };
        scanned += 1;
        let after_name = pos + rel + marker.len();
        let rest = &text[after_name..];
        let trimmed_ws = rest.trim_start();
        let ws_before_paren = rest.len() - trimmed_ws.len();
        let mut next_pos = after_name;
        if let Some(after_paren) = trimmed_ws.strip_prefix('(') {
            let trimmed_arg = after_paren.trim_start();
            let ws_after_paren = after_paren.len() - trimmed_arg.len();
            if let Some(q) = trimmed_arg
                .chars()
                .next()
                .filter(|c| *c == '\'' || *c == '"')
            {
                let inner = &trimmed_arg[1..];
                if let Some(end) = inner.find(q) {
                    next_pos = after_name + ws_before_paren + 1 + ws_after_paren + 1 + end + 1;
                    let cand = inner[..end].trim();
                    if cand.len() >= 4 {
                        out.push(cand.to_owned());
                    }
                }
            }
        }
        pos = next_pos;
    }

    // 2. All PowerShell `-EncodedCommand` prefixes (`-e`, `-ec`, `-en`, `-enc`, `-encode`,
    //    `-encoded`, ... and `/` forms), both separated and inline (`-enc:<b64>`, `-enc=<b64>`).
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        if out.len() >= MAX_BASE64_CANDIDATES {
            break;
        }
        let dashed = normalize_dashes(tok);
        if let Some((head, tail)) = dashed.split_once([':', '=']) {
            let flag = head.to_ascii_lowercase();
            if is_encoded_command_flag(&flag) {
                let raw_cand = if tail.is_empty() {
                    tokens.get(i + 1).copied().unwrap_or("")
                } else {
                    tail
                };
                let cand = raw_cand.trim_matches(['"', '\'', ';', ')']);
                if cand.len() >= 8 && cand.bytes().all(is_b64_byte) {
                    out.push(cand.to_owned());
                }
            }
            continue;
        }
        let flag = dashed.to_ascii_lowercase();
        if is_encoded_command_flag(&flag)
            && let Some(&next) = tokens.get(i + 1)
        {
            let cand = next.trim_matches(['"', '\'', ';', ')']);
            if cand.len() >= 8 && cand.bytes().all(is_b64_byte) {
                out.push(cand.to_owned());
            }
        }
    }
    out
}

const fn is_b64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn looks_like_gzip_or_zlib_b64(cand: &str) -> bool {
    // GZip magic `1f 8b 08` base64-encodes to `H4sI`; zlib `78 9c` -> `eJw`/`eJx`.
    cand.starts_with("H4sI") || cand.starts_with("eJw") || cand.starts_with("eJx")
}

fn compute_evasion_score(indicators: &BTreeSet<EvasionIndicator>) -> u32 {
    let mut score = 0u32;
    for ind in indicators {
        score = score.saturating_add(match ind {
            EvasionIndicator::BacktickObfuscation => 25,
            EvasionIndicator::CaretOrQuoteObfuscation => 25,
            EvasionIndicator::StringConcatenation => 20,
            EvasionIndicator::CharCodeConstruction => 30,
            EvasionIndicator::Base64EncodedPayload => 25,
            EvasionIndicator::MultiStageEncoding => 30,
            EvasionIndicator::CompressedPayload => 25,
            EvasionIndicator::BufferTruncated => 10,
        });
    }
    score.min(100)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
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
    use base64::Engine as _;
    use palisade_core::test_util::MockRegistry;

    fn encode_utf16le_b64(s: &str) -> String {
        let mut bytes = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    }

    #[test]
    fn normaliser_deobfuscates_backticks_concat_char_codes_and_nested_base64() {
        let normaliser = AmsiContentNormaliser::default();

        // Backticks + string concat + char codes
        let obf = "([char]73+[char]69+[char]88) (Ne`w-Ob`ject 'Net.'+'WebClient').DownloadString('http://127.0.0.1/x')";
        let res = normaliser.normalise(obf);
        assert!(res.normalised_text.contains("iex"));
        assert!(res.normalised_text.contains("net.webclient"));
        assert!(res.normalised_text.contains("downloadstring"));
        assert!(res.evasion_score >= 60);
        assert!(res.normalisation_depth >= 3);

        // Nested Base64 UTF-16LE inside powershell -enc
        let inner = "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1/stage2')";
        let outer = format!("powershell -enc {}", encode_utf16le_b64(inner));
        let wrapped = format!("powershell -e {}", encode_utf16le_b64(&outer));
        let res2 = normaliser.normalise(&wrapped);
        assert!(res2.normalised_text.contains("downloadstring"));
        assert!(
            res2.evasion_indicators
                .contains(&EvasionIndicator::MultiStageEncoding)
        );
    }

    #[test]
    fn rule_engine_catches_obfuscated_cradle_bypass_and_split_session() {
        let settings = AmsiSettings {
            mode: ControlLevel::Enforce,
            ..Default::default()
        };
        let engine = AmsiRuleEngine::from_settings(&settings);

        // 1. Obfuscated download cradle blocked
        let v1 = engine.scan(&AmsiScanRequest {
            app_name: "PowerShell_C:\\Windows\\System32\\powershell.exe",
            content_name: None,
            pid: 1001,
            session_id: Some(1),
            content: "I`E`X (New-Object 'Net.'+'WebClient').DownloadString('http://127.0.0.1/p')",
        });
        assert_eq!(v1.result, AmsiScanResult::Detected);
        assert!(!v1.matched_rule_ids.is_empty());

        // 2. AMSI bypass attempt flagged as tamper
        let v2 = engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 1002,
            session_id: Some(2),
            content: "[Ref].Assembly.GetType('System.Management.Automation.'+'Amsi'+'Utils').GetField('amsi'+'InitFailed','NonPublic,Static').SetValue($null,$true)",
        });
        assert_eq!(v2.result, AmsiScanResult::Detected);
        assert!(v2.is_tamper_indicator);

        // 3. Split-across-statements evasion caught via session aggregator!
        let mut agg = AmsiSessionAggregator::default();
        let chunk1 = engine.scan_with_session(
            &AmsiScanRequest {
                app_name: "PowerShell",
                content_name: None,
                pid: 1003,
                session_id: Some(99),
                content: "$c = (New-Object Net.WebClient).DownloadString('http://127.0.0.1/a')",
            },
            &mut agg,
        );
        assert_eq!(chunk1.result, AmsiScanResult::NotDetected);

        let chunk2 = engine.scan_with_session(
            &AmsiScanRequest {
                app_name: "PowerShell",
                content_name: None,
                pid: 1003,
                session_id: Some(99),
                content: "Invoke-Expression $c",
            },
            &mut agg,
        );
        assert_eq!(chunk2.result, AmsiScanResult::Detected);
        assert_eq!(agg.active_session_count(), 1);
    }

    #[test]
    fn dotnet_reflection_inspector_blocks_untrusted_byte_load_and_respects_allowlist() {
        let settings = DotNetReflectionSettings {
            block_in_memory_assembly_load: true,
            host_exceptions: vec!["trusted_builder.exe".to_owned()],
        };

        let evil_bytes = b"MZ\x90\x00untrusted-assembly-payload";
        let good_bytes = b"MZ\x90\x00approved-plugin-assembly";
        let good_hash = sha256_hex(good_bytes);

        let inspector =
            DotNetReflectionInspector::new(settings, ControlLevel::Enforce, [good_hash]);

        let blocked = inspector.inspect(&DotNetReflectionRequest {
            host_process_name: "powershell.exe",
            method: DotNetReflectionMethod::AssemblyLoadBytes,
            assembly_bytes: evil_bytes,
            trusted_signer: false,
        });
        assert_eq!(blocked.result, AmsiScanResult::Detected);
        assert!(blocked.looks_like_pe);

        let allowed_hash = inspector.inspect(&DotNetReflectionRequest {
            host_process_name: "powershell.exe",
            method: DotNetReflectionMethod::AssemblyLoadBytes,
            assembly_bytes: good_bytes,
            trusted_signer: false,
        });
        assert_eq!(allowed_hash.result, AmsiScanResult::Clean);

        let allowed_host = inspector.inspect(&DotNetReflectionRequest {
            host_process_name: "trusted_builder.exe",
            method: DotNetReflectionMethod::AppDomainLoadBytes,
            assembly_bytes: evil_bytes,
            trusted_signer: false,
        });
        assert_eq!(allowed_host.result, AmsiScanResult::Clean);
    }

    #[test]
    fn tamper_probe_detects_deregistration_hijack_and_wsh_amsi_disable() {
        let clsid = "{11111111-2222-3333-4444-555555555555}";
        let dll = r"C:\Program Files\Palisade\palisade_amsi.dll";
        let probe = AmsiTamperProbe::new(Some(clsid.to_owned()), Some(dll.to_owned()));

        // Clean state
        let mut clean_reg = MockRegistry::new();
        clean_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{clsid}", os_ids::AMSI_PROVIDERS_KEY),
            "",
            RegistryValue::String("Palisade AMSI Provider".to_owned()),
        );
        clean_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{clsid}\\InprocServer32", os_ids::CLSID_ROOT_KEY),
            "",
            RegistryValue::String(dll.to_owned()),
        );
        clean_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{clsid}\\InprocServer32", os_ids::CLSID_ROOT_KEY),
            "ThreadingModel",
            RegistryValue::String("Both".to_owned()),
        );
        clean_reg.set_value(
            Hive::LocalMachine,
            os_ids::AMSI_WSH_SETTINGS_KEY,
            "AmsiEnable",
            RegistryValue::Dword(1),
        );
        let ok_report = probe.probe(&clean_reg);
        assert!(ok_report.clean, "expected clean probe: {ok_report:?}");

        // Tampered state: AmsiEnable=0 and CLSID path hijacked!
        let mut tampered_reg = MockRegistry::new();
        tampered_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{clsid}", os_ids::AMSI_PROVIDERS_KEY),
            "",
            RegistryValue::String("Palisade AMSI Provider".to_owned()),
        );
        tampered_reg.set_value(
            Hive::LocalMachine,
            &format!("{}\\{clsid}\\InprocServer32", os_ids::CLSID_ROOT_KEY),
            "",
            RegistryValue::String(r"C:\Temp\fake_amsi.dll".to_owned()),
        );
        tampered_reg.set_value(
            Hive::LocalMachine,
            os_ids::AMSI_WSH_SETTINGS_KEY,
            "AmsiEnable",
            RegistryValue::Dword(0),
        );
        let bad_report = probe.probe(&tampered_reg);
        assert!(!bad_report.clean);
        assert!(
            bad_report
                .findings
                .iter()
                .any(|f| f.code == "amsi.wsh_disabled")
        );
        assert!(
            bad_report
                .findings
                .iter()
                .any(|f| f.code == "amsi.clsid_path_hijacked")
        );
    }

    #[test]
    fn session_aggregator_enforces_lru_cap_and_fail_open_verdict_is_clean() {
        let mut agg = AmsiSessionAggregator::new(2, 2, 1024);
        let _ = agg.record_fragment(1, 10, "frag1");
        let _ = agg.record_fragment(2, 20, "frag2");
        assert_eq!(agg.active_session_count(), 2);
        // Adding a 3rd session evicts oldest (1, 10)
        let _ = agg.record_fragment(3, 30, "frag3");
        assert_eq!(agg.active_session_count(), 2);
        agg.close_session(2, 20);
        assert_eq!(agg.active_session_count(), 1);

        let off_settings = AmsiSettings {
            mode: ControlLevel::Off,
            ..Default::default()
        };
        let off_engine = AmsiRuleEngine::from_settings(&off_settings);
        let fo = off_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 9,
            session_id: None,
            content: "amsiInitFailed",
        });
        assert!(fo.failed_open);
        assert_eq!(fo.result, AmsiScanResult::NotDetected);

        // Compressed payload indicator + credential dump rule
        let enf = AmsiSettings {
            mode: ControlLevel::Enforce,
            ..Default::default()
        };
        let eng = AmsiRuleEngine::from_settings(&enf);
        let cred = eng.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 10,
            session_id: None,
            content: "rundll32 comsvcs.dll, MiniDump 624 dump.bin full",
        });
        assert_eq!(cred.result, AmsiScanResult::Detected);
        assert!(
            cred.matched_rule_ids
                .iter()
                .any(|id| id == "amsi.cred.lsass_dump_primitive")
        );
    }

    #[test]
    fn regression_max_buffer_above_256kib_and_sha256_rule_roundtrip_and_reg_error() {
        // 1. max_buffer_kib = 512 retains markers past 256 KiB instead of clipping at 256 KiB.
        let big_settings = AmsiSettings {
            mode: ControlLevel::Enforce,
            max_buffer_kib: 512,
            ..Default::default()
        };
        let big_engine = AmsiRuleEngine::from_settings(&big_settings);
        let mut padded = "a".repeat(270 * 1024);
        padded.push_str("\n[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)");
        let verdict = big_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 50,
            session_id: None,
            content: &padded,
        });
        assert!(
            !verdict
                .evasion_indicators
                .contains(&EvasionIndicator::BufferTruncated)
        );
        assert_eq!(verdict.result, AmsiScanResult::Detected);

        // 2. Sha256 content rule constructed from `normalised_sha256` matches on repeated scan.
        let probe_verdict = big_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 51,
            session_id: None,
            content: "Write-Host   'Hello' + 'World'",
        });
        let custom_rule = ContentRule {
            id: "custom.sha256.block".to_owned(),
            name: "Block exact normalised digest".to_owned(),
            enabled: true,
            action: ContentRuleAction::Block,
            scope: palisade_policy::scripts::AmsiAppScope::default(),
            matcher: ContentRuleMatch::Sha256 {
                digest: probe_verdict.normalised_sha256,
            },
            mitre_tags: Vec::new(),
        };
        let sha_engine = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            content_rules: vec![custom_rule],
            ..Default::default()
        });
        let matched = sha_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 51,
            session_id: None,
            content: "Write-Host   'Hello' + 'World'",
        });
        assert_eq!(matched.result, AmsiScanResult::Detected);
        assert!(
            matched
                .matched_rule_ids
                .iter()
                .any(|id| id == "custom.sha256.block")
        );

        // 3. Registry read error yields indeterminate = true and clean = false.
        struct FailingRegistry;
        impl Registry for FailingRegistry {
            fn key_exists(
                &self,
                _hive: Hive,
                _path: &str,
            ) -> palisade_core::platform::Result<bool> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "access denied",
                ))
            }
            fn value(
                &self,
                _hive: Hive,
                _path: &str,
                _name: &str,
            ) -> palisade_core::platform::Result<Option<RegistryValue>> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "access denied",
                ))
            }
            fn subkeys(
                &self,
                _hive: Hive,
                _path: &str,
            ) -> palisade_core::platform::Result<Vec<String>> {
                Err(palisade_core::platform::PlatformError::new(
                    palisade_core::platform::ErrorKind::AccessDenied,
                    "access denied",
                ))
            }
        }
        let report = AmsiTamperProbe::default().probe(&FailingRegistry);
        assert!(report.indeterminate);
        assert!(!report.clean);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "amsi.registry_read_error")
        );
    }

    #[test]
    fn regression_empty_token_duplicate_rule_ids_and_full_buffer_regex() {
        // 1. Empty token in TokenSequence must NOT match.
        let empty_tok_engine = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            content_rules: vec![ContentRule {
                id: "custom.empty_tok".to_owned(),
                name: "Malformed empty token".to_owned(),
                enabled: true,
                action: ContentRuleAction::Block,
                scope: palisade_policy::scripts::AmsiAppScope::default(),
                matcher: ContentRuleMatch::TokenSequence {
                    tokens: vec!["".to_owned()],
                },
                mitre_tags: Vec::new(),
            }],
            ..Default::default()
        });
        let clean = empty_tok_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 60,
            session_id: None,
            content: "Write-Output 'benign'",
        });
        assert_eq!(clean.result, AmsiScanResult::NotDetected);
        assert!(clean.matched_rule_ids.is_empty());

        // 2. Duplicate rule IDs must be tracked by rule instance index, never leaking
        //    a non-matching duplicate's action or MITRE tags.
        let dup_engine = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            content_rules: vec![
                ContentRule {
                    id: "dup.id".to_owned(),
                    name: "Matching Audit rule".to_owned(),
                    enabled: true,
                    action: ContentRuleAction::Audit,
                    scope: palisade_policy::scripts::AmsiAppScope::default(),
                    matcher: ContentRuleMatch::Literal {
                        needle: "audit-marker".to_owned(),
                    },
                    mitre_tags: vec!["T1059.001".to_owned()],
                },
                ContentRule {
                    id: "dup.id".to_owned(),
                    name: "Non-matching Block rule with same id".to_owned(),
                    enabled: true,
                    action: ContentRuleAction::Block,
                    scope: palisade_policy::scripts::AmsiAppScope::default(),
                    matcher: ContentRuleMatch::Literal {
                        needle: "never-present".to_owned(),
                    },
                    mitre_tags: vec!["T9999".to_owned()],
                },
            ],
            ..Default::default()
        });
        let dup_verdict = dup_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 61,
            session_id: None,
            content: "Write-Output 'audit-marker'",
        });
        assert_eq!(dup_verdict.result, AmsiScanResult::NotDetected);
        assert_eq!(dup_verdict.matched_action, Some(ContentRuleAction::Audit));
        assert!(dup_verdict.mitre_tags.iter().any(|t| t == "T1059.001"));
        assert!(
            !dup_verdict.mitre_tags.iter().any(|t| t == "T9999"),
            "non-matching duplicate rule must not contribute MITRE tags"
        );

        // 3. Full-buffer regex respects `$` end anchor and matches across >256 KiB buffers.
        let regex_engine = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            max_buffer_kib: 512,
            content_rules: vec![ContentRule {
                id: "custom.full_buf_regex".to_owned(),
                name: "Anchored tail marker".to_owned(),
                enabled: true,
                action: ContentRuleAction::Block,
                scope: palisade_policy::scripts::AmsiAppScope::default(),
                matcher: ContentRuleMatch::Regex {
                    pattern: r"head-marker[\s\S]*tail-marker$".to_owned(),
                },
                mitre_tags: Vec::new(),
            }],
            ..Default::default()
        });
        let mut big = String::from("head-marker ");
        big.push_str(&"x".repeat(270 * 1024));
        big.push_str(" tail-marker");
        let matched = regex_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 62,
            session_id: None,
            content: &big,
        });
        assert_eq!(matched.result, AmsiScanResult::Detected);

        // Adding trailing text breaks the `$` anchor — proves no false chunk-end match.
        let mut not_at_end = big;
        not_at_end.push_str(" trailing");
        let missed = regex_engine.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 62,
            session_id: None,
            content: &not_at_end,
        });
        assert_eq!(missed.result, AmsiScanResult::NotDetected);
        assert!(missed.matched_rule_ids.is_empty());
    }

    #[test]
    fn oversized_buffer_fails_closed_in_enforce_and_audits_in_audit() {
        let enforce = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            max_buffer_kib: 16,
            content_rules: vec![ContentRule {
                id: "custom.allow_prefix".to_owned(),
                name: "Allow harmless prefix".to_owned(),
                enabled: true,
                action: ContentRuleAction::Allow,
                scope: AmsiAppScope::Any,
                matcher: ContentRuleMatch::Literal {
                    needle: "benign-prefix".to_owned(),
                },
                mitre_tags: Vec::new(),
            }],
            ..Default::default()
        });
        let padded = format!(
            "benign-prefix\n{}\n[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')",
            " ".repeat(17 * 1024)
        );
        let verdict = enforce.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 70,
            session_id: Some(7),
            content: &padded,
        });
        assert_eq!(verdict.result, AmsiScanResult::Detected);
        assert_eq!(verdict.matched_action, Some(ContentRuleAction::Block));
        assert!(
            verdict
                .matched_rule_ids
                .iter()
                .any(|id| id == "amsi.buffer_truncated")
        );
        assert!(
            verdict
                .evasion_indicators
                .contains(&EvasionIndicator::BufferTruncated)
        );

        let mut agg = AmsiSessionAggregator::default();
        let sess_verdict = enforce.scan_with_session(
            &AmsiScanRequest {
                app_name: "PowerShell",
                content_name: None,
                pid: 70,
                session_id: Some(7),
                content: &padded,
            },
            &mut agg,
        );
        assert_eq!(sess_verdict.result, AmsiScanResult::Detected);

        let audit = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Audit,
            max_buffer_kib: 16,
            ..Default::default()
        });
        let audit_verdict = audit.scan(&AmsiScanRequest {
            app_name: "PowerShell",
            content_name: None,
            pid: 71,
            session_id: None,
            content: &padded,
        });
        assert_eq!(audit_verdict.result, AmsiScanResult::NotDetected);
        assert_eq!(audit_verdict.matched_action, Some(ContentRuleAction::Audit));
        assert!(
            audit_verdict
                .matched_rule_ids
                .iter()
                .any(|id| id == "amsi.buffer_truncated")
        );
    }

    #[test]
    fn base64_extraction_handles_backticks_concat_whitespace_colon_and_all_enc_prefixes() {
        let engine = AmsiRuleEngine::from_settings(&AmsiSettings {
            mode: ControlLevel::Enforce,
            ..Default::default()
        });
        let payload = "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1/p')";
        let b64_u16 = encode_utf16le_b64(payload);
        let b64_u8 = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
        let split = b64_u8.len() / 2;
        let (part1, part2) = b64_u8.split_at(split);

        let samples = [
            // Backtick inside FromBase64String + whitespace before `(` + concatenated Base64 string.
            format!(
                "[Text.Encoding]::UTF8.GetString([Convert]::From`Base64String  ( '{part1}' + '{part2}' ))"
            ),
            // Backticks in `-enc` flag.
            format!("powershell -e`nc {b64_u16}"),
            format!("powershell -en`c {b64_u16}"),
            // Inline colon & equals syntax (quoted and unquoted).
            format!("powershell -enc:{b64_u16}"),
            format!("powershell -enc:'{b64_u16}'"),
            format!("powershell -encodedcommand:{b64_u16}"),
            format!("powershell -enc: {b64_u16}"),
            // All PowerShell `-EncodedCommand` prefixes omitted previously.
            format!("powershell -encode {b64_u16}"),
            format!("powershell -encoded {b64_u16}"),
            format!("powershell -encodedc {b64_u16}"),
            format!("powershell -encodedco {b64_u16}"),
            format!("powershell -encodedcom {b64_u16}"),
            format!("powershell -encodedcomm {b64_u16}"),
            format!("powershell -encodedcomma {b64_u16}"),
            format!("powershell -encodedcomman {b64_u16}"),
            format!("powershell /encode {b64_u16}"),
            format!("powershell /ec:{b64_u16}"),
        ];

        for sample in &samples {
            let v = engine.scan(&AmsiScanRequest {
                app_name: "PowerShell",
                content_name: None,
                pid: 80,
                session_id: None,
                content: sample,
            });
            assert_eq!(
                v.result,
                AmsiScanResult::Detected,
                "expected base64 payload to be decoded and blocked for: {sample}"
            );
            assert!(
                v.evasion_indicators
                    .contains(&EvasionIndicator::Base64EncodedPayload),
                "missing Base64EncodedPayload indicator for: {sample}"
            );
        }
    }
}
