//! `.NET` dynamic/reflection assembly load policy evaluator, native event `3114`
//! deduplication, and NGEN native-image cache detector (#109, ISM-1657, ISM-1622).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::driver_abi::VerdictAction;
use serde::{Deserialize, Serialize};

use super::dll::glob_match_ci;

/// Window in microseconds for deduplicating native dynamic-code event 3114 (1 second, #109).
pub const EVENT_3114_DEDUP_WINDOW_MICROS: i64 = 1_000_000;

/// Maximum bounded entries retained by [`DynamicCode3114Deduplicator`].
pub const MAX_EVENT_3114_ENTRIES: usize = 4_096;

/// Policy mode for `.NET` reflective / byte-array assembly loads (#109).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionLoadMode {
    /// Disabled.
    Off,
    /// Audit reflective loads (default).
    #[default]
    Audit,
    /// Block reflective loads via AMSI / native option 19 (E8 strict profile).
    Block,
}

/// Policy mode for runtime-emitted assemblies (`Reflection.Emit`, #109).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmittedAssemblyMode {
    /// Disabled.
    Off,
    /// Audit runtime-emitted assemblies.
    #[default]
    Audit,
    /// Block unsigned runtime-emitted assemblies.
    BlockUnsigned,
}

/// Learning scope for dynamically generated `.NET` assemblies (#109).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotnetLearningMode {
    /// Learning disabled.
    #[default]
    Off,
    /// Record observed dynamic assembly hashes at group scope.
    PerGroup,
    /// Record observed dynamic assembly hashes at system scope.
    PerSystem,
    /// Monitor only without promoting hashes.
    MonitorOnly,
}

/// The nine common `.NET` reflection loading methods recognised by #109.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflectionMethod {
    /// `Assembly.Load(byte[])`.
    AssemblyLoadBytes,
    /// `Assembly.Load(byte[], byte[])`.
    AssemblyLoadBytesWithSymbols,
    /// `Assembly.LoadFile`.
    AssemblyLoadFile,
    /// `Assembly.LoadFrom` with a remote URL.
    AssemblyLoadFromUrl,
    /// `AppDomain.Load(byte[])`.
    AppDomainLoadBytes,
    /// `Assembly.UnsafeLoadFrom`.
    AssemblyUnsafeLoadFrom,
    /// `AssemblyLoadContext.LoadFromStream`.
    AssemblyLoadContextLoadFromStream,
    /// `Assembly.ReflectionOnlyLoad`.
    AssemblyReflectionOnlyLoad,
    /// `Reflection.Emit` `AssemblyBuilder.DefineDynamicAssembly`.
    DefineDynamicAssembly,
}

impl ReflectionMethod {
    /// Every reflection loading method tracked by #109.
    pub const ALL: [Self; 9] = [
        Self::AssemblyLoadBytes,
        Self::AssemblyLoadBytesWithSymbols,
        Self::AssemblyLoadFile,
        Self::AssemblyLoadFromUrl,
        Self::AppDomainLoadBytes,
        Self::AssemblyUnsafeLoadFrom,
        Self::AssemblyLoadContextLoadFromStream,
        Self::AssemblyReflectionOnlyLoad,
        Self::DefineDynamicAssembly,
    ];

    /// Whether this method creates a runtime-emitted dynamic assembly.
    #[must_use]
    pub const fn is_emitted(self) -> bool {
        matches!(self, Self::DefineDynamicAssembly)
    }
}

/// Host matcher for `dotnet_dynamic.allow_hosts` (#109).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DotnetHostMatcher {
    /// Host path glob (case-insensitive).
    PathGlob {
        /// Path pattern.
        pattern: String,
    },
    /// Host primary image SHA-256.
    Sha256 {
        /// 32-byte digest.
        digest: [u8; 32],
    },
    /// Host verified leaf publisher subject.
    Publisher {
        /// Publisher subject.
        subject: String,
    },
}

impl DotnetHostMatcher {
    /// Returns `true` when `event` matches this host matcher.
    #[must_use]
    pub fn matches(&self, event: &DotnetLoadEvent) -> bool {
        match self {
            Self::PathGlob { pattern } => glob_match_ci(pattern, &event.host_path),
            Self::Sha256 { digest } => event.host_sha256 == Some(*digest),
            Self::Publisher { subject } => event
                .host_publisher
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(subject)),
        }
    }
}

/// Policy section `dotnet_dynamic` (#109).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DotnetDynamicPolicy {
    /// Policy mode for fileless / byte-array reflection loads.
    pub reflection_load: ReflectionLoadMode,
    /// Policy mode for runtime-emitted assemblies.
    pub emitted_assemblies: EmittedAssemblyMode,
    /// Hosts exempted from reflective load blocking (e.g. trusted build/management agents).
    pub allow_hosts: Vec<DotnetHostMatcher>,
    /// Explicitly allowlisted dynamic assembly SHA-256 digests.
    pub allow_assembly_hashes: BTreeSet<[u8; 32]>,
    /// Learning mode for dynamic assemblies.
    pub learning: DotnetLearningMode,
    /// Built-in template exemption for XML serializer-generated assemblies (`*.XmlSerializers`).
    pub allow_builtin_serializer_assemblies: bool,
}

/// Observed `.NET` assembly load event from ETW Loader / AssemblyLoad or AMSI (#109).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotnetLoadEvent {
    /// Host executable path.
    pub host_path: String,
    /// Host primary image SHA-256, if known.
    pub host_sha256: Option<[u8; 32]>,
    /// Host verified publisher subject, if signed.
    pub host_publisher: Option<String>,
    /// Managed assembly display name.
    pub assembly_name: String,
    /// Module Version ID (MVID), if reported.
    pub mvid: Option<String>,
    /// Backing file path on disk, if any (`None`, empty, or `"<Unknown>"` indicates memory-backed).
    pub backing_path: Option<String>,
    /// Runtime `IsDynamic` flag.
    pub is_dynamic: bool,
    /// Whether the assembly carries a valid Authenticode signature.
    pub is_signed: bool,
    /// SHA-256 of the assembly buffer (from AMSI or loader), if available.
    pub assembly_sha256: Option<[u8; 32]>,
    /// Detected reflection API method, if classified.
    pub method: Option<ReflectionMethod>,
    /// Assembly buffer size in bytes.
    pub size_bytes: u64,
    /// Caller user SID.
    pub user_sid: String,
    /// Verified template-provenance evidence proving this assembly was generated by the
    /// trusted CLR/sgen XML serializer pipeline (display name alone never grants exemption).
    pub verified_serializer_provenance: bool,
}

impl DotnetLoadEvent {
    /// Returns `true` when the assembly has no backing file on disk (memory/stream/HTTP load).
    #[must_use]
    pub fn is_fileless(&self) -> bool {
        match self.backing_path.as_deref().map(str::trim) {
            None | Some("") => true,
            Some(p) => p.eq_ignore_ascii_case("<unknown>") || has_http_scheme(p),
        }
    }
}

fn has_http_scheme(path: &str) -> bool {
    path.get(..7)
        .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
        || path
            .get(..8)
            .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

/// Outcome of evaluating a `.NET` dynamic/reflection assembly load (#109).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DotnetDecision {
    /// Enforcement verdict (`Allow`, `AuditAllow`, or `Deny`).
    pub verdict: VerdictAction,
    /// Whether the AMSI provider should return `AMSI_RESULT_DETECTED` (`true` on `Deny`).
    pub amsi_detected: bool,
    /// Whether a `dotnet.reflective_load` telemetry event should be emitted.
    pub emit_reflective_event: bool,
    /// Human-readable reason.
    pub reason: &'static str,
}

/// Evaluates `.NET` dynamic and reflective assembly loads against [`DotnetDynamicPolicy`] (#109).
#[derive(Clone, Debug, Default)]
pub struct DotnetEvaluator {
    policy: DotnetDynamicPolicy,
}

impl DotnetEvaluator {
    /// Creates an evaluator from `policy`.
    #[must_use]
    pub const fn new(policy: DotnetDynamicPolicy) -> Self {
        Self { policy }
    }

    /// Evaluates one observed `.NET` load event (#109).
    // threat: T-script-07
    #[must_use]
    pub fn evaluate(&self, event: &DotnetLoadEvent) -> DotnetDecision {
        let is_reflective = event.is_fileless() || event.is_dynamic || event.method.is_some();

        if !is_reflective {
            return DotnetDecision {
                verdict: VerdictAction::Allow,
                amsi_detected: false,
                emit_reflective_event: false,
                reason: "file_backed_managed_load",
            };
        }

        // Host exemption check.
        if self.policy.allow_hosts.iter().any(|h| h.matches(event)) {
            return DotnetDecision {
                verdict: VerdictAction::Allow,
                amsi_detected: false,
                emit_reflective_event: true,
                reason: "allowlisted_host",
            };
        }

        // Assembly hash exemption check.
        if let Some(hash) = event.assembly_sha256
            && self.policy.allow_assembly_hashes.contains(&hash)
        {
            return DotnetDecision {
                verdict: VerdictAction::Allow,
                amsi_detected: false,
                emit_reflective_event: true,
                reason: "allowlisted_assembly_hash",
            };
        }

        // Built-in serializer-generated assembly template exemption: never trust
        // an attacker-controlled display name alone; require verified CLR serializer
        // provenance (explicit hash exemptions are handled above).
        if self.policy.allow_builtin_serializer_assemblies
            && event.verified_serializer_provenance
            && is_serializer_assembly_name(&event.assembly_name)
        {
            return DotnetDecision {
                verdict: VerdictAction::Allow,
                amsi_detected: false,
                emit_reflective_event: true,
                reason: "builtin_serializer_exemption",
            };
        }

        // Emitted assemblies (`Reflection.Emit` / `IsDynamic`).
        // `reflection_load = block` also denies unsigned emitted loads even when
        // `emitted_assemblies` is `Audit` so `DefineDynamicAssembly` cannot bypass it.
        if event.is_dynamic || event.method.is_some_and(ReflectionMethod::is_emitted) {
            return match self.policy.emitted_assemblies {
                EmittedAssemblyMode::Off => DotnetDecision {
                    verdict: VerdictAction::Allow,
                    amsi_detected: false,
                    emit_reflective_event: false,
                    reason: "emitted_assemblies_off",
                },
                EmittedAssemblyMode::Audit => {
                    if self.policy.reflection_load == ReflectionLoadMode::Block && !event.is_signed
                    {
                        DotnetDecision {
                            verdict: VerdictAction::Deny,
                            amsi_detected: true,
                            emit_reflective_event: true,
                            reason: "unsigned_emitted_assembly_blocked",
                        }
                    } else {
                        DotnetDecision {
                            verdict: VerdictAction::AuditAllow,
                            amsi_detected: false,
                            emit_reflective_event: true,
                            reason: "emitted_assembly_audited",
                        }
                    }
                }
                EmittedAssemblyMode::BlockUnsigned if !event.is_signed => DotnetDecision {
                    verdict: VerdictAction::Deny,
                    amsi_detected: true,
                    emit_reflective_event: true,
                    reason: "unsigned_emitted_assembly_blocked",
                },
                EmittedAssemblyMode::BlockUnsigned => DotnetDecision {
                    verdict: VerdictAction::Allow,
                    amsi_detected: false,
                    emit_reflective_event: true,
                    reason: "signed_emitted_assembly_allowed",
                },
            };
        }

        // Reflective / byte-array / stream / URL assembly load.
        match self.policy.reflection_load {
            ReflectionLoadMode::Off => DotnetDecision {
                verdict: VerdictAction::Allow,
                amsi_detected: false,
                emit_reflective_event: false,
                reason: "reflection_load_off",
            },
            ReflectionLoadMode::Audit => DotnetDecision {
                verdict: VerdictAction::AuditAllow,
                amsi_detected: false,
                emit_reflective_event: true,
                reason: "reflective_load_audited",
            },
            ReflectionLoadMode::Block => DotnetDecision {
                verdict: VerdictAction::Deny,
                amsi_detected: true,
                emit_reflective_event: true,
                reason: "reflective_load_blocked",
            },
        }
    }
}

/// Classification tag applied to native Code Integrity dynamic-code event `3114` (#109).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event3114Tag {
    /// A single isolated `3114` event (known OS false-positive pattern).
    LikelyFalsePositive,
    /// Two back-to-back `3114` events for the same assembly within 1 second (confirmed block).
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LastEvent3114 {
    timestamp_micros: i64,
    record_id: Option<u64>,
    last_tag: Event3114Tag,
}

/// Bounded, expiring deduplicator for OS-native dynamic-code security event `3114` (#109).
///
/// A single isolated `3114` event is tagged [`Event3114Tag::LikelyFalsePositive`];
/// a second distinct event for the same `(pid, assembly_key)` within 1 second is tagged
/// [`Event3114Tag::Confirmed`]. Entries older than [`EVENT_3114_DEDUP_WINDOW_MICROS`] are
/// pruned and total retained entries are capped at `max_entries` (default [`MAX_EVENT_3114_ENTRIES`]).
#[derive(Clone, Debug)]
pub struct DynamicCode3114Deduplicator {
    max_entries: usize,
    last_seen: BTreeMap<(u32, String), LastEvent3114>,
}

impl Default for DynamicCode3114Deduplicator {
    fn default() -> Self {
        Self::new()
    }
}

impl DynamicCode3114Deduplicator {
    /// Creates an empty deduplicator with default capacity ([`MAX_EVENT_3114_ENTRIES`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(MAX_EVENT_3114_ENTRIES)
    }

    /// Creates an empty deduplicator retaining at most `max_entries` active keys (at least 1).
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            last_seen: BTreeMap::new(),
        }
    }

    /// Current number of active entries tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.last_seen.len()
    }

    /// Whether no active entries are tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.last_seen.is_empty()
    }

    /// Classifies a `3114` record without mutating correlation state (so failed
    /// projections or sink refusals can retry without self-confirming).
    #[must_use]
    pub fn classify_record(
        &self,
        pid: u32,
        assembly_key: &str,
        timestamp_micros: i64,
        record_id: Option<u64>,
    ) -> Event3114Tag {
        let key = (pid, assembly_key.trim().to_ascii_lowercase());
        match self.last_seen.get(&key) {
            Some(prev) => {
                // Idempotent by source record ID: a replayed record never confirms itself.
                if let (Some(rid), Some(prev_rid)) = (record_id, prev.record_id)
                    && rid == prev_rid
                {
                    return prev.last_tag;
                }
                if timestamp_micros >= prev.timestamp_micros
                    && timestamp_micros.saturating_sub(prev.timestamp_micros)
                        <= EVENT_3114_DEDUP_WINDOW_MICROS
                {
                    Event3114Tag::Confirmed
                } else {
                    Event3114Tag::LikelyFalsePositive
                }
            }
            None => Event3114Tag::LikelyFalsePositive,
        }
    }

    /// Commits a classified `3114` record after downstream projection succeeds, pruning
    /// entries older than [`EVENT_3114_DEDUP_WINDOW_MICROS`] and enforcing `max_entries`.
    pub fn commit_record(
        &mut self,
        pid: u32,
        assembly_key: &str,
        timestamp_micros: i64,
        record_id: Option<u64>,
        tag: Event3114Tag,
    ) {
        self.prune_expired(timestamp_micros);
        let key = (pid, assembly_key.trim().to_ascii_lowercase());
        if let Some(prev) = self.last_seen.get(&key)
            && let (Some(rid), Some(prev_rid)) = (record_id, prev.record_id)
            && rid == prev_rid
        {
            return;
        }
        if !self.last_seen.contains_key(&key) {
            while self.last_seen.len() >= self.max_entries {
                let oldest_key = self
                    .last_seen
                    .iter()
                    .min_by_key(|(_, entry)| entry.timestamp_micros)
                    .map(|(k, _)| k.clone());
                match oldest_key {
                    Some(k) => {
                        self.last_seen.remove(&k);
                    }
                    None => break,
                }
            }
        }
        self.last_seen.insert(
            key,
            LastEvent3114 {
                timestamp_micros,
                record_id,
                last_tag: tag,
            },
        );
    }

    /// Observes one native `3114` event at `timestamp_micros` and commits its state immediately.
    pub fn observe(&mut self, pid: u32, assembly_key: &str, timestamp_micros: i64) -> Event3114Tag {
        let tag = self.classify_record(pid, assembly_key, timestamp_micros, None);
        self.commit_record(pid, assembly_key, timestamp_micros, None, tag);
        tag
    }

    fn prune_expired(&mut self, now_micros: i64) {
        self.last_seen.retain(|_, entry| {
            now_micros >= entry.timestamp_micros
                && now_micros.saturating_sub(entry.timestamp_micros)
                    <= EVENT_3114_DEDUP_WINDOW_MICROS
        });
    }
}

/// Report of a detected `.NET` NGEN native-image cache directory (#109).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NgenCacheEntry {
    /// Detected native image cache directory or file path.
    pub path: String,
    /// Parsed runtime architecture suffix (`32`, `64`, or `unknown`).
    pub architecture: String,
    /// Whether a policy deploy invalidates EA-based trust and warrants a maintenance-window `ngen update`.
    pub requires_regeneration_after_policy_deploy: bool,
}

/// Returns `true` when `path` lies inside a Windows `.NET` NGEN `NativeImages_*`
/// cache directory or ends with `.ni.dll` / `.ni.exe` (#109).
#[must_use]
pub fn is_ngen_native_image_path(path: &str) -> bool {
    let norm = path.replace('/', "\\").to_ascii_lowercase();
    norm.contains(r"\assembly\nativeimages_")
        || norm.ends_with(".ni.dll")
        || norm.ends_with(".ni.exe")
}

/// Filters candidate paths to report NGEN native-image cache directories (#109).
#[must_use]
pub fn detect_ngen_cache_dirs(paths: &[String]) -> Vec<NgenCacheEntry> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for path in paths {
        let norm = path.replace('/', "\\");
        let lower = norm.to_ascii_lowercase();
        let Some(pos) = lower.find(r"\assembly\nativeimages_") else {
            continue;
        };
        let after = norm.get(pos..).unwrap_or("");
        // Extract up to `\assembly\NativeImages_<version>_<arch>`
        let prefix = norm.get(..pos).unwrap_or("");
        let mut parts = after.split('\\').filter(|s| !s.is_empty());
        let Some(asm) = parts.next() else {
            continue;
        };
        let Some(ni_dir) = parts.next() else {
            continue;
        };
        let cache_dir = format!("{prefix}\\{asm}\\{ni_dir}");
        let key = cache_dir.to_ascii_lowercase();
        if seen.insert(key) {
            let architecture = if ni_dir.ends_with("_64") {
                "64".to_owned()
            } else if ni_dir.ends_with("_32") {
                "32".to_owned()
            } else {
                "unknown".to_owned()
            };
            out.push(NgenCacheEntry {
                path: cache_dir,
                architecture,
                requires_regeneration_after_policy_deploy: true,
            });
        }
    }
    out
}

fn is_serializer_assembly_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.ends_with(".xmlserializers") || lower.contains(".xmlserializers,")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn reflective_event(method: ReflectionMethod) -> DotnetLoadEvent {
        DotnetLoadEvent {
            host_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            host_sha256: Some([0x11; 32]),
            host_publisher: Some("OS Vendor".into()),
            assembly_name: "InMemoryPayload".into(),
            mvid: Some("11111111-2222-3333-4444-555555555555".into()),
            backing_path: Some("<Unknown>".into()),
            is_dynamic: method.is_emitted(),
            is_signed: false,
            assembly_sha256: Some([0x77; 32]),
            method: Some(method),
            size_bytes: 16_384,
            user_sid: "S-1-5-21-100-1001".into(),
            verified_serializer_provenance: false,
        }
    }

    #[test]
    fn serializer_exemption_requires_provenance_http_scheme_is_ci_and_reflection_block_denies_emitted()
     {
        let eval = DotnetEvaluator::new(DotnetDynamicPolicy {
            reflection_load: ReflectionLoadMode::Block,
            emitted_assemblies: EmittedAssemblyMode::Audit,
            allow_builtin_serializer_assemblies: true,
            ..Default::default()
        });

        // Spoofed *.XmlSerializers display name without verified provenance is DENIED.
        let mut spoofed = reflective_event(ReflectionMethod::AssemblyLoadBytes);
        spoofed.assembly_name = "Evil.XmlSerializers".into();
        spoofed.verified_serializer_provenance = false;
        assert_eq!(eval.evaluate(&spoofed).verdict, VerdictAction::Deny);

        // Verified serializer provenance is allowed.
        spoofed.verified_serializer_provenance = true;
        assert_eq!(eval.evaluate(&spoofed).verdict, VerdictAction::Allow);

        // Case-insensitive HTTP/HTTPS schemes are classified as fileless and blocked.
        for url in [
            "HTTP://evil.example/Payload.dll",
            "HtTpS://evil.example/Payload.dll",
        ] {
            let mut url_ev = reflective_event(ReflectionMethod::AssemblyLoadFromUrl);
            url_ev.method = None;
            url_ev.backing_path = Some(url.into());
            assert!(url_ev.is_fileless(), "{url} must be fileless");
            assert_eq!(eval.evaluate(&url_ev).verdict, VerdictAction::Deny);
        }

        // reflection_load = Block denies unsigned DefineDynamicAssembly even when emitted_assemblies = Audit.
        let emitted = reflective_event(ReflectionMethod::DefineDynamicAssembly);
        let dec = eval.evaluate(&emitted);
        assert_eq!(dec.verdict, VerdictAction::Deny);
        assert!(dec.amsi_detected);

        // When reflection_load is Audit, emitted_assemblies = Audit stays AuditAllow.
        let audit_eval = DotnetEvaluator::new(DotnetDynamicPolicy {
            reflection_load: ReflectionLoadMode::Audit,
            emitted_assemblies: EmittedAssemblyMode::Audit,
            ..Default::default()
        });
        assert_eq!(
            audit_eval.evaluate(&emitted).verdict,
            VerdictAction::AuditAllow
        );
    }

    #[test]
    fn blocks_all_nine_reflection_methods_in_strict_mode_and_honours_exemptions() {
        let block_eval = DotnetEvaluator::new(DotnetDynamicPolicy {
            reflection_load: ReflectionLoadMode::Block,
            emitted_assemblies: EmittedAssemblyMode::BlockUnsigned,
            ..Default::default()
        });

        for method in ReflectionMethod::ALL {
            let ev = reflective_event(method);
            let dec = block_eval.evaluate(&ev);
            assert_eq!(
                dec.verdict,
                VerdictAction::Deny,
                "{method:?} must be denied"
            );
            assert!(
                dec.amsi_detected,
                "{method:?} must return AMSI_RESULT_DETECTED"
            );
            assert!(dec.emit_reflective_event);
        }

        // Allowlisted assembly hash bypasses block.
        let hash_exempt = DotnetEvaluator::new(DotnetDynamicPolicy {
            reflection_load: ReflectionLoadMode::Block,
            allow_assembly_hashes: BTreeSet::from([[0x77; 32]]),
            ..Default::default()
        });
        assert_eq!(
            hash_exempt
                .evaluate(&reflective_event(ReflectionMethod::AssemblyLoadBytes))
                .verdict,
            VerdictAction::Allow
        );

        // Allowlisted host bypasses block.
        let host_exempt = DotnetEvaluator::new(DotnetDynamicPolicy {
            reflection_load: ReflectionLoadMode::Block,
            allow_hosts: vec![DotnetHostMatcher::Sha256 { digest: [0x11; 32] }],
            ..Default::default()
        });
        assert_eq!(
            host_exempt
                .evaluate(&reflective_event(ReflectionMethod::AssemblyLoadBytes))
                .verdict,
            VerdictAction::Allow
        );
    }

    #[test]
    fn deduplicates_native_3114_events_within_one_second() {
        let mut dedup = DynamicCode3114Deduplicator::new();
        assert_eq!(
            dedup.observe(1234, "MyApp.Dynamic", 10_000_000),
            Event3114Tag::LikelyFalsePositive
        );
        // Back-to-back within 1s -> Confirmed.
        assert_eq!(
            dedup.observe(1234, "myapp.dynamic", 10_500_000),
            Event3114Tag::Confirmed
        );
        // After > 1s gap -> LikelyFalsePositive again, and stale entries are pruned.
        assert_eq!(
            dedup.observe(1234, "myapp.dynamic", 12_000_000),
            Event3114Tag::LikelyFalsePositive
        );
        assert_eq!(dedup.len(), 1);

        // Bounded capacity evicts oldest entries while preserving active correlation.
        let mut bounded = DynamicCode3114Deduplicator::with_capacity(2);
        assert_eq!(
            bounded.observe(1, "a.dll", 1_000_000),
            Event3114Tag::LikelyFalsePositive
        );
        assert_eq!(
            bounded.observe(2, "b.dll", 1_100_000),
            Event3114Tag::LikelyFalsePositive
        );
        assert_eq!(
            bounded.observe(3, "c.dll", 1_200_000),
            Event3114Tag::LikelyFalsePositive
        );
        assert_eq!(bounded.len(), 2);
        assert_eq!(
            bounded.observe(3, "c.dll", 1_300_000),
            Event3114Tag::Confirmed
        );

        // Replaying the same record_id never self-confirms.
        let t1 = bounded.classify_record(9, "replay.dll", 2_000_000, Some(77));
        assert_eq!(t1, Event3114Tag::LikelyFalsePositive);
        bounded.commit_record(9, "replay.dll", 2_000_000, Some(77), t1);
        assert_eq!(
            bounded.classify_record(9, "replay.dll", 2_000_000, Some(77)),
            Event3114Tag::LikelyFalsePositive
        );
        assert_eq!(
            bounded.classify_record(9, "replay.dll", 2_200_000, Some(78)),
            Event3114Tag::Confirmed
        );
    }

    #[test]
    fn detects_ngen_native_image_caches() {
        assert!(is_ngen_native_image_path(
            r"C:\Windows\assembly\NativeImages_v4.0.30319_64\mscorlib\abc\mscorlib.ni.dll"
        ));
        assert!(!is_ngen_native_image_path(r"C:\Apps\demo.dll"));

        let dirs = detect_ngen_cache_dirs(&[
            r"C:\Windows\assembly\NativeImages_v4.0.30319_64\mscorlib\abc\mscorlib.ni.dll".into(),
            r"C:\Windows\assembly\NativeImages_v4.0.30319_64\System\def\System.ni.dll".into(),
            r"C:\Windows\assembly\NativeImages_v4.0.30319_32\mscorlib\ghi\mscorlib.ni.dll".into(),
            r"C:\Apps\regular.dll".into(),
        ]);
        assert_eq!(dirs.len(), 2);
        assert_eq!(dirs[0].architecture, "64");
        assert_eq!(dirs[1].architecture, "32");
        assert!(dirs[0].requires_regeneration_after_policy_deploy);
    }
}
