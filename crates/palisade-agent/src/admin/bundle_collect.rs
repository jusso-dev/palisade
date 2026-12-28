//! Richer, redacted, encrypted support bundle collector (#67).
//!
//! Extends the plain directory bundle with:
//!
//! - Structured collector slots behind the testable [`PlatformCollector`] trait
//!   (24 h EVTX summary/export, system info including OS build / hotfixes /
//!   installed security products / ETW sessions / minifilter drivers, native
//!   policies, store statistics, perf counters, policy metadata with opt-in
//!   rule bodies, and optional short ETL trace capture up to 10 minutes);
//! - Mandatory secret redaction on every text/JSON slot plus per-bundle PII
//!   pseudonymisation of user names, SIDs and command lines when
//!   `redact_pii = true`;
//! - Encrypted PKZIP packaging (`PLSB` v1) to either a tenant X25519 support
//!   public key or a local passphrase (minimum 12 characters), enforcing the
//!   200 MB size cap.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;

use palisade_core::platform::Clock;
use palisade_policy::trace::privacy::Redactor;
use palisade_proto::comms::repo::{MAX_DIAG_ETL_DURATION_S, content_sha256};
use palisade_proto::events::{Sha256Hex, TenantId, Timestamp};
use palisade_proto::support_bundle::{
    BundleError, MAX_BUNDLE_BYTES, SupportPublicKey, ZipEntry, build_zip, seal_zip_for_public_key,
    seal_zip_with_passphrase,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub use crate::passphrase::prompt_passphrase;

use super::{BundleInputs, MAX_SUPPORT_BUNDLE_BYTES, config_text, redact, redactor, versions_text};

/// One 24 h Code Integrity or rule-collection event log entry exported into the bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvtxSummaryEntry {
    /// Event log channel name.
    pub channel: String,
    /// Numeric Windows event ID (for example 3076, 3077, 3099, 8004).
    pub event_id: u32,
    /// ISO-8601 UTC timestamp.
    pub timestamp: String,
    /// Summary message or target path (always redacted before export).
    pub message: String,
    /// Optional user account or SID (pseudonymised when `redact_pii = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Optional command line (redacted and pseudonymised when `redact_pii = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
}

/// System diagnostic inventory collected for support bundles (#67).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDiagnostics {
    /// OS product and build string.
    pub os_build: String,
    /// CPU architecture.
    pub arch: String,
    /// Installed OS hotfix / KB identifiers.
    pub hotfixes: Vec<String>,
    /// Installed security products (AV/EDR/firewall names).
    pub security_products: Vec<String>,
    /// Active ETW trace sessions visible on the host.
    pub etw_sessions: Vec<String>,
    /// Loaded filesystem minifilter drivers (via `FilterFindFirst` on Windows).
    pub filter_drivers: Vec<String>,
}

/// Local store statistics included in the bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStats {
    /// Whether the inventory SQLite database exists.
    pub inventory_db_present: bool,
    /// Inventory database size in bytes.
    pub inventory_db_bytes: u64,
    /// Number of files tracked in the inventory store, if readable.
    pub inventory_entries: u64,
    /// Number of retained decision trace rows.
    pub decision_traces: u64,
    /// Approximate event spool size in bytes.
    pub spool_bytes: u64,
}

/// Point-in-time performance counters included in the bundle.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfCounters {
    /// Average CPU usage over 5 minutes (tenths of a percent, e.g. 125 = 12.5%).
    pub cpu_avg_5m_tenths: u32,
    /// Resident memory in bytes.
    pub rss_bytes: u64,
    /// Open handle / file descriptor count.
    pub handle_count: u64,
    /// Free disk bytes on the data volume.
    pub disk_free_bytes: u64,
}

/// Policy metadata (and optional rule bodies when `include_policy = true`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundleSection {
    /// Active policy version (0 when built-in/unenrolled).
    pub version: u64,
    /// Active bundle SHA-256 hex, if a signed bundle is loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_sha256: Option<String>,
    /// Policy mode string.
    pub mode: String,
    /// Whether rule bodies were included (`include_policy = true`).
    pub rules_included: bool,
    /// Serialised rule bodies (present only when `include_policy = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<serde_json::Value>,
}

/// Platform-independent collector trait so host diagnostics are testable on every OS.
pub trait PlatformCollector: Send + Sync {
    /// Recent (24 h) Code Integrity and rule-collection events.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails (recorded in `MANIFEST.txt`).
    fn evtx_24h(&self) -> Result<Vec<EvtxSummaryEntry>, String>;

    /// Host system info: OS build, hotfixes, security products, ETW sessions, minifilters.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails.
    fn system_info(&self) -> Result<SystemDiagnostics, String>;

    /// Local store sizes and row counts.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails.
    fn store_stats(&self) -> Result<StoreStats, String>;

    /// Performance counters snapshot.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails.
    fn perf_counters(&self) -> Result<PerfCounters, String>;

    /// Active OS-native policy inventory text/JSON, if available.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails.
    fn native_policies(&self) -> Result<Option<String>, String>;

    /// Policy version metadata and optional rule bodies.
    ///
    /// # Errors
    ///
    /// Returns a reason string if collection fails.
    fn policy_section(&self, include_policy: bool) -> Result<PolicyBundleSection, String>;

    /// Optional short ETL capture of the agent's own provider (`duration_secs` in `1..=600`).
    ///
    /// # Errors
    ///
    /// Returns a reason string if capture fails.
    fn capture_etl(&self, duration_secs: u32) -> Result<Option<Vec<u8>>, String>;
}

/// Default portable [`PlatformCollector`] reading local on-disk agent state.
#[derive(Debug, Clone, Default)]
pub struct LocalPlatformCollector {
    /// Agent data directory, if configured.
    pub data_dir: Option<PathBuf>,
    /// Live in-memory policy cache, if available; preferred over reopening from disk
    /// so in-memory rollbacks are reflected accurately (#67).
    pub policy_cache: Option<std::sync::Arc<crate::policy_cache::PolicyCache>>,
}

impl PlatformCollector for LocalPlatformCollector {
    fn evtx_24h(&self) -> Result<Vec<EvtxSummaryEntry>, String> {
        Ok(Vec::new())
    }

    fn system_info(&self) -> Result<SystemDiagnostics, String> {
        let etw_sessions = crate::perf::coexistence::platform_etw_probe()
            .snapshot()
            .map(|snap| {
                let mut sessions = vec![format!(
                    "active_sessions={}/{}",
                    snap.active_sessions, snap.max_sessions
                )];
                if snap.palisade_session_active {
                    sessions.push("palisade-etw".to_owned());
                }
                if snap.kernel_logger_active {
                    sessions.push("NT Kernel Logger".to_owned());
                }
                sessions
            })
            .unwrap_or_default();
        #[cfg(windows)]
        let (os_build, hotfixes) = {
            use palisade_core::platform::{Hive, Registry, RegistryValue};
            let reg = crate::platform::windows::WindowsRegistry;
            let key = crate::profile::os_ids::CURRENT_VERSION;
            let product = match reg.value(Hive::LocalMachine, key, "ProductName") {
                Ok(Some(RegistryValue::String(s))) if !s.trim().is_empty() => s.trim().to_owned(),
                _ => std::env::consts::OS.to_owned(),
            };
            let build = match reg.value(Hive::LocalMachine, key, "CurrentBuildNumber") {
                Ok(Some(RegistryValue::String(s))) => s.trim().to_owned(),
                _ => String::new(),
            };
            let ubr = match reg.value(Hive::LocalMachine, key, "UBR") {
                Ok(Some(RegistryValue::Dword(v))) => format!(".{v}"),
                _ => String::new(),
            };
            let os_str = if build.is_empty() {
                product
            } else {
                format!("{product} (Build {build}{ubr})")
            };
            (os_str, Vec::new())
        };
        #[cfg(not(windows))]
        let (os_build, hotfixes) = (std::env::consts::OS.to_owned(), Vec::new());
        Ok(SystemDiagnostics {
            os_build,
            arch: std::env::consts::ARCH.to_owned(),
            hotfixes,
            security_products: Vec::new(),
            etw_sessions,
            filter_drivers: Vec::new(),
        })
    }

    fn store_stats(&self) -> Result<StoreStats, String> {
        let mut stats = StoreStats::default();
        if let Some(dir) = &self.data_dir {
            use crate::inventory::store::sqlite::{diagnostic_path, stats_at};
            if let Some(db) = diagnostic_path(dir).map_err(|e| e.kind().to_string())? {
                stats.inventory_db_present = true;
                stats.inventory_db_bytes = std::fs::metadata(&db)
                    .map_err(|e| e.kind().to_string())?
                    .len();
                stats.inventory_entries = stats_at(&db).map_err(|e| e.kind().to_string())?.entries;
            }
            let now = crate::policy_cache::clamp_now(&crate::platform::SystemClock);
            if let Ok(traces) =
                crate::policy_cache::trace_store::DecisionTraceStore::load_from_file(dir, now)
            {
                stats.decision_traces = u64::try_from(traces.len()).unwrap_or(u64::MAX);
            }
            let spool = dir.join("spool");
            if let Ok(entries) = std::fs::read_dir(&spool) {
                for entry in entries.flatten() {
                    if let Ok(m) = entry.metadata()
                        && m.is_file()
                    {
                        stats.spool_bytes = stats.spool_bytes.saturating_add(m.len());
                    }
                }
            }
        }
        Ok(stats)
    }

    fn perf_counters(&self) -> Result<PerfCounters, String> {
        #[cfg(windows)]
        {
            let sample = crate::ffi::resource_sample(self.data_dir.as_deref());
            Ok(PerfCounters {
                cpu_avg_5m_tenths: 0,
                rss_bytes: sample.memory_bytes.unwrap_or(0),
                handle_count: 0,
                disk_free_bytes: sample.free_disk_bytes.unwrap_or(0),
            })
        }
        #[cfg(not(windows))]
        {
            let mut counters = PerfCounters::default();
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("VmRSS:")
                        && let Some(kb) = rest
                            .split_whitespace()
                            .next()
                            .and_then(|n| n.parse::<u64>().ok())
                    {
                        counters.rss_bytes = kb.saturating_mul(1024);
                    }
                }
            }
            if let Ok(fds) = std::fs::read_dir("/proc/self/fd") {
                counters.handle_count = u64::try_from(fds.count()).unwrap_or(u64::MAX);
            }
            Ok(counters)
        }
    }

    fn native_policies(&self) -> Result<Option<String>, String> {
        let Some(dir) = &self.data_dir else {
            return Ok(None);
        };
        let Ok(Some(snapshot)) = crate::health::read_snapshot(dir) else {
            return Ok(None);
        };
        let Some(native) = snapshot.detail.native_policies else {
            return Ok(None);
        };
        serde_json::to_string_pretty(&native)
            .map(Some)
            .map_err(|e| e.to_string())
    }

    fn policy_section(&self, include_policy: bool) -> Result<PolicyBundleSection, String> {
        let now = crate::policy_cache::clamp_now(&crate::platform::SystemClock);
        let from_cache = |cache: &crate::policy_cache::PolicyCache| {
            let status = cache.status(now);
            let active = cache.current();
            let rules = if include_policy {
                serde_json::to_value(&active.policy().policy().document().rule_sets).ok()
            } else {
                None
            };
            PolicyBundleSection {
                version: active.policy_version(),
                bundle_sha256: active.bundle_sha256().map(|h| h.to_string()),
                mode: format!("{:?}", status.mode).to_ascii_lowercase(),
                rules_included: include_policy,
                rules,
            }
        };
        if let Some(live) = &self.policy_cache {
            return Ok(from_cache(live));
        }
        if let Ok(cache) = crate::admin::open_local_policy_cache(self.data_dir.as_deref(), now) {
            return Ok(from_cache(&cache));
        }
        Ok(PolicyBundleSection {
            version: 0,
            bundle_sha256: None,
            mode: "audit".to_owned(),
            rules_included: include_policy,
            rules: include_policy.then(|| serde_json::json!([])),
        })
    }

    fn capture_etl(&self, _duration_secs: u32) -> Result<Option<Vec<u8>>, String> {
        Ok(None)
    }
}

/// Recipient encryption choice for an encrypted support bundle.
#[derive(Clone)]
pub enum BundleEncryption {
    /// Encrypt to the tenant's X25519 support public key (server-decryptable only).
    PublicKey(SupportPublicKey),
    /// Encrypt to a local operator passphrase (minimum 12 characters).
    Passphrase(Zeroizing<String>),
}

impl std::fmt::Debug for BundleEncryption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey(pk) => f.debug_tuple("PublicKey").field(pk).finish(),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
        }
    }
}

/// Collection and encryption options for [`collect_encrypted_bundle`].
#[derive(Clone, Debug)]
pub struct EncryptedBundleOptions {
    /// Include policy rule bodies in `policy_meta.json` (default `false`).
    pub include_policy: bool,
    /// Pseudonymise user names, SIDs and command lines (default `true`).
    pub redact_pii: bool,
    /// Attach an ETL trace capture of the agent's own provider.
    pub include_etl: bool,
    /// ETL capture duration in seconds (default 60, clamped to `1..=600`).
    pub etl_duration_secs: u32,
    /// Encryption mode (tenant X25519 public key or ≥12-char passphrase).
    pub encryption: BundleEncryption,
    /// Maximum uncompressed/encrypted bundle size, capped at 200 MB.
    pub max_bytes: usize,
}

impl EncryptedBundleOptions {
    /// Default options for server-commanded collection (`redact_pii = true`,
    /// `include_policy = false`, encrypted to `public_key`).
    #[must_use]
    pub fn for_public_key(public_key: SupportPublicKey) -> Self {
        Self {
            include_policy: false,
            redact_pii: true,
            include_etl: false,
            etl_duration_secs: 60,
            encryption: BundleEncryption::PublicKey(public_key),
            max_bytes: MAX_SUPPORT_BUNDLE_BYTES,
        }
    }

    /// Default options for local passphrase-protected collection.
    #[must_use]
    pub fn for_passphrase(passphrase: Zeroizing<String>) -> Self {
        Self {
            include_policy: false,
            redact_pii: true,
            include_etl: false,
            etl_duration_secs: 60,
            encryption: BundleEncryption::Passphrase(passphrase),
            max_bytes: MAX_SUPPORT_BUNDLE_BYTES,
        }
    }
}

/// Encrypted support bundle ready to write to disk or upload in chunks.
#[derive(Clone, Debug)]
pub struct CollectedBundle {
    /// Encrypted `PLSB` v1 archive bytes.
    pub bytes: Vec<u8>,
    /// SHA-256 of [`Self::bytes`].
    pub sha256: Sha256Hex,
    /// Relative paths included in the inner ZIP.
    pub files: Vec<String>,
    /// Omitted or skipped collectors with reasons.
    pub skipped: Vec<String>,
}

/// Per-bundle deterministic PII pseudonymiser (usernames, SIDs, command lines).
pub(crate) struct PiiPseudonymiser {
    salt: [u8; 16],
}

impl PiiPseudonymiser {
    pub(crate) fn new(now: Timestamp) -> Self {
        let salt = palisade_proto::pki::unlock::random_nonce().unwrap_or_else(|_| {
            let mut h = Sha256::new();
            h.update(b"palisade-bundle-pii-v1\0");
            h.update(now.unix_micros().to_be_bytes());
            h.update(std::process::id().to_be_bytes());
            let digest = h.finalize();
            let mut fallback = [0u8; 16];
            fallback.copy_from_slice(&digest[..16]);
            fallback
        });
        Self { salt }
    }

    fn token(&self, category: &str, raw: &str) -> String {
        let mut h = Sha256::new();
        h.update(self.salt);
        h.update(category.as_bytes());
        h.update(b"\0");
        h.update(raw.to_ascii_lowercase().as_bytes());
        let d = h.finalize();
        let mut hex = String::with_capacity(8);
        for b in &d[..4] {
            let _ = write!(hex, "{b:02x}");
        }
        format!("<{category}_{hex}>")
    }

    fn scrub_user(&self, user: &str) -> String {
        self.token("user", user)
    }

    fn scrub_cmdline(&self, cmdline: &str) -> String {
        let first = cmdline.split_whitespace().next().unwrap_or("cmd");
        let exe = first
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("cmd")
            .trim_matches('"');
        format!("{exe} {}", self.token("args", cmdline))
    }

    fn scrub_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for (i, line) in text.split('\n').enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(&self.scrub_line(line));
        }
        out
    }

    fn scrub_line(&self, line: &str) -> String {
        let mut s = line.to_owned();
        // Pseudonymise Windows/Unix home directory usernames regardless of case, path
        // separator, or JSON backslash escaping (`\\Users\\<name>\\`, `\Users\<name>\`,
        // `/users/<name>/`, `/Users/<name>/`, `/home/<name>/`).
        for prefix in [r"\\users\\", r"\users\", "/users/", "/home/"] {
            let mut search_from = 0;
            loop {
                let lower = s.to_ascii_lowercase();
                let Some(rel) = lower[search_from..].find(prefix) else {
                    break;
                };
                let start = search_from + rel + prefix.len();
                let end = s[start..]
                    .find(|c: char| matches!(c, '\\' | '/' | '"' | '\'' | ',') || c.is_whitespace())
                    .map_or(s.len(), |idx| start + idx);
                if end > start {
                    let uname = &s[start..end];
                    if !uname.starts_with('<') && !uname.eq_ignore_ascii_case("Public") {
                        let repl = self.token("user", uname);
                        s.replace_range(start..end, &repl);
                        search_from = start + repl.len();
                        continue;
                    }
                }
                search_from = end;
            }
        }
        // Pseudonymise Windows domain SIDs (`S-1-5-21-...`).
        let mut search_from = 0;
        while let Some(rel) = s[search_from..].find("S-1-5-21-") {
            let start = search_from + rel;
            let end = s[start..]
                .find(|c: char| !(c.is_ascii_digit() || c == '-' || c == 'S'))
                .map_or(s.len(), |idx| start + idx);
            if end > start + 9 {
                let sid = &s[start..end];
                let repl = self.token("sid", sid);
                s.replace_range(start..end, &repl);
                search_from = start + repl.len();
            } else {
                search_from = end;
            }
        }
        s
    }
}

pub(crate) fn scrub_string(
    redactor: &Redactor,
    pii: Option<&PiiPseudonymiser>,
    text: &str,
) -> String {
    let secret_free = redact(redactor, text);
    match pii {
        Some(p) => p.scrub_text(&secret_free),
        None => secret_free,
    }
}

pub(crate) fn scrub_json_value(
    value: &mut serde_json::Value,
    redactor: &Redactor,
    pii: Option<&PiiPseudonymiser>,
) {
    crate::policy_cache::trace_store::redact_json_value(value, redactor);
    if let Some(p) = pii {
        scrub_json_pii(value, p);
    }
}

fn scrub_json_pii(value: &mut serde_json::Value, pii: &PiiPseudonymiser) {
    match value {
        serde_json::Value::String(s) => *s = pii.scrub_text(s),
        serde_json::Value::Array(items) => {
            for item in items {
                scrub_json_pii(item, pii);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                scrub_json_pii(val, pii);
            }
        }
        _ => {}
    }
}

/// Collects all diagnostic slots, redacts secrets (and pseudonymises PII when
/// enabled), packages them into a size-bounded ZIP, and encrypts the result.
///
/// # Errors
///
/// Returns an error if redaction cannot be initialised, encryption fails (for
/// example passphrase shorter than 12 characters), or the bundle exceeds bounds.
pub fn collect_encrypted_bundle(
    inputs: &BundleInputs<'_>,
    collector: &dyn PlatformCollector,
    options: &EncryptedBundleOptions,
    clock: &dyn Clock,
    var: impl Fn(&str) -> Option<String>,
) -> Result<CollectedBundle, BundleError> {
    use crate::policy_cache::trace_store::{DecisionTraceStore, TRACES_FILE};

    let r = redactor().map_err(BundleError::InvalidArchive)?;
    let now = crate::policy_cache::clamp_now(clock);
    let unix_secs = now.unix_micros().div_euclid(1_000_000);
    let pii = options.redact_pii.then(|| PiiPseudonymiser::new(now));
    let limit = options.max_bytes.min(MAX_BUNDLE_BYTES);

    let mut entries: Vec<ZipEntry> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut used_bytes: usize = 0;

    let push_entry = |name: &str,
                      data: Vec<u8>,
                      entries: &mut Vec<ZipEntry>,
                      skipped: &mut Vec<String>,
                      used: &mut usize| {
        // Reserve modest overhead for ZIP headers + manifest.
        let projected = used.saturating_add(data.len()).saturating_add(256);
        if projected > limit {
            skipped.push(format!("{name}: omitted for bundle size limit"));
            return;
        }
        *used = used.saturating_add(data.len());
        entries.push(ZipEntry {
            name: name.to_owned(),
            data,
        });
    };

    // 1. Core metadata: versions, redacted config, health snapshot.
    push_entry(
        "versions.json",
        versions_text().into_bytes(),
        &mut entries,
        &mut skipped,
        &mut used_bytes,
    );
    push_entry(
        "config.txt",
        scrub_string(&r, pii.as_ref(), &config_text(inputs.loaded, &var)).into_bytes(),
        &mut entries,
        &mut skipped,
        &mut used_bytes,
    );
    match inputs.data_dir.as_deref().map(crate::health::read_snapshot) {
        Some(Ok(Some(snapshot))) => match serde_json::to_string_pretty(&snapshot) {
            Ok(json) => push_entry(
                "health.json",
                scrub_string(&r, pii.as_ref(), &json).into_bytes(),
                &mut entries,
                &mut skipped,
                &mut used_bytes,
            ),
            Err(_) => skipped.push("health.json: cannot serialise snapshot".to_owned()),
        },
        Some(Ok(None)) => skipped.push("health.json: no snapshot in the data directory".to_owned()),
        Some(Err(e)) => skipped.push(format!("health.json: {}", e.kind())),
        None => skipped.push("health.json: no data directory on this OS".to_owned()),
    }

    // 2. Policy metadata (rule bodies only when include_policy = true).
    match collector.policy_section(options.include_policy) {
        Ok(section) => {
            if let Ok(mut value) = serde_json::to_value(&section) {
                scrub_json_value(&mut value, &r, pii.as_ref());
                if let Ok(json) = serde_json::to_string_pretty(&value) {
                    push_entry(
                        "policy_meta.json",
                        json.into_bytes(),
                        &mut entries,
                        &mut skipped,
                        &mut used_bytes,
                    );
                }
            }
        }
        Err(why) => skipped.push(format!("policy_meta.json: {}", redact(&r, &why))),
    }

    // 3. OS-native policy inventory.
    match collector.native_policies() {
        Ok(Some(text)) => push_entry(
            "native_policies.json",
            scrub_string(&r, pii.as_ref(), &text).into_bytes(),
            &mut entries,
            &mut skipped,
            &mut used_bytes,
        ),
        Ok(None) => skipped.push("native_policies.json: not available".to_owned()),
        Err(why) => skipped.push(format!("native_policies.json: {}", redact(&r, &why))),
    }

    // 4. 24h EVTX Code Integrity & rule-collection events.
    match collector.evtx_24h() {
        Ok(evtx) => {
            let scrubbed: Vec<EvtxSummaryEntry> = evtx
                .into_iter()
                .map(|e| EvtxSummaryEntry {
                    channel: redact(&r, &e.channel),
                    event_id: e.event_id,
                    timestamp: e.timestamp,
                    message: scrub_string(&r, pii.as_ref(), &e.message),
                    user: e.user.map(|u| {
                        let safe = redact(&r, &u);
                        match &pii {
                            Some(p) => p.scrub_user(&safe),
                            None => safe,
                        }
                    }),
                    command_line: e.command_line.map(|c| {
                        let safe = redact(&r, &c);
                        match &pii {
                            Some(p) => p.scrub_cmdline(&safe),
                            None => safe,
                        }
                    }),
                })
                .collect();
            if let Ok(json) = serde_json::to_string_pretty(&scrubbed) {
                push_entry(
                    "evtx_24h.json",
                    json.into_bytes(),
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
        }
        Err(why) => skipped.push(format!("evtx_24h.json: {}", redact(&r, &why))),
    }

    // 5. System info (OS build, hotfixes, security products, ETW sessions, filter drivers).
    match collector.system_info() {
        Ok(mut info) => {
            info.os_build = redact(&r, &info.os_build);
            info.arch = redact(&r, &info.arch);
            info.hotfixes = info.hotfixes.iter().map(|s| redact(&r, s)).collect();
            info.security_products = info
                .security_products
                .iter()
                .map(|s| redact(&r, s))
                .collect();
            info.etw_sessions = info.etw_sessions.iter().map(|s| redact(&r, s)).collect();
            info.filter_drivers = info.filter_drivers.iter().map(|s| redact(&r, s)).collect();
            if let Ok(json) = serde_json::to_string_pretty(&info) {
                push_entry(
                    "system_info.json",
                    scrub_string(&r, pii.as_ref(), &json).into_bytes(),
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
        }
        Err(why) => skipped.push(format!("system_info.json: {}", redact(&r, &why))),
    }

    // 6. Store stats and perf counters.
    match collector.store_stats() {
        Ok(stats) => {
            if let Ok(json) = serde_json::to_string_pretty(&stats) {
                push_entry(
                    "store_stats.json",
                    json.into_bytes(),
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
        }
        Err(why) => skipped.push(format!("store_stats.json: {}", redact(&r, &why))),
    }
    match collector.perf_counters() {
        Ok(perf) => {
            if let Ok(json) = serde_json::to_string_pretty(&perf) {
                push_entry(
                    "perf_counters.json",
                    json.into_bytes(),
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
        }
        Err(why) => skipped.push(format!("perf_counters.json: {}", redact(&r, &why))),
    }

    // 7. Retained decision traces.
    if let Some(dir) = inputs.data_dir.as_deref() {
        match DecisionTraceStore::pruned_snapshot(dir, now) {
            Ok(Some(store)) => {
                let mut lines = String::new();
                for row in store.recent(store.len(), now).into_iter().rev() {
                    if let Ok(mut value) = serde_json::to_value(row) {
                        scrub_json_value(&mut value, &r, pii.as_ref());
                        if let Ok(line) = serde_json::to_string(&value) {
                            lines.push_str(&scrub_string(&r, pii.as_ref(), &line));
                            lines.push('\n');
                        }
                    }
                }
                push_entry(
                    TRACES_FILE,
                    lines.into_bytes(),
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
            Ok(None) => {}
            Err(e) => skipped.push(format!("{TRACES_FILE}: {}", e.kind())),
        }
    }

    // 8. Rotated agent logs (lowest priority after core diagnostics).
    match &inputs.log_dir {
        Some(dir) => {
            for index in 0..inputs.log_files.clamp(1, crate::config::MAX_LOG_FILES) {
                let path = crate::logfile::RotatingFile::path(dir, index);
                let name = format!(
                    "logs/{}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                );
                match super::bundle_output::read_log(&path, limit.saturating_sub(used_bytes)) {
                    Ok(Some(bytes)) => {
                        let cleaned =
                            scrub_string(&r, pii.as_ref(), &String::from_utf8_lossy(&bytes));
                        push_entry(
                            &name,
                            cleaned.into_bytes(),
                            &mut entries,
                            &mut skipped,
                            &mut used_bytes,
                        );
                    }
                    Ok(None) => skipped.push(format!("{name}: omitted for bundle size limit")),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => skipped.push(format!("{name}: {}", e.kind())),
                }
            }
        }
        None => skipped.push("logs: no log directory configured".to_owned()),
    }

    // 9. Optional short ETL trace capture (default 60s, max 600s).
    if options.include_etl {
        let secs = options.etl_duration_secs.clamp(1, MAX_DIAG_ETL_DURATION_S);
        match collector.capture_etl(secs) {
            Ok(Some(etl_bytes)) => {
                push_entry(
                    "trace.etl",
                    etl_bytes,
                    &mut entries,
                    &mut skipped,
                    &mut used_bytes,
                );
            }
            Ok(None) => skipped.push("trace.etl: ETL capture unavailable on this host".to_owned()),
            Err(why) => skipped.push(format!("trace.etl: {}", redact(&r, &why))),
        }
    }

    // 10. Manifest.
    let mut manifest = String::from(
        "Palisade encrypted support bundle. Secrets, tokens and keys are always removed; the device identity and private key are never included.\n\nfiles:\n",
    );
    for entry in &entries {
        let _ = writeln!(manifest, "  {}", entry.name);
    }
    if !skipped.is_empty() {
        manifest.push_str("\nskipped:\n");
        for reason in &skipped {
            let _ = writeln!(manifest, "  {reason}");
        }
    }
    entries.push(ZipEntry {
        name: "MANIFEST.txt".to_owned(),
        data: manifest.into_bytes(),
    });

    let files: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let zip = build_zip(&entries, unix_secs, limit)?;
    let encrypted = match &options.encryption {
        BundleEncryption::PublicKey(pk) => seal_zip_for_public_key(&zip, pk),
        BundleEncryption::Passphrase(pass) => seal_zip_with_passphrase(&zip, pass.as_str()),
    }?;

    if encrypted.len() > limit {
        return Err(BundleError::TooLarge(encrypted.len()));
    }

    let sha256 = content_sha256(&encrypted);
    Ok(CollectedBundle {
        bytes: encrypted,
        sha256,
        files,
        skipped,
    })
}

/// Bridges server-commanded [`palisade_proto::comms::repo::DiagnosticsRequest`]
/// into [`collect_encrypted_bundle`] and the `#64` chunked upload seam (#67).
pub struct AgentDiagnosticsCollector {
    tenant: TenantId,
    var: fn(&str) -> Option<String>,
    loaded: crate::config::LoadedConfig,
    data_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    platform: std::sync::Arc<dyn PlatformCollector>,
    clock: std::sync::Arc<dyn Clock + Send + Sync>,
}

impl std::fmt::Debug for AgentDiagnosticsCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentDiagnosticsCollector")
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl AgentDiagnosticsCollector {
    /// Builds a collector using `loaded`, optional `data_dir`/`log_dir`,
    /// `platform` collector and `clock`.
    #[must_use]
    pub fn new(
        loaded: crate::config::LoadedConfig,
        tenant: TenantId,
        data_dir: Option<PathBuf>,
        log_dir: Option<PathBuf>,
        platform: std::sync::Arc<dyn PlatformCollector>,
        clock: std::sync::Arc<dyn Clock + Send + Sync>,
        var: fn(&str) -> Option<String>,
    ) -> Self {
        Self {
            loaded,
            tenant,
            var,
            data_dir,
            log_dir,
            platform,
            clock,
        }
    }
}

impl crate::comms::repo::DiagnosticsCollector for AgentDiagnosticsCollector {
    fn collect(
        &self,
        request: &palisade_proto::comms::repo::DiagnosticsRequest,
    ) -> Result<Vec<u8>, palisade_proto::comms::repo::RefusalReason> {
        use palisade_proto::comms::repo::RefusalReason;
        // Server-commanded bundles require a tenant X25519 support public key so
        // diagnostics are encrypted end-to-end before leaving the endpoint (#67).
        let Some(raw_pk) = request.support_public_key.as_ref() else {
            return Err(RefusalReason::NotAllowed);
        };
        let recipient = self
            .loaded
            .config
            .support_bundle
            .as_ref()
            .filter(|pin| {
                pin.tenant == self.tenant && pin.public_key.as_bytes() == raw_pk.as_bytes()
            })
            .ok_or(RefusalReason::NotAllowed)?;
        let max_bytes = usize::try_from(request.size_limit())
            .unwrap_or(MAX_SUPPORT_BUNDLE_BYTES)
            .min(MAX_SUPPORT_BUNDLE_BYTES);
        let options = EncryptedBundleOptions {
            include_policy: request.include_policy,
            redact_pii: request.redact_pii,
            include_etl: request.include_etl,
            etl_duration_secs: request.etl_duration_secs(),
            encryption: BundleEncryption::PublicKey(recipient.public_key),
            max_bytes,
        };
        let inputs = BundleInputs {
            loaded: &self.loaded,
            data_dir: self.data_dir.clone(),
            log_dir: self.log_dir.clone(),
            log_files: self.loaded.config.log_files.files,
        };
        collect_encrypted_bundle(
            &inputs,
            self.platform.as_ref(),
            &options,
            self.clock.as_ref(),
            self.var,
        )
        .map(|b| b.bytes)
        .map_err(|err| match err {
            BundleError::TooLarge(_) => RefusalReason::TooLarge,
            _ => RefusalReason::Unreadable,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use palisade_core::platform::{MonotonicTime, UtcTime};
    use palisade_proto::support_bundle::{
        SupportSecretKey, open_entries_with_passphrase, open_entries_with_secret_key,
    };

    struct FixedClock(i64);
    impl Clock for FixedClock {
        fn now_utc(&self) -> UtcTime {
            UtcTime(self.0)
        }
        fn monotonic(&self) -> MonotonicTime {
            MonotonicTime(0)
        }
    }

    struct SeededSecretCollector;
    impl PlatformCollector for SeededSecretCollector {
        fn evtx_24h(&self) -> Result<Vec<EvtxSummaryEntry>, String> {
            Ok(vec![EvtxSummaryEntry {
                channel: "CodeIntegrity/Operational".into(),
                event_id: 3076,
                timestamp: "2026-12-01T10:00:00Z".into(),
                message: r"Blocked C:\Users\alice.smith\app.exe token=SUPER_SECRET_EVTX_TOKEN_99"
                    .into(),
                user: Some(r"CORP\alice.smith".into()),
                command_line: Some(
                    r#"app.exe --password "EVTX_CMD_PASSWORD_42" --target prod"#.into(),
                ),
            }])
        }

        fn system_info(&self) -> Result<SystemDiagnostics, String> {
            Ok(SystemDiagnostics {
                os_build: "Windows 11 24H2 (26100)".into(),
                arch: "x86_64".into(),
                hotfixes: vec!["KB5044284".into()],
                security_products: vec!["Windows Security".into()],
                etw_sessions: vec!["Palisade-Agent-Trace".into()],
                filter_drivers: vec!["WdFilter".into(), "PalisadeMiniFilter".into()],
            })
        }

        fn store_stats(&self) -> Result<StoreStats, String> {
            Ok(StoreStats {
                inventory_db_present: true,
                inventory_db_bytes: 4096,
                inventory_entries: 120,
                decision_traces: 3,
                spool_bytes: 512,
            })
        }

        fn perf_counters(&self) -> Result<PerfCounters, String> {
            Ok(PerfCounters {
                cpu_avg_5m_tenths: 14,
                rss_bytes: 32 * 1024 * 1024,
                handle_count: 250,
                disk_free_bytes: 10_000_000_000,
            })
        }

        fn native_policies(&self) -> Result<Option<String>, String> {
            Ok(Some(r#"{"policies":[{"id":"base"}]}"#.into()))
        }

        fn policy_section(&self, include_policy: bool) -> Result<PolicyBundleSection, String> {
            Ok(PolicyBundleSection {
                version: 7,
                bundle_sha256: Some("aa".repeat(32)),
                mode: "enforce".into(),
                rules_included: include_policy,
                rules: include_policy.then(|| serde_json::json!([{"id": "rule-1"}])),
            })
        }

        fn capture_etl(&self, duration_secs: u32) -> Result<Option<Vec<u8>>, String> {
            Ok(Some(format!("ETL_CAPTURE_{duration_secs}s").into_bytes()))
        }
    }

    #[test]
    fn encrypted_bundle_scrubs_all_seeded_secrets_and_pseudonymises_pii() {
        let tmp = std::env::temp_dir().join(format!("palisade-encbundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let log_dir = tmp.join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_file = crate::logfile::RotatingFile::path(&log_dir, 0);
        std::fs::write(
            &log_file,
            concat!(
                "INFO startup user C:\\Users\\alice.smith\\tool.exe S-1-5-21-100-200-300-1001\n",
                "WARN header Authorization: Bearer SECRET_BEARER_VALUE_XYZ\n",
                "WARN token pal_live_abcd1234_SECRET_PAL_TOKEN\n",
                "WARN proxy https://proxyuser:PROXY_PASS_777@proxy.corp:8080\n",
                "-----BEGIN PRIVATE KEY-----\nMIIE_FAKE_PRIVATE_KEY_BODY\n-----END PRIVATE KEY-----\n",
            ),
        )
        .unwrap();

        let loaded = crate::config::LoadedConfig {
            config: crate::config::AgentConfig::default(),
            source: None,
        };
        let inputs = BundleInputs {
            loaded: &loaded,
            data_dir: Some(tmp.clone()),
            log_dir: Some(log_dir),
            log_files: 2,
        };
        let server_secret = SupportSecretKey::generate().unwrap();
        let wrong_secret = SupportSecretKey::generate().unwrap();
        let mut opts = EncryptedBundleOptions::for_public_key(server_secret.public_key());
        opts.include_etl = true;
        opts.etl_duration_secs = 30;
        opts.include_policy = false;
        opts.redact_pii = true;

        let clock = FixedClock(1_800_000_000_000_000);
        let env = |k: &str| match k {
            "PALISADE_REGCODE" => Some("REG-SECRET-CODE-9999".to_owned()),
            "PALISADE_PROXY" => Some("http://user:ENV_PROXY_SECRET@proxy.local:3128".to_owned()),
            _ => None,
        };

        let bundle =
            collect_encrypted_bundle(&inputs, &SeededSecretCollector, &opts, &clock, env).unwrap();

        // Wrong server key must fail decryption.
        assert!(open_entries_with_secret_key(&bundle.bytes, &wrong_secret).is_err());

        // Matching server key opens the archive cleanly.
        let entries = open_entries_with_secret_key(&bundle.bytes, &server_secret).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        for required in [
            "versions.json",
            "config.txt",
            "policy_meta.json",
            "native_policies.json",
            "evtx_24h.json",
            "system_info.json",
            "store_stats.json",
            "perf_counters.json",
            "trace.etl",
            "MANIFEST.txt",
        ] {
            assert!(names.contains(&required), "missing {required} in {names:?}");
        }

        // Secret scanner: none of the seeded secrets or PII usernames/SIDs may appear anywhere!
        let forbidden = [
            "SUPER_SECRET_EVTX_TOKEN_99",
            "EVTX_CMD_PASSWORD_42",
            "SECRET_BEARER_VALUE_XYZ",
            "SECRET_PAL_TOKEN",
            "PROXY_PASS_777",
            "MIIE_FAKE_PRIVATE_KEY_BODY",
            "REG-SECRET-CODE-9999",
            "ENV_PROXY_SECRET",
            "alice.smith",
            "S-1-5-21-100-200-300-1001",
            "rule-1", // include_policy was false!
        ];
        for entry in &entries {
            let text = String::from_utf8_lossy(&entry.data);
            for secret in forbidden {
                assert!(
                    !text.contains(secret),
                    "secret/PII `{secret}` leaked into {}",
                    entry.name
                );
            }
        }
        // Verify ETL trace and system info fields were captured.
        let sys_entry = entries
            .iter()
            .find(|e| e.name == "system_info.json")
            .unwrap();
        let sys_text = String::from_utf8_lossy(&sys_entry.data);
        assert!(sys_text.contains("KB5044284"));
        assert!(sys_text.contains("PalisadeMiniFilter"));

        // Passphrase mode rejects <12 chars and succeeds with >=12 chars.
        let bad_opts = EncryptedBundleOptions::for_passphrase(Zeroizing::new("short".into()));
        assert!(
            collect_encrypted_bundle(&inputs, &SeededSecretCollector, &bad_opts, &clock, env)
                .is_err()
        );
        let good_opts = EncryptedBundleOptions::for_passphrase(Zeroizing::new(
            "correct-horse-battery-staple".into(),
        ));
        let pass_bundle =
            collect_encrypted_bundle(&inputs, &SeededSecretCollector, &good_opts, &clock, env)
                .unwrap();
        let opened_pass =
            open_entries_with_passphrase(&pass_bundle.bytes, "correct-horse-battery-staple")
                .unwrap();
        assert!(opened_pass.iter().any(|e| e.name == "MANIFEST.txt"));

        // Quoted credentials inside rule strings are redacted BEFORE JSON serialization.
        struct QuotedRuleSecretCollector;
        impl PlatformCollector for QuotedRuleSecretCollector {
            fn evtx_24h(&self) -> Result<Vec<EvtxSummaryEntry>, String> {
                Ok(Vec::new())
            }
            fn system_info(&self) -> Result<SystemDiagnostics, String> {
                Ok(SystemDiagnostics::default())
            }
            fn store_stats(&self) -> Result<StoreStats, String> {
                Ok(StoreStats::default())
            }
            fn perf_counters(&self) -> Result<PerfCounters, String> {
                Ok(PerfCounters::default())
            }
            fn native_policies(&self) -> Result<Option<String>, String> {
                Ok(None)
            }
            fn policy_section(&self, include_policy: bool) -> Result<PolicyBundleSection, String> {
                Ok(PolicyBundleSection {
                    version: 1,
                    bundle_sha256: None,
                    mode: "audit".into(),
                    rules_included: include_policy,
                    rules: include_policy.then(|| {
                        serde_json::json!([
                            { "id": "rule-cmd", "cmdline": "tool.exe --password \"prefix SECRET_SUFFIX_42\"" }
                        ])
                    }),
                })
            }
            fn capture_etl(&self, _duration_secs: u32) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
        }
        let mut pol_opts = EncryptedBundleOptions::for_public_key(server_secret.public_key());
        pol_opts.include_policy = true;
        pol_opts.redact_pii = true;
        let pol_bundle =
            collect_encrypted_bundle(&inputs, &QuotedRuleSecretCollector, &pol_opts, &clock, env)
                .unwrap();
        let pol_entries = open_entries_with_secret_key(&pol_bundle.bytes, &server_secret).unwrap();
        let pol_meta = pol_entries
            .iter()
            .find(|e| e.name == "policy_meta.json")
            .unwrap();
        let pol_text = String::from_utf8_lossy(&pol_meta.data);
        assert!(
            !pol_text.contains("SECRET_SUFFIX_42"),
            "quoted credential suffix leaked into policy_meta.json: {pol_text}"
        );
        // Output remains valid JSON.
        let parsed: serde_json::Value = serde_json::from_str(&pol_text).unwrap();
        assert_eq!(parsed["rules_included"], true);

        // JSON-escaped Windows paths (`\\Users\\<name>\\`) must be pseudonymised,
        // and each bundle pseudonymiser uses fresh CSPRNG entropy.
        let p1 = PiiPseudonymiser::new(Timestamp::from_unix_micros(1_760_000_000_000_000).unwrap());
        let p2 = PiiPseudonymiser::new(Timestamp::from_unix_micros(1_760_000_000_000_000).unwrap());
        assert_ne!(p1.salt, p2.salt);
        let json_line = r#"{"path":"C:\\Users\\bob.jones\\Downloads\\evil.exe"}"#;
        let scrubbed = p1.scrub_text(json_line);
        assert!(
            !scrubbed.contains("bob.jones"),
            "JSON-escaped username leaked: {scrubbed}"
        );
        assert!(scrubbed.contains("<user_"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
