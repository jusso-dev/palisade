//! 24-hour bounded local decision-trace store (#61, #67).
//!
//! Retains recent policy evaluation traces in a bounded ring with a 24-hour
//! TTL and optional redacted JSON-lines persistence (`decision-traces.jsonl`)
//! so local diagnostics (`--explain`) and support bundles can inspect why an
//! execution was allowed, audited or blocked.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fs::File;
#[cfg(test)]
use std::fs::OpenOptions;
#[cfg(test)]
use std::io::Write as _;
use std::io::{self, BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};

use palisade_policy::trace::Trace;
use palisade_policy::trace::privacy::Redactor;
use palisade_proto::events::{Sha256Hex, Timestamp};
use serde::{Deserialize, Serialize};

/// File name inside the agent data directory holding recent redacted traces.
pub const TRACES_FILE: &str = "decision-traces.jsonl";
/// Default retention window: 24 hours in microseconds (#61).
pub const DEFAULT_RETENTION_MICROS: i64 = 24 * 3_600 * 1_000_000;
/// Maximum number of traces held in memory.
pub const MAX_STORED_TRACES: usize = 10_000;
/// Maximum byte length of the on-disk trace JSONL file before compaction (8 MiB).
pub const MAX_TRACE_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum byte length of a single serialised trace record.
pub const MAX_TRACE_RECORD_BYTES: usize = 2 * palisade_policy::trace::limits::MAX_TRACE_BYTES;

/// One persisted or cached decision trace record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTrace {
    /// Canonical event ID, if the decision emitted an event.
    pub event_id: Option<String>,
    /// When the decision was made (UTC).
    pub recorded_at: Timestamp,
    /// Original file path evaluated.
    pub path: String,
    /// Lowercase forward-slash normalised path for case-insensitive lookup.
    pub path_normalised: String,
    /// SHA-256 of the file, if computed.
    pub sha256: Option<Sha256Hex>,
    /// Active policy version (`0` for built-in policies).
    pub policy_version: u64,
    /// Active policy bundle SHA-256, if loaded from a bundle.
    pub policy_hash: Option<Sha256Hex>,
    /// Decision outcome label (for example `"allow"`, `"block"`, `"audit"`).
    pub outcome: String,
    /// Winning rule ID, if a rule decided.
    pub rule_id: Option<String>,
    /// Winning rule name, if present.
    pub rule_name: Option<String>,
    /// Redacted `palisade_policy::trace::Trace` JSON payload.
    pub trace: serde_json::Value,
}

/// Context attached when converting a [`Trace`] into a [`StoredTrace`].
#[derive(Clone, Debug)]
pub struct TraceMeta<'a> {
    /// When the decision was made (UTC).
    pub recorded_at: Timestamp,
    /// Original file path evaluated.
    pub path: &'a str,
    /// SHA-256 of the file, if computed.
    pub sha256: Option<Sha256Hex>,
    /// Active policy version (`0` for built-in policies).
    pub policy_version: u64,
    /// Active policy bundle SHA-256, if loaded from a bundle.
    pub policy_hash: Option<Sha256Hex>,
    /// Canonical event ID, if the decision emitted an event.
    pub event_id: Option<String>,
}

impl StoredTrace {
    /// Builds a [`StoredTrace`] from a policy [`Trace`], scrubbing every
    /// string leaf through `redactor` so no secrets ever enter the store.
    ///
    /// # Errors
    ///
    /// Returns a reason if the trace cannot be serialised to JSON.
    pub fn from_trace(
        trace: &Trace,
        meta: TraceMeta<'_>,
        redactor: &Redactor,
    ) -> Result<Self, String> {
        let mut value = serde_json::to_value(trace).map_err(|e| format!("serialise trace: {e}"))?;
        redact_json_value(&mut value, redactor);
        let outcome = trace.decision.as_ref().map_or_else(
            || "none".to_owned(),
            |d| format!("{:?}", d.outcome()).to_ascii_lowercase(),
        );
        let matched = trace.decision.as_ref().and_then(|d| d.matched_rule());
        let rule_id = matched.map(|r| r.rule_id.to_string());
        let rule_name = matched
            .and_then(|r| r.display_id.as_ref())
            .map(|d| redactor.redact(&d.to_string()));
        let scrubbed_path = redactor.redact(meta.path);
        Ok(Self {
            event_id: meta.event_id,
            recorded_at: meta.recorded_at,
            path_normalised: normalise_path(&scrubbed_path),
            path: scrubbed_path,
            sha256: meta.sha256,
            policy_version: meta.policy_version,
            policy_hash: meta.policy_hash,
            outcome,
            rule_id,
            rule_name,
            trace: value,
        })
    }
}

/// Observability counters for [`DecisionTraceStore`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceStoreStats {
    /// Total traces accepted.
    pub recorded: u64,
    /// Traces dropped by 24-hour TTL expiry.
    pub expired: u64,
    /// Traces evicted due to capacity cap.
    pub evicted: u64,
    /// Traces skipped while loading from disk (malformed, oversized, or expired).
    pub load_skipped: u64,
}

/// Bounded 24-hour ring buffer of recent policy decision traces (#61, #67).
#[derive(Debug)]
pub struct DecisionTraceStore {
    retention_micros: i64,
    max_entries: usize,
    entries: VecDeque<StoredTrace>,
    stats: TraceStoreStats,
}

impl Default for DecisionTraceStore {
    fn default() -> Self {
        Self::new(DEFAULT_RETENTION_MICROS, MAX_STORED_TRACES)
    }
}

impl DecisionTraceStore {
    /// Creates a store keeping at most `max_entries` traces for
    /// `retention_micros` microseconds.
    #[must_use]
    pub const fn new(retention_micros: i64, max_entries: usize) -> Self {
        Self {
            retention_micros,
            max_entries,
            entries: VecDeque::new(),
            stats: TraceStoreStats {
                recorded: 0,
                expired: 0,
                evicted: 0,
                load_skipped: 0,
            },
        }
    }

    /// Records a new trace at UTC time `now`, expiring older-than-retention
    /// entries and evicting the oldest if at capacity.
    pub fn record(&mut self, entry: StoredTrace, now: Timestamp) {
        self.prune_expired(now);
        if self.max_entries == 0 {
            return;
        }
        if self.is_expired(&entry, now) {
            self.stats.expired = self.stats.expired.saturating_add(1);
            return;
        }
        while self.entries.len() >= self.max_entries {
            self.entries.pop_front();
            self.stats.evicted = self.stats.evicted.saturating_add(1);
        }
        self.entries.push_back(entry);
        self.stats.recorded = self.stats.recorded.saturating_add(1);
    }

    /// Drops entries older than the retention window at UTC time `now`.
    pub fn prune_expired(&mut self, now: Timestamp) -> usize {
        let mut removed = 0usize;
        while let Some(front) = self.entries.front() {
            if self.is_expired(front, now) {
                self.entries.pop_front();
                removed = removed.saturating_add(1);
                self.stats.expired = self.stats.expired.saturating_add(1);
            } else {
                break;
            }
        }
        removed
    }

    /// Finds non-expired traces matching `path` (case-insensitive, slash-agnostic),
    /// newest first.
    #[must_use]
    pub fn find_by_path(&self, path: &str, now: Timestamp) -> Vec<&StoredTrace> {
        let needle = normalise_path(path);
        self.entries
            .iter()
            .rev()
            .filter(|e| !self.is_expired(e, now) && e.path_normalised == needle)
            .collect()
    }

    /// Finds non-expired traces matching `sha256`, newest first.
    #[must_use]
    pub fn find_by_sha256(&self, sha256: Sha256Hex, now: Timestamp) -> Vec<&StoredTrace> {
        self.entries
            .iter()
            .rev()
            .filter(|e| !self.is_expired(e, now) && e.sha256 == Some(sha256))
            .collect()
    }

    /// Finds the most recent non-expired trace matching `event_id`.
    #[must_use]
    pub fn find_by_event_id(&self, event_id: &str, now: Timestamp) -> Option<&StoredTrace> {
        self.entries
            .iter()
            .rev()
            .find(|e| !self.is_expired(e, now) && e.event_id.as_deref() == Some(event_id))
    }

    /// Returns up to `limit` most recent non-expired traces, newest first.
    #[must_use]
    pub fn recent(&self, limit: usize, now: Timestamp) -> Vec<&StoredTrace> {
        self.entries
            .iter()
            .rev()
            .filter(|e| !self.is_expired(e, now))
            .take(limit)
            .collect()
    }

    /// Current number of stored traces.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no traces are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current counters.
    #[must_use]
    pub const fn stats(&self) -> TraceStoreStats {
        self.stats
    }

    /// Path to `decision-traces.jsonl` inside `data_dir`.
    #[must_use]
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(TRACES_FILE)
    }

    /// Appends one redacted [`StoredTrace`] to `decision-traces.jsonl` inside
    /// `data_dir`, truncating/rotating if the file exceeds
    /// [`MAX_TRACE_FILE_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns an I/O or serialisation error if the record is oversized or
    /// cannot be written.
    pub fn append_to_file(data_dir: &Path, entry: &StoredTrace) -> Result<(), String> {
        let lock =
            super::store::exclusive(data_dir, "decision-traces.lock").map_err(|e| e.to_string())?;
        let mut store =
            Self::load_from_file(data_dir, entry.recorded_at).map_err(|e| e.to_string())?;
        store.record(entry.clone(), entry.recorded_at);
        store.persist(data_dir).map_err(|e| e.to_string())?;
        drop(lock);
        Ok(())
    }

    /// Removes expired records from an existing trace file. Concurrent
    /// explain requests share the writer lock and remain in the file.
    ///
    /// # Errors
    ///
    /// Returns a filesystem error when the protected store is unavailable.
    pub fn prune_file(data_dir: &Path, now: Timestamp) -> io::Result<()> {
        Self::pruned_snapshot(data_dir, now).map(|_| ())
    }

    /// Reads the same retained records used for on-disk compaction, while
    /// holding the writer lock. Collection can export these typed records
    /// without reopening a potentially replaced file.
    pub(crate) fn pruned_snapshot(data_dir: &Path, now: Timestamp) -> io::Result<Option<Self>> {
        if !Self::file_path(data_dir).try_exists()? {
            return Ok(None);
        }
        let _lock = super::store::exclusive(data_dir, "decision-traces.lock")?;
        let store = Self::load_from_file(data_dir, now)?;
        if store.stats.load_skipped > 0 || store.stats.evicted > 0 {
            store.persist(data_dir)?;
        }
        Ok(Some(store))
    }

    fn persist(&self, data_dir: &Path) -> io::Result<()> {
        let mut lines = Vec::new();
        let mut total = 0_u64;
        for entry in self.entries.iter().rev() {
            let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
            if line.len() > MAX_TRACE_RECORD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oversize trace record",
                ));
            }
            line.push(b'\n');
            total = total.saturating_add(line.len() as u64);
            if total > MAX_TRACE_FILE_BYTES {
                break;
            }
            lines.push(line);
        }
        let bytes = lines.into_iter().rev().flatten().collect::<Vec<_>>();
        super::store::write_atomic(data_dir, &Self::file_path(data_dir), &bytes)
    }

    /// Loads non-expired traces from `decision-traces.jsonl` in `data_dir`.
    /// Missing files return an empty store; malformed or expired lines are
    /// skipped and counted in [`TraceStoreStats::load_skipped`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if an existing file cannot be opened.
    pub fn load_from_file(data_dir: &Path, now: Timestamp) -> io::Result<Self> {
        let mut store = Self::default();
        let path = Self::file_path(data_dir);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(store),
            Err(e) => return Err(e),
        };
        if file.metadata()?.len() > MAX_TRACE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversize trace store",
            ));
        }
        let reader = BufReader::new(file.take(MAX_TRACE_FILE_BYTES));
        for line in reader.lines() {
            let Ok(line) = line else {
                store.stats.load_skipped = store.stats.load_skipped.saturating_add(1);
                continue;
            };
            if line.trim().is_empty() || line.len() > MAX_TRACE_RECORD_BYTES {
                store.stats.load_skipped = store.stats.load_skipped.saturating_add(1);
                continue;
            }
            match serde_json::from_str::<StoredTrace>(&line) {
                Ok(entry) if !store.is_expired(&entry, now) => {
                    store.record(entry, now);
                }
                _ => {
                    store.stats.load_skipped = store.stats.load_skipped.saturating_add(1);
                }
            }
        }
        Ok(store)
    }

    fn is_expired(&self, entry: &StoredTrace, now: Timestamp) -> bool {
        !(0..=self.retention_micros).contains(
            &now.unix_micros()
                .saturating_sub(entry.recorded_at.unix_micros()),
        )
    }
}

/// Normalises a path for case-insensitive, slash-agnostic trace lookup.
#[must_use]
pub fn normalise_path(path: &str) -> String {
    path.trim().replace('\\', "/").to_ascii_lowercase()
}

/// Scrubs structured data before serialisation so quotes, brackets and
/// commas remain JSON syntax. A named credential may hold an entire object.
pub(crate) fn redact_json_value(value: &mut serde_json::Value, redactor: &Redactor) {
    match value {
        serde_json::Value::String(s) => {
            *s = redactor.redact(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor);
            }
        }
        serde_json::Value::Object(map) => {
            for (name, val) in map {
                if secret_member(name) {
                    *val =
                        serde_json::Value::String(palisade_policy::trace::privacy::REDACTED.into());
                } else {
                    redact_json_value(val, redactor);
                }
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Recognises common credential names in camelCase and separated forms,
/// including names from older persisted traces.
fn secret_member(name: &str) -> bool {
    let name = name.to_ascii_lowercase().replace(['_', '-', '.', ' '], "");
    [
        "pass",
        "pwd",
        "secret",
        "token",
        "apikey",
        "accesskey",
        "privatekey",
        "registrationcode",
        "regcode",
        "authorization",
        "credential",
        "cookie",
    ]
    .iter()
    .any(|part| name.contains(part))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs: i64) -> Timestamp {
        Timestamp::from_unix_micros(1_700_000_000_000_000 + secs * 1_000_000).unwrap()
    }

    fn sample(secs: i64, path: &str, sha_ch: char, event_id: Option<&str>) -> StoredTrace {
        let sha: Sha256Hex = std::iter::repeat_n(sha_ch, 64)
            .collect::<String>()
            .parse()
            .unwrap();
        StoredTrace {
            event_id: event_id.map(str::to_owned),
            recorded_at: ts(secs),
            path: path.to_owned(),
            path_normalised: normalise_path(path),
            sha256: Some(sha),
            policy_version: 7,
            policy_hash: None,
            outcome: "block".to_owned(),
            rule_id: Some("rule-1".to_owned()),
            rule_name: Some("Block unsigned".to_owned()),
            trace: serde_json::json!({"decision": {"outcome": "block"}}),
        }
    }

    #[test]
    fn expires_entries_after_24_hours_and_looks_up_case_insensitively() {
        let mut store = DecisionTraceStore::default();
        store.record(sample(0, r"C:\Apps\Tool.EXE", 'a', Some("evt-1")), ts(0));
        store.record(
            sample(3_600, r"C:\Apps\Other.exe", 'b', Some("evt-2")),
            ts(3_600),
        );

        // Lookup by normalised path, SHA-256, and event ID works within 24h.
        let by_path = store.find_by_path("c:/apps/tool.exe", ts(3_600));
        assert_eq!(by_path.len(), 1);
        assert_eq!(by_path.first().unwrap().event_id.as_deref(), Some("evt-1"));

        let sha_a: Sha256Hex = "a".repeat(64).parse().unwrap();
        assert_eq!(store.find_by_sha256(sha_a, ts(3_600)).len(), 1);
        assert!(store.find_by_event_id("evt-2", ts(3_600)).is_some());

        // After 24h + 1s, evt-1 expires while evt-2 (recorded at +1h) stays.
        let after_24h = ts(24 * 3_600 + 1);
        assert!(store.find_by_path("c:/apps/tool.exe", after_24h).is_empty());
        assert_eq!(store.find_by_path("c:/apps/other.exe", after_24h).len(), 1);
        assert_eq!(store.prune_expired(after_24h), 1);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn jsonl_round_trip_skips_malformed_and_expired_lines() {
        let dir =
            std::env::temp_dir().join(format!("palisade-trace-store-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = sample(0, r"C:\old.exe", '1', Some("evt-old"));
        let fresh = sample(24 * 3_600, r"C:\fresh.exe", '2', Some("evt-fresh"));

        DecisionTraceStore::append_to_file(&dir, &old).unwrap();
        // Inject a corrupted line between valid records.
        let mut f = OpenOptions::new()
            .append(true)
            .open(DecisionTraceStore::file_path(&dir))
            .unwrap();
        writeln!(f, "{{not valid json").unwrap();
        drop(f); // Release the writer before the atomic replacement on Windows.
        DecisionTraceStore::append_to_file(&dir, &fresh).unwrap();

        let now = ts(24 * 3_600 + 60);
        let loaded = DecisionTraceStore::load_from_file(&dir, now).unwrap();
        assert_eq!(loaded.len(), 1);
        // Appending the fresh trace compacted the malformed line.
        assert_eq!(loaded.stats().load_skipped, 1);
        DecisionTraceStore::prune_file(&dir, now).unwrap();
        assert_eq!(
            DecisionTraceStore::load_from_file(&dir, now)
                .unwrap()
                .stats()
                .load_skipped,
            0
        );
        assert_eq!(
            loaded
                .find_by_event_id("evt-fresh", now)
                .map(|t| t.path.as_str()),
            Some(r"C:\fresh.exe")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
