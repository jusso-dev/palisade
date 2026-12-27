//! SIEM export (#199): push destinations, the checkpoint pull API and bulk
//! export jobs.
//!
//! Push destinations share the [`destination::ExportDestination`] contract
//! (`encode_batch`, `classify_error`) and per-destination metrics:
//!
//! - [`hec`]: HTTP event collector, with the collector envelope, per-category
//!   `sourcetype`, gzip and indexer acknowledgement polling.
//! - [`dcr`]: cloud SIEM data-collection API, with an OAuth2
//!   client-credentials token cache, per-category stream routing, optional
//!   `snake_case` flattening with a generated table schema, `Retry-After`
//!   handling and payload-limit batch splitting.
//! - [`https_sink`]: generic HTTPS JSON or NDJSON with six auth modes and a
//!   body template.
//! - [`object_store`]: gzip NDJSON objects partitioned by
//!   `tenant/yyyy/mm/dd/hh`, uploaded through a pluggable uploader with
//!   Signature Version 4 signing and server-side encryption passthrough.
//!
//! Pull and export:
//!
//! - [`checkpoint`]: tenant-bound AEAD-sealed opaque checkpoints over a
//!   gapless per-stream ingest sequence, with retention expiry.
//! - [`bulk_export`]: queued CSV, NDJSON and XML export jobs with progress,
//!   cancel, a per-tenant concurrency limit and signed download tokens.
//! - [`routes`]: the management API.
//!
//! Secrets are held by reference ([`crate::notify::SecretRef`]) and are
//! never logged or returned.

#![forbid(unsafe_code)]

pub mod bulk_export;
pub mod checkpoint;
pub mod dcr;
pub mod destination;
pub mod hec;
pub mod https_sink;
pub mod object_store;
pub mod routes;
pub(crate) mod stored;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde::Serialize;
use serde_json::{Map, Value, json};

use self::bulk_export::ExportJobStore;
use self::checkpoint::{
    CheckpointCodec, CheckpointError, ExportRecord, PullFilter, PullPage, SequencedLog, SiemStream,
    paginate, resolve_after,
};
use self::destination::{DestinationKind, DestinationMetrics, MetricsSnapshot};
pub(crate) use self::stored::run_exports;
use crate::mgmt::audit::AuditEntry;
use crate::mgmt::tracked::Part;

/// Default retention of pullable records: 30 days.
pub const DEFAULT_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// Default per-token pull rate limit, requests per minute.
pub const DEFAULT_PULL_RATE_PER_MIN: usize = 600;

/// A registered push destination's metrics.
#[derive(Clone, Debug)]
pub struct RegisteredDestination {
    /// Owning tenant ID, or `None` for an instance-wide (root-tenant) destination.
    pub tenant_id: Option<String>,
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: DestinationKind,
    /// Counters shared with the sink.
    pub metrics: Arc<DestinationMetrics>,
}

/// A destination's status for the API.
#[derive(Clone, Debug, Serialize)]
pub struct DestinationStatus {
    /// Name.
    pub name: String,
    /// Kind.
    pub kind: DestinationKind,
    /// Counters.
    #[serde(flatten)]
    pub metrics: MetricsSnapshot,
}

/// A pull response.
#[derive(Clone, Debug, Serialize)]
pub struct PullResponse {
    /// The records.
    pub events: Vec<ExportRecord>,
    /// Pass this as `checkpoint` on the next call.
    pub next_checkpoint: String,
    /// Whether more records are available now.
    pub has_more: bool,
}

/// The record of an audit entry in `stream`, numbered like the audit log.
fn audit_record(entry: &AuditEntry, stream: SiemStream) -> ExportRecord {
    let body = if stream == SiemStream::PolicyChanges {
        json!({
            "audit_id": entry.id,
            "audit_seq": entry.seq,
            "occurred_at": entry.occurred_at,
            "actor_id": entry.actor_id,
            "actor_display": entry.actor_display,
            "action": entry.action,
            "target_type": entry.target_type,
            "target_id": entry.target_id,
            "target_display": entry.target_display,
            "diff": entry.diff.clone().unwrap_or_else(|| Value::Array(Vec::new())),
        })
    } else {
        serde_json::to_value(entry).unwrap_or(Value::Null)
    };
    ExportRecord {
        seq: u64::try_from(entry.seq).unwrap_or(0),
        time_ms: entry
            .occurred_at
            .parse::<jiff::Timestamp>()
            .map_or(0, |t| t.as_millisecond()),
        event_type: entry.action.clone(),
        category: entry.category.clone(),
        outcome: Some(entry.outcome.clone()),
        host_group: None,
        host: None,
        body,
    }
}

fn is_policy_change(entry: &AuditEntry) -> bool {
    matches!(entry.category.as_str(), "policy" | "rule")
}

/// Shared SIEM export state: pullable logs, checkpoint codec, export jobs
/// and destination metrics.
///
/// With a database, `logs` holds execution events only; see `stored`.
pub struct SiemExportStore {
    codec: RwLock<Arc<CheckpointCodec>>,
    logs: Mutex<BTreeMap<(String, SiemStream), SequencedLog>>,
    retention_ms: i64,
    /// Bulk export jobs.
    pub jobs: ExportJobStore,
    /// Records captured for queued export jobs.
    pending_exports: Mutex<BTreeMap<String, Vec<ExportRecord>>>,
    destinations: Mutex<Vec<RegisteredDestination>>,
}

impl std::fmt::Debug for SiemExportStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiemExportStore")
            .field("retention_ms", &self.retention_ms)
            .finish_non_exhaustive()
    }
}

impl SiemExportStore {
    /// A store sealing checkpoints with `codec` and keeping records for
    /// `retention_ms`.
    #[must_use]
    pub fn new(codec: CheckpointCodec, retention_ms: i64, jobs: ExportJobStore) -> Self {
        Self {
            codec: RwLock::new(Arc::new(codec)),
            logs: Mutex::new(BTreeMap::new()),
            retention_ms: retention_ms.max(1),
            jobs,
            pending_exports: Mutex::new(BTreeMap::new()),
            destinations: Mutex::new(Vec::new()),
        }
    }

    /// A store whose checkpoints and download tokens are keyed from
    /// `key`, so checkpoints stay valid across restarts when the key does.
    ///
    /// # Errors
    ///
    /// When the AEAD implementation refuses the derived key.
    pub fn with_key(key: &[u8; 32]) -> Result<Self, &'static str> {
        Ok(Self::new(
            CheckpointCodec::new(&derive(key, CHECKPOINT_LABEL))?,
            DEFAULT_RETENTION_MS,
            ExportJobStore::new(
                &derive(key, DOWNLOAD_LABEL),
                bulk_export::DEFAULT_MAX_CONCURRENT_PER_TENANT,
            ),
        ))
    }

    /// Seals checkpoints and signs download links with the installation's
    /// `key` from now on.
    pub(crate) fn set_key(&self, key: &[u8; 32]) -> Result<(), &'static str> {
        let codec = CheckpointCodec::new(&derive(key, CHECKPOINT_LABEL))?;
        *self.codec.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(codec);
        self.jobs.set_key(&derive(key, DOWNLOAD_LABEL));
        Ok(())
    }

    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![self.jobs.part()]
    }

    fn logs(&self) -> std::sync::MutexGuard<'_, BTreeMap<(String, SiemStream), SequencedLog>> {
        self.logs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The checkpoint codec.
    #[must_use]
    pub fn codec(&self) -> Arc<CheckpointCodec> {
        Arc::clone(&self.codec.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Appends a record to `tenant`'s `stream`, returning its sequence.
    pub fn append(&self, tenant: &str, stream: SiemStream, record: ExportRecord) -> u64 {
        // Prune here too: without a client pulling, nothing else would.
        let cutoff = record.time_ms.saturating_sub(self.retention_ms);
        let mut logs = self.logs();
        let log = logs.entry((tenant.to_owned(), stream)).or_default();
        log.prune_before(cutoff);
        log.append(|_| record)
    }

    /// Appends an execution event.
    pub fn ingest_event(&self, tenant: &str, time_ms: i64, event: Map<String, Value>) -> u64 {
        self.append(
            tenant,
            SiemStream::Events,
            ExportRecord::from_event(0, time_ms, event),
        )
    }

    /// Mirrors a committed admin audit entry into the `admin_audit` stream,
    /// and policy and rule changes into the `policy_changes` stream with
    /// their typed JSON Patch diff.
    pub fn ingest_audit(&self, entry: &AuditEntry, time_ms: i64) {
        let mirror = |stream| {
            let record = ExportRecord {
                time_ms,
                ..audit_record(entry, stream)
            };
            self.append(&entry.tenant_id, stream, record);
        };
        mirror(SiemStream::AdminAudit);
        if is_policy_change(entry) {
            mirror(SiemStream::PolicyChanges);
        }
    }

    /// Drops records older than the retention window at `now_ms`.
    pub fn prune(&self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(self.retention_ms);
        for log in self.logs().values_mut() {
            log.prune_before(cutoff);
        }
    }

    /// Removes events about a privacy subject from the pullable logs (#228).
    pub fn delete_where(&self, tenant: &str, pred: impl Fn(&ExportRecord) -> bool) -> usize {
        let mut removed = 0;
        for ((t, _), log) in self.logs().iter_mut() {
            if t == tenant {
                removed += log.remove_where(&pred);
            }
        }
        removed
    }

    /// One page of `tenant`'s `stream` after `checkpoint`.
    ///
    /// # Errors
    ///
    /// A foreign, forged or expired checkpoint.
    pub fn pull(
        &self,
        tenant: &str,
        stream: SiemStream,
        checkpoint: Option<&str>,
        limit: usize,
        filter: &PullFilter,
        now_ms: i64,
    ) -> Result<PullResponse, CheckpointError> {
        self.prune(now_ms);
        let guard = self.logs();
        let empty = SequencedLog::default();
        let log = guard.get(&(tenant.to_owned(), stream)).unwrap_or(&empty);
        let codec = self.codec();
        let after = resolve_after(&codec, tenant, stream, checkpoint, log.pruned_through())?;
        if after > log.high_water() {
            // From before a restart, or from another server: this log never
            // got that far, and waiting for it to do so would skip records.
            return Err(CheckpointError::Expired {
                oldest_checkpoint: codec.seal(tenant, stream, log.pruned_through()),
            });
        }
        let PullPage {
            records,
            next_seq,
            has_more,
        } = paginate(log.after(after), after, limit, filter);
        Ok(PullResponse {
            events: records,
            next_checkpoint: codec.seal(tenant, stream, next_seq),
            has_more,
        })
    }

    /// Registers an instance-wide (root-tenant) push destination's metrics for
    /// the status API.
    pub fn register_destination(
        &self,
        name: &str,
        kind: DestinationKind,
        metrics: Arc<DestinationMetrics>,
    ) {
        self.register_destination_inner(None, name, kind, metrics);
    }

    /// Registers a tenant-scoped push destination's metrics for the status API.
    pub fn register_tenant_destination(
        &self,
        tenant_id: &str,
        name: &str,
        kind: DestinationKind,
        metrics: Arc<DestinationMetrics>,
    ) {
        self.register_destination_inner(Some(tenant_id.to_owned()), name, kind, metrics);
    }

    fn register_destination_inner(
        &self,
        tenant_id: Option<String>,
        name: &str,
        kind: DestinationKind,
        metrics: Arc<DestinationMetrics>,
    ) {
        let mut guard = self
            .destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.retain(|d| !(d.tenant_id == tenant_id && d.name == name));
        guard.push(RegisteredDestination {
            tenant_id,
            name: name.to_owned(),
            kind,
            metrics,
        });
    }

    /// Every registered destination with its counters.
    #[must_use]
    pub fn destination_status(&self) -> Vec<DestinationStatus> {
        self.destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|d| DestinationStatus {
                name: d.name.clone(),
                kind: d.kind,
                metrics: d.metrics.snapshot(),
            })
            .collect()
    }

    /// Registered destinations visible to `tenant_id`. Instance-wide
    /// destinations (`tenant_id == None`) are exposed only when `is_root` is
    /// `true` so child tenants cannot inspect instance-level or sibling sinks.
    #[must_use]
    pub fn destination_status_for_tenant(
        &self,
        tenant_id: &str,
        is_root: bool,
    ) -> Vec<DestinationStatus> {
        self.destinations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|d| match d.tenant_id.as_deref() {
                Some(owner) => owner == tenant_id,
                None => is_root,
            })
            .map(|d| DestinationStatus {
                name: d.name.clone(),
                kind: d.kind,
                metrics: d.metrics.snapshot(),
            })
            .collect()
    }

    /// Stores the records a queued export job will render.
    pub fn stash_export_input(&self, job_id: &str, records: Vec<ExportRecord>) {
        self.pending_exports
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(job_id.to_owned(), records);
    }

    /// Starts every queued job that has a free slot and runs it to the end.
    /// Returns the finished jobs.
    pub fn run_ready_exports(&self, now_secs: i64) -> Vec<bulk_export::ExportJob> {
        let mut finished = Vec::new();
        loop {
            let started = self.jobs.start_ready();
            if started.is_empty() {
                break;
            }
            for id in started {
                let input = self
                    .pending_exports
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&id)
                    .unwrap_or_default();
                if let Some(job) = self.jobs.run(&id, &input, now_secs) {
                    finished.push(job);
                }
            }
        }
        finished
    }
}

const CHECKPOINT_LABEL: &[u8] = b"palisade-siem-checkpoint-v1";
const DOWNLOAD_LABEL: &[u8] = b"palisade-siem-download-v1";

fn derive(key: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), label);
    let mut out = [0_u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[cfg(test)]
mod tests;
