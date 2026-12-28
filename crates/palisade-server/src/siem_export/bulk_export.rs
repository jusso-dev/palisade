//! Bulk export jobs (#199).
//!
//! A job renders a record set to CSV, NDJSON or XML in the background.
//! Jobs queue per tenant: at most `max_concurrent_per_tenant` (default 2)
//! run at once and the rest wait. A job reports progress, can be cancelled
//! while queued or running, and its result is downloaded with a
//! time-limited HMAC-signed token bound to the tenant and job.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{PoisonError, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::checkpoint::ExportRecord;
use crate::mgmt::tracked::{Part, TouchMap, Tracked, TrackedGuard, lock_tracked};

/// Default number of jobs that may run at once per tenant.
pub const DEFAULT_MAX_CONCURRENT_PER_TENANT: usize = 2;
/// Maximum active (queued or running) export jobs allowed per tenant at once.
pub const MAX_ACTIVE_JOBS_PER_TENANT: usize = 16;
/// Maximum total export jobs (active plus finished) retained per tenant.
pub const MAX_JOBS_PER_TENANT: usize = 100;
/// Default lifetime of a download token, in seconds.
pub const DEFAULT_DOWNLOAD_TTL_SECS: i64 = 15 * 60;
/// How long a finished job and its file are kept.
pub const EXPORT_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// How long a server may take over one job before another starts it again.
const RUN_LEASE_SECS: i64 = 15 * 60;

/// The output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// RFC 4180 CSV with a header row.
    Csv,
    /// One JSON object per line.
    Ndjson,
    /// `<records><record>...</record></records>`.
    Xml,
}

impl ExportFormat {
    /// The `Content-Type`.
    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Csv => "text/csv; charset=utf-8",
            Self::Ndjson => "application/x-ndjson",
            Self::Xml => "application/xml",
        }
    }

    /// The file extension.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Ndjson => "ndjson",
            Self::Xml => "xml",
        }
    }
}

/// The lifecycle of an export job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportJobStatus {
    /// Waiting for a slot.
    Queued,
    /// Rendering.
    Running,
    /// Finished; the result can be downloaded.
    Succeeded,
    /// Failed.
    Failed,
    /// Cancelled.
    Cancelled,
}

impl ExportJobStatus {
    /// Whether the job has finished.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }
}

/// An export job as returned by the API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportJob {
    /// Job ID.
    pub id: String,
    /// Owning tenant.
    pub tenant_id: String,
    /// Who asked for it.
    pub created_by: String,
    /// Format.
    pub format: ExportFormat,
    /// The query (PQL) it exports.
    pub query: String,
    /// Status.
    pub status: ExportJobStatus,
    /// Progress, `0..=100`.
    pub progress: u8,
    /// Records written.
    pub records: usize,
    /// Result size in bytes.
    pub bytes: usize,
    /// Failure reason.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// Created, epoch seconds.
    pub created_at_secs: i64,
    /// Finished, epoch seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at_secs: Option<i64>,
}

impl ExportJob {
    /// Whether there is a file to download.
    #[must_use]
    pub fn has_result(&self) -> bool {
        self.status == ExportJobStatus::Succeeded
    }
}

/// Why an export store call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportJobError {
    /// No such job for the tenant.
    NotFound,
    /// The job is not in a state that allows the call.
    Conflict(&'static str),
    /// The download token is invalid or expired.
    BadToken,
}

/// A server's claim on a running job.
#[derive(Serialize, Deserialize)]
struct Run {
    id: String,
    until: i64,
}

#[derive(Serialize, Deserialize)]
struct JobEntry {
    job: ExportJob,
    cancel_requested: bool,
    #[serde(default)]
    run: Option<Run>,
    /// The file, while there is no database to hold it.
    #[serde(skip)]
    result: Option<Vec<u8>>,
}

impl JobEntry {
    fn abandoned(&self, now_secs: i64) -> bool {
        self.job.status == ExportJobStatus::Running
            && self.run.as_ref().is_some_and(|r| r.until <= now_secs)
    }
}

/// Queues, runs and stores bulk export jobs.
pub struct ExportJobStore {
    jobs: Tracked<TouchMap<String, JobEntry>>,
    max_concurrent_per_tenant: usize,
    signing_key: RwLock<hmac::Key>,
}

impl std::fmt::Debug for ExportJobStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportJobStore")
            .field("max_concurrent_per_tenant", &self.max_concurrent_per_tenant)
            .finish_non_exhaustive()
    }
}

impl Default for ExportJobStore {
    fn default() -> Self {
        let mut key = [0_u8; 32];
        let _ = SystemRandom::new().fill(&mut key);
        Self::new(&key, DEFAULT_MAX_CONCURRENT_PER_TENANT)
    }
}

impl ExportJobStore {
    /// A store signing download tokens with `key`.
    #[must_use]
    pub fn new(key: &[u8; 32], max_concurrent_per_tenant: usize) -> Self {
        Self {
            jobs: Tracked::default(),
            max_concurrent_per_tenant: max_concurrent_per_tenant.max(1),
            signing_key: RwLock::new(hmac::Key::new(hmac::HMAC_SHA256, key)),
        }
    }

    fn lock(&self) -> TrackedGuard<'_, TouchMap<String, JobEntry>> {
        lock_tracked(&self.jobs)
    }

    /// The stored state (ADR 0023). The files are `mgmt_blob` rows.
    pub(crate) fn part(&self) -> Part<'_> {
        Part::touched(
            "siem_export_job",
            &self.jobs,
            |s| s,
            |s| s,
            |_, v| Some(v.job.tenant_id.clone()),
        )
    }

    /// Signs download tokens with `key` from now on.
    pub(crate) fn set_key(&self, key: &[u8; 32]) {
        *self
            .signing_key
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hmac::Key::new(hmac::HMAC_SHA256, key);
    }

    fn signing_key(&self) -> hmac::Key {
        self.signing_key
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The format of a job.
    pub(crate) fn format(&self, id: &str) -> Option<ExportFormat> {
        self.lock().get(id).map(|e| e.job.format)
    }

    /// Returns `true` when `tenant_id` has room for another active
    /// (queued or running) export job under [`MAX_ACTIVE_JOBS_PER_TENANT`].
    #[must_use]
    pub fn has_active_capacity(&self, tenant_id: &str) -> bool {
        self.lock()
            .values()
            .filter(|e| e.job.tenant_id == tenant_id && !e.job.status.is_terminal())
            .count()
            < MAX_ACTIVE_JOBS_PER_TENANT
    }

    fn prune_and_cap_tenant(jobs: &mut TouchMap<String, JobEntry>, tenant_id: &str, now_secs: i64) {
        jobs.retain(|_, e| {
            e.job
                .finished_at_secs
                .is_none_or(|t| now_secs.saturating_sub(t) < EXPORT_RETENTION_SECS)
        });
        let mut tenant_count = jobs
            .values()
            .filter(|e| e.job.tenant_id == tenant_id)
            .count();
        while tenant_count >= MAX_JOBS_PER_TENANT {
            let oldest_terminal = jobs
                .values()
                .filter(|e| e.job.tenant_id == tenant_id && e.job.status.is_terminal())
                .min_by_key(|e| {
                    (
                        e.job.finished_at_secs.unwrap_or(e.job.created_at_secs),
                        e.job.created_at_secs,
                        e.job.id.clone(),
                    )
                })
                .map(|e| e.job.id.clone());
            let Some(evict_id) = oldest_terminal else {
                break;
            };
            jobs.remove(&evict_id);
            tenant_count -= 1;
        }
    }

    /// Queues a job for `tenant_id`, enforcing [`MAX_ACTIVE_JOBS_PER_TENANT`]
    /// and evicting the oldest finished jobs of `tenant_id` once
    /// [`MAX_JOBS_PER_TENANT`] is reached.
    ///
    /// # Errors
    ///
    /// Returns [`ExportJobError::Conflict`] when `tenant_id` already has
    /// [`MAX_ACTIVE_JOBS_PER_TENANT`] active (queued or running) jobs.
    pub fn try_enqueue(
        &self,
        id: String,
        tenant_id: &str,
        created_by: &str,
        format: ExportFormat,
        query: &str,
        now_secs: i64,
    ) -> Result<ExportJob, ExportJobError> {
        let mut jobs = self.lock();
        let active = jobs
            .values()
            .filter(|e| e.job.tenant_id == tenant_id && !e.job.status.is_terminal())
            .count();
        if active >= MAX_ACTIVE_JOBS_PER_TENANT {
            return Err(ExportJobError::Conflict(
                "too many export jobs are already queued or running for this tenant",
            ));
        }
        Self::prune_and_cap_tenant(&mut jobs, tenant_id, now_secs);
        let job = ExportJob {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            created_by: created_by.to_owned(),
            format,
            query: query.to_owned(),
            status: ExportJobStatus::Queued,
            progress: 0,
            records: 0,
            bytes: 0,
            problem: None,
            created_at_secs: now_secs,
            finished_at_secs: None,
        };
        jobs.insert(
            id,
            JobEntry {
                job: job.clone(),
                cancel_requested: false,
                run: None,
                result: None,
            },
        );
        Ok(job)
    }

    /// Queues a job, pruning expired jobs and capping retained history per
    /// tenant at [`MAX_JOBS_PER_TENANT`].
    pub fn enqueue(
        &self,
        id: String,
        tenant_id: &str,
        created_by: &str,
        format: ExportFormat,
        query: &str,
        now_secs: i64,
    ) -> ExportJob {
        let job = ExportJob {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            created_by: created_by.to_owned(),
            format,
            query: query.to_owned(),
            status: ExportJobStatus::Queued,
            progress: 0,
            records: 0,
            bytes: 0,
            problem: None,
            created_at_secs: now_secs,
            finished_at_secs: None,
        };
        let mut jobs = self.lock();
        Self::prune_and_cap_tenant(&mut jobs, tenant_id, now_secs);
        jobs.insert(
            id,
            JobEntry {
                job: job.clone(),
                cancel_requested: false,
                run: None,
                result: None,
            },
        );
        job
    }

    /// The job, if it belongs to `tenant_id`.
    #[must_use]
    pub fn get(&self, tenant_id: &str, id: &str) -> Option<ExportJob> {
        self.lock()
            .get(id)
            .filter(|e| e.job.tenant_id == tenant_id)
            .map(|e| e.job.clone())
    }

    /// The tenant's jobs, oldest first.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ExportJob> {
        self.lock()
            .values()
            .filter(|e| e.job.tenant_id == tenant_id)
            .map(|e| e.job.clone())
            .collect()
    }

    /// Requests cancellation. A queued job is cancelled at once; a running
    /// job stops at its next progress step.
    ///
    /// # Errors
    ///
    /// Not found, or the job already finished.
    pub fn cancel(
        &self,
        tenant_id: &str,
        id: &str,
        now_secs: i64,
    ) -> Result<ExportJob, ExportJobError> {
        let mut guard = self.lock();
        let e = guard
            .get_mut(id)
            .filter(|e| e.job.tenant_id == tenant_id)
            .ok_or(ExportJobError::NotFound)?;
        match e.job.status {
            ExportJobStatus::Queued => {
                e.job.status = ExportJobStatus::Cancelled;
                e.job.finished_at_secs = Some(now_secs);
            }
            ExportJobStatus::Running => e.cancel_requested = true,
            _ => return Err(ExportJobError::Conflict("the job has already finished")),
        }
        Ok(e.job.clone())
    }

    /// Moves queued jobs to running while each tenant stays under its
    /// limit, oldest first, and returns the started job IDs.
    pub fn start_ready(&self) -> Vec<String> {
        let mut guard = self.lock();
        let ready = self.ready(&guard, i64::MIN);
        for id in &ready {
            if let Some(e) = guard.get_mut(id) {
                e.job.status = ExportJobStatus::Running;
            }
        }
        ready
    }

    /// The jobs that may start, oldest first: queued ones, and running ones
    /// whose server went away.
    fn ready(&self, jobs: &TouchMap<String, JobEntry>, now_secs: i64) -> Vec<String> {
        let mut running: BTreeMap<&str, usize> = BTreeMap::new();
        let mut waiting = Vec::new();
        for e in jobs.values() {
            if e.job.status == ExportJobStatus::Queued || e.abandoned(now_secs) {
                waiting.push((e.job.created_at_secs, &e.job));
            } else if e.job.status == ExportJobStatus::Running {
                *running.entry(&e.job.tenant_id).or_default() += 1;
            }
        }
        waiting.sort_by_key(|(at, job)| (*at, &job.id));
        let mut out = Vec::new();
        for (_, job) in waiting {
            let n = running.entry(&job.tenant_id).or_default();
            if *n < self.max_concurrent_per_tenant {
                *n += 1;
                out.push(job.id.clone());
            }
        }
        out
    }

    /// Whether [`Self::claim_ready`] would find a job.
    pub(crate) fn has_ready(&self, now_secs: i64) -> bool {
        !self.ready(&self.lock(), now_secs).is_empty()
    }

    /// Starts the jobs that are ready, for the server doing `run`. Returns
    /// their tenants and IDs. Call it in a change, so that only one server
    /// starts them.
    pub(crate) fn claim_ready(&self, run: &str, now_secs: i64) -> Vec<(String, String)> {
        let mut guard = self.lock();
        let ready = self.ready(&guard, now_secs);
        let mut out = Vec::with_capacity(ready.len());
        for id in ready {
            if let Some(e) = guard.get_mut(&id) {
                e.job.status = ExportJobStatus::Running;
                e.run = Some(Run {
                    id: run.to_owned(),
                    until: now_secs + RUN_LEASE_SECS,
                });
                out.push((e.job.tenant_id.clone(), id));
            }
        }
        out
    }

    /// Finishes a job claimed as `run`, with the size of its file and its
    /// record count. `None` if the claim ran out and the job is not `run`'s
    /// any more.
    pub(crate) fn finish_run(
        &self,
        id: &str,
        run: &str,
        result: Result<(usize, usize), String>,
        now_secs: i64,
    ) -> Option<ExportJob> {
        let mut guard = self.lock();
        let ours = guard.get(id).is_some_and(|e| {
            e.job.status == ExportJobStatus::Running && e.run.as_ref().is_some_and(|r| r.id == run)
        });
        let e = guard.get_mut(id).filter(|_| ours)?;
        e.run = None;
        e.finish(result, now_secs);
        Some(e.job.clone())
    }

    /// Records progress; returns `false` when the job should stop.
    pub fn progress(&self, id: &str, done: usize, total: usize) -> bool {
        let mut guard = self.lock();
        let Some(e) = guard.get_mut(id) else {
            return false;
        };
        if e.cancel_requested || e.job.status != ExportJobStatus::Running {
            return false;
        }
        let pct = (done.saturating_mul(100)).checked_div(total).unwrap_or(100);
        e.job.progress = u8::try_from(pct.min(99)).unwrap_or(99);
        e.job.records = done;
        true
    }

    /// Finishes a running job: stores `result`, or marks it cancelled if a
    /// cancel arrived meanwhile.
    pub fn finish(
        &self,
        id: &str,
        result: Result<(Vec<u8>, usize), String>,
        now_secs: i64,
    ) -> Option<ExportJob> {
        let mut guard = self.lock();
        let e = guard.get_mut(id)?;
        if e.job.status != ExportJobStatus::Running {
            return Some(e.job.clone());
        }
        match result {
            Ok((bytes, records)) => {
                e.finish(Ok((bytes.len(), records)), now_secs);
                e.result = e.job.has_result().then_some(bytes);
            }
            Err(p) => e.finish(Err(p), now_secs),
        }
        Some(e.job.clone())
    }

    /// Runs job `id` over `records` synchronously, checking for cancel
    /// between chunks.
    pub fn run(&self, id: &str, records: &[ExportRecord], now_secs: i64) -> Option<ExportJob> {
        let format = self.lock().get(id).map(|e| e.job.format)?;
        let total = records.len();
        let mut out = Vec::new();
        let mut cols = Vec::new();
        if format == ExportFormat::Csv {
            cols = csv_columns(records);
        }
        write_header(format, &cols, &mut out);
        for (i, r) in records.iter().enumerate() {
            if i % 1000 == 0 && !self.progress(id, i, total) {
                return self.finish(id, Err("cancelled".into()), now_secs);
            }
            write_record(format, &cols, r, &mut out);
        }
        write_footer(format, &mut out);
        self.finish(id, Ok((out, total)), now_secs)
    }

    /// A download token for a finished job, valid until `now + ttl`.
    ///
    /// # Errors
    ///
    /// Not found, or the job has no result.
    pub fn download_token(
        &self,
        tenant_id: &str,
        id: &str,
        now_secs: i64,
        ttl_secs: i64,
    ) -> Result<(String, i64), ExportJobError> {
        let job = self.get(tenant_id, id).ok_or(ExportJobError::NotFound)?;
        if job.status != ExportJobStatus::Succeeded {
            return Err(ExportJobError::Conflict(
                "the job has no result to download",
            ));
        }
        let expires = now_secs + ttl_secs.max(1);
        let msg = token_message(tenant_id, id, expires);
        let tag = hmac::sign(&self.signing_key(), msg.as_bytes());
        Ok((
            format!("{expires}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())),
            expires,
        ))
    }

    /// Verifies a download token and returns the finished job.
    ///
    /// # Errors
    ///
    /// [`ExportJobError::BadToken`] for a forged, foreign or expired token.
    pub(crate) fn check_download(
        &self,
        tenant_id: &str,
        id: &str,
        token: &str,
        now_secs: i64,
    ) -> Result<ExportJob, ExportJobError> {
        let (exp, sig) = token.split_once('.').ok_or(ExportJobError::BadToken)?;
        let expires: i64 = exp.parse().map_err(|_| ExportJobError::BadToken)?;
        let sig = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| ExportJobError::BadToken)?;
        hmac::verify(
            &self.signing_key(),
            token_message(tenant_id, id, expires).as_bytes(),
            &sig,
        )
        .map_err(|_| ExportJobError::BadToken)?;
        if now_secs > expires {
            return Err(ExportJobError::BadToken);
        }
        self.get(tenant_id, id)
            .filter(ExportJob::has_result)
            .ok_or(ExportJobError::NotFound)
    }

    /// Verifies a download token and returns the job and its result, while
    /// there is no database.
    ///
    /// # Errors
    ///
    /// [`ExportJobError::BadToken`] for a forged, foreign or expired token.
    pub fn download(
        &self,
        tenant_id: &str,
        id: &str,
        token: &str,
        now_secs: i64,
    ) -> Result<(ExportJob, Vec<u8>), ExportJobError> {
        let job = self.check_download(tenant_id, id, token, now_secs)?;
        let body = self
            .lock()
            .get(id)
            .and_then(|e| e.result.clone())
            .ok_or(ExportJobError::NotFound)?;
        Ok((job, body))
    }
}

impl JobEntry {
    fn finish(&mut self, result: Result<(usize, usize), String>, now_secs: i64) {
        let job = &mut self.job;
        job.finished_at_secs = Some(now_secs);
        if self.cancel_requested {
            job.status = ExportJobStatus::Cancelled;
            return;
        }
        match result {
            Ok((bytes, records)) => {
                job.status = ExportJobStatus::Succeeded;
                job.progress = 100;
                job.records = records;
                job.bytes = bytes;
            }
            Err(p) => {
                job.status = ExportJobStatus::Failed;
                job.problem = Some(p);
            }
        }
    }
}

fn token_message(tenant_id: &str, id: &str, expires: i64) -> String {
    format!("palisade-export-download\0{tenant_id}\0{id}\0{expires}")
}

/// The flat record used for CSV and XML rows.
fn flat_row(r: &ExportRecord) -> BTreeMap<String, String> {
    let mut row = BTreeMap::new();
    row.insert("seq".into(), r.seq.to_string());
    row.insert("time_ms".into(), r.time_ms.to_string());
    row.insert("type".into(), r.event_type.clone());
    row.insert("category".into(), r.category.clone());
    if let Some(o) = &r.outcome {
        row.insert("outcome".into(), o.clone());
    }
    if let Some(h) = &r.host {
        row.insert("host".into(), h.clone());
    }
    if let Some(g) = &r.host_group {
        row.insert("host_group".into(), g.clone());
    }
    if let Value::Object(map) = &r.body {
        for (k, v) in super::dcr::flatten(&Value::Object(map.clone())) {
            let text = match v {
                Value::String(s) => s,
                Value::Null => String::new(),
                other => other.to_string(),
            };
            row.entry(k).or_insert(text);
        }
    }
    row
}

/// The CSV columns: fixed leading columns, then every other field sorted.
#[must_use]
pub fn csv_columns(records: &[ExportRecord]) -> Vec<String> {
    let lead = [
        "seq",
        "time_ms",
        "type",
        "category",
        "outcome",
        "host",
        "host_group",
    ];
    let mut rest = BTreeSet::new();
    for r in records {
        for k in flat_row(r).into_keys() {
            if !lead.contains(&k.as_str()) {
                rest.insert(k);
            }
        }
    }
    lead.iter().map(|s| (*s).to_owned()).chain(rest).collect()
}

/// Quotes a CSV field per RFC 4180. Fields that a spreadsheet would treat
/// as a formula are prefixed with `'`.
#[must_use]
pub fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Escapes XML text.
#[must_use]
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn xml_name(k: &str) -> String {
    let mut n: String = k
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if n.is_empty() || n.starts_with(|c: char| c.is_ascii_digit()) {
        n.insert(0, '_');
    }
    n
}

fn write_header(format: ExportFormat, cols: &[String], out: &mut Vec<u8>) {
    match format {
        ExportFormat::Csv => {
            let line: Vec<String> = cols.iter().map(|c| csv_field(c)).collect();
            out.extend_from_slice(line.join(",").as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        ExportFormat::Ndjson => {}
        ExportFormat::Xml => {
            out.extend_from_slice(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<records>\n");
        }
    }
}

fn write_record(format: ExportFormat, cols: &[String], r: &ExportRecord, out: &mut Vec<u8>) {
    match format {
        ExportFormat::Csv => {
            let row = flat_row(r);
            let line: Vec<String> = cols
                .iter()
                .map(|c| csv_field(row.get(c).map_or("", String::as_str)))
                .collect();
            out.extend_from_slice(line.join(",").as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        ExportFormat::Ndjson => {
            if serde_json::to_writer(&mut *out, r).is_ok() {
                out.push(b'\n');
            }
        }
        ExportFormat::Xml => {
            out.extend_from_slice(b"  <record>");
            for (k, v) in flat_row(r) {
                let n = xml_name(&k);
                out.extend_from_slice(format!("<{n}>{}</{n}>", xml_escape(&v)).as_bytes());
            }
            out.extend_from_slice(b"</record>\n");
        }
    }
}

fn write_footer(format: ExportFormat, out: &mut Vec<u8>) {
    if format == ExportFormat::Xml {
        out.extend_from_slice(b"</records>\n");
    }
}

/// Renders `records` in `format` in one go.
#[must_use]
pub fn render(format: ExportFormat, records: &[ExportRecord]) -> Vec<u8> {
    let cols = if format == ExportFormat::Csv {
        csv_columns(records)
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    write_header(format, &cols, &mut out);
    for r in records {
        write_record(format, &cols, r, &mut out);
    }
    write_footer(format, &mut out);
    out
}
