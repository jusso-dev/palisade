//! Bulk export jobs (#199).
//!
//! A job renders a record set to CSV, NDJSON or XML in the background.
//! Jobs queue per tenant: at most `max_concurrent_per_tenant` (default 2)
//! run at once and the rest wait. A job reports progress, can be cancelled
//! while queued or running, and its result is downloaded with a
//! time-limited HMAC-signed token bound to the tenant and job.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::checkpoint::ExportRecord;

/// Default number of jobs that may run at once per tenant.
pub const DEFAULT_MAX_CONCURRENT_PER_TENANT: usize = 2;
/// Default lifetime of a download token, in seconds.
pub const DEFAULT_DOWNLOAD_TTL_SECS: i64 = 15 * 60;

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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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

struct JobEntry {
    job: ExportJob,
    cancel_requested: bool,
    result: Option<Vec<u8>>,
}

/// Queues, runs and stores bulk export jobs.
pub struct ExportJobStore {
    jobs: Mutex<BTreeMap<String, JobEntry>>,
    max_concurrent_per_tenant: usize,
    signing_key: hmac::Key,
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
            jobs: Mutex::new(BTreeMap::new()),
            max_concurrent_per_tenant: max_concurrent_per_tenant.max(1),
            signing_key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, JobEntry>> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues a job.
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
        self.lock().insert(
            id,
            JobEntry {
                job: job.clone(),
                cancel_requested: false,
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
        let mut running: BTreeMap<String, usize> = BTreeMap::new();
        for e in guard.values() {
            if e.job.status == ExportJobStatus::Running {
                *running.entry(e.job.tenant_id.clone()).or_default() += 1;
            }
        }
        let mut queued: Vec<(i64, String)> = guard
            .values()
            .filter(|e| e.job.status == ExportJobStatus::Queued)
            .map(|e| (e.job.created_at_secs, e.job.id.clone()))
            .collect();
        queued.sort();
        let mut started = Vec::new();
        for (_, id) in queued {
            let Some(e) = guard.get_mut(&id) else {
                continue;
            };
            let n = running.entry(e.job.tenant_id.clone()).or_default();
            if *n < self.max_concurrent_per_tenant {
                *n += 1;
                e.job.status = ExportJobStatus::Running;
                started.push(id);
            }
        }
        started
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
        e.job.finished_at_secs = Some(now_secs);
        if e.cancel_requested {
            e.job.status = ExportJobStatus::Cancelled;
            return Some(e.job.clone());
        }
        match result {
            Ok((bytes, records)) => {
                e.job.status = ExportJobStatus::Succeeded;
                e.job.progress = 100;
                e.job.records = records;
                e.job.bytes = bytes.len();
                e.result = Some(bytes);
            }
            Err(p) => {
                e.job.status = ExportJobStatus::Failed;
                e.job.problem = Some(p);
            }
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
        let tag = hmac::sign(&self.signing_key, msg.as_bytes());
        Ok((
            format!("{expires}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref())),
            expires,
        ))
    }

    /// Verifies a download token and returns the job and its result.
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
        let (exp, sig) = token.split_once('.').ok_or(ExportJobError::BadToken)?;
        let expires: i64 = exp.parse().map_err(|_| ExportJobError::BadToken)?;
        let sig = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| ExportJobError::BadToken)?;
        hmac::verify(
            &self.signing_key,
            token_message(tenant_id, id, expires).as_bytes(),
            &sig,
        )
        .map_err(|_| ExportJobError::BadToken)?;
        if now_secs > expires {
            return Err(ExportJobError::BadToken);
        }
        let guard = self.lock();
        let e = guard
            .get(id)
            .filter(|e| e.job.tenant_id == tenant_id)
            .ok_or(ExportJobError::NotFound)?;
        let body = e.result.clone().ok_or(ExportJobError::NotFound)?;
        Ok((e.job.clone(), body))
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
