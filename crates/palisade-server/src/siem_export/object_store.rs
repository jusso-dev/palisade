//! Object storage batch output (#199).
//!
//! Events are buffered per tenant and hour and written as gzip-compressed
//! NDJSON objects under `prefix/tenant/yyyy/mm/dd/hh/<first>-<last>.ndjson.gz`
//! whenever a buffer reaches `max_bytes` or is older than
//! `flush_interval_secs`. Uploads go through the [`ObjectUploader`] trait;
//! [`HttpObjectUploader`] speaks the S3-compatible REST API with
//! Signature Version 4 request signing over the shared HTTP transport. The
//! server-side encryption flag is passed through as request headers.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use ring::{digest, hmac};
use serde::{Deserialize, Serialize};

use super::destination::{
    DestinationKind, DestinationMetrics, EncodedBatch, ExportDestination, ExportError, ExportEvent,
    HttpTarget, RetryPolicy, deliver, gzip, hex,
};
use crate::notify::channels::HttpTransport;
use crate::notify::egress::{EgressPolicy, Resolver};
use crate::notify::{BoxFuture, SecretRef, SecretResolver};

/// Default flush interval, in seconds.
pub const DEFAULT_FLUSH_SECS: i64 = 60;
/// Default largest uncompressed object, in bytes (8 MiB).
pub const DEFAULT_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Server-side encryption requested on upload.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerSideEncryption {
    /// No encryption header.
    #[default]
    None,
    /// Store-managed keys (`AES256`).
    StoreManaged,
    /// A key-management-service key.
    Kms {
        /// Key identifier, when not the store default.
        key_id: Option<String>,
    },
}

impl ServerSideEncryption {
    /// The request headers for this setting.
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        match self {
            Self::None => Vec::new(),
            Self::StoreManaged => vec![(SSE_HEADER.into(), "AES256".into())],
            Self::Kms { key_id } => {
                let mut h = vec![(SSE_HEADER.into(), "aws:kms".into())];
                if let Some(k) = key_id {
                    h.push((SSE_KEY_HEADER.into(), k.clone()));
                }
                h
            }
        }
    }
}

const SSE_HEADER: &str = "x-amz-server-side-encryption";
const SSE_KEY_HEADER: &str = "x-amz-server-side-encryption-aws-kms-key-id";

/// An object storage destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectStoreConfig {
    /// Destination name.
    pub name: String,
    /// Endpoint URL of the S3-compatible service.
    pub endpoint: String,
    /// Signing region.
    pub region: String,
    /// Bucket.
    pub bucket: String,
    /// Key prefix, without leading or trailing `/`.
    #[serde(default)]
    pub prefix: String,
    /// Address the bucket in the path (`/bucket/key`) rather than the host.
    #[serde(default = "default_true")]
    pub path_style: bool,
    /// Access key ID.
    pub access_key_id: String,
    /// Secret access key, by reference.
    pub secret_access_key: SecretRef,
    /// Server-side encryption.
    #[serde(default)]
    pub sse: ServerSideEncryption,
    /// Flush a buffer at least this often, in seconds.
    #[serde(default = "default_flush")]
    pub flush_interval_secs: i64,
    /// Flush a buffer when it reaches this many uncompressed bytes.
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
}

const fn default_true() -> bool {
    true
}
const fn default_flush() -> i64 {
    DEFAULT_FLUSH_SECS
}
const fn default_max_bytes() -> usize {
    DEFAULT_MAX_BYTES
}

/// The partition directory for `tenant` at `time_ms`:
/// `tenant/yyyy/mm/dd/hh` (UTC).
#[must_use]
pub fn partition(tenant: &str, time_ms: i64) -> String {
    let ts = jiff::Timestamp::from_millisecond(time_ms).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    format!(
        "{tenant}/{:04}/{:02}/{:02}/{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour()
    )
}

/// The object key for a batch.
#[must_use]
pub fn object_key(prefix: &str, partition: &str, first_seq: u64, last_seq: u64) -> String {
    let prefix = prefix.trim_matches('/');
    let name = format!("{partition}/{first_seq:020}-{last_seq:020}.ndjson.gz");
    if prefix.is_empty() {
        name
    } else {
        format!("{prefix}/{name}")
    }
}

/// Uploads one object. A trait so the store client is pluggable.
pub trait ObjectUploader: Send + Sync {
    /// Writes `body` to `key`.
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Vec<u8>,
        content_type: &'a str,
        content_encoding: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), ExportError>>;
}

/// Inputs to one Signature Version 4 signature.
#[derive(Clone, Debug)]
pub struct SigningInput<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// `Host` header.
    pub host: &'a str,
    /// Canonical URI (already percent-encoded).
    pub path: &'a str,
    /// Canonical query string.
    pub query: &'a str,
    /// Extra headers to sign (lower-case names).
    pub headers: &'a [(String, String)],
    /// Hex SHA-256 of the payload.
    pub payload_sha256: &'a str,
    /// `yyyymmddThhmmssZ`.
    pub amz_date: &'a str,
    /// Region.
    pub region: &'a str,
    /// Service name.
    pub service: &'a str,
    /// Access key ID.
    pub access_key_id: &'a str,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// Hex SHA-256.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

/// Derives the Signature Version 4 signing key for `date` (`yyyymmdd`).
#[must_use]
pub fn signing_key(secret_key: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// Computes the Signature Version 4 `Authorization` header value.
#[must_use]
pub fn sigv4_authorization(input: &SigningInput<'_>, secret_key: &str) -> String {
    let mut headers: BTreeMap<String, String> = input
        .headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    headers.insert("host".into(), input.host.to_owned());
    headers.insert(
        "x-amz-content-sha256".into(),
        input.payload_sha256.to_owned(),
    );
    headers.insert("x-amz-date".into(), input.amz_date.to_owned());
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        input.method, input.path, input.query, input.payload_sha256
    );
    let date = &input.amz_date[..8.min(input.amz_date.len())];
    let scope = format!("{date}/{}/{}/aws4_request", input.region, input.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = signing_key(secret_key, date, input.region, input.service);
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        input.access_key_id
    )
}

/// Percent-encodes an object key path, keeping `/`.
#[must_use]
pub fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Signature Version 4 uploader over the shared HTTP transport.
pub struct HttpObjectUploader {
    /// The configuration.
    pub config: ObjectStoreConfig,
    /// HTTP transport.
    pub transport: Arc<dyn HttpTransport>,
    /// Resolver for egress checks.
    pub resolver: Arc<dyn Resolver>,
    /// Egress policy.
    pub egress: EgressPolicy,
    /// Secret store.
    pub secrets: Arc<dyn SecretResolver>,
    /// Current time as `yyyymmddThhmmssZ`.
    pub amz_date: Arc<dyn Fn() -> String + Send + Sync>,
    /// Retry schedule.
    pub retry: RetryPolicy,
    /// Delivery counters.
    pub metrics: Arc<DestinationMetrics>,
}

impl std::fmt::Debug for HttpObjectUploader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpObjectUploader")
            .field("bucket", &self.config.bucket)
            .finish_non_exhaustive()
    }
}

/// Formats `time_ms` as `yyyymmddThhmmssZ`.
#[must_use]
pub fn amz_date(time_ms: i64) -> String {
    let ts = jiff::Timestamp::from_millisecond(time_ms).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    let dt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

impl ExportDestination for HttpObjectUploader {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> DestinationKind {
        DestinationKind::ObjectStorage
    }

    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError> {
        encode_objects(&self.config, events)
    }
}

impl ObjectUploader for HttpObjectUploader {
    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Vec<u8>,
        content_type: &'a str,
        content_encoding: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), ExportError>> {
        Box::pin(async move {
            let base =
                HttpTarget::resolve(&self.config.endpoint, &self.egress, self.resolver.as_ref())
                    .await?;
            let key_path = uri_encode_path(key);
            let (host, path) = if self.config.path_style {
                (
                    base.url.authority(),
                    format!("/{}/{key_path}", uri_encode_path(&self.config.bucket)),
                )
            } else {
                (
                    format!("{}.{}", self.config.bucket, base.url.authority()),
                    format!("/{key_path}"),
                )
            };
            let mut target = base.with_path(path.clone());
            target.url.host = host
                .split(':')
                .next()
                .map_or_else(|| target.url.host.clone(), str::to_owned);
            let payload_sha256 = sha256_hex(&body);
            let date = (self.amz_date)();
            let mut signed: Vec<(String, String)> =
                vec![("content-type".into(), content_type.to_owned())];
            if let Some(enc) = content_encoding {
                signed.push(("content-encoding".into(), enc.to_owned()));
            }
            signed.extend(self.config.sse.headers());
            let secret = self.secrets.resolve(&self.config.secret_access_key)?;
            let authorization = sigv4_authorization(
                &SigningInput {
                    method: "PUT",
                    host: &host,
                    path: &path,
                    query: "",
                    headers: &signed,
                    payload_sha256: &payload_sha256,
                    amz_date: &date,
                    region: &self.config.region,
                    service: "s3",
                    access_key_id: &self.config.access_key_id,
                },
                secret.expose(),
            );
            drop(secret);
            let mut headers: Vec<(String, String)> = signed
                .into_iter()
                .filter(|(k, _)| k != "content-type")
                .collect();
            headers.push(("x-amz-date".into(), date));
            headers.push(("x-amz-content-sha256".into(), payload_sha256));
            headers.push(("Authorization".into(), authorization));
            let mut req = target.request(content_type, headers, body);
            req.method = hyper::Method::PUT;
            deliver(
                self.transport.as_ref(),
                self,
                req,
                &self.metrics,
                &self.retry,
            )
            .await
            .map(|_| ())
        })
    }
}

/// Encodes `events` into one gzip NDJSON object per tenant and hour.
///
/// # Errors
///
/// A permanent error when an event cannot be encoded.
pub fn encode_objects(
    cfg: &ObjectStoreConfig,
    events: &[ExportEvent],
) -> Result<Vec<EncodedBatch>, ExportError> {
    let mut parts: BTreeMap<String, Vec<&ExportEvent>> = BTreeMap::new();
    for ev in events {
        parts
            .entry(partition(&ev.tenant_id, ev.time_ms))
            .or_default()
            .push(ev);
    }
    let mut out = Vec::new();
    for (part, evs) in parts {
        let mut raw = Vec::new();
        for ev in &evs {
            serde_json::to_writer(&mut raw, ev)
                .map_err(|e| ExportError::permanent(format!("cannot encode event: {e}")))?;
            raw.push(b'\n');
        }
        let first = evs.iter().map(|e| e.seq).min().unwrap_or(0);
        let last = evs.iter().map(|e| e.seq).max().unwrap_or(0);
        out.push(EncodedBatch {
            route: object_key(&cfg.prefix, &part, first, last),
            content_type: "application/x-ndjson".into(),
            headers: vec![("Content-Encoding".into(), "gzip".into())],
            body: gzip(&raw),
            event_count: evs.len(),
        });
    }
    Ok(out)
}

#[derive(Default)]
struct Buffer {
    events: Vec<ExportEvent>,
    bytes: usize,
    opened_at_secs: i64,
}

/// Buffers events and flushes gzip NDJSON objects every N seconds or M bytes.
pub struct ObjectStoreSink {
    /// The configuration.
    pub config: ObjectStoreConfig,
    /// The uploader.
    pub uploader: Arc<dyn ObjectUploader>,
    /// Delivery counters.
    pub metrics: Arc<DestinationMetrics>,
    buffers: Mutex<BTreeMap<String, Buffer>>,
}

impl std::fmt::Debug for ObjectStoreSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectStoreSink")
            .field("name", &self.config.name)
            .finish_non_exhaustive()
    }
}

impl ExportDestination for ObjectStoreSink {
    fn name(&self) -> &str {
        &self.config.name
    }

    fn kind(&self) -> DestinationKind {
        DestinationKind::ObjectStorage
    }

    fn encode_batch(&self, events: &[ExportEvent]) -> Result<Vec<EncodedBatch>, ExportError> {
        encode_objects(&self.config, events)
    }
}

impl ObjectStoreSink {
    /// A sink writing through `uploader`.
    #[must_use]
    pub fn new(config: ObjectStoreConfig, uploader: Arc<dyn ObjectUploader>) -> Self {
        Self {
            config,
            uploader,
            metrics: Arc::new(DestinationMetrics::default()),
            buffers: Mutex::new(BTreeMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Buffer>> {
        self.buffers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn backlog(buffers: &BTreeMap<String, Buffer>) -> usize {
        buffers.values().map(|b| b.events.len()).sum()
    }

    /// Adds `events` to their partition buffers at `now_secs`.
    pub fn offer(&self, events: Vec<ExportEvent>, now_secs: i64) {
        let mut guard = self.lock();
        for ev in events {
            let size = serde_json::to_vec(&ev).map_or(0, |v| v.len() + 1);
            let buf = guard
                .entry(partition(&ev.tenant_id, ev.time_ms))
                .or_insert_with(|| Buffer {
                    opened_at_secs: now_secs,
                    ..Buffer::default()
                });
            buf.bytes += size;
            buf.events.push(ev);
        }
        self.metrics.set_backlog(Self::backlog(&guard));
    }

    /// Uploads every buffer that is full or older than the flush interval
    /// (all buffers when `force`). Returns the keys written.
    ///
    /// # Errors
    ///
    /// The first failed upload; its events go back into the buffer.
    pub async fn flush_due(&self, now_secs: i64, force: bool) -> Result<Vec<String>, ExportError> {
        let due: Vec<(String, Buffer)> = {
            let mut guard = self.lock();
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, b)| {
                    force
                        || b.bytes >= self.config.max_bytes
                        || now_secs - b.opened_at_secs >= self.config.flush_interval_secs
                })
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|b| (k, b)))
                .collect()
        };
        let mut written = Vec::new();
        let mut failure = None;
        for (part, buf) in due {
            if failure.is_some() {
                self.requeue(part, buf);
                continue;
            }
            let batches = encode_objects(&self.config, &buf.events)?;
            let mut ok = true;
            for b in batches {
                let enc = b
                    .headers
                    .iter()
                    .find(|(k, _)| k == "Content-Encoding")
                    .map(|(_, v)| v.as_str());
                match self
                    .uploader
                    .put(&b.route, b.body.clone(), &b.content_type, enc)
                    .await
                {
                    Ok(()) => {
                        self.metrics.add_sent(b.event_count);
                        written.push(b.route);
                    }
                    Err(e) => {
                        failure = Some(e);
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                self.requeue(part, buf);
            }
        }
        self.metrics.set_backlog(Self::backlog(&self.lock()));
        match failure {
            Some(e) => Err(e),
            None => Ok(written),
        }
    }

    fn requeue(&self, part: String, buf: Buffer) {
        let mut guard = self.lock();
        let entry = guard.entry(part).or_default();
        entry.bytes += buf.bytes;
        entry.opened_at_secs = buf.opened_at_secs;
        let mut events = buf.events;
        events.append(&mut entry.events);
        entry.events = events;
    }
}
