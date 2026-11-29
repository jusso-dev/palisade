//! File repository sync, the agent's half (#64).
//!
//! - **Identities.** New or changed identities go into an [`Outbox`]
//!   ([`Outbox::offer`]), keyed by content hash, so a file seen on many
//!   paths is queued once. Each sync round ([`RepoSync::sync`]) asks the
//!   server which of up to 1,000 queued hashes it lacks
//!   (`POST /v1/repo/have`), uploads only those, at most 100 at a time,
//!   and remembers every hash the server now holds in an uploaded set
//!   keyed by hash and `palisade-fileid` library version, so nothing is
//!   negotiated twice. A newer library makes every hash new again. Queued
//!   work goes out by [`Trigger`]: server requests, then first executions,
//!   then OS decisions, then the inventory. A metered connection holds back
//!   everything but server requests (#62 caps).
//! - **Records.** Only the content-derived part of a `fileid.v1` record
//!   goes to the shared repository; the path, owner and writability go
//!   apart as the device's observation. File contents are never sent with
//!   an identity.
//! - **Commands.** The check-in reply's [`Command`]s are handled by
//!   [`RepoSync::handle`]: `request_identity` looks the hash up through
//!   [`FileAccess`] (recomputing when asked) and queues it at the highest
//!   priority, `reset_uploaded` clears the uploaded set, and `upload_file`
//!   runs the retrieval below.
//! - **File retrieval.** [`RepoSync::upload_file`] checks
//!   [`policy::FileUploadPolicy`] (notice, rate limit), locates the file
//!   through [`FileAccess`], refuses excluded locations even when the
//!   server names them, checks the kind and the size, and re-hashes the
//!   bytes it reads before sending them in chunks: a file changed since it
//!   was found is refused as a hash mismatch, never sent under the old
//!   hash. Each request ends in an `repo.file.uploaded` or
//!   `repo.file.refused` audit record, and every refusal is reported to the
//!   server with its [`RefusalReason`]. An upload cut off mid-way resumes
//!   from the offset the server holds.
//!
//! The transport is [`RepoTransport`]; [`ClientTransport`] runs it over the
//! check-in mTLS client. Writing the outbox and the uploaded set to the
//! protected data directory, so they survive a restart, is ADR 0007's store
//! (#220); until then a restart negotiates again, which the server answers
//! cheaply.

#![forbid(unsafe_code)]

pub mod policy;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use palisade_proto::comms::repo::{
    self, CHUNK_LEN, ChunkReply, Command, FileChunk, FileRefused, FileRequest, HaveIdentities,
    HaveReply, IdentityContent, IdentityUpload, LibVersion, MAX_HAVE, MAX_UPLOAD, Observation,
    RefusalReason, Trigger, UploadIdentities, UploadReply, UploadState,
};
use palisade_proto::comms::{Base64, WireError};
use palisade_proto::events::{BoundedVec, Sha256Hex, Text, Timestamp};

use super::transport::{Client, TransportError};
use policy::{FileUploadPolicy, HourlyLimit};

/// One identity ready to upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingIdentity {
    /// Why it is queued.
    pub trigger: Trigger,
    /// The content-derived record.
    pub content: IdentityContent,
    /// What this device saw.
    pub observation: Option<Observation>,
}

impl PendingIdentity {
    /// Splits a full `fileid.v1` record (its JSON) into the shared content
    /// and this device's observation.
    ///
    /// # Errors
    ///
    /// [`WireError`] if the record is not `fileid.v1` or is too large.
    pub fn from_record(
        record: serde_json::Value,
        trigger: Trigger,
        first_seen: Option<Timestamp>,
    ) -> Result<Self, WireError> {
        let observation = observation_of(&record, first_seen);
        let content = IdentityContent::from_record(record)?;
        Ok(Self {
            trigger,
            content,
            observation,
        })
    }
}

/// The per-device facts in a record: the path, the owner's SID and whether
/// the location is user-writable.
fn observation_of(
    record: &serde_json::Value,
    first_seen: Option<Timestamp>,
) -> Option<Observation> {
    let computed = |v: &serde_json::Value| -> Option<serde_json::Value> {
        (v.get("status")?.as_str()? == "computed").then(|| v.get("value").cloned())?
    };
    let fs = record.get("fs");
    let path = record
        .get("path")
        .and_then(|p| p.as_str())
        .and_then(|p| Text::new(p).ok());
    let owner_sid = fs
        .and_then(|f| f.get("owner"))
        .and_then(computed)
        .and_then(|o| o.get("sid").and_then(|s| s.as_str()).map(str::to_owned))
        .and_then(|s| Text::new(s).ok());
    let user_writable = fs
        .and_then(|f| f.get("user_writable"))
        .and_then(computed)
        .and_then(|w| {
            w.get("path_user_writable")
                .and_then(serde_json::Value::as_bool)
        });
    let o = Observation {
        path,
        owner_sid,
        user_writable,
        first_seen,
    };
    (o != Observation::default()).then_some(o)
}

/// A waiting identity: its trigger, and its record once computed. The
/// inventory offers hashes alone ([`Outbox::offer_hash`]); their records
/// are computed only if the server lacks them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Waiting {
    trigger: Trigger,
    record: Option<(IdentityContent, Option<Observation>)>,
}

/// The identities waiting to go, by content hash, and the ones the server
/// holds.
#[derive(Debug)]
pub struct Outbox {
    lib: LibVersion,
    pending: BTreeMap<Sha256Hex, Waiting>,
    uploaded: BTreeSet<Sha256Hex>,
    /// Hashes the server says it lacks.
    lacking: BTreeSet<Sha256Hex>,
    /// Hashes whose record could not be computed (the file changed or went
    /// away), so discovery does not offer them again every round. Bounded
    /// by `max_pending`; cleared with the uploaded set.
    unavailable: BTreeSet<Sha256Hex>,
    max_pending: usize,
}

/// The most identities held waiting by default. Past it, inventory
/// discoveries are dropped first; they come back with the next rescan.
pub const DEFAULT_MAX_PENDING: usize = 100_000;

impl Outbox {
    /// An empty outbox for library version `lib`.
    #[must_use]
    pub fn new(lib: LibVersion) -> Self {
        Self {
            lib,
            pending: BTreeMap::new(),
            uploaded: BTreeSet::new(),
            lacking: BTreeSet::new(),
            unavailable: BTreeSet::new(),
            max_pending: DEFAULT_MAX_PENDING,
        }
    }

    /// The library version this outbox uploads with.
    #[must_use]
    pub fn lib_version(&self) -> &LibVersion {
        &self.lib
    }

    /// Caps the waiting identities.
    #[must_use]
    pub fn with_max_pending(mut self, max: usize) -> Self {
        self.max_pending = max;
        self
    }

    /// Queues an identity under `sha256`. Returns whether it was queued: an
    /// identity the server already holds at this library version is not,
    /// unless the server asked for it. A hash already waiting keeps its
    /// record and takes the more urgent trigger.
    pub fn offer(&mut self, sha256: Sha256Hex, identity: PendingIdentity) -> bool {
        self.put(
            sha256,
            identity.trigger,
            Some((identity.content, identity.observation)),
        )
    }

    /// Queues a hash whose record is computed later, through
    /// [`FileAccess::identity`], only if the server lacks it.
    pub fn offer_hash(&mut self, sha256: Sha256Hex, trigger: Trigger) -> bool {
        self.put(sha256, trigger, None)
    }

    fn put(
        &mut self,
        sha256: Sha256Hex,
        trigger: Trigger,
        record: Option<(IdentityContent, Option<Observation>)>,
    ) -> bool {
        if trigger != Trigger::ServerRequest && self.uploaded.contains(&sha256) {
            return false;
        }
        if let Some(existing) = self.pending.get_mut(&sha256) {
            existing.trigger = existing.trigger.min(trigger);
            if trigger == Trigger::ServerRequest {
                // A recomputed record replaces the old one.
                if record.is_some() {
                    existing.record = record;
                }
                self.uploaded.remove(&sha256);
                self.lacking.insert(sha256);
            } else if existing.record.is_none() {
                existing.record = record;
            }
            return true;
        }
        if self.pending.len() >= self.max_pending && !self.evict_for(trigger) {
            return false;
        }
        if trigger == Trigger::ServerRequest {
            // The server asked: no need to negotiate.
            self.uploaded.remove(&sha256);
            self.lacking.insert(sha256);
        }
        self.pending.insert(sha256, Waiting { trigger, record });
        true
    }

    /// Whether `sha256` is waiting, known to be held, or known to be
    /// unavailable.
    #[must_use]
    pub fn knows(&self, sha256: &Sha256Hex) -> bool {
        self.uploaded.contains(sha256)
            || self.pending.contains_key(sha256)
            || self.unavailable.contains(sha256)
    }

    /// Makes room for one identity of `trigger` by dropping a less urgent
    /// one. Returns whether there is room.
    fn evict_for(&mut self, trigger: Trigger) -> bool {
        let victim = self
            .pending
            .iter()
            .filter(|(_, p)| p.trigger > trigger)
            .max_by_key(|(_, p)| p.trigger)
            .map(|(h, _)| *h);
        match victim {
            Some(h) => {
                self.pending.remove(&h);
                self.lacking.remove(&h);
                true
            }
            None => false,
        }
    }

    /// Forgets which identities the server holds (`reset_uploaded`).
    pub fn reset_uploaded(&mut self) {
        self.uploaded.clear();
        self.unavailable.clear();
        // Server requests waiting to go keep their bypass: the server asked
        // for them, so they are uploaded without negotiation.
        let pending = &self.pending;
        self.lacking.retain(|h| {
            pending
                .get(h)
                .is_some_and(|w| w.trigger == Trigger::ServerRequest)
        });
    }

    /// Whether the server is known to hold `sha256` at this library version.
    #[must_use]
    pub fn is_uploaded(&self, sha256: &Sha256Hex) -> bool {
        self.uploaded.contains(sha256)
    }

    /// The number of identities waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether nothing is waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// The waiting hashes, most urgent first, without those already known
    /// to be lacking, at most `max`; only server requests when `metered`.
    fn to_negotiate(&self, max: usize, metered: bool) -> Vec<Sha256Hex> {
        let mut v: Vec<(Trigger, Sha256Hex)> = self
            .pending
            .iter()
            .filter(|(h, p)| !self.lacking.contains(*h) && allowed(p.trigger, metered))
            .map(|(h, p)| (p.trigger, *h))
            .collect();
        v.sort_unstable();
        v.into_iter().take(max).map(|(_, h)| h).collect()
    }

    /// The waiting identities the server lacks, most urgent first, at most
    /// `max`; only server requests when `metered`. Records not computed
    /// yet are computed through `files`; a hash whose record cannot be
    /// computed (the file is gone) is dropped.
    fn take_batch(
        &mut self,
        max: usize,
        metered: bool,
        files: &dyn FileAccess,
    ) -> Vec<(Sha256Hex, PendingIdentity)> {
        let mut v: Vec<(Trigger, Sha256Hex)> = self
            .lacking
            .iter()
            .filter_map(|h| self.pending.get(h).map(|p| (p.trigger, *h)))
            .filter(|(t, _)| allowed(*t, metered))
            .collect();
        v.sort_unstable();
        let mut out = Vec::new();
        for (trigger, h) in v {
            if out.len() >= max {
                break;
            }
            let record = match self.pending.get(&h).and_then(|w| w.record.clone()) {
                Some(r) => Some(r),
                None => files
                    .identity(&h, false)
                    .and_then(|r| PendingIdentity::from_record(r, trigger, None).ok())
                    .filter(|p| p.content.sha256() == Some(h))
                    .map(|p| (p.content, p.observation)),
            };
            match record {
                Some((content, observation)) => out.push((
                    h,
                    PendingIdentity {
                        trigger,
                        content,
                        observation,
                    },
                )),
                None => {
                    self.pending.remove(&h);
                    self.lacking.remove(&h);
                    if self.unavailable.len() >= self.max_pending {
                        self.unavailable.pop_first();
                    }
                    self.unavailable.insert(h);
                }
            }
        }
        out
    }

    /// Records the server's answer: `asked` minus `lacking` is held.
    fn negotiated(&mut self, asked: &[Sha256Hex], lacking: &[Sha256Hex]) {
        let lacking: BTreeSet<_> = lacking.iter().copied().collect();
        for h in asked {
            if lacking.contains(h) {
                self.lacking.insert(*h);
            } else {
                self.pending.remove(h);
                self.uploaded.insert(*h);
            }
        }
    }

    /// Records that `sent` reached the server. Refused ones are dropped
    /// too: sending them again would not help.
    fn uploaded(&mut self, sent: &[Sha256Hex]) {
        for h in sent {
            self.pending.remove(h);
            self.lacking.remove(h);
            self.uploaded.insert(*h);
        }
    }
}

fn allowed(trigger: Trigger, metered: bool) -> bool {
    !metered || trigger == Trigger::ServerRequest
}

/// Why a sync request failed.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncError {
    /// The transport failed; try again next round.
    Transport(String),
    /// The server answered with this status.
    Status(u16),
    /// The reply did not parse.
    BadReply,
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "repository request failed: {e}"),
            Self::Status(s) => write!(f, "the server answered {s}"),
            Self::BadReply => f.write_str("the repository reply is malformed"),
        }
    }
}

impl std::error::Error for SyncError {}

/// The repository endpoints.
#[allow(async_fn_in_trait)]
pub trait RepoTransport {
    /// `POST /v1/repo/have`.
    async fn have(&self, request: &HaveIdentities) -> Result<HaveReply, SyncError>;
    /// `POST /v1/repo/identities`.
    async fn upload(&self, request: &UploadIdentities) -> Result<UploadReply, SyncError>;
    /// `POST /v1/repo/file`.
    async fn chunk(&self, chunk: &FileChunk) -> Result<ChunkReply, SyncError>;
    /// `POST /v1/repo/file/refused`.
    async fn refused(&self, refused: &FileRefused) -> Result<(), SyncError>;
}

/// [`RepoTransport`] over the check-in mTLS client.
#[derive(Debug, Clone)]
pub struct ClientTransport(pub Client);

impl ClientTransport {
    async fn post<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &impl serde::Serialize,
        max: usize,
    ) -> Result<Option<T>, SyncError> {
        let body = serde_json::to_vec(body).map_err(|_| SyncError::BadReply)?;
        let r = self
            .0
            .request("POST", path, Some(&body), max)
            .await
            .map_err(|e: TransportError| SyncError::Transport(e.to_string()))?;
        match r.status {
            200 => serde_json::from_slice(&r.body)
                .map(Some)
                .map_err(|_| SyncError::BadReply),
            204 => Ok(None),
            s => Err(SyncError::Status(s)),
        }
    }
}

impl RepoTransport for ClientTransport {
    async fn have(&self, request: &HaveIdentities) -> Result<HaveReply, SyncError> {
        self.post(repo::PATH_REPO_HAVE, request, repo::MAX_REPO_BODY)
            .await?
            .ok_or(SyncError::BadReply)
    }

    async fn upload(&self, request: &UploadIdentities) -> Result<UploadReply, SyncError> {
        self.post(repo::PATH_REPO_IDENTITIES, request, repo::MAX_REPO_BODY)
            .await?
            .ok_or(SyncError::BadReply)
    }

    async fn chunk(&self, chunk: &FileChunk) -> Result<ChunkReply, SyncError> {
        self.post(repo::PATH_REPO_FILE, chunk, repo::MAX_CHUNK_REPLY)
            .await?
            .ok_or(SyncError::BadReply)
    }

    async fn refused(&self, refused: &FileRefused) -> Result<(), SyncError> {
        self.post::<serde_json::Value>(repo::PATH_REPO_FILE_REFUSED, refused, repo::MAX_CHUNK_REPLY)
            .await
            .map(|_| ())
    }
}

/// A file found for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    /// Its path.
    pub path: String,
    /// Its size in bytes.
    pub size: u64,
    /// Whether its content can run code.
    pub executable: bool,
}

/// How the agent finds and reads files for the repository. On Windows it is
/// the inventory and `palisade_fileid`; tests use a map.
pub trait FileAccess: Send + Sync {
    /// The file on the device with content `sha256`, trying `hint` first.
    /// `None` if none is known.
    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located>;
    /// Reads up to `buf.len()` bytes of `path` at `offset`.
    ///
    /// # Errors
    ///
    /// The read failed.
    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;
    /// The full `fileid.v1` record of the file with content `sha256`, as
    /// JSON, recomputed when `recompute` is set.
    fn identity(&self, sha256: &Sha256Hex, recompute: bool) -> Option<serde_json::Value>;
    /// Up to `max` content hashes of executable files on the device that
    /// `known` does not know yet, for the inventory trigger. Cheap: no file
    /// is read.
    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        let _ = (known, max);
        Vec::new()
    }
}

impl FileAccess for std::sync::Arc<dyn FileAccess> {
    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        (**self).locate(sha256, hint)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_at(path, offset, buf)
    }

    fn identity(&self, sha256: &Sha256Hex, recompute: bool) -> Option<serde_json::Value> {
        (**self).identity(sha256, recompute)
    }

    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        (**self).discover(known, max)
    }
}

impl FileAccess for Box<dyn FileAccess> {
    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        (**self).locate(sha256, hint)
    }

    fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        (**self).read_at(path, offset, buf)
    }

    fn identity(&self, sha256: &Sha256Hex, recompute: bool) -> Option<serde_json::Value> {
        (**self).identity(sha256, recompute)
    }

    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        (**self).discover(known, max)
    }
}

/// [`FileAccess`] that knows no files: for hosts without an inventory.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoFiles;

impl FileAccess for NoFiles {
    fn locate(&self, _: &Sha256Hex, _: Option<&str>) -> Option<Located> {
        None
    }

    fn read_at(&self, _: &str, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::NotFound.into())
    }

    fn identity(&self, _: &Sha256Hex, _: bool) -> Option<serde_json::Value> {
        None
    }
}

/// What one [`RepoSync::sync`] did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Hashes negotiated.
    pub negotiated: usize,
    /// Identities uploaded.
    pub uploaded: usize,
    /// Identities the server refused.
    pub rejected: usize,
}

/// How a file request ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// Sent, and the server verified the hash.
    Uploaded {
        /// Bytes sent in this attempt.
        sent: u64,
    },
    /// Refused, with this reason, and the server told.
    Refused(RefusalReason),
    /// The server says the bytes it received have another hash.
    ServerMismatch,
    /// Interrupted; it resumes on the next round, from where the server
    /// stands.
    Interrupted(String),
}

/// The repository client: the outbox, the upload policy and the file
/// access.
pub struct RepoSync<F> {
    /// The waiting identities.
    pub outbox: Outbox,
    /// The `file_upload.*` policy.
    pub policy: FileUploadPolicy,
    files: F,
    limit: HourlyLimit,
    /// File requests cut off mid-upload, resumed on later rounds until they
    /// complete or are refused.
    interrupted: Vec<FileRequest>,
}

/// The most interrupted file requests kept for resumption; past it the
/// oldest is abandoned (and logged).
pub const MAX_INTERRUPTED: usize = 16;

impl<F> std::fmt::Debug for RepoSync<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RepoSync")
            .field("pending", &self.outbox.len())
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

/// The library version of the `palisade-fileid` the agent links.
#[must_use]
pub fn fileid_lib_version() -> Option<LibVersion> {
    LibVersion::new(palisade_fileid::hash::cache::FILEID_LIB_VERSION).ok()
}

impl<F: FileAccess> RepoSync<F> {
    /// A client with `outbox`, `policy` and `files`.
    pub fn new(outbox: Outbox, policy: FileUploadPolicy, files: F) -> Self {
        Self {
            outbox,
            policy,
            files,
            limit: HourlyLimit::default(),
            interrupted: Vec::new(),
        }
    }

    /// Replaces the file access.
    pub fn set_files(&mut self, files: F) {
        self.files = files;
    }

    /// Negotiates and uploads what is waiting: one negotiation of up to
    /// 1,000 hashes and the uploads it allows, in batches of up to 100.
    ///
    /// # Errors
    ///
    /// [`SyncError`]; what was not acknowledged stays queued.
    pub async fn sync(
        &mut self,
        transport: &impl RepoTransport,
        metered: bool,
    ) -> Result<SyncReport, SyncError> {
        let mut report = SyncReport::default();
        // New inventory finds, by hash only, while there is room.
        let room = MAX_HAVE.saturating_sub(self.outbox.len());
        if room > 0 && !metered {
            let outbox = &self.outbox;
            for h in self.files.discover(&|h| outbox.knows(h), room) {
                self.outbox.offer_hash(h, Trigger::Inventory);
            }
        }
        let ask = self.outbox.to_negotiate(MAX_HAVE, metered);
        if !ask.is_empty() {
            let request = HaveIdentities {
                lib_version: self.outbox.lib.clone(),
                hashes: BoundedVec::new(ask.clone()).map_err(|_| SyncError::BadReply)?,
            };
            let reply = transport.have(&request).await?;
            // Only hashes that were asked about count.
            let asked: BTreeSet<_> = ask.iter().copied().collect();
            let lacking: Vec<_> = reply
                .lacking
                .iter()
                .filter(|h| asked.contains(h))
                .copied()
                .collect();
            self.outbox.negotiated(&ask, &lacking);
            report.negotiated = ask.len();
        }
        loop {
            let batch = self.outbox.take_batch(MAX_UPLOAD, metered, &self.files);
            if batch.is_empty() {
                break;
            }
            let hashes: Vec<_> = batch.iter().map(|(h, _)| *h).collect();
            let identities = batch
                .into_iter()
                .map(|(sha256, p)| IdentityUpload {
                    sha256,
                    trigger: p.trigger,
                    content: p.content,
                    observation: p.observation,
                })
                .collect();
            let request = UploadIdentities {
                identities: BoundedVec::new(identities).map_err(|_| SyncError::BadReply)?,
            };
            let reply = transport.upload(&request).await?;
            for r in reply.rejected.iter() {
                tracing::warn!(event = "repo.identity.rejected", sha256 = %r.sha256, reason = ?r.reason, "the server refused an identity");
            }
            report.rejected = report.rejected.saturating_add(reply.rejected.len());
            report.uploaded = report.uploaded.saturating_add(hashes.len());
            self.outbox.uploaded(&hashes);
        }
        Ok(report)
    }

    /// The file requests waiting to resume.
    #[must_use]
    pub fn interrupted(&self) -> &[FileRequest] {
        &self.interrupted
    }

    /// Handles the commands from a check-in reply, then resumes file
    /// uploads interrupted in earlier rounds.
    pub async fn handle(
        &mut self,
        commands: &[Command],
        transport: &impl RepoTransport,
        now: Instant,
    ) -> Vec<(Command, Option<FileOutcome>)> {
        let mut out = Vec::new();
        let retries = std::mem::take(&mut self.interrupted);
        for c in commands {
            let outcome = match c {
                Command::ResetUploaded { .. } => {
                    tracing::info!(
                        event = "repo.reset",
                        "the server asked to negotiate every identity again"
                    );
                    self.outbox.reset_uploaded();
                    None
                }
                Command::RequestIdentity {
                    sha256, recompute, ..
                } => {
                    match self.files.identity(sha256, *recompute).and_then(|r| {
                        PendingIdentity::from_record(r, Trigger::ServerRequest, None).ok()
                    }) {
                        Some(p) if p.content.sha256() == Some(*sha256) => {
                            self.outbox.offer(*sha256, p);
                        }
                        _ => {
                            tracing::warn!(event = "repo.identity.unavailable", sha256 = %sha256, "the server asked for an identity this device cannot give")
                        }
                    }
                    None
                }
                Command::UploadFile(request) => {
                    Some(self.upload_file(request, transport, now).await)
                }
            };
            out.push((c.clone(), outcome));
        }
        for request in retries {
            // A request the server sent again this round was handled above.
            if commands.iter().any(|c| c.id() == request.id) {
                continue;
            }
            let outcome = self.upload_file(&request, transport, now).await;
            out.push((Command::UploadFile(request), Some(outcome)));
        }
        out
    }

    /// Decides on one file request and, if allowed, sends the file.
    pub async fn upload_file(
        &mut self,
        request: &FileRequest,
        transport: &impl RepoTransport,
        now: Instant,
    ) -> FileOutcome {
        let decided = self.decide(request, now);
        let outcome = match decided {
            Err(reason) => self.refuse(request, reason, transport).await,
            Ok(found) => match self.send(request, &found, transport).await {
                Ok(SendResult::Done(sent)) => {
                    self.limit.record(now);
                    FileOutcome::Uploaded { sent }
                }
                Ok(SendResult::ServerMismatch) => FileOutcome::ServerMismatch,
                Ok(SendResult::Refuse(reason)) => self.refuse(request, reason, transport).await,
                Err(e) => FileOutcome::Interrupted(e.to_string()),
            },
        };
        self.interrupted.retain(|r| r.id != request.id);
        if matches!(outcome, FileOutcome::Interrupted(_)) {
            if self.interrupted.len() >= MAX_INTERRUPTED {
                let dropped = self.interrupted.remove(0);
                tracing::warn!(event = "repo.file.abandoned", request = %dropped.id, sha256 = %dropped.sha256, "too many interrupted file uploads; the oldest is abandoned");
            }
            self.interrupted.push(request.clone());
        }
        match &outcome {
            FileOutcome::Uploaded { sent } => tracing::info!(
                event = "repo.file.uploaded",
                request = %request.id,
                sha256 = %request.sha256,
                requested_by = %request.requested_by,
                reason = %request.reason,
                sent,
                "a requested file was uploaded"
            ),
            FileOutcome::Refused(why) => tracing::warn!(
                event = "repo.file.refused",
                request = %request.id,
                sha256 = %request.sha256,
                requested_by = %request.requested_by,
                reason = ?why,
                "a file request was refused"
            ),
            FileOutcome::ServerMismatch => tracing::warn!(
                event = "repo.file.server_mismatch",
                request = %request.id,
                sha256 = %request.sha256,
                "the server found another hash in the uploaded file"
            ),
            FileOutcome::Interrupted(e) => tracing::warn!(
                event = "repo.file.interrupted",
                request = %request.id,
                error = %e,
                "a file upload was interrupted; it resumes next time"
            ),
        }
        outcome
    }

    /// The local decision: refused with a reason, or the file to send.
    fn decide(&mut self, request: &FileRequest, now: Instant) -> Result<Located, RefusalReason> {
        if let Some(r) = self.policy.pre_check() {
            return Err(r);
        }
        if !self.limit.allows(now, self.policy.max_files_per_hour) {
            return Err(RefusalReason::RateLimited);
        }
        // The hint is checked against the exclusions before it is opened.
        let hint = request
            .path_hint
            .as_ref()
            .map(Text::as_str)
            .filter(|h| !self.policy.excluded(h));
        let found = self.files.locate(&request.sha256, hint).ok_or(
            if request.path_hint.is_some() && hint.is_none() {
                RefusalReason::Excluded
            } else {
                RefusalReason::NotFound
            },
        )?;
        if self.policy.excluded(&found.path) {
            return Err(RefusalReason::Excluded);
        }
        if !self.policy.kind_allowed(found.executable) {
            return Err(RefusalReason::NotAllowed);
        }
        if found.size > self.policy.size_limit(request.size_limit()) {
            return Err(RefusalReason::TooLarge);
        }
        Ok(found)
    }

    async fn refuse(
        &self,
        request: &FileRequest,
        reason: RefusalReason,
        transport: &impl RepoTransport,
    ) -> FileOutcome {
        let refused = FileRefused {
            request_id: request.id,
            reason,
        };
        if let Err(e) = transport.refused(&refused).await {
            tracing::warn!(error = %e, request = %request.id, "the refusal could not be reported");
        }
        FileOutcome::Refused(reason)
    }

    /// Hashes the file, then sends it from where the server stands.
    async fn send(
        &self,
        request: &FileRequest,
        found: &Located,
        transport: &impl RepoTransport,
    ) -> Result<SendResult, SyncError> {
        // Hash every byte first: a file that changed since it was found is
        // refused, never sent under the old hash.
        match self.hash_file(&found.path, found.size) {
            Ok(Some(h)) if h == request.sha256 => {}
            Ok(_) => return Ok(SendResult::Refuse(RefusalReason::HashMismatch)),
            Err(_) => return Ok(SendResult::Refuse(RefusalReason::Unreadable)),
        }
        let chunk = |offset: u64, data: Vec<u8>| -> Result<FileChunk, SyncError> {
            Ok(FileChunk {
                request_id: request.id,
                sha256: request.sha256,
                total_size: found.size,
                offset,
                data: Base64::new(data).map_err(|_| SyncError::BadReply)?,
            })
        };
        // Where the server stands: an empty chunk at 0.
        let mut reply = transport.chunk(&chunk(0, Vec::new())?).await?;
        let mut sent = 0u64;
        let mut buf = vec![0u8; CHUNK_LEN];
        loop {
            match reply.state {
                UploadState::Verified => return Ok(SendResult::Done(sent)),
                UploadState::HashMismatch => return Ok(SendResult::ServerMismatch),
                UploadState::Partial => {}
            }
            let offset = reply.next_offset;
            if offset >= found.size {
                // Partial with everything sent cannot happen with a
                // conforming server; stop rather than loop.
                return Err(SyncError::BadReply);
            }
            let want = usize::try_from((found.size - offset).min(CHUNK_LEN as u64))
                .map_err(|_| SyncError::BadReply)?;
            let data = buf.get_mut(..want).ok_or(SyncError::BadReply)?;
            let n = self
                .read_exact_at(&found.path, offset, data)
                .map_err(|_| SyncError::Transport("the file could not be read".to_owned()))?;
            let next = transport
                .chunk(&chunk(offset, data.get(..n).unwrap_or_default().to_vec())?)
                .await?;
            if next.state == UploadState::Partial && next.next_offset <= offset {
                // No progress: the server refuses to move forward.
                return Err(SyncError::BadReply);
            }
            sent = sent.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            reply = next;
        }
    }

    fn read_exact_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            let pos = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
            let n = self
                .files
                .read_at(path, pos, buf.get_mut(filled..).unwrap_or_default())?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            filled = filled.saturating_add(n);
        }
        Ok(filled)
    }

    /// The SHA-256 of `path`, or `None` if it is no longer `size` bytes.
    fn hash_file(&self, path: &str, size: u64) -> std::io::Result<Option<Sha256Hex>> {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut offset = 0u64;
        loop {
            let n = self.files.read_at(path, offset, &mut buf)?;
            if n == 0 {
                break;
            }
            h.update(buf.get(..n).unwrap_or_default());
            offset = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if offset > size {
                // It grew since it was found.
                return Ok(None);
            }
        }
        if offset != size {
            return Ok(None);
        }
        Ok(Some(Sha256Hex::from_bytes(h.finalize().into())))
    }
}

enum SendResult {
    Done(u64),
    ServerMismatch,
    Refuse(RefusalReason),
}
