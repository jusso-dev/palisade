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
use std::sync::Weak;
use std::time::Instant;

use crate::policy_cache::Active;
use palisade_proto::comms::repo::{
    self, CHUNK_LEN, ChunkReply, Command, DiagnosticsRequest, FileChunk, FileRefused, FileRequest,
    HaveIdentities, HaveReply, IdentityContent, IdentityUnavailable, IdentityUpload, LibVersion,
    MAX_HAVE, MAX_UPLOAD, Observation, RefusalReason, Trigger, UploadIdentities, UploadReply,
    UploadState, content_sha256,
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
    /// Recomputed because the server asked: it replaces the server's
    /// record at the same library version ([`IdentityUpload::refresh`]).
    pub refresh: bool,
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
            refresh: false,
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
    /// The record was recomputed at the server's request.
    refresh: bool,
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
    unavailable: BTreeMap<Sha256Hex, u64>,
    /// Sync rounds so far, to expire `unavailable` entries.
    round: u64,
    /// Hashes the server refused, so they are not sent again unchanged;
    /// kept apart from `uploaded`, which means the server holds them.
    rejected: BTreeSet<Sha256Hex>,
    max_pending: usize,
}

/// Sync rounds after which a hash whose record could not be computed is
/// offered again (the file may be back).
pub const UNAVAILABLE_ROUNDS: u64 = 60;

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
            unavailable: BTreeMap::new(),
            round: 0,
            rejected: BTreeSet::new(),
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
            identity.refresh,
        )
    }

    /// Queues a hash whose record is computed later, through
    /// [`FileAccess::identity`], only if the server lacks it.
    pub fn offer_hash(&mut self, sha256: Sha256Hex, trigger: Trigger) -> bool {
        self.put(sha256, trigger, None, false)
    }

    fn put(
        &mut self,
        sha256: Sha256Hex,
        trigger: Trigger,
        record: Option<(IdentityContent, Option<Observation>)>,
        refresh: bool,
    ) -> bool {
        if trigger != Trigger::ServerRequest
            && (self.uploaded.contains(&sha256) || self.rejected.contains(&sha256))
        {
            return false;
        }
        self.unavailable.remove(&sha256);
        if trigger == Trigger::ServerRequest {
            self.rejected.remove(&sha256);
        }
        if let Some(existing) = self.pending.get_mut(&sha256) {
            existing.trigger = existing.trigger.min(trigger);
            if trigger == Trigger::ServerRequest {
                // A recomputed record replaces the old one; a plain one
                // replaces it only if no recomputation is waiting, as it
                // may be cached content.
                if record.is_some() && (refresh || !existing.refresh) {
                    existing.record = record;
                    existing.refresh = refresh;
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
        self.pending.insert(
            sha256,
            Waiting {
                trigger,
                record,
                refresh,
            },
        );
        true
    }

    /// Whether `sha256` is waiting, known to be held, or known to be
    /// unavailable.
    #[must_use]
    pub fn knows(&self, sha256: &Sha256Hex) -> bool {
        self.uploaded.contains(sha256)
            || self.pending.contains_key(sha256)
            || self.rejected.contains(sha256)
            || self
                .unavailable
                .get(sha256)
                .is_some_and(|r| self.round.saturating_sub(*r) < UNAVAILABLE_ROUNDS)
    }

    /// Whether the server refused `sha256`.
    #[must_use]
    pub fn is_rejected(&self, sha256: &Sha256Hex) -> bool {
        self.rejected.contains(sha256)
    }

    /// Starts a sync round: forgets unavailable hashes that have aged out.
    fn next_round(&mut self) {
        self.round = self.round.saturating_add(1);
        let round = self.round;
        self.unavailable
            .retain(|_, r| round.saturating_sub(*r) < UNAVAILABLE_ROUNDS);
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
        self.rejected.clear();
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
        max_bytes: usize,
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
        // The request envelope, `{"identities":[...]}`.
        let mut bytes = 32usize;
        for (trigger, h) in v {
            if out.len() >= max {
                break;
            }
            let refresh = self.pending.get(&h).is_some_and(|w| w.refresh);
            let record = match self.pending.get(&h).and_then(|w| w.record.clone()) {
                Some(r) => Some(r),
                None => files
                    .identity(&h, false)
                    .and_then(|r| PendingIdentity::from_record(r, trigger, None).ok())
                    .filter(|p| p.content.sha256() == Some(h))
                    .map(|p| (p.content, p.observation)),
            };
            match record {
                Some((content, observation)) => {
                    let one = PendingIdentity {
                        trigger,
                        content,
                        observation,
                        refresh,
                    };
                    let len = upload_len(&h, &one).saturating_add(1);
                    if !out.is_empty() && bytes.saturating_add(len) > max_bytes {
                        // The next batch takes it; one record alone always
                        // fits, so the queue always makes progress.
                        break;
                    }
                    bytes = bytes.saturating_add(len);
                    if let Some(w) = self.pending.get_mut(&h) {
                        w.record = Some((one.content.clone(), one.observation.clone()));
                    }
                    out.push((h, one));
                }
                None => {
                    self.pending.remove(&h);
                    self.lacking.remove(&h);
                    if self.unavailable.len() >= self.max_pending
                        && let Some(oldest) = self
                            .unavailable
                            .iter()
                            .min_by_key(|(_, r)| **r)
                            .map(|(h, _)| *h)
                    {
                        self.unavailable.remove(&oldest);
                    }
                    self.unavailable.insert(h, self.round);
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

    /// Records that `sent` reached the server: the ones it refused are
    /// remembered as rejected, so they are not sent again unchanged, and
    /// the rest as held.
    fn uploaded(&mut self, sent: &[Sha256Hex], rejected: &BTreeSet<Sha256Hex>) {
        for h in sent {
            self.pending.remove(h);
            self.lacking.remove(h);
            if rejected.contains(h) {
                if self.rejected.len() >= self.max_pending {
                    self.rejected.pop_first();
                }
                self.rejected.insert(*h);
            } else {
                self.uploaded.insert(*h);
            }
        }
    }
}

/// The JSON length of one identity in an upload request.
fn upload_len(sha256: &Sha256Hex, p: &PendingIdentity) -> usize {
    serde_json::to_vec(&IdentityUpload {
        sha256: *sha256,
        trigger: p.trigger,
        content: p.content.clone(),
        observation: p.observation.clone(),
        refresh: p.refresh,
    })
    .map_or(usize::MAX, |v| v.len())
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
    /// `POST /v1/repo/identities/unavailable`.
    async fn identity_unavailable(
        &self,
        unavailable: &IdentityUnavailable,
    ) -> Result<(), SyncError>;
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

    async fn identity_unavailable(
        &self,
        unavailable: &IdentityUnavailable,
    ) -> Result<(), SyncError> {
        self.post::<serde_json::Value>(
            repo::PATH_REPO_IDENTITY_UNAVAILABLE,
            unavailable,
            repo::MAX_CHUNK_REPLY,
        )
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

/// A file opened for an upload. Every read of one upload, the hash and
/// every chunk, goes through the same open object, so the bytes sent are
/// from the object that passed the exclusion check.
pub trait OpenedFile: Send {
    /// The path the open object resolves to, with links, junctions and
    /// other reparse points followed. `None` if it cannot be told, which
    /// counts as excluded.
    fn final_path(&self) -> Option<String>;
    /// Its size now.
    ///
    /// # Errors
    ///
    /// The query failed.
    fn size(&self) -> std::io::Result<u64>;
    /// Reads up to `buf.len()` bytes at `offset`.
    ///
    /// # Errors
    ///
    /// The read failed.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize>;
}

/// How the agent finds and reads files for the repository. On Windows it is
/// the inventory and `palisade_fileid`; tests use a map.
pub trait FileAccess: Send + Sync {
    /// The policy snapshot used to identify files. An empty reference means fixed inputs.
    fn identity_policy(&self) -> Weak<Active> {
        Weak::new()
    }

    /// Displays the device's file retrieval notice to its interactive users.
    /// Returns false when delivery is unavailable.
    fn notify_upload(&self) -> bool {
        false
    }

    /// The file on the device with content `sha256`, trying `hint` first.
    /// `None` if none is known.
    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located>;
    /// Opens `path` for reading.
    ///
    /// # Errors
    ///
    /// The open failed.
    fn open(&self, path: &str) -> std::io::Result<Box<dyn OpenedFile>>;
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
    fn identity_policy(&self) -> Weak<Active> {
        (**self).identity_policy()
    }

    fn notify_upload(&self) -> bool {
        (**self).notify_upload()
    }

    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        (**self).locate(sha256, hint)
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        (**self).open(path)
    }

    fn identity(&self, sha256: &Sha256Hex, recompute: bool) -> Option<serde_json::Value> {
        (**self).identity(sha256, recompute)
    }

    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        (**self).discover(known, max)
    }
}

impl FileAccess for Box<dyn FileAccess> {
    fn identity_policy(&self) -> Weak<Active> {
        (**self).identity_policy()
    }

    fn notify_upload(&self) -> bool {
        (**self).notify_upload()
    }

    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        (**self).locate(sha256, hint)
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        (**self).open(path)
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

    fn open(&self, _: &str) -> std::io::Result<Box<dyn OpenedFile>> {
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
    /// Refused, but telling the server failed; the refusal (never the
    /// file) is reported again on the next round.
    RefusalUnreported(RefusalReason),
    /// The server says the bytes it received have another hash.
    ServerMismatch,
    /// Interrupted; it resumes on the next round, from where the server
    /// stands.
    Interrupted(String),
}

/// Callback used by [`RepoSync`] to collect a redacted (and encrypted) support
/// bundle when the server sends [`Command::CollectDiagnostics`] (#67).
pub trait DiagnosticsCollector: Send + Sync {
    /// Produces the redacted bundle encrypted to the enrolled tenant’s support key.
    ///
    /// # Errors
    ///
    /// Returns a [`RefusalReason`] reported back to the server if diagnostics
    /// cannot be collected.
    fn collect(&self, request: &DiagnosticsRequest) -> Result<Vec<u8>, RefusalReason>;
}

/// The repository client: the outbox, the upload policy and the file
/// access.
pub struct RepoSync<F> {
    /// The waiting identities.
    pub outbox: Outbox,
    /// The `file_upload.*` policy.
    pub policy: FileUploadPolicy,
    files: F,
    identity_policy: Weak<Active>,
    diagnostics: Option<std::sync::Arc<dyn DiagnosticsCollector>>,
    limit: HourlyLimit,
    /// File requests cut off mid-upload, resumed on later rounds until they
    /// complete or are refused.
    interrupted: Vec<FileRequest>,
    /// Refusals the server has not heard yet.
    unreported: Vec<FileRefused>,
    /// Unavailable identity reports the server has not heard yet.
    unreported_unavailable: Vec<IdentityUnavailable>,
    /// Server identity requests that did not fit a full outbox, or whose
    /// record could not be computed yet, tried again next round: (hash,
    /// recompute). At most [`MAX_DEFERRED`]; the check-in asks for no more
    /// than the room left ([`Self::identity_room`]), so the server keeps
    /// the rest queued.
    deferred: Vec<(Sha256Hex, bool)>,
    /// Rounds in a row each deferred hash's record could not be computed,
    /// up to [`MAX_IDENTITY_MISSES`].
    misses: BTreeMap<Sha256Hex, u8>,
}

/// The most server identity requests held for a full outbox.
pub const MAX_DEFERRED: usize = MAX_HAVE;

/// Rounds a server identity request is kept while its record cannot be
/// computed (the file may be busy or briefly gone); past it the request is
/// given up, logged, and reported unavailable to the server.
pub const MAX_IDENTITY_MISSES: u8 = 3;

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
            identity_policy: Weak::new(),
            diagnostics: None,
            limit: HourlyLimit::default(),
            interrupted: Vec::new(),
            unreported: Vec::new(),
            unreported_unavailable: Vec::new(),
            deferred: Vec::new(),
            misses: BTreeMap::new(),
        }
    }

    /// Attaches a [`DiagnosticsCollector`] for server-commanded
    /// [`Command::CollectDiagnostics`] uploads (#67).
    pub fn set_diagnostics(&mut self, collector: std::sync::Arc<dyn DiagnosticsCollector>) {
        self.diagnostics = Some(collector);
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
        self.outbox.next_round();
        // Finish existing claims before asking for more. A busy negotiation
        // can leave the new hashes queued while another device uploads them.
        self.upload_ready(transport, metered, &mut report).await?;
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
            self.upload_ready(transport, metered, &mut report).await?;
        }
        Ok(report)
    }

    async fn upload_ready(
        &mut self,
        transport: &impl RepoTransport,
        metered: bool,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        loop {
            let batch =
                self.outbox
                    .take_batch(MAX_UPLOAD, repo::MAX_REPO_BODY, metered, &self.files);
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
                    refresh: p.refresh,
                })
                .collect();
            let request = UploadIdentities {
                identities: BoundedVec::new(identities).map_err(|_| SyncError::BadReply)?,
            };
            let reply = transport.upload(&request).await?;
            let sent: BTreeSet<_> = hashes.iter().copied().collect();
            let mut rejected = BTreeSet::new();
            for r in reply.rejected.iter().filter(|r| sent.contains(&r.sha256)) {
                tracing::warn!(event = "repo.identity.rejected", sha256 = %r.sha256, reason = ?r.reason, "the server refused an identity");
                rejected.insert(r.sha256);
            }
            report.rejected = report.rejected.saturating_add(rejected.len());
            report.uploaded = report
                .uploaded
                .saturating_add(hashes.len().saturating_sub(rejected.len()));
            self.outbox.uploaded(&hashes, &rejected);
        }
        Ok(())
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
        // Each request keeps its place, oldest first, until it completes or
        // is abandoned.
        let retries = self.interrupted.clone();
        for refused in std::mem::take(&mut self.unreported) {
            if let Err(e) = transport.refused(&refused).await {
                tracing::warn!(error = %e, request = %refused.request_id, "the refusal could not be reported; retrying next round");
                self.unreported.push(refused);
            }
        }
        for unavailable in std::mem::take(&mut self.unreported_unavailable) {
            if let Err(e) = transport.identity_unavailable(&unavailable).await {
                tracing::warn!(error = %e, sha256 = %unavailable.sha256, "the unavailable identity could not be reported; retrying next round");
                self.unreported_unavailable.push(unavailable);
            }
        }
        // Coalesce deferred requests and this round's `RequestIdentity`
        // commands by hash, keeping `recompute = true` if any asks for it, so
        // duplicate requests in one round do not double-count misses or drop a
        // recomputation.
        let mut identity_work: Vec<(Sha256Hex, bool)> = Vec::new();
        let mut seen: BTreeMap<Sha256Hex, usize> = BTreeMap::new();
        let mut push_identity = |sha256: Sha256Hex, recompute: bool| {
            if let Some(&idx) = seen.get(&sha256) {
                if let Some((_, flag)) = identity_work.get_mut(idx) {
                    *flag |= recompute;
                }
            } else {
                seen.insert(sha256, identity_work.len());
                identity_work.push((sha256, recompute));
            }
        };
        // A failed upload can leave a prepared inventory record in the outbox.
        // Re-identify it under the replacement policy. Server requests keep their
        // refresh flag and the normal unavailable/deferred handling.
        // Compare snapshot identity even when both policies omit the setting:
        // a file may have been assessed under an intervening signed revision.
        let policy = self.files.identity_policy();
        if !self.identity_policy.ptr_eq(&policy) {
            self.identity_policy = policy;
            self.outbox.pending.retain(|hash, waiting| {
                match waiting.trigger {
                    Trigger::Inventory => waiting.record = None,
                    Trigger::ServerRequest => {
                        self.outbox.lacking.remove(hash);
                        push_identity(*hash, waiting.refresh);
                        return false;
                    }
                    _ => {}
                }
                true
            });
        }
        for (sha256, recompute) in std::mem::take(&mut self.deferred) {
            push_identity(sha256, recompute);
        }
        for c in commands {
            if let Command::RequestIdentity {
                sha256, recompute, ..
            } = c
            {
                push_identity(*sha256, *recompute);
            }
        }
        for (sha256, recompute) in identity_work {
            self.request_identity(sha256, recompute, transport).await;
        }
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
                Command::RequestIdentity { .. } | Command::PullInventory { .. } => None,
                Command::UploadFile(request) => {
                    Some(self.upload_file(request, transport, now).await)
                }
                Command::CollectDiagnostics(request) => {
                    Some(self.upload_diagnostics(request, transport).await)
                }
            };
            out.push((c.clone(), outcome));
        }
        for request in retries {
            // A request the server sent again this round was handled above,
            // and one abandoned for a newer one is not tried again.
            if commands.iter().any(|c| c.id() == request.id)
                || !self.interrupted.iter().any(|r| r.id == request.id)
            {
                continue;
            }
            let outcome = self.upload_file(&request, transport, now).await;
            out.push((Command::UploadFile(request), Some(outcome)));
        }
        out
    }

    /// Queues the identity the server asked for, or defers the request to
    /// the next round: when the outbox is full of other server requests,
    /// or when the record cannot be computed now (for at most
    /// [`MAX_IDENTITY_MISSES`] rounds in a row, then it is given up and
    /// reported unavailable to the server).
    async fn request_identity(
        &mut self,
        sha256: Sha256Hex,
        recompute: bool,
        transport: &impl RepoTransport,
    ) {
        let found = self
            .files
            .identity(&sha256, recompute)
            .and_then(|r| PendingIdentity::from_record(r, Trigger::ServerRequest, None).ok())
            .filter(|p| p.content.sha256() == Some(sha256));
        let Some(mut p) = found else {
            let misses = self.misses.remove(&sha256).unwrap_or(0).saturating_add(1);
            if misses >= MAX_IDENTITY_MISSES {
                tracing::warn!(event = "repo.identity.unavailable", sha256 = %sha256, misses, "the server asked for an identity this device cannot give");
                self.report_unavailable(sha256, transport).await;
                return;
            }
            if self.defer(sha256, recompute) {
                self.misses.insert(sha256, misses);
            } else if recompute {
                self.report_unavailable(sha256, transport).await;
            }
            return;
        };
        self.misses.remove(&sha256);
        p.refresh = recompute;
        if !self.outbox.offer(sha256, p) && !self.defer(sha256, recompute) && recompute {
            self.report_unavailable(sha256, transport).await;
        }
    }

    async fn report_unavailable(&mut self, sha256: Sha256Hex, transport: &impl RepoTransport) {
        let msg = IdentityUnavailable { sha256 };
        if let Err(e) = transport.identity_unavailable(&msg).await {
            tracing::warn!(error = %e, sha256 = %sha256, "the unavailable identity could not be reported; retrying next round");
            if self.unreported_unavailable.len() < MAX_DEFERRED
                && !self
                    .unreported_unavailable
                    .iter()
                    .any(|u| u.sha256 == sha256)
            {
                self.unreported_unavailable.push(msg);
            }
        }
    }

    /// Holds a server identity request for the next round. Returns whether
    /// it is held.
    fn defer(&mut self, sha256: Sha256Hex, recompute: bool) -> bool {
        if let Some((_, flag)) = self.deferred.iter_mut().find(|(h, _)| *h == sha256) {
            *flag |= recompute;
            return true;
        }
        if self.deferred.len() >= MAX_DEFERRED {
            // Only a server that ignores `identity_room` gets here.
            tracing::error!(event = "repo.identity.dropped", sha256 = %sha256, "the server sent more identity requests than this agent has room for; this one is dropped");
            return false;
        }
        tracing::warn!(event = "repo.identity.deferred", sha256 = %sha256, "this identity request waits for the next round");
        self.deferred.push((sha256, recompute));
        true
    }

    /// Collects and uploads a support bundle requested by
    /// [`Command::CollectDiagnostics`] over the `#64` chunked upload seam (#67).
    pub async fn upload_diagnostics(
        &mut self,
        request: &DiagnosticsRequest,
        transport: &impl RepoTransport,
    ) -> FileOutcome {
        match self.diagnostics.as_ref() {
            Some(collector) => match collector.collect(request) {
                Ok(bytes) => {
                    let total_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    if total_size > request.size_limit() {
                        self.refuse_diagnostics(request, RefusalReason::TooLarge, transport)
                            .await
                    } else {
                        let sha256 = content_sha256(&bytes);
                        self.send_diagnostics_chunks(request, sha256, &bytes, transport)
                            .await
                    }
                }
                Err(reason) => self.refuse_diagnostics(request, reason, transport).await,
            },
            None => {
                self.refuse_diagnostics(request, RefusalReason::NotAllowed, transport)
                    .await
            }
        }
    }

    async fn send_diagnostics_chunks(
        &mut self,
        request: &DiagnosticsRequest,
        sha256: Sha256Hex,
        bytes: &[u8],
        transport: &impl RepoTransport,
    ) -> FileOutcome {
        let total_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let mut offset = 0usize;
        let mut sent = 0u64;
        loop {
            let end = offset.saturating_add(CHUNK_LEN).min(bytes.len());
            let slice = bytes.get(offset..end).unwrap_or_default();
            let Ok(data) = Base64::new(slice.to_vec()) else {
                return FileOutcome::Interrupted("chunk encoding overflow".into());
            };
            let chunk = FileChunk {
                request_id: request.id,
                sha256,
                total_size,
                offset: u64::try_from(offset).unwrap_or(u64::MAX),
                data,
            };
            let reply = match transport.chunk(&chunk).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(
                        event = "diagnostics.bundle.interrupted",
                        request = %request.id,
                        error = %e,
                        "diagnostics bundle chunk upload interrupted"
                    );
                    return FileOutcome::Interrupted(e.to_string());
                }
            };
            sent = sent.saturating_add(u64::try_from(slice.len()).unwrap_or(0));
            match reply.state {
                UploadState::Verified => {
                    tracing::info!(
                        event = "diagnostics.bundle.uploaded",
                        request = %request.id,
                        sha256 = %sha256,
                        bytes = total_size,
                        requested_by = request.requested_by.as_str(),
                        reason = request.reason.as_str(),
                        "support bundle uploaded"
                    );
                    return FileOutcome::Uploaded { sent };
                }
                UploadState::HashMismatch => {
                    tracing::warn!(
                        event = "diagnostics.bundle.mismatch",
                        request = %request.id,
                        "server rejected uploaded support bundle digest"
                    );
                    return FileOutcome::ServerMismatch;
                }
                UploadState::Partial => {
                    let Ok(next) = usize::try_from(reply.next_offset) else {
                        return FileOutcome::Interrupted("invalid server offset".into());
                    };
                    if next > bytes.len() || (next == offset && !slice.is_empty()) {
                        return FileOutcome::Interrupted("server offset did not advance".into());
                    }
                    offset = next;
                }
            }
        }
    }

    async fn refuse_diagnostics(
        &mut self,
        request: &DiagnosticsRequest,
        reason: RefusalReason,
        transport: &impl RepoTransport,
    ) -> FileOutcome {
        tracing::warn!(
            event = "diagnostics.bundle.refused",
            request = %request.id,
            ?reason,
            requested_by = request.requested_by.as_str(),
            "support bundle collection refused"
        );
        let msg = FileRefused {
            request_id: request.id,
            reason,
        };
        if let Err(e) = transport.refused(&msg).await {
            tracing::warn!(error = %e, request = %request.id, "could not report diagnostics refusal");
            self.unreported.push(msg);
            FileOutcome::RefusalUnreported(reason)
        } else {
            FileOutcome::Refused(reason)
        }
    }

    /// The identity requests waiting for room in the outbox.
    #[must_use]
    pub fn deferred(&self) -> &[(Sha256Hex, bool)] {
        &self.deferred
    }

    /// How many more identity requests this client can hold now, for the
    /// check-in's `identity_room`: the server sends no more, and keeps the
    /// rest queued, so a request it sent is never dropped here.
    #[must_use]
    pub fn identity_room(&self) -> u32 {
        u32::try_from(MAX_DEFERRED.saturating_sub(self.deferred.len())).unwrap_or(u32::MAX)
    }

    /// The refusals waiting to be reported.
    #[must_use]
    pub fn unreported(&self) -> &[FileRefused] {
        &self.unreported
    }

    /// The unavailable-identity reports waiting to be retried.
    #[must_use]
    pub fn unreported_unavailable(&self) -> &[IdentityUnavailable] {
        &self.unreported_unavailable
    }

    /// Decides on one file request and, if allowed, sends the file.
    pub async fn upload_file(
        &mut self,
        request: &FileRequest,
        transport: &impl RepoTransport,
        now: Instant,
    ) -> FileOutcome {
        // `now` may be the check-in's time; the clock is read again so a
        // long earlier upload does not shift the hourly window.
        let now = now.max(Instant::now());
        let decided = self.decide(request, now);
        let outcome = match decided {
            Err(reason) => self.refuse(request, reason, transport).await,
            Ok((found, mut file)) => {
                match self.send(request, &found, file.as_mut(), transport).await {
                    Ok(SendResult::Done(sent)) => {
                        self.limit.record(now.max(Instant::now()));
                        FileOutcome::Uploaded { sent }
                    }
                    Ok(SendResult::ServerMismatch) => FileOutcome::ServerMismatch,
                    Ok(SendResult::Refuse(reason)) => self.refuse(request, reason, transport).await,
                    Err(e) => FileOutcome::Interrupted(e.to_string()),
                }
            }
        };
        let held = self.interrupted.iter().any(|r| r.id == request.id);
        if !matches!(outcome, FileOutcome::Interrupted(_)) {
            self.interrupted.retain(|r| r.id != request.id);
        } else if !held {
            // A request already held keeps its place (its age).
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
            FileOutcome::Refused(why) | FileOutcome::RefusalUnreported(why) => tracing::warn!(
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

    /// The local decision: refused with a reason, or the file to send,
    /// opened. The exclusions are checked on the inventory's path and on
    /// the path the open object resolves to, so a link or junction into an
    /// excluded location is refused.
    fn decide(
        &mut self,
        request: &FileRequest,
        now: Instant,
    ) -> Result<(Located, Box<dyn OpenedFile>), RefusalReason> {
        if !self.limit.allows(now, self.policy.max_files_per_hour) {
            return Err(RefusalReason::RateLimited);
        }
        let hint = request.path_hint.as_ref().map(Text::as_str);
        if hint.is_some_and(|p| self.policy.excluded(p)) {
            return Err(RefusalReason::Excluded);
        }
        let found = self
            .files
            .locate(&request.sha256, hint)
            .ok_or(RefusalReason::NotFound)?;
        if self.policy.excluded(&found.path) {
            return Err(RefusalReason::Excluded);
        }
        if !self.policy.kind_allowed(found.executable) {
            return Err(RefusalReason::NotAllowed);
        }
        if found.size > self.policy.size_limit(request.size_limit()) {
            return Err(RefusalReason::TooLarge);
        }
        let file = self
            .files
            .open(&found.path)
            .map_err(|_| RefusalReason::Unreadable)?;
        self.check_open_path(file.as_ref())?;
        Ok((found, file))
    }

    fn check_open_path(&self, file: &dyn OpenedFile) -> Result<(), RefusalReason> {
        if file.final_path().is_some_and(|p| !self.policy.excluded(&p)) {
            Ok(())
        } else {
            Err(RefusalReason::Excluded)
        }
    }

    async fn refuse(
        &mut self,
        request: &FileRequest,
        reason: RefusalReason,
        transport: &impl RepoTransport,
    ) -> FileOutcome {
        let refused = FileRefused {
            request_id: request.id,
            reason,
        };
        match transport.refused(&refused).await {
            Ok(()) => FileOutcome::Refused(reason),
            Err(e) => {
                tracing::warn!(error = %e, request = %request.id, "the refusal could not be reported; retrying next round");
                if self.unreported.len() < MAX_INTERRUPTED {
                    self.unreported.push(refused);
                }
                FileOutcome::RefusalUnreported(reason)
            }
        }
    }

    /// Hashes the file, then sends it from where the server stands.
    async fn send(
        &self,
        request: &FileRequest,
        found: &Located,
        file: &mut dyn OpenedFile,
        transport: &impl RepoTransport,
    ) -> Result<SendResult, SyncError> {
        // Hash every byte first, through the same open object the chunks
        // are read from: a file that changed since it was found is refused,
        // never sent under the old hash. The pass also keeps a digest of
        // each chunk, and every chunk read for sending is checked against
        // it, so bytes written after the hash (the handle shares writes)
        // are refused rather than sent.
        let digests = match hash_file(file, found.size) {
            Ok(Some((h, digests))) if h == request.sha256 => digests,
            Ok(_) => return Ok(SendResult::Refuse(RefusalReason::HashMismatch)),
            Err(_) => return Ok(SendResult::Refuse(RefusalReason::Unreadable)),
        };
        // A rename or new hard link during verification may change the privacy decision.
        if let Err(reason) = self.check_open_path(file) {
            return Ok(SendResult::Refuse(reason));
        }
        // Notify only for a verified, permitted file and before the first request.
        // A resumed attempt may have different interactive users.
        if let Some(reason) = self.policy.pre_check()
            && !self.files.notify_upload()
        {
            return Ok(SendResult::Refuse(reason));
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
            // The whole hashed chunk holding `offset` is read and checked,
            // and sent from `offset` on (the server may stand mid-chunk).
            let index = offset / CHUNK_LEN as u64;
            let start = index * CHUNK_LEN as u64;
            let want = usize::try_from((found.size - start).min(CHUNK_LEN as u64))
                .map_err(|_| SyncError::BadReply)?;
            let skip = usize::try_from(offset - start).map_err(|_| SyncError::BadReply)?;
            let data = buf.get_mut(..want).ok_or(SyncError::BadReply)?;
            read_exact_at(file, start, data)
                .map_err(|_| SyncError::Transport("the file could not be read".to_owned()))?;
            let expected = usize::try_from(index)
                .ok()
                .and_then(|i| digests.get(i))
                .ok_or(SyncError::BadReply)?;
            if repo::content_sha256(data) != *expected {
                return Ok(SendResult::Refuse(RefusalReason::HashMismatch));
            }
            let data = data.get(skip..).ok_or(SyncError::BadReply)?;
            let n = data.len();
            // Uploads can span several requests. Recheck the live handle before each send.
            if let Err(reason) = self.check_open_path(file) {
                return Ok(SendResult::Refuse(reason));
            }
            let next = transport.chunk(&chunk(offset, data.to_vec())?).await?;
            if next.state == UploadState::Partial && next.next_offset <= offset {
                // No progress: the server refuses to move forward.
                return Err(SyncError::BadReply);
            }
            sent = sent.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            reply = next;
        }
    }
}

fn read_exact_at(file: &mut dyn OpenedFile, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let pos = offset.saturating_add(u64::try_from(filled).unwrap_or(u64::MAX));
        let n = file.read_at(pos, buf.get_mut(filled..).unwrap_or_default())?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        filled = filled.saturating_add(n);
    }
    Ok(filled)
}

/// The SHA-256 of the open file and of each [`CHUNK_LEN`] chunk of it, or
/// `None` if it is no longer `size` bytes.
fn hash_file(
    file: &mut dyn OpenedFile,
    size: u64,
) -> std::io::Result<Option<(Sha256Hex, Vec<Sha256Hex>)>> {
    use sha2::Digest as _;
    if file.size()? != size {
        return Ok(None);
    }
    let mut h = sha2::Sha256::new();
    let mut digests = Vec::new();
    let mut buf = vec![0u8; CHUNK_LEN];
    let mut offset = 0u64;
    while offset < size {
        let want = usize::try_from((size - offset).min(CHUNK_LEN as u64))
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let data = buf.get_mut(..want).unwrap_or_default();
        match read_exact_at(file, offset, data) {
            Ok(_) => {}
            // It shrank since it was found.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        h.update(&*data);
        digests.push(repo::content_sha256(data));
        offset = offset.saturating_add(want as u64);
    }
    if file.read_at(size, &mut [0u8; 1])? != 0 {
        // It grew since it was found.
        return Ok(None);
    }
    Ok(Some((Sha256Hex::from_bytes(h.finalize().into()), digests)))
}

enum SendResult {
    Done(u64),
    ServerMismatch,
    Refuse(RefusalReason),
}
