//! The file repository (#64): one identity per content hash, file contents
//! fetched on demand, and the commands that ask for them.
//!
//! The routes are on the agent listener and run the same per-request device
//! check as check-in, so the tenant always comes from the device record
//! (ADR 0016), never from a request:
//!
//! - `POST /v1/repo/have` answers which hashes the tenant's repository
//!   lacks, or holds only from an older `palisade-fileid` library.
//! - `POST /v1/repo/identities` stores identities. Each must name the hash
//!   it is stored under; the content-derived record is kept once per
//!   tenant and hash, and each device's [`Observation`] apart from it.
//! - `POST /v1/repo/file` takes one chunk of a file the server asked this
//!   device for. Only the next expected offset is taken, so a chunk sent
//!   again is harmless and an interrupted upload resumes where the reply
//!   says. The size may not exceed the request's limit or change between
//!   chunks. When the last byte arrives the server hashes the whole file
//!   and keeps it only if the SHA-256 is the one asked for.
//! - `POST /v1/repo/file/refused` closes a request the agent declined.
//! - `POST /v1/repo/identities/unavailable` retires an outstanding
//!   recomputation authorisation when the device gives up computing an
//!   identity.
//!
//! Commands queued for a device ([`FileRepository::queue_command`]) go out
//! once, in its next check-in reply. Every file request, chunk outcome and
//! refusal is logged with the request ID, the hash and who asked, for the
//! admin audit (#229 stores it).
//!
//! The development server uses [`MemoryRepository`]. Production persists identity
//! negotiation, content, observations and delivered refresh grants in scoped SQL
//! transactions. File requests and chunk transfers use [`FileRepository`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use palisade_proto::comms::repo::{
    self, ChunkReply, Command, FileChunk, FileRefused, FileRequest, HaveIdentities, HaveReply,
    IdentityContent, IdentityRejection, IdentityUnavailable, IdentityUpload, LibVersion,
    Observation, RejectedIdentity, UploadIdentities, UploadReply, UploadState,
};
use palisade_proto::comms::{ErrorCode, MAX_CHECKIN_BODY};
use palisade_proto::events::{BoundedVec, HostId, Sha256Hex, TenantId, Timestamp};

use super::{DeviceStore, EnrolService, PgEnrolStore, json_response, refuse};
use crate::http::ClientCert;

/// What storing one identity did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// It is new, or replaced one from an older library.
    New,
    /// The repository already held it at that library version or newer.
    AlreadyKnown,
}

impl Stored {
    pub(super) fn for_upload(
        existing: Option<&LibVersion>,
        lib: &LibVersion,
        refresh: bool,
    ) -> Self {
        match existing.map(|old| old.cmp_numbers(lib)) {
            None | Some(std::cmp::Ordering::Less) => Self::New,
            Some(std::cmp::Ordering::Equal) if refresh => Self::New,
            _ => Self::AlreadyKnown,
        }
    }
}

/// Why a chunk was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChunkError {
    /// No open request with that ID for this device.
    UnknownRequest,
    /// The chunk names another hash, a size over the limit, a size that
    /// changed, or bytes past the end.
    Invalid,
}

/// One stored identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredIdentity {
    /// The content-derived record.
    pub content: IdentityContent,
    /// The library version that made it.
    pub lib_version: LibVersion,
    /// When it was first stored.
    pub first_stored: Timestamp,
}

/// The repository's storage. Implementations make each call atomic.
pub trait FileRepository: Send + Sync + std::fmt::Debug {
    /// The hashes in `hashes` the tenant has no identity for, or has only
    /// from a library older than `lib`.
    fn lacking(&self, tenant: TenantId, hashes: &[Sha256Hex], lib: &LibVersion) -> Vec<Sha256Hex>;

    /// Claims missing identities for this device during negotiation. A busy batch
    /// must be retried: withholding a missing hash from a successful response
    /// would make older agents cache it as already uploaded.
    fn claim_missing(
        &self,
        tenant: TenantId,
        device: HostId,
        hashes: &[Sha256Hex],
        lib: &LibVersion,
        now: Timestamp,
    ) -> Option<Vec<Sha256Hex>>;

    /// Stores an identity that has been checked to name `upload.sha256`,
    /// made by library `lib`, with the device's observation. A stored
    /// record from the same library version or a newer one is kept, except
    /// that an upload marked [`IdentityUpload::refresh`] replaces one from
    /// the same version when this repository asked `device` to recompute
    /// that hash (a [`Command::RequestIdentity`] with `recompute`, taken
    /// by [`Self::take_commands`]).
    fn put_identity(
        &self,
        tenant: TenantId,
        device: HostId,
        upload: &IdentityUpload,
        lib: LibVersion,
        now: Timestamp,
    ) -> Stored;

    /// Monotonic per-tenant revision of the content identities.
    /// Implementations without a revision cannot certify a cross-store snapshot.
    fn identity_revision(&self, _tenant: TenantId) -> Option<u64> {
        None
    }

    /// The identity of `sha256`.
    fn identity(&self, tenant: TenantId, sha256: &Sha256Hex) -> Option<StoredIdentity>;

    /// What `device` reported about `sha256`.
    fn observation(
        &self,
        tenant: TenantId,
        device: HostId,
        sha256: &Sha256Hex,
    ) -> Option<Observation>;

    /// Every observation `device` reported, by hash. Partial: a device
    /// uploads an identity, and its observation with it, only for a hash
    /// the repository lacked, so files another device reported first are
    /// not listed (#77 reads this as a partial inventory).
    fn device_files(&self, tenant: TenantId, device: HostId) -> Vec<(Sha256Hex, Observation)>;

    /// Queues a command for `device`. A file request is opened at once, so
    /// chunks for it are accepted from then on.
    fn queue_command(&self, tenant: TenantId, device: HostId, command: Command);

    /// Takes queued commands for `device`, oldest first: at most `max`, no
    /// more than fit in `budget` bytes of JSON, and no more than
    /// `identity_room` identity requests (the agent's
    /// [`CheckIn::identity_room`](palisade_proto::comms::CheckIn::identity_room)).
    /// A command that would not fit stays queued for the next reply; one
    /// that could never fit is dropped and logged.
    fn take_commands(
        &self,
        tenant: TenantId,
        device: HostId,
        max: usize,
        budget: usize,
        identity_room: usize,
    ) -> Vec<Command>;

    /// Takes one chunk of an open request. Returns where the upload stands.
    ///
    /// # Errors
    ///
    /// [`ChunkError`].
    fn put_chunk(
        &self,
        tenant: TenantId,
        device: HostId,
        chunk: &FileChunk,
    ) -> Result<ChunkReply, ChunkError>;

    /// Closes an open request the device refused. Returns the request, or
    /// `None` if there was no such open request.
    fn refuse(
        &self,
        tenant: TenantId,
        device: HostId,
        refused: &FileRefused,
    ) -> Option<FileRequest>;

    /// Retires an outstanding recomputation authorisation for `(device, sha256)`
    /// after the device reports that the identity cannot be computed. Returns
    /// `true` if an authorisation was retired.
    fn abandon_refresh(&self, tenant: TenantId, device: HostId, sha256: &Sha256Hex) -> bool;

    /// The verified contents of `sha256`, if a device uploaded them.
    fn file(&self, tenant: TenantId, sha256: &Sha256Hex) -> Option<Arc<[u8]>>;

    /// The verified encrypted support bundle uploaded for `request_id` (#67).
    fn diagnostics_bundle(
        &self,
        tenant: TenantId,
        request_id: palisade_proto::events::Uuid7,
    ) -> Option<Arc<[u8]>> {
        let _ = (tenant, request_id);
        None
    }
}

#[derive(Debug)]
struct Upload {
    device: HostId,
    request: FileRequest,
    total: Option<u64>,
    bytes: Vec<u8>,
}

#[derive(Debug)]
struct DiagnosticsUpload {
    device: HostId,
    request: palisade_proto::comms::repo::DiagnosticsRequest,
    sha256: Option<Sha256Hex>,
    total: Option<u64>,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
struct RepoState {
    identity_revisions: BTreeMap<TenantId, u64>,
    identities: BTreeMap<(TenantId, Sha256Hex), StoredIdentity>,
    /// Short, tenant-scoped claims between negotiation and successful upload.
    claims: BTreeMap<TenantId, BTreeMap<Sha256Hex, IdentityClaim>>,
    observations: BTreeMap<(TenantId, HostId, Sha256Hex), Observation>,
    commands: BTreeMap<(TenantId, HostId), VecDeque<Command>>,
    uploads: BTreeMap<(TenantId, palisade_proto::events::Uuid7), Upload>,
    diagnostics_uploads: BTreeMap<(TenantId, palisade_proto::events::Uuid7), DiagnosticsUpload>,
    diagnostics_bundles: BTreeMap<(TenantId, palisade_proto::events::Uuid7), Arc<[u8]>>,
    /// Finished requests, so a retried final chunk whose reply was lost
    /// gets the same answer: (device, the final reply).
    receipts: BTreeMap<(TenantId, palisade_proto::events::Uuid7), (HostId, ChunkReply)>,
    /// The keys of `receipts` in completion order, oldest first.
    receipt_order: VecDeque<(TenantId, palisade_proto::events::Uuid7)>,
    files: BTreeMap<(TenantId, Sha256Hex), Arc<[u8]>>,
    /// Recomputations sent to a device and not yet answered, per tenant, so
    /// its refreshed record may replace one from the same library version.
    /// At most [`MAX_REFRESHES`] per tenant; none is ever evicted, so past
    /// it further recomputation requests for that tenant stay queued until
    /// one is answered or reported unavailable.
    refreshes: BTreeMap<TenantId, BTreeSet<(HostId, Sha256Hex)>>,
}

#[derive(Debug)]
struct IdentityClaim {
    owner: HostId,
    expires: i64,
    version: LibVersion,
}

pub(super) const CLAIM_TTL_MICROS: i64 = 120_000_000;
pub(super) const MAX_CLAIMS_PER_TENANT: usize = 8192;

/// The most completion receipts kept; past it the oldest go.
const MAX_RECEIPTS: usize = 4096;

/// The most outstanding recomputation authorisations kept per tenant.
pub(super) const MAX_REFRESHES: usize = 4096;

impl RepoState {
    fn missing(&self, tenant: TenantId, hashes: &[Sha256Hex], lib: &LibVersion) -> Vec<Sha256Hex> {
        let mut out: Vec<Sha256Hex> = hashes
            .iter()
            .filter(|h| {
                self.identities
                    .get(&(tenant, **h))
                    .is_none_or(|i| i.lib_version.cmp_numbers(lib) == std::cmp::Ordering::Less)
            })
            .copied()
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn push_command(&mut self, tenant: TenantId, device: HostId, command: Command) {
        if let Command::UploadFile(request) = &command {
            let queued = self
                .commands
                .get(&(tenant, device))
                .is_some_and(|q| q.iter().any(|c| c.id() == request.id));
            if queued
                && self
                    .uploads
                    .get(&(tenant, request.id))
                    .is_some_and(|u| u.device == device)
            {
                // Already queued, maybe partly received: kept as it is.
                return;
            }
            self.uploads.insert(
                (tenant, request.id),
                Upload {
                    device,
                    request: request.clone(),
                    total: None,
                    bytes: Vec::new(),
                },
            );
        } else if let Command::CollectDiagnostics(request) = &command {
            let queued = self
                .commands
                .get(&(tenant, device))
                .is_some_and(|q| q.iter().any(|c| c.id() == request.id));
            if queued
                && self
                    .diagnostics_uploads
                    .get(&(tenant, request.id))
                    .is_some_and(|u| u.device == device)
            {
                return;
            }
            self.diagnostics_uploads.insert(
                (tenant, request.id),
                DiagnosticsUpload {
                    device,
                    request: request.clone(),
                    sha256: None,
                    total: None,
                    bytes: Vec::new(),
                },
            );
        }
        let queue = self.commands.entry((tenant, device)).or_default();
        let dropped = if queue.len() >= MAX_QUEUED {
            queue.pop_front()
        } else {
            None
        };
        queue.push_back(command);
        if let Some(d) = dropped {
            tracing::warn!(command = %d.id(), "the command queue is full; the oldest command was dropped");
            self.drop_command(tenant, &d);
        }
    }

    /// Forgets the upload state of a file or diagnostics command that will never be
    /// delivered.
    fn drop_command(&mut self, tenant: TenantId, command: &Command) {
        match command {
            Command::UploadFile(r) => {
                self.uploads.remove(&(tenant, r.id));
            }
            Command::CollectDiagnostics(r) => {
                self.diagnostics_uploads.remove(&(tenant, r.id));
            }
            Command::RequestIdentity { .. }
            | Command::ResetUploaded { .. }
            | Command::PullInventory { .. } => {}
        }
    }
}

/// The in-memory development repository. Everything is lost on restart.
#[derive(Debug, Default)]
pub struct MemoryRepository(Mutex<RepoState>);

/// The most commands queued per device; past it the oldest are dropped.
const MAX_QUEUED: usize = 256;

impl MemoryRepository {
    fn lock(&self) -> MutexGuard<'_, RepoState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queue an audited inbox request without dropping another command or restarting an open upload.
    pub(crate) fn request_evidence(
        &self,
        tenant: TenantId,
        device: HostId,
        request: FileRequest,
    ) -> Result<&'static str, &'static str> {
        let mut state = self.lock();
        if state.files.contains_key(&(tenant, request.sha256)) {
            return Ok("available");
        }
        if let Some(upload) = state.uploads.get(&(tenant, request.id)) {
            return if upload.device == device && upload.request == request {
                Ok("pending")
            } else {
                Err("the request ID is already in use")
            };
        }
        if state
            .commands
            .get(&(tenant, device))
            .is_some_and(|q| q.len() >= MAX_QUEUED)
        {
            return Err("the device command queue is full; retry the request");
        }
        log_request(device, &request);
        state.push_command(tenant, device, Command::UploadFile(request));
        Ok("queued")
    }

    /// Revision of identity enrichment used by complete-inventory drift.
    pub(crate) fn identity_revision(&self, tenant: TenantId) -> u64 {
        self.lock()
            .identity_revisions
            .get(&tenant)
            .copied()
            .unwrap_or(0)
    }

    /// The number of identities stored, across tenants.
    #[must_use]
    pub fn identity_count(&self) -> usize {
        self.lock().identities.len()
    }
}

impl FileRepository for MemoryRepository {
    fn identity_revision(&self, tenant: TenantId) -> Option<u64> {
        Some(self.identity_revision(tenant))
    }

    fn lacking(&self, tenant: TenantId, hashes: &[Sha256Hex], lib: &LibVersion) -> Vec<Sha256Hex> {
        self.lock().missing(tenant, hashes, lib)
    }

    fn claim_missing(
        &self,
        tenant: TenantId,
        device: HostId,
        hashes: &[Sha256Hex],
        lib: &LibVersion,
        now: Timestamp,
    ) -> Option<Vec<Sha256Hex>> {
        let mut state = self.lock();
        let missing = state.missing(tenant, hashes, lib);
        if missing.is_empty() {
            return Some(missing);
        }
        let claims = state.claims.entry(tenant).or_default();
        let now = now.unix_micros();
        claims.retain(|_, c| c.expires > now);
        let mut new = 0;
        for hash in &missing {
            match claims.get(hash) {
                Some(claim) if claim.owner != device => return None,
                None => new += 1,
                Some(_) => {}
            }
        }
        if claims.len() + new > MAX_CLAIMS_PER_TENANT {
            return None;
        }
        for hash in &missing {
            claims
                .entry(*hash)
                .and_modify(|claim| {
                    if claim.version.cmp_numbers(lib).is_lt() {
                        claim.version = lib.clone();
                    }
                })
                .or_insert_with(|| IdentityClaim {
                    owner: device,
                    expires: now.saturating_add(CLAIM_TTL_MICROS),
                    version: lib.clone(),
                });
        }
        Some(missing)
    }

    fn put_identity(
        &self,
        tenant: TenantId,
        device: HostId,
        upload: &IdentityUpload,
        lib: LibVersion,
        now: Timestamp,
    ) -> Stored {
        let mut s = self.lock();
        if let Some(o) = &upload.observation {
            s.observations
                .insert((tenant, device, upload.sha256), o.clone());
        }
        let key = (tenant, upload.sha256);
        if let Some(claims) = s.claims.get_mut(&tenant) {
            if claims
                .get(&upload.sha256)
                .is_some_and(|claim| !lib.cmp_numbers(&claim.version).is_lt())
            {
                claims.remove(&upload.sha256);
            }
            if claims.is_empty() {
                s.claims.remove(&tenant);
            }
        }
        // Only a recomputation this repository asked the device for.
        let refresh = upload.refresh && {
            let retired = s
                .refreshes
                .get_mut(&tenant)
                .is_some_and(|set| set.remove(&(device, upload.sha256)));
            if retired && s.refreshes.get(&tenant).is_some_and(BTreeSet::is_empty) {
                s.refreshes.remove(&tenant);
            }
            retired
        };
        let existing = s.identities.get(&key);
        let stored = Stored::for_upload(existing.map(|i| &i.lib_version), &lib, refresh);
        if stored == Stored::New {
            let first_stored = existing.map_or(now, |i| i.first_stored);
            s.identities.insert(
                key,
                StoredIdentity {
                    content: upload.content.clone(),
                    lib_version: lib,
                    first_stored,
                },
            );
            *s.identity_revisions.entry(tenant).or_default() += 1;
        }
        stored
    }

    fn identity(&self, tenant: TenantId, sha256: &Sha256Hex) -> Option<StoredIdentity> {
        self.lock().identities.get(&(tenant, *sha256)).cloned()
    }

    fn observation(
        &self,
        tenant: TenantId,
        device: HostId,
        sha256: &Sha256Hex,
    ) -> Option<Observation> {
        self.lock()
            .observations
            .get(&(tenant, device, *sha256))
            .cloned()
    }

    fn device_files(&self, tenant: TenantId, device: HostId) -> Vec<(Sha256Hex, Observation)> {
        self.lock()
            .observations
            .range((tenant, device, Sha256Hex::from_bytes([0; 32]))..)
            .take_while(|((t, d, _), _)| *t == tenant && *d == device)
            .map(|((_, _, s), o)| (*s, o.clone()))
            .collect()
    }

    fn queue_command(&self, tenant: TenantId, device: HostId, command: Command) {
        self.lock().push_command(tenant, device, command);
    }

    fn take_commands(
        &self,
        tenant: TenantId,
        device: HostId,
        max: usize,
        budget: usize,
        identity_room: usize,
    ) -> Vec<Command> {
        let mut guard = self.lock();
        let s = &mut *guard;
        let Some(queue) = s.commands.get_mut(&(tenant, device)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut never_fit = Vec::new();
        let mut used = 0usize;
        let mut room = identity_room;
        let mut i = 0usize;
        while out.len() < max {
            let Some(next) = queue.get(i) else { break };
            let identity = matches!(next, Command::RequestIdentity { .. });
            // A recomputation also needs an authorisation slot for this
            // tenant. None is ever evicted, so the request waits for an
            // answer or unavailability report to free one.
            let refresh = match next {
                Command::RequestIdentity {
                    sha256,
                    recompute: true,
                    ..
                } => Some((device, *sha256)),
                _ => None,
            };
            let no_slot = refresh.is_some_and(|k| {
                s.refreshes
                    .get(&tenant)
                    .is_some_and(|set| set.len() >= MAX_REFRESHES && !set.contains(&k))
            });
            if (identity && room == 0) || no_slot {
                // No room for it: it stays queued, and the commands behind
                // it still go.
                i = i.saturating_add(1);
                continue;
            }
            // The comma between array members counts too.
            let len = serde_json::to_vec(next).map_or(usize::MAX, |v| v.len().saturating_add(1));
            if len > budget {
                tracing::error!(command = %next.id(), "a queued command can never fit a check-in reply; dropped");
                if let Some(c) = queue.remove(i) {
                    never_fit.push(c);
                }
                continue;
            }
            if used.saturating_add(len) > budget {
                break;
            }
            used = used.saturating_add(len);
            if identity {
                room = room.saturating_sub(1);
            }
            if let Some(k) = refresh {
                s.refreshes.entry(tenant).or_default().insert(k);
            }
            if let Some(c) = queue.remove(i) {
                out.push(c);
            }
        }
        for c in &never_fit {
            s.drop_command(tenant, c);
        }
        out
    }

    fn put_chunk(
        &self,
        tenant: TenantId,
        device: HostId,
        chunk: &FileChunk,
    ) -> Result<ChunkReply, ChunkError> {
        let mut s = self.lock();
        let key = (tenant, chunk.request_id);
        if let Some((owner, reply)) = s.receipts.get(&key)
            && *owner == device
            && !s.uploads.contains_key(&key)
            && !s.diagnostics_uploads.contains_key(&key)
        {
            // A retry after the final reply was lost.
            return Ok(*reply);
        }
        if let Some(diag) = s
            .diagnostics_uploads
            .get_mut(&key)
            .filter(|u| u.device == device)
        {
            let limit = diag.request.size_limit();
            if diag.sha256.is_some_and(|h| h != chunk.sha256)
                || chunk.total_size > limit
                || diag.total.is_some_and(|t| t != chunk.total_size)
            {
                return Err(ChunkError::Invalid);
            }
            let data = chunk.data.as_bytes();
            let end = chunk
                .offset
                .checked_add(u64::try_from(data.len()).map_err(|_| ChunkError::Invalid)?)
                .ok_or(ChunkError::Invalid)?;
            if end > chunk.total_size {
                return Err(ChunkError::Invalid);
            }
            diag.sha256 = Some(chunk.sha256);
            diag.total = Some(chunk.total_size);
            let held = u64::try_from(diag.bytes.len()).map_err(|_| ChunkError::Invalid)?;
            if chunk.offset == held && !data.is_empty() {
                diag.bytes.extend_from_slice(data);
            }
            let held = u64::try_from(diag.bytes.len()).map_err(|_| ChunkError::Invalid)?;
            if held < chunk.total_size {
                return Ok(ChunkReply {
                    next_offset: held,
                    state: UploadState::Partial,
                });
            }
            let Some(done) = s.diagnostics_uploads.remove(&key) else {
                return Err(ChunkError::UnknownRequest);
            };
            let reply = if done
                .sha256
                .is_some_and(|expected| repo::content_sha256(&done.bytes) == expected)
            {
                palisade_proto::support_bundle::public_key_envelope(&done.bytes)
                    .map_err(|_| ChunkError::Invalid)?;
                s.diagnostics_bundles
                    .insert((tenant, done.request.id), Arc::from(done.bytes));
                ChunkReply {
                    next_offset: held,
                    state: UploadState::Verified,
                }
            } else {
                ChunkReply {
                    next_offset: held,
                    state: UploadState::HashMismatch,
                }
            };
            if s.receipts.insert(key, (device, reply)).is_none() {
                s.receipt_order.push_back(key);
            }
            while s.receipts.len() > MAX_RECEIPTS {
                let Some(oldest) = s.receipt_order.pop_front() else {
                    break;
                };
                s.receipts.remove(&oldest);
            }
            return Ok(reply);
        }
        let upload = s
            .uploads
            .get_mut(&key)
            .filter(|u| u.device == device)
            .ok_or(ChunkError::UnknownRequest)?;
        let limit = upload.request.size_limit();
        if chunk.sha256 != upload.request.sha256
            || chunk.total_size > limit
            || upload.total.is_some_and(|t| t != chunk.total_size)
        {
            return Err(ChunkError::Invalid);
        }
        let data = chunk.data.as_bytes();
        let end = chunk
            .offset
            .checked_add(u64::try_from(data.len()).map_err(|_| ChunkError::Invalid)?)
            .ok_or(ChunkError::Invalid)?;
        if end > chunk.total_size {
            return Err(ChunkError::Invalid);
        }
        upload.total = Some(chunk.total_size);
        let held = u64::try_from(upload.bytes.len()).map_err(|_| ChunkError::Invalid)?;
        // Only the next expected bytes are taken; anything else is answered
        // with where to resume.
        if chunk.offset == held && !data.is_empty() {
            upload.bytes.extend_from_slice(data);
        }
        let held = u64::try_from(upload.bytes.len()).map_err(|_| ChunkError::Invalid)?;
        if held < chunk.total_size {
            return Ok(ChunkReply {
                next_offset: held,
                state: UploadState::Partial,
            });
        }
        // Complete: hash it here, whatever the agent said.
        let Some(done) = s.uploads.remove(&key) else {
            return Err(ChunkError::UnknownRequest);
        };
        let reply = if repo::content_sha256(&done.bytes) == done.request.sha256 {
            s.files
                .insert((tenant, done.request.sha256), Arc::from(done.bytes));
            ChunkReply {
                next_offset: held,
                state: UploadState::Verified,
            }
        } else {
            ChunkReply {
                next_offset: held,
                state: UploadState::HashMismatch,
            }
        };
        if s.receipts.insert(key, (device, reply)).is_none() {
            s.receipt_order.push_back(key);
        }
        while s.receipts.len() > MAX_RECEIPTS {
            let Some(oldest) = s.receipt_order.pop_front() else {
                break;
            };
            s.receipts.remove(&oldest);
        }
        Ok(reply)
    }

    fn refuse(
        &self,
        tenant: TenantId,
        device: HostId,
        refused: &FileRefused,
    ) -> Option<FileRequest> {
        let mut s = self.lock();
        let key = (tenant, refused.request_id);
        if s.uploads.get(&key).is_some_and(|u| u.device == device) {
            s.uploads.remove(&key).map(|u| u.request)
        } else if s
            .diagnostics_uploads
            .get(&key)
            .is_some_and(|u| u.device == device)
        {
            s.diagnostics_uploads.remove(&key);
            None
        } else {
            None
        }
    }

    fn abandon_refresh(&self, tenant: TenantId, device: HostId, sha256: &Sha256Hex) -> bool {
        let mut s = self.lock();
        let retired = s
            .refreshes
            .get_mut(&tenant)
            .is_some_and(|set| set.remove(&(device, *sha256)));
        if retired && s.refreshes.get(&tenant).is_some_and(BTreeSet::is_empty) {
            s.refreshes.remove(&tenant);
        }
        retired
    }

    fn file(&self, tenant: TenantId, sha256: &Sha256Hex) -> Option<Arc<[u8]>> {
        self.lock().files.get(&(tenant, *sha256)).cloned()
    }

    fn diagnostics_bundle(
        &self,
        tenant: TenantId,
        request_id: palisade_proto::events::Uuid7,
    ) -> Option<Arc<[u8]>> {
        self.lock()
            .diagnostics_bundles
            .get(&(tenant, request_id))
            .cloned()
    }
}

/// A delivered recomputation authorizes exactly one upload by this device, even
/// after a restart. Keep requests that have no durable grant queued for retry.
pub(super) async fn authorize_refreshes(
    pg: &PgEnrolStore,
    repo: &dyn FileRepository,
    device: &super::DeviceRecord,
    commands: Vec<Command>,
) -> Vec<Command> {
    let refresh = |command: &Command| match command {
        Command::RequestIdentity {
            recompute: true,
            sha256,
            ..
        } => Some(*sha256),
        _ => None,
    };
    let hashes: Vec<_> = commands.iter().filter_map(refresh).collect();
    if hashes.is_empty() {
        return commands;
    }
    let allowed = pg
        .grant_refreshes(device, &hashes)
        .await
        .unwrap_or_default();
    let mut deliver = Vec::with_capacity(commands.len());
    for command in commands {
        if let Some(hash) = refresh(&command) {
            repo.abandon_refresh(device.tenant, device.device, &hash);
            if !allowed.contains(&hash) {
                repo.queue_command(device.tenant, device.device, command);
                continue;
            }
        }
        deliver.push(command);
    }
    deliver
}

/// Validate before either repository can accept the content.
fn upload_version(upload: &IdentityUpload) -> Result<LibVersion, IdentityRejection> {
    if upload.content.sha256() != Some(upload.sha256) {
        return Err(IdentityRejection::HashMismatch);
    }
    upload
        .content
        .lib_version()
        .ok_or(IdentityRejection::Malformed)
}

pub(super) async fn have(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > repo::MAX_REPO_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<HaveIdentities>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let now = svc.clock.now();
    let lacking = match &svc.store {
        DeviceStore::Local(_) => svc.repo.claim_missing(
            device.tenant,
            device.device,
            request.hashes.as_slice(),
            &request.lib_version,
            now,
        ),
        DeviceStore::Postgres(pg) => match pg.claim_identities(&device, &request, now).await {
            Ok(lacking) => lacking,
            Err(e) => return e.into_response(),
        },
    };
    let Some(lacking) = lacking else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(axum::http::header::RETRY_AFTER, "5")],
        )
            .into_response();
    };
    match BoundedVec::new(lacking) {
        Ok(lacking) => json_response(&HaveReply { lacking }),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub(super) async fn identities(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > repo::MAX_REPO_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(request) = serde_json::from_slice::<UploadIdentities>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let now = svc.clock.now();
    let mut reply = UploadReply {
        stored: 0,
        already_known: 0,
        rejected: BoundedVec::default(),
    };
    let mut rejected = Vec::new();
    let mut tx = match &svc.store {
        DeviceStore::Postgres(pg) => match pg.identity_tx(&device).await {
            Ok(tx) => Some(tx),
            Err(e) => return e.into_response(),
        },
        DeviceStore::Local(_) => None,
    };
    let mut new_hashes = Vec::new();
    for upload in request.identities.iter() {
        let result = match (upload_version(upload), tx.as_mut()) {
            (Ok(lib), Some(tx)) => {
                let stored = store_result!(
                    PgEnrolStore::store_identity(tx, &device, upload, &lib, now).await
                );
                if stored == Stored::New {
                    new_hashes.push(upload.sha256.as_bytes().to_vec());
                }
                Ok(stored)
            }
            (Ok(lib), None) => {
                let stored = svc
                    .repo
                    .put_identity(device.tenant, device.device, upload, lib, now);
                if let Some(inventory) = svc.inventory_store() {
                    inventory.identity_stored(device.tenant, upload.sha256, now);
                }
                Ok(stored)
            }
            (Err(reason), _) => Err(reason),
        };
        match result {
            Ok(Stored::New) => reply.stored = reply.stored.saturating_add(1),
            Ok(Stored::AlreadyKnown) => {
                reply.already_known = reply.already_known.saturating_add(1);
            }
            Err(reason) => {
                tracing::warn!(
                    event = "repo.identity.rejected",
                    device = %device.device.0,
                    sha256 = %upload.sha256,
                    ?reason,
                    "an uploaded identity was refused"
                );
                rejected.push(RejectedIdentity {
                    sha256: upload.sha256,
                    reason,
                });
            }
        }
    }
    if let Some(mut tx) = tx {
        if !new_hashes.is_empty() {
            store_result!(
                crate::analytics::pg_propagation::identities(
                    &mut tx,
                    &svc.authority,
                    device.tenant,
                    &new_hashes,
                    now
                )
                .await
            );
        }
        store_result!(tx.commit().await);
    }
    // At most as many as the request held, which is bounded the same way.
    reply.rejected = BoundedVec::new(rejected).unwrap_or_default();
    tracing::info!(
        event = "repo.identities",
        device = %device.device.0,
        stored = reply.stored,
        already_known = reply.already_known,
        rejected = reply.rejected.len(),
        "identities uploaded"
    );
    json_response(&reply)
}

pub(super) async fn file_chunk(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > repo::MAX_CHUNK_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(chunk) = serde_json::from_slice::<FileChunk>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    match svc.repo.put_chunk(device.tenant, device.device, &chunk) {
        Ok(reply) => {
            match reply.state {
                UploadState::Partial => {}
                UploadState::Verified => tracing::info!(
                    event = "repo.file.verified",
                    device = %device.device.0,
                    request = %chunk.request_id,
                    sha256 = %chunk.sha256,
                    size = chunk.total_size,
                    "a requested file arrived and its SHA-256 matches"
                ),
                UploadState::HashMismatch => tracing::warn!(
                    event = "repo.file.hash_mismatch",
                    device = %device.device.0,
                    request = %chunk.request_id,
                    sha256 = %chunk.sha256,
                    "a requested file arrived with another SHA-256; it was discarded"
                ),
            }
            json_response(&reply)
        }
        Err(ChunkError::UnknownRequest) => refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound),
        Err(ChunkError::Invalid) => refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest),
    }
}

pub(super) async fn file_refused(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > repo::MAX_CHUNK_REPLY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(refused) = serde_json::from_slice::<FileRefused>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    match svc.repo.refuse(device.tenant, device.device, &refused) {
        Some(request) => {
            tracing::info!(
                event = "repo.file.refused",
                device = %device.device.0,
                request = %refused.request_id,
                sha256 = %request.sha256,
                requested_by = %request.requested_by,
                reason = ?refused.reason,
                "the device declined a file request"
            );
            StatusCode::NO_CONTENT.into_response()
        }
        None => refuse(StatusCode::NOT_FOUND, ErrorCode::NotFound),
    }
}

pub(super) async fn identity_unavailable(
    State(svc): State<Arc<EnrolService>>,
    cert: Option<Extension<ClientCert>>,
    body: Bytes,
) -> Response {
    let device = match svc.device(cert.as_ref().map(|e| &e.0)).await {
        Ok(d) => d,
        Err(r) => return r.into_response(),
    };
    if body.len() > repo::MAX_CHUNK_REPLY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let Ok(unavailable) = serde_json::from_slice::<IdentityUnavailable>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, ErrorCode::BadRequest);
    };
    let retired = match &svc.store {
        DeviceStore::Local(_) => {
            svc.repo
                .abandon_refresh(device.tenant, device.device, &unavailable.sha256)
        }
        DeviceStore::Postgres(pg) => {
            let mut tx = match pg.identity_tx(&device).await {
                Ok(tx) => tx,
                Err(e) => return e.into_response(),
            };
            let retired = store_result!(
                PgEnrolStore::retire_refresh(&mut tx, &device, &unavailable.sha256).await
            );
            store_result!(tx.commit().await);
            retired
        }
    };
    tracing::info!(
        event = "repo.identity.unavailable",
        device = %device.device.0,
        sha256 = %unavailable.sha256,
        retired,
        "the device reported a requested identity unavailable"
    );
    StatusCode::NO_CONTENT.into_response()
}

/// Logs a newly queued file request for the admin audit.
pub(super) fn log_request(device: HostId, request: &FileRequest) {
    tracing::info!(
        event = "repo.file.requested",
        device = %device.0,
        request = %request.id,
        sha256 = %request.sha256,
        max_size = request.size_limit(),
        reason = %request.reason,
        requested_by = %request.requested_by,
        "a file was requested from a device"
    );
}

/// The bytes of check-in reply left for commands: the agent reads at most
/// `MAX_CHECKIN_BODY`, and the other members need well under 4 KiB.
pub(super) const COMMAND_BUDGET: usize = MAX_CHECKIN_BODY - 4096;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::str::FromStr;

    use palisade_proto::comms::Base64;
    use palisade_proto::comms::repo::Trigger;
    use palisade_proto::events::{Text, Uuid7};
    use serde_json::json;

    use super::*;
    use palisade_proto::comms::repo::RefusalReason;

    fn tenant() -> TenantId {
        TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap())
    }

    fn device(n: u8) -> HostId {
        HostId(Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000000{n:02x}")).unwrap())
    }

    fn id(n: u8) -> Uuid7 {
        Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000000001{n:02x}")).unwrap()
    }

    fn now() -> Timestamp {
        Timestamp::from_unix_micros(1_800_000_000_000_000).unwrap()
    }

    fn upload(sha: Sha256Hex, lib: &str) -> IdentityUpload {
        IdentityUpload {
            sha256: sha,
            trigger: Trigger::Inventory,
            content: IdentityContent::from_record(json!({
                "schema": "fileid.v1",
                "library_version": lib,
                "content_sha256": sha.to_string(),
            }))
            .unwrap(),
            observation: Some(Observation {
                path: Some(Text::new("C:\\a.exe").unwrap()),
                ..Observation::default()
            }),
            refresh: false,
        }
    }

    fn lib(v: &str) -> LibVersion {
        LibVersion::new(v).unwrap()
    }

    #[test]
    fn simultaneous_negotiations_do_not_promise_the_same_upload_to_a_hundred_devices() {
        let repo = MemoryRepository::default();
        let hashes = [
            repo::content_sha256(b"common"),
            repo::content_sha256(b"another"),
        ];
        let gate = std::sync::Barrier::new(100);
        let owners = std::thread::scope(|s| {
            let handles: Vec<_> = (1..=100)
                .map(|n| {
                    let (repo, gate) = (&repo, &gate);
                    s.spawn(move || {
                        gate.wait();
                        repo.claim_missing(tenant(), device(n), &hashes, &lib("1.0.0"), now())
                            .map(|_| n)
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        let [owner] = owners.as_slice() else {
            panic!("expected one owner, got {owners:?}")
        };
        let peer = device(if *owner == 1 { 2 } else { 1 });
        let hash = hashes[0];
        // A partial overlapping request cannot incorrectly cache the missing hash as known.
        assert!(
            repo.claim_missing(tenant(), peer, &[hash], &lib("1.0.0"), now())
                .is_none()
        );
        // Same device can retry immediately after losing the negotiation response.
        assert_eq!(
            repo.claim_missing(tenant(), device(*owner), &[hash], &lib("1.0.0"), now()),
            Some(vec![hash])
        );
        // An owner can disappear. Another device takes over after the lease expires.
        let later = Timestamp::from_unix_micros(now().unix_micros() + CLAIM_TTL_MICROS).unwrap();
        assert_eq!(
            repo.claim_missing(tenant(), peer, &[hash], &lib("2.0.0"), later),
            Some(vec![hash])
        );
        // A late upload from the older library cannot retire a newer claim.
        repo.put_identity(
            tenant(),
            device(*owner),
            &upload(hash, "1.0.0"),
            lib("1.0.0"),
            later,
        );
        assert!(
            repo.claim_missing(tenant(), device(*owner), &[hash], &lib("2.0.0"), later)
                .is_none()
        );
        repo.put_identity(tenant(), peer, &upload(hash, "2.0.0"), lib("2.0.0"), later);
        assert_eq!(
            repo.claim_missing(tenant(), device(*owner), &[hash], &lib("2.0.0"), later),
            Some(vec![])
        );
    }

    #[test]
    fn each_device_lists_only_its_own_observations() {
        let repo = MemoryRepository::default();
        let a = repo::content_sha256(b"a");
        let b = repo::content_sha256(b"b");
        for (d, sha) in [(1, a), (2, a), (2, b)] {
            repo.put_identity(
                tenant(),
                device(d),
                &upload(sha, "0.1.0"),
                lib("0.1.0"),
                now(),
            );
        }
        let listed = |d| {
            repo.device_files(tenant(), device(d))
                .into_iter()
                .map(|(s, _)| s)
                .collect::<Vec<_>>()
        };
        assert_eq!(listed(1), [a]);
        let mut both = vec![a, b];
        both.sort_unstable();
        assert_eq!(listed(2), both);
        assert!(listed(3).is_empty());
        let other = TenantId(Uuid7::from_str("01900000-0000-7000-8000-000000000077").unwrap());
        assert!(repo.device_files(other, device(1)).is_empty());
    }

    #[test]
    fn identities_are_kept_once_per_hash_and_replaced_by_newer_libraries() {
        let repo = MemoryRepository::default();
        let a = repo::content_sha256(b"a");
        let b = repo::content_sha256(b"b");
        assert_eq!(repo.lacking(tenant(), &[a, b, a], &lib("0.1.0")), {
            let mut v = vec![a, b];
            v.sort_unstable();
            v
        });
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &upload(a, "0.1.0"),
                lib("0.1.0"),
                now()
            ),
            Stored::New
        );
        // A second device: the record is already there; its observation is
        // its own.
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(2),
                &upload(a, "0.1.0"),
                lib("0.1.0"),
                now()
            ),
            Stored::AlreadyKnown
        );
        assert!(repo.observation(tenant(), device(2), &a).is_some());
        assert!(repo.observation(tenant(), device(3), &a).is_none());
        assert_eq!(repo.identity_count(), 1);
        assert_eq!(repo.lacking(tenant(), &[a, b], &lib("0.1.0")), vec![b]);
        // A newer library wants it again, and replaces it.
        assert_eq!(repo.lacking(tenant(), &[a], &lib("0.2.0")), vec![a]);
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &upload(a, "0.2.0"),
                lib("0.2.0"),
                now()
            ),
            Stored::New
        );
        assert_eq!(
            repo.identity(tenant(), &a).unwrap().lib_version,
            lib("0.2.0")
        );
        // Another tenant sees none of it.
        let other = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000cc").unwrap());
        assert_eq!(repo.lacking(other, &[a], &lib("0.1.0")), vec![a]);
    }

    fn request(sha: Sha256Hex, max: u64) -> FileRequest {
        FileRequest {
            id: id(1),
            sha256: sha,
            path_hint: None,
            reason: Text::new("triage").unwrap(),
            max_size: max,
            requested_by: Text::new("admin").unwrap(),
        }
    }

    fn chunk(sha: Sha256Hex, total: u64, offset: u64, data: &[u8]) -> FileChunk {
        FileChunk {
            request_id: id(1),
            sha256: sha,
            total_size: total,
            offset,
            data: Base64::new(data.to_vec()).unwrap(),
        }
    }

    #[test]
    fn chunks_resume_and_the_server_checks_the_hash() {
        let repo = MemoryRepository::default();
        let body = b"hello world";
        let sha = repo::content_sha256(body);
        // Nothing open yet.
        assert_eq!(
            repo.put_chunk(tenant(), device(1), &chunk(sha, 11, 0, b"")),
            Err(ChunkError::UnknownRequest)
        );
        repo.queue_command(tenant(), device(1), Command::UploadFile(request(sha, 100)));
        let taken = repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16);
        assert_eq!(taken.len(), 1);
        assert!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16)
                .is_empty()
        );
        assert!(
            repo.take_commands(tenant(), device(9), 16, COMMAND_BUDGET, 16)
                .is_empty()
        );
        // Another device may not answer it.
        assert_eq!(
            repo.put_chunk(tenant(), device(2), &chunk(sha, 11, 0, b"")),
            Err(ChunkError::UnknownRequest)
        );
        // Where to start.
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 11, 0, b""))
            .unwrap();
        assert_eq!((r.next_offset, r.state), (0, UploadState::Partial));
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 11, 0, b"hello"))
            .unwrap();
        assert_eq!(r.next_offset, 5);
        // The same chunk again, or one from the future: nothing taken.
        for (offset, data) in [(0, &b"hello"[..]), (8, b"rld")] {
            let r = repo
                .put_chunk(tenant(), device(1), &chunk(sha, 11, offset, data))
                .unwrap();
            assert_eq!(r.next_offset, 5);
        }
        // Invalid: another hash, a changed size, past the end, over the limit.
        let other = repo::content_sha256(b"x");
        for bad in [
            chunk(other, 11, 5, b" "),
            chunk(sha, 12, 5, b" "),
            chunk(sha, 11, 10, b"ab"),
            chunk(sha, 101, 5, b" "),
            chunk(sha, 11, u64::MAX, b"a"),
        ] {
            assert_eq!(
                repo.put_chunk(tenant(), device(1), &bad),
                Err(ChunkError::Invalid)
            );
        }
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 11, 5, b" world"))
            .unwrap();
        assert_eq!((r.next_offset, r.state), (11, UploadState::Verified));
        assert_eq!(&*repo.file(tenant(), &sha).unwrap(), body);
        // A retry of the final chunk, or a resume query, gets the same
        // answer; another device still gets nothing.
        for retry in [chunk(sha, 11, 5, b" world"), chunk(sha, 11, 0, b"")] {
            let r = repo.put_chunk(tenant(), device(1), &retry).unwrap();
            assert_eq!((r.next_offset, r.state), (11, UploadState::Verified));
        }
        assert_eq!(
            repo.put_chunk(tenant(), device(2), &chunk(sha, 11, 0, b"")),
            Err(ChunkError::UnknownRequest)
        );
    }

    #[test]
    fn a_file_with_another_hash_is_discarded_and_refusals_close_requests() {
        let repo = MemoryRepository::default();
        let sha = repo::content_sha256(b"expected");
        repo.queue_command(tenant(), device(1), Command::UploadFile(request(sha, 100)));
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 3, 0, b"bad"))
            .unwrap();
        assert_eq!(r.state, UploadState::HashMismatch);
        assert!(repo.file(tenant(), &sha).is_none());

        repo.queue_command(tenant(), device(1), Command::UploadFile(request(sha, 100)));
        let refused = FileRefused {
            request_id: id(1),
            reason: RefusalReason::Excluded,
        };
        assert!(repo.refuse(tenant(), device(2), &refused).is_none());
        assert_eq!(
            repo.refuse(tenant(), device(1), &refused).unwrap().sha256,
            sha
        );
        assert!(repo.refuse(tenant(), device(1), &refused).is_none());
    }

    #[test]
    fn the_command_queue_is_bounded() {
        let repo = MemoryRepository::default();
        for _ in 0..(MAX_QUEUED + 3) {
            repo.queue_command(tenant(), device(1), Command::ResetUploaded { id: id(2) });
        }
        let mut n = 0;
        loop {
            let got = repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16);
            if got.is_empty() {
                break;
            }
            n += got.len();
        }
        assert_eq!(n, MAX_QUEUED);

        // Dropped file commands take their upload state with them.
        let fresh = MemoryRepository::default();
        let sha = repo::content_sha256(b"x");
        let mut first = request(sha, 10);
        first.id = id(9);
        fresh.queue_command(tenant(), device(1), Command::UploadFile(first));
        for _ in 0..MAX_QUEUED {
            fresh.queue_command(tenant(), device(1), Command::ResetUploaded { id: id(2) });
        }
        assert!(fresh.lock().uploads.is_empty());
        let mut big = request(sha, 10);
        big.id = id(8);
        fresh.queue_command(tenant(), device(2), Command::UploadFile(big));
        assert!(
            fresh
                .take_commands(tenant(), device(2), 16, 8, 16)
                .is_empty()
        );
        assert!(fresh.lock().uploads.is_empty());

        // The byte budget: two fit, the third waits, and one too big for
        // any reply is dropped.
        for _ in 0..3 {
            repo.queue_command(tenant(), device(1), Command::ResetUploaded { id: id(2) });
        }
        let one = serde_json::to_vec(&Command::ResetUploaded { id: id(2) })
            .unwrap()
            .len()
            + 1;
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, 2 * one, 16)
                .len(),
            2
        );
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, one - 1, 16)
                .len(),
            0
        );
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, 2 * one, 16)
                .len(),
            0
        );
    }

    fn refreshed(sha: Sha256Hex, trust: &str) -> IdentityUpload {
        let mut u = upload(sha, "0.1.0");
        let mut record = serde_json::Value::Object(u.content.as_map().clone());
        record["trust"] = json!(trust);
        u.content = IdentityContent::from_record(record).unwrap();
        u.trigger = Trigger::ServerRequest;
        u.refresh = true;
        u
    }

    #[test]
    fn a_requested_recomputation_replaces_the_record_at_the_same_library() {
        let repo = MemoryRepository::default();
        let a = repo::content_sha256(b"a");
        let put = |device: HostId, u: &IdentityUpload, v: &str| {
            repo.put_identity(tenant(), device, u, lib(v), now())
        };
        let trust = |repo: &MemoryRepository| {
            repo.identity(tenant(), &a)
                .unwrap()
                .content
                .as_map()
                .get("trust")
                .cloned()
        };
        assert_eq!(put(device(1), &upload(a, "0.1.0"), "0.1.0"), Stored::New);
        // Unasked, a refresh marker changes nothing.
        assert_eq!(
            put(device(1), &refreshed(a, "old"), "0.1.0"),
            Stored::AlreadyKnown
        );
        assert_eq!(trust(&repo), None);
        // Asked of device 1: only device 1's answer replaces it, and once.
        repo.queue_command(
            tenant(),
            device(1),
            Command::RequestIdentity {
                id: id(3),
                sha256: a,
                recompute: true,
            },
        );
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16)
                .len(),
            1
        );
        assert_eq!(
            put(device(2), &refreshed(a, "other"), "0.1.0"),
            Stored::AlreadyKnown
        );
        assert_eq!(
            put(device(1), &upload(a, "0.1.0"), "0.1.0"),
            Stored::AlreadyKnown
        );
        assert_eq!(put(device(1), &refreshed(a, "new"), "0.1.0"), Stored::New);
        assert_eq!(trust(&repo), Some(json!("new")));
        assert_eq!(
            put(device(1), &refreshed(a, "again"), "0.1.0"),
            Stored::AlreadyKnown
        );
        assert_eq!(trust(&repo), Some(json!("new")));
        // A refresh never replaces a record from a newer library.
        let b = repo::content_sha256(b"b");
        assert_eq!(put(device(1), &upload(b, "0.2.0"), "0.2.0"), Stored::New);
        repo.queue_command(
            tenant(),
            device(1),
            Command::RequestIdentity {
                id: id(4),
                sha256: b,
                recompute: true,
            },
        );
        repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16);
        assert_eq!(
            put(device(1), &refreshed(b, "stale"), "0.1.0"),
            Stored::AlreadyKnown
        );
        assert_eq!(
            repo.identity(tenant(), &b).unwrap().lib_version,
            lib("0.2.0")
        );
    }

    #[test]
    fn identity_requests_wait_for_room_on_the_agent() {
        let repo = MemoryRepository::default();
        let ask = |n: u8| Command::RequestIdentity {
            id: id(n),
            sha256: repo::content_sha256(&[n]),
            recompute: false,
        };
        repo.queue_command(tenant(), device(1), ask(1));
        repo.queue_command(tenant(), device(1), ask(2));
        repo.queue_command(tenant(), device(1), Command::ResetUploaded { id: id(3) });
        // No room: the requests stay queued, the command behind them goes.
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 0),
            vec![Command::ResetUploaded { id: id(3) }]
        );
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 1),
            vec![ask(1)]
        );
        assert_eq!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 1),
            vec![ask(2)]
        );
        assert!(
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16)
                .is_empty()
        );
    }

    fn big_id(n: u32) -> Uuid7 {
        Uuid7::from_str(&format!("019a0000-0000-7000-8000-0000{n:08x}")).unwrap()
    }

    #[test]
    fn a_duplicate_file_command_on_a_full_queue_keeps_the_upload() {
        let repo = MemoryRepository::default();
        let body = b"hello world";
        let sha = repo::content_sha256(body);
        repo.queue_command(tenant(), device(1), Command::UploadFile(request(sha, 100)));
        for _ in 1..MAX_QUEUED {
            repo.queue_command(tenant(), device(1), Command::ResetUploaded { id: id(2) });
        }
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 11, 0, b"hello"))
            .unwrap();
        assert_eq!(r.next_offset, 5);
        // The same request again, on a full queue.
        repo.queue_command(tenant(), device(1), Command::UploadFile(request(sha, 100)));
        let r = repo
            .put_chunk(tenant(), device(1), &chunk(sha, 11, 5, b" world"))
            .unwrap();
        assert_eq!((r.next_offset, r.state), (11, UploadState::Verified));
        // It is queued once.
        let mut files = 0;
        loop {
            let got = repo.take_commands(tenant(), device(1), 64, COMMAND_BUDGET, 64);
            if got.is_empty() {
                break;
            }
            files += got
                .iter()
                .filter(|c| matches!(c, Command::UploadFile(_)))
                .count();
        }
        assert_eq!(files, 1);
    }

    #[test]
    fn the_oldest_receipt_is_evicted_whatever_its_tenant() {
        let repo = MemoryRepository::default();
        let low = tenant();
        let high = TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000cc").unwrap());
        let body = b"x";
        let sha = repo::content_sha256(body);
        let finish = |t: TenantId, n: u32| {
            let mut r = request(sha, 10);
            r.id = big_id(n);
            repo.queue_command(t, device(1), Command::UploadFile(r));
            let mut c = chunk(sha, 1, 0, body);
            c.request_id = big_id(n);
            repo.put_chunk(t, device(1), &c).unwrap()
        };
        let n = u32::try_from(MAX_RECEIPTS).unwrap();
        for i in 0..n - 1 {
            finish(high, i);
        }
        finish(low, n);
        // One more completion: the oldest receipt goes, not the newest.
        finish(high, n + 1);
        let mut retry = chunk(sha, 1, 0, body);
        retry.request_id = big_id(n);
        assert_eq!(
            repo.put_chunk(low, device(1), &retry).map(|r| r.state),
            Ok(UploadState::Verified)
        );
        retry.request_id = big_id(0);
        assert_eq!(
            repo.put_chunk(high, device(1), &retry),
            Err(ChunkError::UnknownRequest)
        );
    }

    #[test]
    fn recomputations_wait_for_authorisation_room_and_none_is_evicted() {
        let repo = MemoryRepository::default();
        let total = u32::try_from(MAX_RECEIPTS).unwrap() + 1;
        let sha = |n: u32| repo::content_sha256(&n.to_be_bytes());
        let first = sha(0);
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &upload(first, "0.1.0"),
                lib("0.1.0"),
                now()
            ),
            Stored::New
        );
        let mut delivered = 0u32;
        let mut queued = 0u32;
        while queued < total {
            for _ in 0..128 {
                if queued == total {
                    break;
                }
                repo.queue_command(
                    tenant(),
                    device(1),
                    Command::RequestIdentity {
                        id: big_id(queued),
                        sha256: sha(queued),
                        recompute: true,
                    },
                );
                queued += 1;
            }
            loop {
                let got = repo.take_commands(tenant(), device(1), 64, COMMAND_BUDGET, 64);
                if got.is_empty() {
                    break;
                }
                delivered += u32::try_from(got.len()).unwrap();
            }
        }
        // The one past the limit stays queued on the server.
        assert_eq!(delivered, total - 1);
        // The first authorisation is still there.
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &refreshed(first, "new"),
                lib("0.1.0"),
                now()
            ),
            Stored::New
        );
        // Its answer made room: the waiting one goes now.
        let got = repo.take_commands(tenant(), device(1), 64, COMMAND_BUDGET, 64);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id(), big_id(total - 1));
    }

    #[test]
    fn unavailable_identities_retire_refresh_authorisations_and_tenants_have_independent_caps() {
        let repo = MemoryRepository::default();
        let total = u32::try_from(MAX_REFRESHES).unwrap() + 1;
        let sha = |n: u32| repo::content_sha256(&n.to_be_bytes());
        let first = sha(0);
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &upload(first, "0.1.0"),
                lib("0.1.0"),
                now()
            ),
            Stored::New
        );
        let mut delivered = 0u32;
        let mut queued = 0u32;
        while queued < total {
            for _ in 0..128 {
                if queued == total {
                    break;
                }
                repo.queue_command(
                    tenant(),
                    device(1),
                    Command::RequestIdentity {
                        id: big_id(queued),
                        sha256: sha(queued),
                        recompute: true,
                    },
                );
                queued += 1;
            }
            loop {
                let got = repo.take_commands(tenant(), device(1), 64, COMMAND_BUDGET, 64);
                if got.is_empty() {
                    break;
                }
                delivered += u32::try_from(got.len()).unwrap();
            }
        }
        assert_eq!(delivered, total - 1);

        // Another tenant has its own cap and is never blocked by this one.
        let other = TenantId(
            palisade_proto::events::Uuid7::from_str("019a0000-0000-7000-8000-000000000099")
                .unwrap(),
        );
        repo.queue_command(
            other,
            device(2),
            Command::RequestIdentity {
                id: big_id(99_999),
                sha256: first,
                recompute: true,
            },
        );
        let other_got = repo.take_commands(other, device(2), 16, COMMAND_BUDGET, 16);
        assert_eq!(other_got.len(), 1);
        assert_eq!(other_got[0].id(), big_id(99_999));

        // Reporting the first identity unavailable retires its authorisation
        // (so a stale refresh upload can no longer overwrite) and frees a slot
        // so the waiting recomputation proceeds.
        assert!(repo.abandon_refresh(tenant(), device(1), &first));
        assert!(!repo.abandon_refresh(tenant(), device(1), &first));
        assert_eq!(
            repo.put_identity(
                tenant(),
                device(1),
                &refreshed(first, "stale"),
                lib("0.1.0"),
                now()
            ),
            Stored::AlreadyKnown
        );
        let got = repo.take_commands(tenant(), device(1), 64, COMMAND_BUDGET, 64);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id(), big_id(total - 1));
    }

    #[test]
    fn collect_diagnostics_uploads_encrypted_bundle_over_chunked_repo_seam() {
        use palisade_proto::comms::repo::{DiagnosticsRequest, UploadState};
        use palisade_proto::support_bundle::{
            MAX_BUNDLE_BYTES, SupportSecretKey, ZipEntry, build_zip, open_zip_with_secret_key,
            read_zip, seal_zip_for_public_key,
        };

        let sk = SupportSecretKey::generate().unwrap();
        let pk = sk.public_key();

        let repo = MemoryRepository::default();
        let req_id = id(77);
        let diag = DiagnosticsRequest {
            id: req_id,
            include_etl: false,
            etl_duration_s: 60,
            include_policy: false,
            redact_pii: true,
            support_public_key: Some(Base64::new(pk.as_bytes().to_vec()).unwrap()),
            max_size: 2 * 1024 * 1024,
            reason: Text::new("investigate etw degradation").unwrap(),
            requested_by: Text::new("admin@example.com").unwrap(),
        };
        let command = Command::CollectDiagnostics(diag);
        // A valid digest alone must never publish a plaintext or local-mode upload.
        let password_bundle = palisade_proto::support_bundle::seal_zip_with_passphrase(
            b"fixture ZIP",
            "disposable test passphrase",
        )
        .unwrap();
        for bytes in [
            b"PK plaintext fixture".to_vec(),
            password_bundle,
            b"PLSB".to_vec(),
        ] {
            repo.queue_command(tenant(), device(1), command.clone());
            repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16);
            let chunk = FileChunk {
                request_id: req_id,
                sha256: repo::content_sha256(&bytes),
                total_size: bytes.len() as u64,
                offset: 0,
                data: Base64::new(bytes).unwrap(),
            };
            assert_eq!(
                repo.put_chunk(tenant(), device(1), &chunk),
                Err(ChunkError::Invalid)
            );
            assert!(repo.diagnostics_bundle(tenant(), req_id).is_none());
        }
        repo.queue_command(tenant(), device(1), command);
        let delivered = repo.take_commands(tenant(), device(1), 16, COMMAND_BUDGET, 16);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].id(), req_id);

        // Agent builds an encrypted support bundle and streams it in two chunks.
        let zip = build_zip(
            &[ZipEntry {
                name: "manifest.json".into(),
                data: br#"{"schema":1}"#.to_vec(),
            }],
            1_800_000_000,
            MAX_BUNDLE_BYTES,
        )
        .unwrap();
        let bundle = seal_zip_for_public_key(&zip, &pk).unwrap();
        let bundle_sha = repo::content_sha256(&bundle);
        let split = bundle.len() / 2;
        let total = u64::try_from(bundle.len()).unwrap();

        let first = repo.put_chunk(
            tenant(),
            device(1),
            &FileChunk {
                request_id: req_id,
                sha256: bundle_sha,
                offset: 0,
                total_size: total,
                data: Base64::new(bundle[..split].to_vec()).unwrap(),
            },
        );
        assert_eq!(
            first,
            Ok(ChunkReply {
                next_offset: u64::try_from(split).unwrap(),
                state: UploadState::Partial,
            })
        );

        let second = repo.put_chunk(
            tenant(),
            device(1),
            &FileChunk {
                request_id: req_id,
                sha256: bundle_sha,
                offset: u64::try_from(split).unwrap(),
                total_size: total,
                data: Base64::new(bundle[split..].to_vec()).unwrap(),
            },
        );
        assert_eq!(
            second,
            Ok(ChunkReply {
                next_offset: total,
                state: UploadState::Verified,
            })
        );

        // Server retained the verified encrypted bundle, and the support key decrypts it.
        let stored = repo
            .diagnostics_bundle(tenant(), req_id)
            .expect("diagnostics bundle stored");
        assert_eq!(&*stored, bundle.as_slice());
        let decrypted_zip = open_zip_with_secret_key(&stored, &sk).unwrap();
        let entries = read_zip(&decrypted_zip, MAX_BUNDLE_BYTES).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "manifest.json");
        assert_eq!(entries[0].data, br#"{"schema":1}"#);
    }
}
