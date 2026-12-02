//! Tests of the repository client against an in-process stand-in server.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::{Duration, Instant};

use palisade_proto::comms::repo::{
    self, ChunkReply, Command, FileChunk, FileRefused, FileRequest, HaveIdentities, HaveReply,
    IdentityRejection, LibVersion, RefusalReason, RejectedIdentity, Trigger, UploadIdentities,
    UploadReply, UploadState,
};
use palisade_proto::events::{BoundedVec, Sha256Hex, Text, Uuid7};
use serde_json::json;

use super::policy::FileUploadPolicy;
use super::*;

fn lib() -> LibVersion {
    LibVersion::new("0.1.0").unwrap()
}

fn record(sha: Sha256Hex, path: &str) -> serde_json::Value {
    json!({
        "schema": "fileid.v1",
        "library_version": "0.1.0",
        "path": path,
        "content_sha256": sha.to_string(),
        "fs": {
            "owner": {"status": "computed", "value": {"sid": "S-1-5-18"}},
            "user_writable": {"status": "computed", "value": {"path_user_writable": false}},
        },
    })
}

fn pending(sha: Sha256Hex, trigger: Trigger) -> PendingIdentity {
    PendingIdentity::from_record(record(sha, r"C:\a.exe"), trigger, None).unwrap()
}

/// A server that stores identities and file bytes, and can drop the
/// connection once after a number of chunks.
#[derive(Default)]
struct FakeServer {
    held: RefCell<BTreeSet<Sha256Hex>>,
    have_calls: Cell<usize>,
    uploads: RefCell<Vec<Vec<Sha256Hex>>>,
    reject: RefCell<BTreeSet<Sha256Hex>>,
    bytes: RefCell<Vec<u8>>,
    drop_after_chunks: Cell<Option<usize>>,
    chunks: Cell<usize>,
    refused: RefCell<Vec<FileRefused>>,
    unavailable: RefCell<Vec<IdentityUnavailable>>,
    fail_have: Cell<bool>,
    busy_have: Cell<bool>,
    fail_unavailable: Cell<bool>,
    claim_lacking: RefCell<Vec<Sha256Hex>>,
    stall: Cell<bool>,
    /// Hashes uploaded with the refresh marker.
    refreshed: RefCell<BTreeSet<Sha256Hex>>,
    /// The encoded size of each identity upload request.
    upload_sizes: RefCell<Vec<usize>>,
}

impl RepoTransport for FakeServer {
    async fn have(&self, request: &HaveIdentities) -> Result<HaveReply, SyncError> {
        if self.busy_have.get() {
            return Err(SyncError::Status(503));
        }
        if self.fail_have.get() {
            return Err(SyncError::Transport("down".into()));
        }
        self.have_calls.set(self.have_calls.get() + 1);
        let held = self.held.borrow();
        let mut lacking: Vec<_> = request
            .hashes
            .iter()
            .filter(|h| !held.contains(h))
            .copied()
            .collect();
        lacking.extend(self.claim_lacking.borrow().iter().copied());
        Ok(HaveReply {
            lacking: BoundedVec::new(lacking).unwrap(),
        })
    }

    async fn upload(&self, request: &UploadIdentities) -> Result<UploadReply, SyncError> {
        self.upload_sizes
            .borrow_mut()
            .push(serde_json::to_vec(request).unwrap().len());
        let mut rejected = Vec::new();
        let mut stored = 0;
        for i in request.identities.iter() {
            if i.refresh {
                self.refreshed.borrow_mut().insert(i.sha256);
            }
            // The shared record never carries the path.
            assert!(!i.content.as_map().contains_key("path"));
            if self.reject.borrow().contains(&i.sha256) {
                rejected.push(RejectedIdentity {
                    sha256: i.sha256,
                    reason: IdentityRejection::HashMismatch,
                });
            } else if self.held.borrow_mut().insert(i.sha256) {
                stored += 1;
            }
        }
        self.uploads
            .borrow_mut()
            .push(request.identities.iter().map(|i| i.sha256).collect());
        Ok(UploadReply {
            stored,
            already_known: 0,
            rejected: BoundedVec::new(rejected).unwrap(),
        })
    }

    async fn chunk(&self, chunk: &FileChunk) -> Result<ChunkReply, SyncError> {
        let n = self.chunks.get();
        self.chunks.set(n + 1);
        if self.drop_after_chunks.get() == Some(n) {
            self.drop_after_chunks.set(None);
            return Err(SyncError::Transport("connection reset".into()));
        }
        let mut bytes = self.bytes.borrow_mut();
        if !self.stall.get() && chunk.offset == bytes.len() as u64 {
            bytes.extend_from_slice(chunk.data.as_bytes());
        }
        let held = bytes.len() as u64;
        let state = if held < chunk.total_size {
            UploadState::Partial
        } else if repo::content_sha256(&bytes) == chunk.sha256 {
            UploadState::Verified
        } else {
            UploadState::HashMismatch
        };
        Ok(ChunkReply {
            next_offset: held,
            state,
        })
    }

    async fn refused(&self, refused: &FileRefused) -> Result<(), SyncError> {
        self.refused.borrow_mut().push(refused.clone());
        Ok(())
    }

    async fn identity_unavailable(
        &self,
        unavailable: &IdentityUnavailable,
    ) -> Result<(), SyncError> {
        if self.fail_unavailable.get() {
            return Err(SyncError::Transport("down".into()));
        }
        self.unavailable.borrow_mut().push(unavailable.clone());
        Ok(())
    }
}

/// Files by path.
#[derive(Default)]
struct Files {
    by_path: BTreeMap<String, Vec<u8>>,
    notice_available: bool,
    notice_calls: std::sync::atomic::AtomicUsize,
    /// What `locate` reports, if not the truth (a file that changed).
    stale_size: Option<u64>,
    fail_reads: bool,
    /// Paths that resolve somewhere else once opened (a link or junction).
    aliases: BTreeMap<String, String>,
    fail_open: bool,
    /// Bytes the path holds when it is opened (swapped before the open).
    swapped: Option<Vec<u8>>,
    /// An in-place write to the opened file, at an offset, once the reader
    /// has read to its end (after the hash pass).
    written_after_end: Option<(usize, Vec<u8>)>,
    renamed_after_end: Option<String>,
}

/// An opened in-memory file: a snapshot taken at open, as a real handle
/// keeps reading the object it opened.
struct Mem {
    data: Vec<u8>,
    resolved: Option<String>,
    fail: bool,
    written_after_end: Option<(usize, Vec<u8>)>,
    renamed_after_end: Option<String>,
}

impl OpenedFile for Mem {
    fn final_path(&self) -> Option<String> {
        self.resolved.clone()
    }
    fn size(&self) -> std::io::Result<u64> {
        Ok(self.data.len() as u64)
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.fail {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let start = usize::try_from(offset).unwrap().min(self.data.len());
        if start == self.data.len()
            && let Some(path) = self.renamed_after_end.take()
        {
            self.resolved = Some(path);
        }
        if start == self.data.len()
            && let Some((at, bytes)) = self.written_after_end.take()
        {
            // Same size, other bytes: a write through a shared handle.
            self.data[at..at + bytes.len()].copy_from_slice(&bytes);
            return Ok(0);
        }
        let n = buf.len().min(self.data.len() - start);
        buf[..n].copy_from_slice(&self.data[start..start + n]);
        Ok(n)
    }
}

impl Files {
    fn with(path: &str, data: &[u8]) -> Self {
        let mut f = Self::default();
        f.by_path.insert(path.to_owned(), data.to_vec());
        f
    }
}

impl FileAccess for Files {
    fn notify_upload(&self) -> bool {
        self.notice_calls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.notice_available
    }

    fn locate(&self, sha256: &Sha256Hex, hint: Option<&str>) -> Option<Located> {
        let pick = |p: &String, d: &Vec<u8>| Located {
            path: p.clone(),
            size: self.stale_size.unwrap_or(d.len() as u64),
            executable: d.starts_with(b"MZ"),
        };
        if let Some(h) = hint
            && let Some(d) = self.by_path.get(h)
        {
            return Some(pick(&h.to_owned(), d));
        }
        self.by_path
            .iter()
            .find(|(_, d)| repo::content_sha256(d) == *sha256 || self.stale_size.is_some())
            .map(|(p, d)| pick(p, d))
    }

    fn open(&self, path: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        if self.fail_open {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let d = self.by_path.get(path).ok_or(std::io::ErrorKind::NotFound)?;
        Ok(Box::new(Mem {
            data: self.swapped.clone().unwrap_or_else(|| d.clone()),
            resolved: Some(
                self.aliases
                    .get(path)
                    .cloned()
                    .unwrap_or_else(|| path.to_owned()),
            ),
            fail: self.fail_reads,
            written_after_end: self.written_after_end.clone(),
            renamed_after_end: self.renamed_after_end.clone(),
        }))
    }

    fn identity(&self, sha256: &Sha256Hex, _recompute: bool) -> Option<serde_json::Value> {
        self.by_path
            .iter()
            .find(|(_, d)| repo::content_sha256(d) == *sha256)
            .map(|(p, _)| record(*sha256, p))
    }
}

fn block_on<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

fn sha(n: u32) -> Sha256Hex {
    repo::content_sha256(&n.to_be_bytes())
}

#[test]
fn records_split_into_shared_content_and_the_device_observation() {
    let s = sha(1);
    let p = pending(s, Trigger::Inventory);
    assert!(!p.content.as_map().contains_key("path"));
    assert!(!p.content.as_map().contains_key("fs"));
    let o = p.observation.unwrap();
    assert_eq!(o.path.unwrap().as_str(), r"C:\a.exe");
    assert_eq!(o.owner_sid.unwrap().as_str(), "S-1-5-18");
    assert_eq!(o.user_writable, Some(false));
    // A record with nothing per-device has no observation.
    let bare = json!({"schema": "fileid.v1", "library_version": "0.1.0"});
    assert_eq!(
        PendingIdentity::from_record(bare, Trigger::Inventory, None)
            .unwrap()
            .observation,
        None
    );
    assert!(PendingIdentity::from_record(json!(1), Trigger::Inventory, None).is_err());
}

#[test]
fn each_hash_is_negotiated_and_uploaded_once() {
    let server = FakeServer::default();
    server.held.borrow_mut().insert(sha(2));
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    assert_eq!(sync.outbox.lib_version(), &lib());
    // The same content on two paths queues once.
    assert!(
        sync.outbox
            .offer(sha(1), pending(sha(1), Trigger::Inventory))
    );
    assert!(
        sync.outbox
            .offer(sha(1), pending(sha(1), Trigger::FirstExecution))
    );
    assert!(
        sync.outbox
            .offer(sha(2), pending(sha(2), Trigger::Inventory))
    );
    assert_eq!(sync.outbox.len(), 2);
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!((r.negotiated, r.uploaded, r.rejected), (2, 1, 0));
    assert_eq!(*server.uploads.borrow(), vec![vec![sha(1)]]);
    assert!(sync.outbox.is_empty());
    assert!(sync.outbox.is_uploaded(&sha(1)) && sync.outbox.is_uploaded(&sha(2)));
    // Seen again: nothing is queued, so nothing is negotiated.
    assert!(
        !sync
            .outbox
            .offer(sha(1), pending(sha(1), Trigger::FirstExecution))
    );
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!(r, SyncReport::default());
    assert_eq!(server.have_calls.get(), 1);
    // The server resets its repository: everything negotiates again.
    let t = Instant::now();
    let reset = Command::ResetUploaded {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000009").unwrap(),
    };
    block_on(sync.handle(&[reset], &server, t));
    assert!(
        sync.outbox
            .offer(sha(1), pending(sha(1), Trigger::Inventory))
    );
}

#[test]
fn a_fleet_with_overlapping_software_uploads_each_hash_about_once() {
    // 100 devices, each with 50 files out of a pool of 200, overlapping.
    let server = FakeServer::default();
    for d in 0..100u32 {
        let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
        for f in 0..50u32 {
            let s = sha((d * 7 + f * 3) % 200);
            sync.outbox.offer(s, pending(s, Trigger::Inventory));
        }
        block_on(sync.sync(&server, false)).unwrap();
    }
    let mut counts: BTreeMap<Sha256Hex, usize> = BTreeMap::new();
    for batch in server.uploads.borrow().iter() {
        for h in batch {
            *counts.entry(*h).or_default() += 1;
        }
    }
    let expected: BTreeSet<_> = (0..200).map(sha).collect();
    assert_eq!(counts.keys().copied().collect::<BTreeSet<_>>(), expected);
    assert!(counts.values().all(|&n| n == 1), "{counts:?}");
    assert_eq!(*server.held.borrow(), expected);
}

#[test]
fn batches_are_bounded_and_ordered_by_trigger() {
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    for n in 0..1_050u32 {
        sync.outbox
            .offer(sha(n), pending(sha(n), Trigger::Inventory));
    }
    sync.outbox
        .offer(sha(9_999), pending(sha(9_999), Trigger::OsDecision));
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!(r.negotiated, repo::MAX_HAVE);
    let uploads = server.uploads.borrow();
    assert!(uploads.iter().all(|b| b.len() <= repo::MAX_UPLOAD));
    // The OS decision goes before every inventory discovery.
    assert_eq!(uploads[0][0], sha(9_999));
    drop(uploads);
    assert_eq!(sync.outbox.len(), 51);
    block_on(sync.sync(&server, false)).unwrap();
    assert!(sync.outbox.is_empty());
}

#[test]
fn a_metered_connection_holds_all_but_server_requests() {
    let server = FakeServer::default();
    let files = Files::with(r"C:\Tools\a.exe", b"MZ a");
    let s = repo::content_sha256(b"MZ a");
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    sync.outbox
        .offer(sha(1), pending(sha(1), Trigger::Inventory));
    let ask = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap(),
        sha256: s,
        recompute: true,
    };
    block_on(sync.handle(&[ask], &server, Instant::now()));
    let r = block_on(sync.sync(&server, true)).unwrap();
    // The server request needs no negotiation and goes even when metered.
    assert_eq!((r.negotiated, r.uploaded), (0, 1));
    assert_eq!(server.have_calls.get(), 0);
    assert_eq!(sync.outbox.len(), 1);
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!(r.uploaded, 1);
    // A request for something the device does not have is logged, not queued.
    let ask = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000002").unwrap(),
        sha256: sha(77),
        recompute: false,
    };
    block_on(sync.handle(&[ask], &server, Instant::now()));
    assert!(sync.outbox.is_empty());
}

#[test]
fn a_server_request_replaces_the_record_and_skips_the_uploaded_set() {
    let mut outbox = Outbox::new(lib());
    outbox.offer(sha(1), pending(sha(1), Trigger::Inventory));
    let mut newer = pending(sha(1), Trigger::ServerRequest);
    newer.observation = None;
    assert!(outbox.offer(sha(1), newer));
    assert_eq!(outbox.pending[&sha(1)].trigger, Trigger::ServerRequest);
    assert_eq!(outbox.pending[&sha(1)].record.as_ref().unwrap().1, None);
    // A less urgent offer keeps the trigger.
    outbox.offer(sha(1), pending(sha(1), Trigger::Inventory));
    assert_eq!(outbox.pending[&sha(1)].trigger, Trigger::ServerRequest);
    // After upload, the server can still ask again.
    outbox.uploaded(&[sha(1)], &BTreeSet::new());
    assert!(outbox.offer(sha(1), pending(sha(1), Trigger::ServerRequest)));
}

#[test]
fn the_outbox_is_capped_and_evicts_the_least_urgent() {
    let mut outbox = Outbox::new(lib()).with_max_pending(2);
    assert!(outbox.offer(sha(1), pending(sha(1), Trigger::Inventory)));
    assert!(outbox.offer(sha(2), pending(sha(2), Trigger::FirstExecution)));
    // Full: another inventory find has nothing less urgent to push out.
    assert!(!outbox.offer(sha(3), pending(sha(3), Trigger::Inventory)));
    // A first execution pushes out the inventory find.
    assert!(outbox.offer(sha(4), pending(sha(4), Trigger::FirstExecution)));
    assert!(!outbox.pending.contains_key(&sha(1)));
    assert_eq!(outbox.len(), 2);
}

#[test]
fn rejected_identities_are_dropped_and_failures_keep_the_queue() {
    let server = FakeServer::default();
    server.reject.borrow_mut().insert(sha(1));
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    sync.outbox
        .offer(sha(1), pending(sha(1), Trigger::Inventory));
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!(r.rejected, 1);
    assert!(sync.outbox.is_empty());

    server.fail_have.set(true);
    sync.outbox
        .offer(sha(2), pending(sha(2), Trigger::Inventory));
    assert!(block_on(sync.sync(&server, false)).is_err());
    assert_eq!(sync.outbox.len(), 1);
    // A server that names a hash it was not asked about changes nothing.
    server.fail_have.set(false);
    server.claim_lacking.borrow_mut().push(sha(50));
    block_on(sync.sync(&server, false)).unwrap();
    assert!(!sync.outbox.is_uploaded(&sha(50)));
    assert!(sync.outbox.is_empty());
}

#[test]
fn busy_negotiation_allows_previous_claims_to_finish() {
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    for hash in [sha(1), sha(2)] {
        sync.outbox.offer(hash, pending(hash, Trigger::Inventory));
    }
    sync.outbox.negotiated(&[sha(1)], &[sha(1)]);
    server.busy_have.set(true);
    assert_eq!(
        block_on(sync.sync(&server, false)),
        Err(SyncError::Status(503))
    );
    assert_eq!(*server.uploads.borrow(), vec![vec![sha(1)]]);
    assert_eq!(sync.outbox.len(), 1);

    server.busy_have.set(false);
    let report = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!((report.negotiated, report.uploaded), (1, 1));
    assert_eq!(*server.uploads.borrow(), vec![vec![sha(1)], vec![sha(2)]]);
    assert!(sync.outbox.is_empty());
}

fn request(sha256: Sha256Hex, hint: Option<&str>, max: u64) -> FileRequest {
    FileRequest {
        id: Uuid7::from_str("019a0000-0000-7000-8000-00000000f001").unwrap(),
        sha256,
        path_hint: hint.map(|h| Text::new(h).unwrap()),
        reason: Text::new("triage").unwrap(),
        max_size: max,
        requested_by: Text::new("admin@example").unwrap(),
    }
}

#[test]
fn a_30_mb_file_uploads_verified_and_resumes_after_a_drop() {
    let mut body = b"MZ".to_vec();
    body.extend((0..30 * 1024 * 1024u32).map(|i| (i % 251) as u8));
    let s = repo::content_sha256(&body);
    let server = FakeServer::default();
    server.drop_after_chunks.set(Some(7));
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::with(r"C:\Tools\big.exe", &body),
    );
    let t = Instant::now();
    let first = block_on(sync.upload_file(&request(s, None, repo::DEFAULT_MAX_FILE), &server, t));
    assert!(matches!(first, FileOutcome::Interrupted(_)), "{first:?}");
    let held = server.bytes.borrow().len();
    assert!(held > 0 && held < body.len());
    let second = block_on(sync.upload_file(&request(s, None, repo::DEFAULT_MAX_FILE), &server, t));
    let FileOutcome::Uploaded { sent } = second else {
        panic!("{second:?}")
    };
    // Only the rest went the second time.
    assert_eq!(sent, (body.len() - held) as u64);
    assert_eq!(*server.bytes.borrow(), body);
}

#[test]
fn excluded_paths_are_refused_even_when_commanded_and_logged() {
    let secret = r"C:\Users\a\.ssh\helper.exe";
    let s = repo::content_sha256(b"MZ key helper");
    let server = FakeServer::default();
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::with(secret, b"MZ key helper"),
    );
    let t = Instant::now();
    // Named by the server.
    let out = block_on(sync.upload_file(&request(s, Some(secret), 1 << 20), &server, t));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::Excluded));
    // Found by hash, without a hint.
    let out = block_on(sync.upload_file(&request(s, None, 1 << 20), &server, t));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::Excluded));
    assert!(server.bytes.borrow().is_empty());
    assert_eq!(server.chunks.get(), 0);
    let refused = server.refused.borrow();
    assert_eq!(refused.len(), 2);
    assert!(refused.iter().all(|r| r.reason == RefusalReason::Excluded));
}

#[test]
fn an_excluded_request_with_an_allowed_duplicate_is_audited_without_opening_it() {
    let body = b"MZ synthetic fixture";
    let sha = repo::content_sha256(body);
    let mut files = Files::with(r"C:\Tools\copy.exe", body);
    files.fail_open = true;
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let req = request(sha, Some(r"C:\Users\fixture\Documents\copy.exe"), 100);

    let audit =
        std::env::temp_dir().join(format!("palisade-repo-refusal-{}.log", std::process::id()));
    let writer = std::fs::File::create_new(&audit).unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .finish();
    let result = tracing::subscriber::with_default(subscriber, || {
        block_on(sync.upload_file(&req, &server, Instant::now()))
    });
    let log = std::fs::read_to_string(&audit).unwrap();
    std::fs::remove_file(audit).unwrap();
    assert_eq!(result, FileOutcome::Refused(RefusalReason::Excluded));
    assert_eq!(server.chunks.get(), 0);
    assert_eq!(
        server.refused.borrow().as_slice(),
        &[FileRefused {
            request_id: req.id,
            reason: RefusalReason::Excluded
        }]
    );
    for value in [
        "repo.file.refused",
        "Excluded",
        req.requested_by.as_str(),
        &req.id.to_string(),
        &sha.to_string(),
    ] {
        assert!(log.contains(value), "missing {value} in {log}");
    }
}

#[test]
fn every_refusal_reason_is_reported() {
    let t = Instant::now();
    let exe = b"MZ tool".to_vec();
    let s = repo::content_sha256(&exe);
    let path = r"C:\Tools\tool.exe";
    let case = |policy: FileUploadPolicy, files: Files, req: FileRequest| {
        let server = FakeServer::default();
        let mut sync = RepoSync::new(Outbox::new(lib()), policy, files);
        let out = block_on(sync.upload_file(&req, &server, t));
        let reported = server.refused.borrow().first().map(|r| r.reason);
        (out, reported)
    };
    let refused = |r| (FileOutcome::Refused(r), Some(r));

    assert_eq!(
        case(
            FileUploadPolicy::default(),
            Files::default(),
            request(s, None, 100)
        ),
        refused(RefusalReason::NotFound)
    );
    assert_eq!(
        case(
            FileUploadPolicy::default(),
            Files::with(path, &exe),
            request(s, None, 3)
        ),
        refused(RefusalReason::TooLarge)
    );
    let small = FileUploadPolicy {
        max_size: 3,
        ..FileUploadPolicy::default()
    };
    assert_eq!(
        case(small, Files::with(path, &exe), request(s, None, 100)),
        refused(RefusalReason::TooLarge)
    );
    let text = b"plain text".to_vec();
    assert_eq!(
        case(
            FileUploadPolicy::default(),
            Files::with(r"C:\Tools\a.txt", &text),
            request(repo::content_sha256(&text), None, 100)
        ),
        refused(RefusalReason::NotAllowed)
    );
    let notice = FileUploadPolicy {
        require_user_notice: true,
        ..FileUploadPolicy::default()
    };
    assert_eq!(
        case(notice, Files::with(path, &exe), request(s, None, 100)),
        refused(RefusalReason::NoticeUnavailable)
    );
    let none = FileUploadPolicy {
        max_files_per_hour: 0,
        ..FileUploadPolicy::default()
    };
    assert_eq!(
        case(none, Files::with(path, &exe), request(s, None, 100)),
        refused(RefusalReason::RateLimited)
    );
    // The file changed after it was found: its bytes no longer hash right.
    let mut changed = Files::with(path, b"MZ different");
    changed.stale_size = Some(12);
    assert_eq!(
        case(FileUploadPolicy::default(), changed, request(s, None, 100)),
        refused(RefusalReason::HashMismatch)
    );
    // Or it grew or shrank.
    for size in [3, 100] {
        let mut resized = Files::with(path, &exe);
        resized.stale_size = Some(size);
        assert_eq!(
            case(FileUploadPolicy::default(), resized, request(s, None, 1000)),
            refused(RefusalReason::HashMismatch),
            "{size}"
        );
    }
    let mut unopenable = Files::with(path, &exe);
    unopenable.fail_open = true;
    assert_eq!(
        case(
            FileUploadPolicy::default(),
            unopenable,
            request(s, None, 100)
        ),
        refused(RefusalReason::Unreadable)
    );
    let mut unreadable = Files::with(path, &exe);
    unreadable.fail_reads = true;
    assert_eq!(
        case(
            FileUploadPolicy::default(),
            unreadable,
            request(s, None, 100)
        ),
        refused(RefusalReason::Unreadable)
    );
}

#[test]
fn a_required_notice_is_shown_only_for_a_verified_permitted_upload() {
    use std::sync::atomic::Ordering;
    let body = b"MZ demo";
    let sha = repo::content_sha256(body);
    let path = r"C:\Tools\tool.exe";
    let mut files = Files::with(path, body);
    files.notice_available = true;
    let policy = FileUploadPolicy {
        require_user_notice: true,
        ..Default::default()
    };
    let mut sync = RepoSync::new(Outbox::new(lib()), policy, files);
    let server = FakeServer::default();
    let now = Instant::now();

    sync.policy.exclude_paths.push(path.to_owned());
    assert_eq!(
        block_on(sync.upload_file(&request(sha, Some(path), 100), &server, now)),
        FileOutcome::Refused(RefusalReason::Excluded)
    );
    sync.policy.exclude_paths.clear();
    let wrong = request(repo::content_sha256(b"other"), Some(path), 100);
    assert_eq!(
        block_on(sync.upload_file(&wrong, &server, now)),
        FileOutcome::Refused(RefusalReason::HashMismatch)
    );
    assert_eq!(sync.files.notice_calls.load(Ordering::Relaxed), 0);
    assert!(server.bytes.borrow().is_empty());

    assert_eq!(
        block_on(sync.upload_file(&request(sha, Some(path), 100), &server, now)),
        FileOutcome::Uploaded {
            sent: body.len() as u64
        }
    );
    assert_eq!(sync.files.notice_calls.load(Ordering::Relaxed), 1);
    assert_eq!(server.bytes.borrow().as_slice(), body);
}

#[test]
fn the_hourly_limit_counts_uploads_and_the_server_can_report_a_mismatch() {
    let exe = b"MZ tool".to_vec();
    let s = repo::content_sha256(&exe);
    let policy = FileUploadPolicy {
        max_files_per_hour: 1,
        ..FileUploadPolicy::default()
    };
    let mut sync = RepoSync::new(Outbox::new(lib()), policy, Files::with(r"C:\T\t.exe", &exe));
    let t = Instant::now();
    let server = FakeServer::default();
    let cmd = Command::UploadFile(request(s, Some(r"C:\T\t.exe"), 100));
    let out = block_on(sync.handle(std::slice::from_ref(&cmd), &server, t));
    assert!(matches!(out[0].1, Some(FileOutcome::Uploaded { sent: 7 })));
    let server = FakeServer::default();
    let out =
        block_on(sync.upload_file(&request(s, None, 100), &server, t + Duration::from_secs(1)));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::RateLimited));
    let out = block_on(sync.upload_file(
        &request(s, None, 100),
        &server,
        t + Duration::from_secs(3601),
    ));
    assert!(matches!(out, FileOutcome::Uploaded { .. }));

    // A server that already holds other bytes reports a mismatch.
    let server = FakeServer::default();
    *server.bytes.borrow_mut() = b"MZ toox".to_vec();
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::with(r"C:\T\t.exe", &exe),
    );
    let out = block_on(sync.upload_file(&request(s, None, 100), &server, t));
    assert_eq!(out, FileOutcome::ServerMismatch);
    // A server that makes no progress stops the upload.
    let server = FakeServer::default();
    server.stall.set(true);
    let out = block_on(sync.upload_file(&request(s, None, 100), &server, t));
    assert!(matches!(out, FileOutcome::Interrupted(_)));
}

#[test]
fn no_files_knows_nothing_and_the_library_version_parses() {
    let n = NoFiles;
    assert!(n.locate(&sha(1), None).is_none());
    assert!(n.identity(&sha(1), true).is_none());
    assert!(n.open("x").is_err());
    let boxed: Box<dyn FileAccess> = Box::new(NoFiles);
    assert!(boxed.locate(&sha(1), Some("x")).is_none());
    assert!(boxed.identity(&sha(1), false).is_none());
    assert!(boxed.open("x").is_err());
    let arc: std::sync::Arc<dyn FileAccess> = std::sync::Arc::new(NoFiles);
    assert!(arc.locate(&sha(1), None).is_none());
    assert!(arc.identity(&sha(1), false).is_none());
    assert!(arc.open("x").is_err());
    assert!(arc.discover(&|_| false, 1).is_empty());
    assert!(fileid_lib_version().is_some());
    for e in [
        SyncError::Transport("x".into()),
        SyncError::Status(500),
        SyncError::BadReply,
    ] {
        assert!(!e.to_string().is_empty());
    }
    let sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    assert!(format!("{sync:?}").contains("RepoSync"));
}

/// File access that offers hashes through discovery and computes records
/// on demand.
struct Discovering {
    files: Files,
    hashes: Vec<Sha256Hex>,
    computed: std::sync::atomic::AtomicUsize,
}

impl FileAccess for Discovering {
    fn locate(&self, s: &Sha256Hex, h: Option<&str>) -> Option<Located> {
        self.files.locate(s, h)
    }
    fn open(&self, p: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        self.files.open(p)
    }
    fn identity(&self, s: &Sha256Hex, r: bool) -> Option<serde_json::Value> {
        self.computed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.files.identity(s, r)
    }
    fn discover(&self, known: &dyn Fn(&Sha256Hex) -> bool, max: usize) -> Vec<Sha256Hex> {
        self.hashes
            .iter()
            .filter(|h| !known(h))
            .take(max)
            .copied()
            .collect()
    }
}

#[test]
fn discovered_hashes_compute_records_only_when_the_server_lacks_them() {
    let a = b"MZ a".to_vec();
    let b = b"MZ b".to_vec();
    let (sa, sb) = (repo::content_sha256(&a), repo::content_sha256(&b));
    let mut files = Files::with(r"C:\T\a.exe", &a);
    files.by_path.insert(r"C:\T\b.exe".into(), b.clone());
    let gone = sha(404);
    let access = Discovering {
        files,
        hashes: vec![sa, sb, gone],
        computed: std::sync::atomic::AtomicUsize::new(0),
    };
    let server = FakeServer::default();
    server.held.borrow_mut().insert(sb);
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), access);
    let r = block_on(sync.sync(&server, false)).unwrap();
    // b was held: never computed. The gone file's record cannot be made, so
    // it is dropped.
    assert_eq!((r.negotiated, r.uploaded), (3, 1));
    assert_eq!(
        sync.files
            .computed
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert_eq!(*server.uploads.borrow(), vec![vec![sa]]);
    assert!(sync.outbox.is_empty());
    // Nothing new, and the gone file is remembered: no negotiation.
    assert!(sync.outbox.knows(&gone));
    assert_eq!(
        block_on(sync.sync(&server, false)).unwrap(),
        SyncReport::default()
    );
    // Metered: no discovery at all.
    let mut sync2 = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Discovering {
            files: Files::default(),
            hashes: vec![sa],
            computed: std::sync::atomic::AtomicUsize::new(0),
        },
    );
    assert_eq!(
        block_on(sync2.sync(&server, true)).unwrap(),
        SyncReport::default()
    );
    assert!(sync2.outbox.is_empty());
    // A hash queued alone keeps a record offered later.
    sync.outbox.reset_uploaded();
    assert!(!sync.outbox.knows(&gone));
    let mut outbox = Outbox::new(lib()).with_max_pending(1);
    outbox.unavailable.insert(sha(500), 0);
    assert!(outbox.offer_hash(sha(1), Trigger::Inventory));
    assert!(outbox.knows(&sha(1)));
    assert!(outbox.offer(sha(1), pending(sha(1), Trigger::Inventory)));
    assert!(outbox.pending[&sha(1)].record.is_some());
    sync2.set_files(Discovering {
        files: Files::default(),
        hashes: Vec::new(),
        computed: std::sync::atomic::AtomicUsize::new(0),
    });
}

#[test]
fn an_interrupted_upload_resumes_on_later_rounds_without_a_new_command() {
    let mut body = b"MZ".to_vec();
    body.extend((0..3 * 1024 * 1024u32).map(|i| (i % 249) as u8));
    let s = repo::content_sha256(&body);
    let server = FakeServer::default();
    server.drop_after_chunks.set(Some(2));
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::with(r"C:\Tools\big.exe", &body),
    );
    let t = Instant::now();
    let cmd = Command::UploadFile(request(s, None, repo::DEFAULT_MAX_FILE));
    let out = block_on(sync.handle(std::slice::from_ref(&cmd), &server, t));
    assert!(matches!(out[0].1, Some(FileOutcome::Interrupted(_))));
    assert_eq!(sync.interrupted().len(), 1);
    // The next round has no command; the upload resumes and completes.
    let out = block_on(sync.handle(&[], &server, t));
    assert!(
        matches!(out[0].1, Some(FileOutcome::Uploaded { .. })),
        "{out:?}"
    );
    assert_eq!(*server.bytes.borrow(), body);
    assert!(sync.interrupted().is_empty());
    assert!(block_on(sync.handle(&[], &server, t)).is_empty());

    // The same request sent again in the round it would resume is handled
    // once.
    let server = FakeServer::default();
    server.drop_after_chunks.set(Some(1));
    block_on(sync.handle(std::slice::from_ref(&cmd), &server, t));
    assert_eq!(sync.interrupted().len(), 1);
    let out = block_on(sync.handle(std::slice::from_ref(&cmd), &server, t));
    assert_eq!(out.len(), 1);
    assert!(sync.interrupted().is_empty());
}

#[test]
fn interrupted_requests_are_bounded() {
    let body = b"MZ tool".to_vec();
    let s = repo::content_sha256(&body);
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy {
            max_files_per_hour: u32::MAX,
            ..FileUploadPolicy::default()
        },
        Files::with(r"C:\T\t.exe", &body),
    );
    let t = Instant::now();
    for n in 0..u32::try_from(MAX_INTERRUPTED + 3).unwrap() {
        let server = FakeServer::default();
        server.drop_after_chunks.set(Some(0));
        let mut r = request(s, None, 100);
        r.id = Uuid7::from_str(&format!("019a0000-0000-7000-8000-00000001{n:04x}")).unwrap();
        block_on(sync.upload_file(&r, &server, t));
    }
    assert_eq!(sync.interrupted().len(), MAX_INTERRUPTED);
}

#[test]
fn a_reset_keeps_pending_server_requests_uploadable() {
    let server = FakeServer::default();
    // The server already holds it, but asks for a recomputed record.
    server.held.borrow_mut().insert(sha(1));
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    sync.outbox
        .offer(sha(1), pending(sha(1), Trigger::ServerRequest));
    sync.outbox
        .offer(sha(2), pending(sha(2), Trigger::Inventory));
    sync.outbox.negotiated(&[sha(2)], &[sha(2)]);
    sync.outbox.reset_uploaded();
    let r = block_on(sync.sync(&server, false)).unwrap();
    // sha(1) goes without negotiation; sha(2) negotiates again.
    assert_eq!(r.negotiated, 1);
    assert!(
        server
            .uploads
            .borrow()
            .iter()
            .flatten()
            .any(|h| *h == sha(1))
    );
}

#[test]
fn a_path_that_resolves_into_an_excluded_location_is_refused() {
    let exe = b"MZ key".to_vec();
    let s = repo::content_sha256(&exe);
    let mut files = Files::with(r"C:\Tools\link.exe", &exe);
    files.aliases.insert(
        r"C:\Tools\link.exe".into(),
        r"C:\Users\a\.ssh\helper.exe".into(),
    );
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let out = block_on(sync.upload_file(&request(s, None, 100), &server, Instant::now()));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::Excluded));
    assert_eq!(server.chunks.get(), 0);
}

#[test]
fn a_file_moved_under_an_exclusion_during_verification_is_refused() {
    let body = b"MZ synthetic";
    let mut files = Files::with(r"C:\Tools\fixture.exe", body);
    files.renamed_after_end = Some(r"C:\Users\fixture\Documents\fixture.exe".into());
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let server = FakeServer::default();
    let req = request(repo::content_sha256(body), None, 100);
    assert_eq!(
        block_on(sync.upload_file(&req, &server, Instant::now())),
        FileOutcome::Refused(RefusalReason::Excluded)
    );
    assert_eq!(server.chunks.get(), 0);
}

#[test]
fn bytes_swapped_before_the_open_are_never_sent() {
    // The path is swapped before the open: the handle reads the new bytes,
    // the hash differs, and nothing is sent.
    let exe = b"MZ approved".to_vec();
    let s = repo::content_sha256(&exe);
    let mut files = Files::with(r"C:\Tools\a.exe", &exe);
    files.swapped = Some(b"MZ secret!!".to_vec());
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let out = block_on(sync.upload_file(&request(s, None, 100), &server, Instant::now()));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::HashMismatch));
    assert_eq!(server.chunks.get(), 0);
    assert!(server.bytes.borrow().is_empty());
}

#[test]
fn bytes_written_to_the_open_file_after_hashing_are_never_sent() {
    // The opened file is rewritten in place, at the same size, after the
    // hash pass read it: the write is caught and nothing of it is sent.
    let exe = b"MZ approved".to_vec();
    let s = repo::content_sha256(&exe);
    let mut files = Files::with(r"C:\Tools\a.exe", &exe);
    files.written_after_end = Some((3, b"secret!!".to_vec()));
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let out = block_on(sync.upload_file(&request(s, None, 100), &server, Instant::now()));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::HashMismatch));
    assert!(server.bytes.borrow().is_empty());

    // A larger file, written in its second chunk after hashing: only the
    // first chunk, as hashed, reaches the server.
    let mut body = b"MZ".to_vec();
    body.extend((0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8));
    let s = repo::content_sha256(&body);
    let mut files = Files::with(r"C:\Tools\big.exe", &body);
    files.written_after_end = Some((repo::CHUNK_LEN + 10, b"secret".to_vec()));
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let out = block_on(sync.upload_file(
        &request(s, None, repo::DEFAULT_MAX_FILE),
        &server,
        Instant::now(),
    ));
    assert_eq!(out, FileOutcome::Refused(RefusalReason::HashMismatch));
    assert_eq!(*server.bytes.borrow(), body[..repo::CHUNK_LEN]);
}

/// A transport whose refusal endpoint fails a set number of times.
struct FlakyRefusals {
    inner: FakeServer,
    failures: Cell<usize>,
}

impl RepoTransport for FlakyRefusals {
    async fn have(&self, r: &HaveIdentities) -> Result<HaveReply, SyncError> {
        self.inner.have(r).await
    }
    async fn upload(&self, r: &UploadIdentities) -> Result<UploadReply, SyncError> {
        self.inner.upload(r).await
    }
    async fn chunk(&self, c: &FileChunk) -> Result<ChunkReply, SyncError> {
        self.inner.chunk(c).await
    }
    async fn refused(&self, r: &FileRefused) -> Result<(), SyncError> {
        if self.failures.get() > 0 {
            self.failures.set(self.failures.get() - 1);
            return Err(SyncError::Transport("down".into()));
        }
        self.inner.refused(r).await
    }
    async fn identity_unavailable(&self, u: &IdentityUnavailable) -> Result<(), SyncError> {
        self.inner.identity_unavailable(u).await
    }
}

#[test]
fn an_unreported_refusal_is_reported_on_the_next_round() {
    let s = repo::content_sha256(b"missing");
    let t = FlakyRefusals {
        inner: FakeServer::default(),
        failures: Cell::new(2),
    };
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    let out = block_on(sync.upload_file(&request(s, None, 100), &t, Instant::now()));
    assert_eq!(out, FileOutcome::RefusalUnreported(RefusalReason::NotFound));
    assert_eq!(sync.unreported().len(), 1);
    // Still down next round: kept.
    block_on(sync.handle(&[], &t, Instant::now()));
    assert_eq!(sync.unreported().len(), 1);
    // Up: reported, and the file was never looked for again.
    block_on(sync.handle(&[], &t, Instant::now()));
    assert!(sync.unreported().is_empty());
    assert_eq!(t.inner.refused.borrow().len(), 1);
}

#[test]
fn rejected_identities_are_not_counted_or_marked_as_held() {
    let server = FakeServer::default();
    server.reject.borrow_mut().insert(sha(1));
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    sync.outbox
        .offer(sha(1), pending(sha(1), Trigger::Inventory));
    sync.outbox
        .offer(sha(2), pending(sha(2), Trigger::Inventory));
    let r = block_on(sync.sync(&server, false)).unwrap();
    assert_eq!((r.uploaded, r.rejected), (1, 1));
    assert!(!sync.outbox.is_uploaded(&sha(1)));
    assert!(sync.outbox.is_rejected(&sha(1)));
    assert!(sync.outbox.is_uploaded(&sha(2)));
    // Not offered again unchanged, but the server can ask for it.
    assert!(
        !sync
            .outbox
            .offer(sha(1), pending(sha(1), Trigger::Inventory))
    );
    assert!(
        sync.outbox
            .offer(sha(1), pending(sha(1), Trigger::ServerRequest))
    );
    assert!(!sync.outbox.is_rejected(&sha(1)));
}

#[test]
fn batches_are_bounded_by_encoded_size() {
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), NoFiles);
    // 17 records of about 250 KiB: over the 4 MiB request limit together.
    for n in 0..17u32 {
        let mut r = record(sha(n), r"C:\a.exe");
        r["blob"] = json!("a".repeat(250 * 1024));
        sync.outbox.offer(
            sha(n),
            PendingIdentity::from_record(r, Trigger::Inventory, None).unwrap(),
        );
    }
    block_on(sync.sync(&server, false)).unwrap();
    let uploads = server.uploads.borrow();
    assert!(uploads.len() >= 2, "{}", uploads.len());
    assert_eq!(uploads.iter().map(Vec::len).sum::<usize>(), 17);
    let sizes = server.upload_sizes.borrow();
    assert_eq!(sizes.len(), uploads.len());
    assert!(sizes.iter().all(|n| *n <= repo::MAX_REPO_BODY), "{sizes:?}");
    assert!(sync.outbox.is_empty());
}

#[test]
fn a_full_outbox_defers_server_requests_to_the_next_round() {
    let a = b"MZ a".to_vec();
    let sa = repo::content_sha256(&a);
    let mut sync = RepoSync::new(
        Outbox::new(lib()).with_max_pending(1),
        FileUploadPolicy::default(),
        Files::with(r"C:\T\a.exe", &a),
    );
    sync.outbox
        .offer(sha(9), pending(sha(9), Trigger::ServerRequest));
    let server = FakeServer::default();
    let ask = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000003").unwrap(),
        sha256: sa,
        recompute: false,
    };
    block_on(sync.handle(std::slice::from_ref(&ask), &server, Instant::now()));
    assert_eq!(sync.deferred(), &[(sa, false)]);
    // The queue drains, and the deferred request gets in next round.
    block_on(sync.sync(&server, false)).unwrap();
    block_on(sync.handle(&[], &server, Instant::now()));
    assert!(sync.deferred().is_empty());
    block_on(sync.sync(&server, false)).unwrap();
    assert!(server.held.borrow().contains(&sa));
}

#[test]
fn a_full_deferred_list_leaves_no_room_so_the_server_keeps_requests() {
    let mut files = Files::default();
    let mut asks = Vec::new();
    for n in 0..=MAX_DEFERRED {
        let body = format!("MZ {n}").into_bytes();
        let h = repo::content_sha256(&body);
        files.by_path.insert(format!(r"C:\T\{n}.exe"), body);
        asks.push(Command::RequestIdentity {
            id: Uuid7::from_str("019a0000-0000-7000-8000-000000000003").unwrap(),
            sha256: h,
            recompute: false,
        });
    }
    let mut sync = RepoSync::new(
        Outbox::new(lib()).with_max_pending(1),
        FileUploadPolicy::default(),
        files,
    );
    sync.outbox
        .offer(sha(9), pending(sha(9), Trigger::ServerRequest));
    let server = FakeServer::default();
    assert_eq!(sync.identity_room() as usize, MAX_DEFERRED);
    block_on(sync.handle(&asks[..MAX_DEFERRED - 1], &server, Instant::now()));
    assert_eq!(sync.identity_room(), 1);
    block_on(sync.handle(
        &asks[MAX_DEFERRED - 1..MAX_DEFERRED],
        &server,
        Instant::now(),
    ));
    // Full: the check-in asks for no more, so the server keeps the rest
    // queued rather than sending what this agent would have to drop.
    assert_eq!(sync.deferred().len(), MAX_DEFERRED);
    assert_eq!(sync.identity_room(), 0);
    // Every request taken so far is kept, none evicted.
    let kept: BTreeSet<_> = sync.deferred().iter().map(|(h, _)| *h).collect();
    let Command::RequestIdentity { sha256: first, .. } = &asks[0] else {
        unreachable!()
    };
    assert!(kept.contains(first));
    assert!(sync.outbox.knows(&sha(9)));
    // Room comes back as the outbox drains.
    block_on(sync.sync(&server, false)).unwrap();
    block_on(sync.handle(&[], &server, Instant::now()));
    assert_eq!(sync.identity_room(), 1);
}

#[test]
fn a_requested_recomputation_is_uploaded_as_a_refresh() {
    let a = b"MZ a".to_vec();
    let b = b"MZ b".to_vec();
    let (sa, sb) = (repo::content_sha256(&a), repo::content_sha256(&b));
    let mut files = Files::with(r"C:\T\a.exe", &a);
    files.by_path.insert(r"C:\T\b.exe".into(), b);
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), files);
    let ask = |sha256, recompute| Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000003").unwrap(),
        sha256,
        recompute,
    };
    let server = FakeServer::default();
    block_on(sync.handle(&[ask(sa, true), ask(sb, false)], &server, Instant::now()));
    block_on(sync.sync(&server, false)).unwrap();
    assert!(server.held.borrow().contains(&sb));
    assert_eq!(*server.refreshed.borrow(), BTreeSet::from([sa]));
}

#[test]
fn unavailable_hashes_are_offered_again_after_they_age_out() {
    let gone = sha(404);
    let access = Discovering {
        files: Files::default(),
        hashes: vec![gone],
        computed: std::sync::atomic::AtomicUsize::new(0),
    };
    let server = FakeServer::default();
    let mut sync = RepoSync::new(Outbox::new(lib()), FileUploadPolicy::default(), access);
    block_on(sync.sync(&server, false)).unwrap();
    assert!(sync.outbox.knows(&gone));
    for _ in 0..UNAVAILABLE_ROUNDS {
        block_on(sync.sync(&server, false)).unwrap();
    }
    // Aged out on the last round, then offered and found missing again.
    assert_eq!(
        sync.files
            .computed
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    // An explicit offer clears it at once.
    sync.outbox
        .offer(gone, pending(gone, Trigger::FirstExecution));
    assert!(!sync.outbox.is_empty());
}

#[test]
fn a_plain_server_request_keeps_a_pending_recomputed_record() {
    let with_trust = |trust: &str, refresh: bool| {
        let mut r = record(sha(1), r"C:\a.exe");
        r["trust"] = json!(trust);
        let mut p = PendingIdentity::from_record(r, Trigger::ServerRequest, None).unwrap();
        p.refresh = refresh;
        p
    };
    let mut outbox = Outbox::new(lib());
    assert!(outbox.offer(sha(1), with_trust("recomputed", true)));
    assert!(outbox.offer(sha(1), with_trust("cached", false)));
    let waiting = &outbox.pending[&sha(1)];
    assert!(waiting.refresh);
    assert_eq!(
        waiting.record.as_ref().unwrap().0.as_map().get("trust"),
        Some(&json!("recomputed"))
    );
    // A later recomputation still replaces it.
    assert!(outbox.offer(sha(1), with_trust("again", true)));
    assert_eq!(
        outbox.pending[&sha(1)]
            .record
            .as_ref()
            .unwrap()
            .0
            .as_map()
            .get("trust"),
        Some(&json!("again"))
    );
}

/// A transport whose file endpoint is always down.
struct ChunksDown(FakeServer);

impl RepoTransport for ChunksDown {
    async fn have(&self, r: &HaveIdentities) -> Result<HaveReply, SyncError> {
        self.0.have(r).await
    }
    async fn upload(&self, r: &UploadIdentities) -> Result<UploadReply, SyncError> {
        self.0.upload(r).await
    }
    async fn chunk(&self, _: &FileChunk) -> Result<ChunkReply, SyncError> {
        Err(SyncError::Transport("down".into()))
    }
    async fn refused(&self, r: &FileRefused) -> Result<(), SyncError> {
        self.0.refused(r).await
    }
    async fn identity_unavailable(&self, u: &IdentityUnavailable) -> Result<(), SyncError> {
        self.0.identity_unavailable(u).await
    }
}

#[test]
fn a_new_interrupted_request_evicts_the_oldest_not_itself() {
    let body = b"MZ tool".to_vec();
    let s = repo::content_sha256(&body);
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy {
            max_files_per_hour: u32::MAX,
            ..FileUploadPolicy::default()
        },
        Files::with(r"C:\T\t.exe", &body),
    );
    let server = ChunksDown(FakeServer::default());
    let t = Instant::now();
    let with_id = |n: u32| {
        let mut r = request(s, None, 100);
        r.id = Uuid7::from_str(&format!("019a0000-0000-7000-8000-00000002{n:04x}")).unwrap();
        r
    };
    for n in 0..u32::try_from(MAX_INTERRUPTED).unwrap() {
        block_on(sync.upload_file(&with_id(n), &server, t));
    }
    // A new request fails too, then every retry fails again.
    let new = with_id(999);
    block_on(sync.handle(&[Command::UploadFile(new.clone())], &server, t));
    let ids: Vec<_> = sync.interrupted().iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), MAX_INTERRUPTED);
    assert!(ids.contains(&new.id), "the new request lost its slot");
    assert!(!ids.contains(&with_id(0).id), "the oldest was kept");
    assert_eq!(ids.first(), Some(&with_id(1).id));
}

/// File access whose identity lookup misses a set number of times.
struct FlakyIdentity {
    files: Files,
    misses: std::sync::atomic::AtomicUsize,
}

impl FileAccess for FlakyIdentity {
    fn locate(&self, s: &Sha256Hex, h: Option<&str>) -> Option<Located> {
        self.files.locate(s, h)
    }
    fn open(&self, p: &str) -> std::io::Result<Box<dyn OpenedFile>> {
        self.files.open(p)
    }
    fn identity(&self, s: &Sha256Hex, r: bool) -> Option<serde_json::Value> {
        use std::sync::atomic::Ordering::Relaxed;
        // A compare-exchange loop rather than `try_update`, which is not
        // stable on the MSRV (and `fetch_update` is deprecated on the
        // pinned toolchain).
        let mut current = self.misses.load(Relaxed);
        while let Some(next) = current.checked_sub(1) {
            match self
                .misses
                .compare_exchange_weak(current, next, Relaxed, Relaxed)
            {
                Ok(_) => return None,
                Err(actual) => current = actual,
            }
        }
        self.files.identity(s, r)
    }
}

#[test]
fn a_deferred_request_whose_lookup_misses_on_retry_stays_deferred() {
    let a = b"MZ a".to_vec();
    let sa = repo::content_sha256(&a);
    let mut sync = RepoSync::new(
        Outbox::new(lib()).with_max_pending(1),
        FileUploadPolicy::default(),
        FlakyIdentity {
            files: Files::with(r"C:\T\a.exe", &a),
            misses: std::sync::atomic::AtomicUsize::new(0),
        },
    );
    sync.outbox
        .offer(sha(9), pending(sha(9), Trigger::ServerRequest));
    let server = FakeServer::default();
    let ask = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000003").unwrap(),
        sha256: sa,
        recompute: true,
    };
    block_on(sync.handle(std::slice::from_ref(&ask), &server, Instant::now()));
    assert_eq!(sync.deferred(), &[(sa, true)]);
    // The queue drains; the retry's lookup misses (the file is busy).
    block_on(sync.sync(&server, false)).unwrap();
    sync.files
        .misses
        .store(1, std::sync::atomic::Ordering::Relaxed);
    block_on(sync.handle(&[], &server, Instant::now()));
    assert_eq!(sync.deferred(), &[(sa, true)], "the request was lost");
    // The next retry finds it, and the recomputation goes.
    block_on(sync.handle(&[], &server, Instant::now()));
    assert!(sync.deferred().is_empty());
    block_on(sync.sync(&server, false)).unwrap();
    assert!(server.refreshed.borrow().contains(&sa));
    // A request that keeps missing is given up after a bounded number of
    // rounds.
    sync.files
        .misses
        .store(usize::MAX, std::sync::atomic::Ordering::Relaxed);
    block_on(sync.handle(std::slice::from_ref(&ask), &server, Instant::now()));
    for _ in 0..MAX_IDENTITY_MISSES {
        block_on(sync.handle(&[], &server, Instant::now()));
    }
    assert!(sync.deferred().is_empty());
    assert_eq!(
        *server.unavailable.borrow(),
        vec![IdentityUnavailable { sha256: sa }]
    );
}

#[test]
fn recompute_and_plain_requests_in_one_checkin_coalesce_without_double_counting_misses() {
    let a = b"MZ coalesce".to_vec();
    let sa = repo::content_sha256(&a);
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        FlakyIdentity {
            files: Files::with(r"C:\T\a.exe", &a),
            // Miss for the first two rounds, then succeed on the third
            // (`MAX_IDENTITY_MISSES == 3`), proving the duplicate in round 1
            // counted as only one miss.
            misses: std::sync::atomic::AtomicUsize::new(usize::from(MAX_IDENTITY_MISSES - 1)),
        },
    );
    let server = FakeServer::default();
    let recompute = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000010").unwrap(),
        sha256: sa,
        recompute: true,
    };
    let plain = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000011").unwrap(),
        sha256: sa,
        recompute: false,
    };

    // Round 1: recompute request followed by plain request for the same hash,
    // both missing in one check-in.
    block_on(sync.handle(&[recompute, plain], &server, Instant::now()));
    assert_eq!(sync.deferred(), &[(sa, true)]);
    assert!(server.unavailable.borrow().is_empty());

    // Round 2: still missing (miss 2 of 3), stays deferred with recompute=true.
    block_on(sync.handle(&[], &server, Instant::now()));
    assert_eq!(sync.deferred(), &[(sa, true)]);
    assert!(server.unavailable.borrow().is_empty());

    // Round 3: file is back; recomputation succeeds and uploads with refresh=true.
    block_on(sync.handle(&[], &server, Instant::now()));
    assert!(sync.deferred().is_empty());
    block_on(sync.sync(&server, false)).unwrap();
    assert!(server.refreshed.borrow().contains(&sa));
    assert!(server.unavailable.borrow().is_empty());
}

#[test]
fn given_up_identity_reports_unavailable_and_retries_if_offline() {
    let sa = sha(42);
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::default(),
    );
    let server = FakeServer::default();
    server.fail_unavailable.set(true);
    let ask = Command::RequestIdentity {
        id: Uuid7::from_str("019a0000-0000-7000-8000-000000000012").unwrap(),
        sha256: sa,
        recompute: true,
    };

    block_on(sync.handle(std::slice::from_ref(&ask), &server, Instant::now()));
    for _ in 1..MAX_IDENTITY_MISSES {
        assert_eq!(sync.deferred(), &[(sa, true)]);
        block_on(sync.handle(&[], &server, Instant::now()));
    }
    assert!(sync.deferred().is_empty());
    assert!(server.unavailable.borrow().is_empty());
    assert_eq!(
        sync.unreported_unavailable(),
        &[IdentityUnavailable { sha256: sa }]
    );

    // Next round the transport recovers and delivers the report.
    server.fail_unavailable.set(false);
    block_on(sync.handle(&[], &server, Instant::now()));
    assert!(sync.unreported_unavailable().is_empty());
    assert_eq!(
        *server.unavailable.borrow(),
        vec![IdentityUnavailable { sha256: sa }]
    );
}

#[test]
fn collect_diagnostics_command_collects_and_uploads_encrypted_bundle() {
    use palisade_proto::comms::Base64;
    use palisade_proto::comms::repo::DiagnosticsRequest;
    use palisade_proto::support_bundle::{
        MAX_BUNDLE_BYTES, SupportPublicKey, SupportSecretKey, ZipEntry, build_zip,
        open_zip_with_secret_key, read_zip, seal_zip_for_public_key,
    };

    struct StubCollector;
    impl DiagnosticsCollector for StubCollector {
        fn collect(&self, request: &DiagnosticsRequest) -> Result<Vec<u8>, RefusalReason> {
            let zip = build_zip(
                &[
                    ZipEntry {
                        name: "manifest.json".into(),
                        data: br#"{"collector":"stub"}"#.to_vec(),
                    },
                    ZipEntry {
                        name: "logs/agent.log".into(),
                        data: b"INFO started [REDACTED]\n".to_vec(),
                    },
                ],
                1_800_000_000,
                MAX_BUNDLE_BYTES,
            )
            .map_err(|_| RefusalReason::Unreadable)?;
            if let Some(raw) = &request.support_public_key {
                let bytes: [u8; 32] = raw
                    .as_bytes()
                    .try_into()
                    .map_err(|_| RefusalReason::NotAllowed)?;
                let pk = SupportPublicKey::from_bytes(bytes);
                seal_zip_for_public_key(&zip, &pk).map_err(|_| RefusalReason::Unreadable)
            } else {
                Ok(zip)
            }
        }
    }

    let sk = SupportSecretKey::from_bytes([0x5a; 32]);
    let pk = sk.public_key();
    let req_id = Uuid7::from_str("019a0000-0000-7000-8000-000000000099").unwrap();
    let cmd = Command::CollectDiagnostics(DiagnosticsRequest {
        id: req_id,
        include_etl: false,
        etl_duration_s: 60,
        include_policy: false,
        redact_pii: true,
        support_public_key: Some(Base64::new(pk.as_bytes().to_vec()).unwrap()),
        max_size: 4 * 1024 * 1024,
        reason: Text::new("support ticket #42").unwrap(),
        requested_by: Text::new("ops@example.com").unwrap(),
    });

    // Without a collector configured, the agent refuses cleanly.
    let server_unwired = FakeServer::default();
    let mut unwired = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::default(),
    );
    block_on(unwired.handle(std::slice::from_ref(&cmd), &server_unwired, Instant::now()));
    assert_eq!(server_unwired.chunks.get(), 0);
    assert_eq!(
        server_unwired.refused.borrow().as_slice(),
        &[FileRefused {
            request_id: req_id,
            reason: RefusalReason::NotAllowed,
        }]
    );

    // With a collector wired, the encrypted bundle is uploaded via the chunked seam.
    let server = FakeServer::default();
    let mut sync = RepoSync::new(
        Outbox::new(lib()),
        FileUploadPolicy::default(),
        Files::default(),
    );
    sync.set_diagnostics(std::sync::Arc::new(StubCollector));
    block_on(sync.handle(&[cmd], &server, Instant::now()));
    assert!(server.chunks.get() >= 1);
    assert!(server.refused.borrow().is_empty());

    let uploaded = server.bytes.borrow().clone();
    let zip = open_zip_with_secret_key(&uploaded, &sk).unwrap();
    let entries = read_zip(&zip, MAX_BUNDLE_BYTES).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name, "manifest.json");
}
