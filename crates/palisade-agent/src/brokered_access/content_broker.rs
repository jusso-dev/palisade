//! Handle-duplication content broker, PID-reuse verification, strict-expiry
//! teardown, and before/after SHA-256 content-change auditing (#153).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use palisade_core::platform::Clock;
use palisade_policy::brokered_access::{
    ContentDecision, ContentDecisionReason, ContentOperation, ContentPolicy, ContentVerdict,
    DEFAULT_GRANT_TTL_SECONDS, FileAccessRequest, PromptConfig, RegistryAccessRequest,
    evaluate_file_access, evaluate_registry_access, events,
};
use palisade_policy::containment_access::env::{Environment, PathResolver};
use palisade_proto::events::Outcome;
use sha2::{Digest as _, Sha256};

use super::{BrokeredEvent, BrokeredEventSink, PromptDecision, PromptHandler, now_utc_secs};

/// Computes the lower-case hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Minimal Windows file access mask passed to `CreateFileW` + `DuplicateHandle`.
///
/// The broker never requests `GENERIC_ALL`; each bit corresponds strictly to
/// the approved [`ContentOperation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandleAccessMask(u32);

impl HandleAccessMask {
    /// `FILE_READ_DATA | FILE_READ_ATTRIBUTES`
    pub const READ: u32 = 0x0001 | 0x0080;
    /// `FILE_WRITE_DATA | FILE_APPEND_DATA`
    pub const WRITE: u32 = 0x0002 | 0x0004;
    /// `DELETE`
    pub const DELETE: u32 = 0x0001_0000;
    /// `FILE_WRITE_ATTRIBUTES`
    pub const SET_ATTRIBUTES: u32 = 0x0100;

    /// Computes the minimal access mask required for `operation`.
    #[must_use]
    pub const fn for_operation(operation: ContentOperation) -> Self {
        let bits = match operation {
            ContentOperation::Read => Self::READ,
            ContentOperation::Write | ContentOperation::Create => Self::READ | Self::WRITE,
            ContentOperation::Delete => Self::DELETE,
            ContentOperation::RenameMove => Self::DELETE | Self::READ,
            ContentOperation::SetAttributes => Self::SET_ATTRIBUTES,
        };
        Self(bits)
    }

    /// Returns the raw access mask bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Result of sampling a file for SHA-256 content auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileHashSample {
    /// File was read within the configured byte cap and hashed.
    Hashed {
        /// Hex-encoded SHA-256 digest.
        sha256: String,
        /// Exact file length in bytes.
        size_bytes: u64,
    },
    /// File exceeded the configured maximum hash size cap; hashing skipped.
    SkippedTooLarge {
        /// File length in bytes.
        size_bytes: u64,
    },
    /// File did not exist at sample time (normal before `create` or after `delete`).
    NotFound,
}

/// Handle duplicated into a verified controlling process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicatedHandle {
    /// Handle value in the target process's handle table.
    pub target_handle: u64,
    /// Target process PID.
    pub target_pid: u32,
    /// Target process creation timestamp verified before duplication.
    pub target_create_time: u64,
    /// Minimal access mask granted on the handle.
    pub access_mask: HandleAccessMask,
}

/// Failure returned by a [`HandleBrokerBackend`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleBrokerError {
    /// The target `(pid, create_time)` no longer exists or was reused by another process.
    PidMismatch {
        /// Requested PID.
        pid: u32,
        /// Expected process creation time.
        expected_create_time: u64,
    },
    /// File or destination could not be opened or moved.
    Io(String),
    /// Process termination failed.
    TerminateFailed(String),
}

impl fmt::Display for HandleBrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PidMismatch {
                pid,
                expected_create_time,
            } => write!(
                f,
                "process identity mismatch (possible PID reuse) for pid={pid} create_time={expected_create_time}"
            ),
            Self::Io(msg) => write!(f, "broker file I/O error: {msg}"),
            Self::TerminateFailed(msg) => write!(f, "process termination failed: {msg}"),
        }
    }
}

impl std::error::Error for HandleBrokerError {}

/// Narrow OS seam for SYSTEM file opening, handle duplication, hashing, and
/// strict-expiry process teardown.
pub trait HandleBrokerBackend: Send + Sync {
    /// Returns `true` iff a live process exists with the exact `(pid, create_time)` pair.
    fn verify_process(
        &self,
        pid: u32,
        expected_create_time: u64,
    ) -> Result<bool, HandleBrokerError>;

    /// Reads and SHA-256 hashes `path` when its size is at most `max_bytes`.
    fn sample_file_hash(
        &self,
        path: &str,
        max_bytes: u64,
    ) -> Result<FileHashSample, HandleBrokerError>;

    /// Opens `path` as SYSTEM with `access_mask` and duplicates the handle into
    /// `(target_pid, target_create_time)`.
    fn open_and_duplicate_handle(
        &self,
        path: &str,
        access_mask: HandleAccessMask,
        target_pid: u32,
        target_create_time: u64,
    ) -> Result<DuplicatedHandle, HandleBrokerError>;

    /// Performs a brokered rename/move from `src` to `dst`.
    fn perform_rename_move(&self, src: &str, dst: &str) -> Result<(), HandleBrokerError>;

    /// Terminates `(pid, expected_create_time)` after re-verifying process identity.
    fn terminate_process(
        &self,
        pid: u32,
        expected_create_time: u64,
    ) -> Result<(), HandleBrokerError>;
}

/// In-memory [`HandleBrokerBackend`] for unit tests and the simulator.
#[derive(Debug, Default)]
pub struct MockHandleBrokerBackend {
    state: Mutex<MockHandleState>,
}

#[derive(Debug, Default)]
struct MockHandleState {
    /// Active processes mapped `pid -> create_time`.
    processes: BTreeMap<u32, u64>,
    /// Case-folded path -> `(file bytes, optional simulated size override)`.
    files: BTreeMap<String, (Vec<u8>, Option<u64>)>,
    /// Next synthetic duplicated handle value.
    next_handle: u64,
    /// Log of duplicated handles.
    duplicated: Vec<(String, DuplicatedHandle)>,
    /// Log of terminated `(pid, create_time)` pairs.
    terminated: Vec<(u32, u64)>,
}

impl MockHandleBrokerBackend {
    /// Registers or replaces a live process `(pid, create_time)`.
    pub fn register_process(&self, pid: u32, create_time: u64) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .processes
            .insert(pid, create_time);
    }

    /// Removes a process from the active process table.
    pub fn exit_process(&self, pid: u32) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .processes
            .remove(&pid);
    }

    /// Writes `bytes` at `path` in the mock filesystem.
    pub fn write_file(&self, path: &str, bytes: Vec<u8>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .files
            .insert(path.to_ascii_lowercase(), (bytes, None));
    }

    /// Registers a file whose reported length is `simulated_size` (to test the 10 MB hash cap without allocating 11 MB).
    pub fn write_large_file_stub(&self, path: &str, simulated_size: u64) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .files
            .insert(
                path.to_ascii_lowercase(),
                (Vec::new(), Some(simulated_size)),
            );
    }

    /// Returns all duplicated handles recorded.
    #[must_use]
    pub fn duplicated_handles(&self) -> Vec<(String, DuplicatedHandle)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .duplicated
            .clone()
    }

    /// Returns all terminated `(pid, create_time)` pairs.
    #[must_use]
    pub fn terminated_processes(&self) -> Vec<(u32, u64)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .terminated
            .clone()
    }
}

impl HandleBrokerBackend for MockHandleBrokerBackend {
    fn verify_process(
        &self,
        pid: u32,
        expected_create_time: u64,
    ) -> Result<bool, HandleBrokerError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.processes.get(&pid).copied() == Some(expected_create_time))
    }

    fn sample_file_hash(
        &self,
        path: &str,
        max_bytes: u64,
    ) -> Result<FileHashSample, HandleBrokerError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((bytes, size_override)) = guard.files.get(&path.to_ascii_lowercase()) else {
            return Ok(FileHashSample::NotFound);
        };
        let size_bytes =
            size_override.unwrap_or_else(|| u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        if size_bytes > max_bytes {
            return Ok(FileHashSample::SkippedTooLarge { size_bytes });
        }
        Ok(FileHashSample::Hashed {
            sha256: sha256_hex(bytes),
            size_bytes,
        })
    }

    fn open_and_duplicate_handle(
        &self,
        path: &str,
        access_mask: HandleAccessMask,
        target_pid: u32,
        target_create_time: u64,
    ) -> Result<DuplicatedHandle, HandleBrokerError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.processes.get(&target_pid).copied() != Some(target_create_time) {
            return Err(HandleBrokerError::PidMismatch {
                pid: target_pid,
                expected_create_time: target_create_time,
            });
        }
        guard.next_handle = guard.next_handle.saturating_add(4);
        let handle = DuplicatedHandle {
            target_handle: guard.next_handle,
            target_pid,
            target_create_time,
            access_mask,
        };
        guard.duplicated.push((path.to_owned(), handle.clone()));
        Ok(handle)
    }

    fn perform_rename_move(&self, src: &str, dst: &str) -> Result<(), HandleBrokerError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.files.remove(&src.to_ascii_lowercase()) else {
            return Err(HandleBrokerError::Io(format!("source not found: {src}")));
        };
        guard.files.insert(dst.to_ascii_lowercase(), entry);
        Ok(())
    }

    fn terminate_process(
        &self,
        pid: u32,
        expected_create_time: u64,
    ) -> Result<(), HandleBrokerError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.processes.get(&pid).copied() != Some(expected_create_time) {
            return Err(HandleBrokerError::PidMismatch {
                pid,
                expected_create_time,
            });
        }
        guard.processes.remove(&pid);
        guard.terminated.push((pid, expected_create_time));
        Ok(())
    }
}

/// Active handle-duplication grant tracked until completion or expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveContentGrant {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Authorising rule ID.
    pub rule_id: String,
    /// Target controlling process PID.
    pub pid: u32,
    /// Target controlling process creation timestamp.
    pub create_time: u64,
    /// Controlling process image path.
    pub process_image: String,
    /// Canonicalised file path (source path for moves).
    pub path: String,
    /// Canonicalised destination path for `rename_move`.
    pub destination_path: Option<String>,
    /// File operation.
    pub operation: ContentOperation,
    /// Minimal handle access mask granted.
    pub access_mask: HandleAccessMask,
    /// UTC seconds when granted.
    pub granted_at: i64,
    /// UTC seconds when the grant expires.
    pub expires_at: i64,
    /// Whether expiry terminates `(pid, create_time)`.
    pub strict_expiry: bool,
    /// SHA-256 sample captured before the write.
    pub before_hash: FileHashSample,
    /// Maximum file size to hash upon completion.
    pub max_hash_bytes: u64,
}

/// Completed content-change audit record containing before/after SHA-256 hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentAuditRecord {
    /// Grant identifier.
    pub grant_id: String,
    /// Canonicalised path audited (destination path for `rename_move`).
    pub path: String,
    /// Operation performed.
    pub operation: ContentOperation,
    /// Hash sample captured prior to modification.
    pub before_hash: FileHashSample,
    /// Hash sample captured after modification.
    pub after_hash: FileHashSample,
}

/// Outcome of enforcing expiration on one active grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpiryEnforcement {
    /// Grant identifier.
    pub grant_id: String,
    /// Process PID.
    pub pid: u32,
    /// Whether `strict_expiry` terminated the controlling process.
    pub terminated: bool,
    /// Error if termination was attempted and failed (for example, process already exited).
    pub error: Option<String>,
}

/// Error returned by [`ContentBroker::complete_grant`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentBrokerError {
    /// Grant ID is unknown or already completed/expired.
    UnknownGrant(String),
    /// Backend error sampling the post-write hash.
    Backend(HandleBrokerError),
}

impl fmt::Display for ContentBrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownGrant(id) => write!(f, "unknown content grant: {id}"),
            Self::Backend(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ContentBrokerError {}

/// Result of requesting elevated file content access.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentBrokerResult {
    /// Elevated handle was duplicated into `(pid, create_time)` (or rename/move performed).
    Elevated {
        /// Policy decision.
        decision: ContentDecision,
        /// Grant identifier for completion/expiry tracking.
        grant_id: String,
        /// Duplicated handle (for handle-based operations).
        handle: Option<DuplicatedHandle>,
        /// Pre-operation file hash sample.
        before_hash: FileHashSample,
        /// Post-operation file hash sample (populated immediately for `rename_move`).
        after_hash: Option<FileHashSample>,
    },
    /// Operation blocked by rule, executable exclusion, unmatched move destination, or PID reuse.
    Blocked {
        /// Policy decision (or synthetic block when PID reuse was detected).
        decision: ContentDecision,
        /// Optional runtime block reason (such as `"pid_reuse_detected"`).
        runtime_reason: Option<&'static str>,
    },
    /// User cancelled the interactive prompt (#156).
    Cancelled {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// Audited under a `passive` rule.
    Passive {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// No content rule matched; standard OS permissions apply.
    NoMatch {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// Backend failure during handle duplication or rename/move.
    Failed {
        /// Human-readable error message.
        error: String,
    },
}

/// Result of evaluating an optional `registry_access` content request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryBrokerResult {
    /// Elevated registry operation authorised.
    Elevated {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// Blocked by policy or PID reuse.
    Blocked {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// Prompt cancelled by user.
    Cancelled {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// Audited under a `passive` rule.
    Passive {
        /// Policy decision.
        decision: ContentDecision,
    },
    /// No rule matched.
    NoMatch {
        /// Policy decision.
        decision: ContentDecision,
    },
}

/// Endpoint broker for file-level and registry-level elevated content rules (#153).
pub struct ContentBroker<C> {
    policy: ContentPolicy,
    env: Environment,
    resolver: Box<dyn PathResolver + Send + Sync>,
    backend: Arc<dyn HandleBrokerBackend>,
    sink: Arc<dyn BrokeredEventSink>,
    prompt: Option<Arc<dyn PromptHandler>>,
    clock: C,
    active_grants: BTreeMap<String, ActiveContentGrant>,
    next_seq: u64,
}

impl<C: Clock> ContentBroker<C> {
    /// Constructs a new [`ContentBroker`].
    #[must_use]
    pub fn new(
        policy: ContentPolicy,
        env: Environment,
        resolver: Box<dyn PathResolver + Send + Sync>,
        backend: Arc<dyn HandleBrokerBackend>,
        sink: Arc<dyn BrokeredEventSink>,
        prompt: Option<Arc<dyn PromptHandler>>,
        clock: C,
    ) -> Self {
        Self {
            policy,
            env,
            resolver,
            backend,
            sink,
            prompt,
            clock,
            active_grants: BTreeMap::new(),
            next_seq: 0,
        }
    }

    /// Number of currently active (uncompleted, unexpired) handle grants.
    #[must_use]
    pub fn active_grant_count(&self) -> usize {
        self.active_grants.len()
    }

    /// Evaluates and brokers a `file_access` content request.
    pub fn request_file_access(&mut self, req: &FileAccessRequest) -> ContentBrokerResult {
        let now = now_utc_secs(&self.clock);
        let decision = evaluate_file_access(&self.policy, req, &self.env, self.resolver.as_ref());

        match decision.verdict {
            ContentVerdict::NoMatch => ContentBrokerResult::NoMatch { decision },
            ContentVerdict::Block => {
                self.emit_file_event(
                    events::CONTENT_BLOCKED,
                    Outcome::Blocked,
                    now,
                    req,
                    &decision,
                    content_reason_str(decision.reason),
                    None,
                    None,
                    None,
                );
                ContentBrokerResult::Blocked {
                    decision,
                    runtime_reason: None,
                }
            }
            ContentVerdict::Passive => {
                self.emit_file_event(
                    events::CONTENT_ELEVATED,
                    Outcome::Audited,
                    now,
                    req,
                    &decision,
                    "passive",
                    None,
                    None,
                    None,
                );
                ContentBrokerResult::Passive { decision }
            }
            ContentVerdict::PromptAndElevate => {
                let cfg = decision.prompt.clone().unwrap_or_else(|| PromptConfig {
                    message: format!(
                        "Allow {} on {}?",
                        req.operation.as_str(),
                        decision.canonical_path
                    ),
                    require_reason: false,
                    allow_run_as_authoriser: false,
                });
                let resp = self.prompt.as_ref().map_or(PromptDecision::Cancelled, |h| {
                    h.prompt(&decision.canonical_path, &cfg)
                });
                match resp {
                    PromptDecision::Cancelled => {
                        self.emit_file_event(
                            events::CONTENT_CANCELLED,
                            Outcome::Cancelled,
                            now,
                            req,
                            &decision,
                            "user_cancelled",
                            None,
                            None,
                            None,
                        );
                        ContentBrokerResult::Cancelled { decision }
                    }
                    PromptDecision::Approved { reason }
                    | PromptDecision::RunAsAuthoriser { reason, .. } => {
                        self.grant_file_access(req, decision, now, reason.as_deref())
                    }
                }
            }
            ContentVerdict::ElevateAccess => self.grant_file_access(req, decision, now, None),
        }
    }

    fn grant_file_access(
        &mut self,
        req: &FileAccessRequest,
        decision: ContentDecision,
        now: i64,
        user_reason: Option<&str>,
    ) -> ContentBrokerResult {
        // Verify (pid, create_time) to prevent PID-reuse handle duplication.
        match self
            .backend
            .verify_process(req.process.pid, req.process.create_time)
        {
            Ok(true) => {}
            Ok(false) => {
                self.emit_file_event(
                    events::CONTENT_BLOCKED,
                    Outcome::Blocked,
                    now,
                    req,
                    &decision,
                    "pid_reuse_detected",
                    None,
                    None,
                    user_reason,
                );
                return ContentBrokerResult::Blocked {
                    decision,
                    runtime_reason: Some("pid_reuse_detected"),
                };
            }
            Err(e) => {
                return ContentBrokerResult::Failed {
                    error: e.to_string(),
                };
            }
        }

        // Capture before-hash for mutating operations.
        let before_hash = if req.operation.is_mutating() {
            match self
                .backend
                .sample_file_hash(&decision.canonical_path, decision.max_hash_bytes)
            {
                Ok(sample) => sample,
                Err(e) => {
                    return ContentBrokerResult::Failed {
                        error: e.to_string(),
                    };
                }
            }
        } else {
            FileHashSample::NotFound
        };

        self.next_seq = self.next_seq.saturating_add(1);
        let grant_id = format!("content-{now}-{}", self.next_seq);
        let access_mask = HandleAccessMask::for_operation(req.operation);

        if req.operation == ContentOperation::RenameMove {
            let Some(dst) = decision.canonical_destination_path.as_deref() else {
                return ContentBrokerResult::Failed {
                    error: "missing canonical destination path".to_owned(),
                };
            };
            if let Err(e) = self
                .backend
                .perform_rename_move(&decision.canonical_path, dst)
            {
                return ContentBrokerResult::Failed {
                    error: e.to_string(),
                };
            }
            let after_hash = self
                .backend
                .sample_file_hash(dst, decision.max_hash_bytes)
                .unwrap_or(FileHashSample::NotFound);
            self.emit_file_event(
                events::CONTENT_ELEVATED,
                Outcome::Elevated,
                now,
                req,
                &decision,
                "rule_matched",
                Some(&before_hash),
                Some(&after_hash),
                user_reason,
            );
            return ContentBrokerResult::Elevated {
                decision,
                grant_id,
                handle: None,
                before_hash,
                after_hash: Some(after_hash),
            };
        }

        let handle = match self.backend.open_and_duplicate_handle(
            &decision.canonical_path,
            access_mask,
            req.process.pid,
            req.process.create_time,
        ) {
            Ok(h) => h,
            Err(HandleBrokerError::PidMismatch { .. }) => {
                self.emit_file_event(
                    events::CONTENT_BLOCKED,
                    Outcome::Blocked,
                    now,
                    req,
                    &decision,
                    "pid_reuse_detected",
                    Some(&before_hash),
                    None,
                    user_reason,
                );
                return ContentBrokerResult::Blocked {
                    decision,
                    runtime_reason: Some("pid_reuse_detected"),
                };
            }
            Err(e) => {
                return ContentBrokerResult::Failed {
                    error: e.to_string(),
                };
            }
        };

        let ttl = i64::from(
            decision
                .grant_ttl_seconds
                .unwrap_or(DEFAULT_GRANT_TTL_SECONDS),
        );
        let grant = ActiveContentGrant {
            grant_id: grant_id.clone(),
            rule_id: decision.matched_rule_id.clone().unwrap_or_default(),
            pid: req.process.pid,
            create_time: req.process.create_time,
            process_image: req.process.image_path.clone(),
            path: decision.canonical_path.clone(),
            destination_path: decision.canonical_destination_path.clone(),
            operation: req.operation,
            access_mask,
            granted_at: now,
            expires_at: now.saturating_add(ttl),
            strict_expiry: decision.strict_expiry,
            before_hash: before_hash.clone(),
            max_hash_bytes: decision.max_hash_bytes,
        };
        self.active_grants.insert(grant_id.clone(), grant);

        self.emit_file_event(
            events::CONTENT_ELEVATED,
            Outcome::Elevated,
            now,
            req,
            &decision,
            "rule_matched",
            req.operation.is_mutating().then_some(&before_hash),
            None,
            user_reason,
        );

        ContentBrokerResult::Elevated {
            decision,
            grant_id,
            handle: Some(handle),
            before_hash,
            after_hash: None,
        }
    }

    /// Completes an active grant after the controlling process finishes its
    /// write, computing the post-write SHA-256 hash and emitting the completed
    /// `content.elevated` change record.
    ///
    /// # Errors
    ///
    /// Returns [`ContentBrokerError`] if `grant_id` is unknown or hashing fails.
    pub fn complete_grant(
        &mut self,
        grant_id: &str,
    ) -> Result<ContentAuditRecord, ContentBrokerError> {
        let grant = self
            .active_grants
            .remove(grant_id)
            .ok_or_else(|| ContentBrokerError::UnknownGrant(grant_id.to_owned()))?;
        let now = now_utc_secs(&self.clock);
        let audit_path = grant.destination_path.as_deref().unwrap_or(&grant.path);
        let after_hash = self
            .backend
            .sample_file_hash(audit_path, grant.max_hash_bytes)
            .map_err(ContentBrokerError::Backend)?;

        let mut evt = BrokeredEvent::new(events::CONTENT_ELEVATED, Outcome::Elevated, now)
            .with("grant_id", grant.grant_id.clone())
            .with("phase", "completed")
            .with("path", audit_path.to_owned())
            .with("operation", grant.operation.as_str())
            .with("rule_id", grant.rule_id.clone())
            .with("process_image", grant.process_image.clone())
            .with("pid", grant.pid.to_string());
        attach_hash_fields(&mut evt, "before", &grant.before_hash);
        attach_hash_fields(&mut evt, "after", &after_hash);
        self.sink.emit(evt);

        Ok(ContentAuditRecord {
            grant_id: grant.grant_id,
            path: audit_path.to_owned(),
            operation: grant.operation,
            before_hash: grant.before_hash,
            after_hash,
        })
    }

    /// Enforces expiry on all active grants, terminating `(pid, create_time)`
    /// for any expired grant configured with `strict_expiry`.
    pub fn enforce_expirations(&mut self) -> Vec<ExpiryEnforcement> {
        let now = now_utc_secs(&self.clock);
        let expired_ids: Vec<String> = self
            .active_grants
            .iter()
            .filter(|(_, g)| now >= g.expires_at)
            .map(|(id, _)| id.clone())
            .collect();

        let mut results = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(grant) = self.active_grants.remove(&id) {
                let (terminated, error) = if grant.strict_expiry {
                    match self.backend.terminate_process(grant.pid, grant.create_time) {
                        Ok(()) => (true, None),
                        Err(e) => (false, Some(e.to_string())),
                    }
                } else {
                    (false, None)
                };
                results.push(ExpiryEnforcement {
                    grant_id: grant.grant_id,
                    pid: grant.pid,
                    terminated,
                    error,
                });
            }
        }
        results
    }

    /// Evaluates an optional `registry_access` content request, verifying
    /// `(pid, create_time)` and emitting structured content events.
    pub fn request_registry_access(&self, req: &RegistryAccessRequest) -> RegistryBrokerResult {
        let now = now_utc_secs(&self.clock);
        let decision = evaluate_registry_access(&self.policy, req, &self.env);

        match decision.verdict {
            ContentVerdict::NoMatch => RegistryBrokerResult::NoMatch { decision },
            ContentVerdict::Block => {
                self.emit_registry_event(
                    events::CONTENT_BLOCKED,
                    Outcome::Blocked,
                    now,
                    req,
                    &decision,
                    "rule_matched",
                );
                RegistryBrokerResult::Blocked { decision }
            }
            ContentVerdict::Passive => {
                self.emit_registry_event(
                    events::CONTENT_ELEVATED,
                    Outcome::Audited,
                    now,
                    req,
                    &decision,
                    "passive",
                );
                RegistryBrokerResult::Passive { decision }
            }
            ContentVerdict::PromptAndElevate => {
                let cfg = decision.prompt.clone().unwrap_or_else(|| PromptConfig {
                    message: format!(
                        "Allow {} on {}?",
                        req.operation.as_str(),
                        decision.canonical_path
                    ),
                    require_reason: false,
                    allow_run_as_authoriser: false,
                });
                let resp = self.prompt.as_ref().map_or(PromptDecision::Cancelled, |h| {
                    h.prompt(&decision.canonical_path, &cfg)
                });
                if matches!(resp, PromptDecision::Cancelled) {
                    self.emit_registry_event(
                        events::CONTENT_CANCELLED,
                        Outcome::Cancelled,
                        now,
                        req,
                        &decision,
                        "user_cancelled",
                    );
                    return RegistryBrokerResult::Cancelled { decision };
                }
                self.verify_and_elevate_registry(req, decision, now)
            }
            ContentVerdict::ElevateAccess => self.verify_and_elevate_registry(req, decision, now),
        }
    }

    fn verify_and_elevate_registry(
        &self,
        req: &RegistryAccessRequest,
        decision: ContentDecision,
        now: i64,
    ) -> RegistryBrokerResult {
        let ok = self
            .backend
            .verify_process(req.process.pid, req.process.create_time)
            .unwrap_or(false);
        if !ok {
            self.emit_registry_event(
                events::CONTENT_BLOCKED,
                Outcome::Blocked,
                now,
                req,
                &decision,
                "pid_reuse_detected",
            );
            return RegistryBrokerResult::Blocked { decision };
        }
        self.emit_registry_event(
            events::CONTENT_ELEVATED,
            Outcome::Elevated,
            now,
            req,
            &decision,
            "rule_matched",
        );
        RegistryBrokerResult::Elevated { decision }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_file_event(
        &self,
        event_type: &'static str,
        outcome: Outcome,
        at: i64,
        req: &FileAccessRequest,
        decision: &ContentDecision,
        reason: &'static str,
        before_hash: Option<&FileHashSample>,
        after_hash: Option<&FileHashSample>,
        user_reason: Option<&str>,
    ) {
        let mut evt = BrokeredEvent::new(event_type, outcome, at)
            .with("path", decision.canonical_path.clone())
            .with("operation", req.operation.as_str())
            .with("reason", reason)
            .with("process_image", req.process.image_path.clone())
            .with("pid", req.process.pid.to_string())
            .with_opt("rule_id", decision.matched_rule_id.clone())
            .with_opt("destination_rule_id", decision.destination_rule_id.clone())
            .with_opt(
                "destination_path",
                decision.canonical_destination_path.clone(),
            )
            .with_opt("user_sid", req.user_sid.clone())
            .with_opt("user_reason", user_reason.map(str::to_owned));
        if let Some(h) = before_hash {
            attach_hash_fields(&mut evt, "before", h);
        }
        if let Some(h) = after_hash {
            attach_hash_fields(&mut evt, "after", h);
        }
        self.sink.emit(evt);
    }

    fn emit_registry_event(
        &self,
        event_type: &'static str,
        outcome: Outcome,
        at: i64,
        req: &RegistryAccessRequest,
        decision: &ContentDecision,
        reason: &'static str,
    ) {
        let evt = BrokeredEvent::new(event_type, outcome, at)
            .with("registry_key", decision.canonical_path.clone())
            .with("operation", req.operation.as_str())
            .with("reason", reason)
            .with("process_image", req.process.image_path.clone())
            .with("pid", req.process.pid.to_string())
            .with_opt("value_name", req.value_name.clone())
            .with_opt("rule_id", decision.matched_rule_id.clone());
        self.sink.emit(evt);
    }
}

fn attach_hash_fields(evt: &mut BrokeredEvent, prefix: &str, sample: &FileHashSample) {
    let (sha_key, skip_key) = if prefix == "before" {
        ("before_sha256", "before_hash_skipped")
    } else {
        ("after_sha256", "after_hash_skipped")
    };
    match sample {
        FileHashSample::Hashed { sha256, .. } => {
            evt.fields.insert(sha_key, sha256.clone());
        }
        FileHashSample::SkippedTooLarge { size_bytes } => {
            evt.fields
                .insert(skip_key, format!("exceeds_limit:{size_bytes}"));
        }
        FileHashSample::NotFound => {}
    }
}

const fn content_reason_str(reason: ContentDecisionReason) -> &'static str {
    match reason {
        ContentDecisionReason::ExecutableContentRefused => "executable_content_refused",
        ContentDecisionReason::MoveMissingDestination => "move_missing_destination",
        ContentDecisionReason::MoveDestinationUnmatched => "move_destination_unmatched",
        ContentDecisionReason::MoveDestinationBlocked => "move_destination_blocked",
        ContentDecisionReason::RuleMatched => "rule_matched",
        ContentDecisionReason::NoRuleMatched => "no_rule_matched",
    }
}
