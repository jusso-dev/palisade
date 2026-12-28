//! Versioned local IPC dispatcher (`\\.\pipe\palisade.agent.v1`, #56, #67, #220).
//!
//! All privilege checks stay in the service: the 3-tier [`AccessTier`] model
//! (`Interactive`, `Admin`, `System`) is enforced per verb, `ConfigShow`
//! additionally enforces `tamper.config_read_level`, and every mutating admin
//! command requires break-glass / local admin code authorisation (#222) and
//! emits a structured audit record (#67).
#![forbid(unsafe_code)]

use palisade_proto::comms::health::{CheckStatus, MAX_HEALTH_ITEMS};
use palisade_proto::local::{
    AccessTier, AuthDecision, CallerIdentity, FrameError, IpcTamperLevel, MAX_FRAME, Outcome,
    PROTOCOL_VERSION, Reply, Request, Row, UnlockOperation,
};

use crate::{lifecycle::AgentState, supervisor::HealthReport};

pub(crate) mod mutation;
#[cfg(windows)]
pub(crate) mod windows;

type ReportHandler<'a> = Box<dyn FnOnce() -> Option<HealthReport> + 'a>;
type ConfigShowHandler<'a> = Box<dyn FnOnce(AccessTier) -> Result<String, Outcome> + 'a>;
type UnlockHandler<'a> = Box<dyn FnOnce(UnlockOperation, &str) -> Result<String, Outcome> + 'a>;
type TamperLevelHandler<'a> = Box<dyn FnOnce(IpcTamperLevel, &str) -> Result<String, Outcome> + 'a>;
type DiagnosticsHandler<'a> = Box<dyn FnOnce() -> Result<String, Outcome> + 'a>;
type MutationAuthHandler<'a> =
    Box<dyn FnOnce(&Request, CallerIdentity, &str) -> Result<(), Outcome> + 'a>;
type AdminActionHandler<'a> = Box<dyn FnOnce(&Request) -> Result<String, Outcome> + 'a>;
type AuditHandler<'a> = Box<dyn FnOnce(AdminAuditRecord) + 'a>;

/// Structured audit record emitted for every mutating local IPC command (#67).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AdminAuditRecord {
    /// Stable verb name.
    pub verb: &'static str,
    /// Verified OS privilege tier of the caller.
    pub tier: AccessTier,
    /// Whether the verb mutates agent state.
    pub mutating: bool,
    /// Final IPC dispatch outcome.
    pub outcome: Outcome,
}

/// Maximum concurrent local IPC client handlers across all privilege tiers.
#[cfg(any(windows, test))]
pub(crate) const MAX_CONCURRENT_IPC: usize = 8;

/// Maximum concurrent local IPC handlers that unprivileged `Interactive`
/// callers may occupy simultaneously (leaving 6 slots reserved for `Admin`
/// and `System` callers such as `pal agent unlock` and `palisade-updater`).
#[cfg(any(windows, test))]
pub(crate) const MAX_INTERACTIVE_IPC_SLOTS: usize = 2;

/// Maximum combined `Interactive + Admin` concurrent handlers (leaving at
/// least 2 slots strictly reserved for `System` callers).
#[cfg(any(windows, test))]
pub(crate) const MAX_NON_SYSTEM_IPC_SLOTS: usize = 6;

/// Maximum time to wait for a client to consume the reply frame and close the
/// pipe after the reply has been written.
#[cfg(windows)]
pub(crate) const IPC_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);

/// Maximum in-memory buffer size for IPC `Request::Identity` file inspection
/// (16 MiB instead of the 512 MiB default, streaming larger files safely).
pub(crate) const IPC_IDENTITY_MAX_IN_MEMORY: u64 = 16 * 1024 * 1024;

/// Maximum concurrent blocking `Request::Identity` jobs executing at once.
pub(crate) const MAX_CONCURRENT_IDENTITY_JOBS: usize = 2;

static ACTIVE_IDENTITY_JOBS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct IdentityJobPermit;

impl IdentityJobPermit {
    fn try_acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let mut cur = ACTIVE_IDENTITY_JOBS.load(Ordering::Acquire);
        loop {
            if cur >= MAX_CONCURRENT_IDENTITY_JOBS {
                return None;
            }
            match ACTIVE_IDENTITY_JOBS.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for IdentityJobPermit {
    fn drop(&mut self) {
        ACTIVE_IDENTITY_JOBS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct SlotCounts {
    interactive: usize,
    admin: usize,
    system: usize,
}

#[cfg(any(windows, test))]
impl SlotCounts {
    const fn total(&self) -> usize {
        self.interactive + self.admin + self.system
    }
}

/// Tiered concurrent slot pool for local IPC connections.
///
/// Guarantees that unprivileged `Interactive` users cannot occupy all handler
/// slots and starve elevated `Admin` (`pal agent unlock`) or `System`
/// (`palisade-updater`) callers.
#[cfg(any(windows, test))]
#[derive(Default)]
pub(crate) struct IpcSlotPool(std::sync::Mutex<SlotCounts>);

/// RAII lease releasing a slot from [`IpcSlotPool`] when dropped (including on
/// handler timeout cancellation).
#[cfg(any(windows, test))]
pub(crate) struct IpcSlotGuard {
    pool: std::sync::Arc<IpcSlotPool>,
    tier: AccessTier,
}

#[cfg(any(windows, test))]
impl Drop for IpcSlotGuard {
    fn drop(&mut self) {
        let mut counts = self
            .pool
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.tier {
            AccessTier::Interactive => counts.interactive = counts.interactive.saturating_sub(1),
            AccessTier::Admin => counts.admin = counts.admin.saturating_sub(1),
            AccessTier::System => counts.system = counts.system.saturating_sub(1),
        }
    }
}

#[cfg(any(windows, test))]
impl IpcSlotPool {
    pub(crate) fn try_acquire(
        self: &std::sync::Arc<Self>,
        tier: AccessTier,
    ) -> Option<IpcSlotGuard> {
        let mut counts = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if counts.total() >= MAX_CONCURRENT_IPC {
            return None;
        }
        match tier {
            AccessTier::Interactive => {
                if counts.interactive >= MAX_INTERACTIVE_IPC_SLOTS {
                    return None;
                }
                counts.interactive += 1;
            }
            AccessTier::Admin => {
                if counts.interactive + counts.admin >= MAX_NON_SYSTEM_IPC_SLOTS {
                    return None;
                }
                counts.admin += 1;
            }
            AccessTier::System => {
                counts.system += 1;
            }
        }
        Some(IpcSlotGuard {
            pool: std::sync::Arc::clone(self),
            tier,
        })
    }
}

/// Per-SID rate limiter (two requests per 500 ms per SID) with separate tables
/// for unprivileged `Interactive` callers vs privileged `Admin`/`System`
/// callers so interactive floods cannot fill the table and lock out admins.
#[cfg(any(windows, test))]
#[derive(Default)]
pub(crate) struct IpcRateLimit {
    interactive: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, u8)>>,
    privileged: std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, u8)>>,
}

#[cfg(any(windows, test))]
impl IpcRateLimit {
    const WINDOW: std::time::Duration = std::time::Duration::from_millis(500);
    const MAX_TABLE_ENTRIES: usize = 128;
    const MAX_REQUESTS_PER_WINDOW: u8 = 2;

    pub(crate) fn admit(&self, tier: AccessTier, sid: &str) -> bool {
        self.admit_at(tier, sid, std::time::Instant::now())
    }

    pub(crate) fn admit_at(&self, tier: AccessTier, sid: &str, now: std::time::Instant) -> bool {
        let table = match tier {
            AccessTier::Interactive => &self.interactive,
            AccessTier::Admin | AccessTier::System => &self.privileged,
        };
        let Ok(mut entries) = table.lock() else {
            return false;
        };
        entries.retain(|_, (seen, _)| now.saturating_duration_since(*seen) < Self::WINDOW);
        if entries.len() >= Self::MAX_TABLE_ENTRIES && !entries.contains_key(sid) {
            return false;
        }
        let (_, count) = entries.entry(sid.to_owned()).or_insert((now, 0));
        if *count >= Self::MAX_REQUESTS_PER_WINDOW {
            return false;
        }
        *count += 1;
        true
    }
}

fn is_windows_dos_device_name(segment: &str) -> bool {
    let trimmed = segment.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a client-supplied filesystem path before any filesystem metadata
/// or file-open call under the service account (`LocalSystem`), blocking UNC
/// coercion (`\\server\share`), Win32/NT device namespaces (`\\?\`, `\\.\`,
/// `\??\`), DOS device names, alternate data streams, path traversal (`..`),
/// and relative paths.
pub(crate) fn validate_identity_path_syntax(path: &str) -> Result<(), Outcome> {
    if path.is_empty()
        || path.len() > 4096
        || path.trim() != path
        || path.chars().any(char::is_control)
    {
        return Err(Outcome::InvalidRequest);
    }
    if path.starts_with(r"\\")
        || path.starts_with("//")
        || path.starts_with(r"\/")
        || path.starts_with(r"/\")
        || path.starts_with(r"\??\")
        || path.starts_with("/??/")
    {
        return Err(Outcome::InvalidRequest);
    }
    let bytes = path.as_bytes();
    let has_drive_prefix = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');

    #[cfg(windows)]
    if !has_drive_prefix {
        return Err(Outcome::InvalidRequest);
    }
    #[cfg(not(windows))]
    if !has_drive_prefix && !std::path::Path::new(path).is_absolute() {
        return Err(Outcome::InvalidRequest);
    }

    // Reject colons outside an initial Windows drive prefix (`C:\...`), which
    // prevents NTFS alternate data streams (`foo.exe:stream`) and malformed
    // drive-relative paths (`C:foo.exe`).
    let rest = if has_drive_prefix { &path[2..] } else { path };
    if rest.contains(':') {
        return Err(Outcome::InvalidRequest);
    }

    for seg in rest.split(['\\', '/']) {
        if seg == ".." || is_windows_dos_device_name(seg) {
            return Err(Outcome::InvalidRequest);
        }
    }
    Ok(())
}

/// Opens a validated local regular file for `Request::Identity` without
/// following symlinks or Windows reparse points (including ancestor junctions
/// on Windows, closing NTFS-junction UNC coercion and TOCTOU races).
fn open_safe_identity_file(path: &str) -> Result<std::fs::File, Outcome> {
    validate_identity_path_syntax(path)?;
    let target = std::path::Path::new(path);

    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};

        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const SHARE_ALL: u32 = 0x0000_0007;

        // Walk ancestor directories from the drive root downward before
        // touching the leaf so a user-created NTFS junction pointing to
        // `\\attacker\share` is caught before Windows traverses it.
        let mut prefix = std::path::PathBuf::new();
        let mut leaf_is_file = false;
        for comp in target.components() {
            prefix.push(comp.as_os_str());
            if matches!(
                comp,
                std::path::Component::Prefix(_) | std::path::Component::RootDir
            ) {
                continue;
            }
            let meta = std::fs::symlink_metadata(&prefix).map_err(|_| Outcome::Unavailable)?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(Outcome::InvalidRequest);
            }
            leaf_is_file = meta.is_file();
        }
        if !leaf_is_file {
            return Err(Outcome::InvalidRequest);
        }

        let file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(target)
            .map_err(|_| Outcome::Unavailable)?;
        let meta = file.metadata().map_err(|_| Outcome::Unavailable)?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
            return Err(Outcome::InvalidRequest);
        }
        Ok(file)
    }

    #[cfg(not(windows))]
    {
        let meta = std::fs::symlink_metadata(target).map_err(|_| Outcome::Unavailable)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(Outcome::InvalidRequest);
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(target).map_err(|_e| {
            #[cfg(unix)]
            if _e.raw_os_error() == Some(libc::ELOOP) {
                return Outcome::InvalidRequest;
            }
            Outcome::Unavailable
        })?;
        let opened_meta = file.metadata().map_err(|_| Outcome::Unavailable)?;
        if !opened_meta.is_file() {
            return Err(Outcome::InvalidRequest);
        }
        Ok(file)
    }
}

/// Platform-independent callbacks for dispatching local IPC verbs.
pub(crate) struct DispatchHooks<'a> {
    pub report: ReportHandler<'a>,
    pub config_show: ConfigShowHandler<'a>,
    pub unlock: UnlockHandler<'a>,
    pub set_tamper_level: TamperLevelHandler<'a>,
    pub collect_diagnostics: DiagnosticsHandler<'a>,
    /// Validates admin/break-glass authorisation for mutating `#67` verbs (#222).
    pub authorize_mutation: MutationAuthHandler<'a>,
    /// Handles read-only and mutating `#67` structured JSON verbs.
    pub admin_action: AdminActionHandler<'a>,
    /// Receives a structured audit record for every mutating command attempt.
    pub audit: AuditHandler<'a>,
}

/// Reads one length-prefixed versioned request frame, refusing zero or
/// oversized lengths before allocating a payload buffer.
pub(crate) async fn read_request(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<Result<Request, FrameError>> {
    use tokio::io::AsyncReadExt;
    let raw_len = stream.read_u32_le().await?;
    let len = usize::try_from(raw_len).unwrap_or(usize::MAX);
    if len == 0 || len > MAX_FRAME {
        return Ok(Err(FrameError::InvalidLength(len)));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Request::decode(&payload))
}

pub(crate) fn empty(outcome: Outcome) -> Reply {
    Reply::empty(outcome)
}

pub(crate) fn frame_error_reply(err: &FrameError) -> Reply {
    match err {
        FrameError::UnsupportedVersion(_) => empty(Outcome::UnsupportedVersion),
        FrameError::InvalidLength(_)
        | FrameError::Truncated
        | FrameError::Malformed
        | FrameError::InvalidRequest => empty(Outcome::InvalidRequest),
    }
}

fn emit_audit(audit: AuditHandler<'_>, verb: &'static str, tier: AccessTier, outcome: Outcome) {
    tracing::info!(
        event = "admin.ipc.command",
        verb,
        ?tier,
        ?outcome,
        "local admin mutating command audited"
    );
    audit(AdminAuditRecord {
        verb,
        tier,
        mutating: true,
        outcome,
    });
}

pub(crate) fn dispatch(
    request: &Request,
    caller: CallerIdentity,
    hooks: DispatchHooks<'_>,
) -> Reply {
    match request.authorize(caller) {
        AuthDecision::Allowed => {}
        AuthDecision::Reconnect => return empty(Outcome::Reconnect),
        AuthDecision::Denied => {
            if request.is_mutating() {
                emit_audit(
                    hooks.audit,
                    request.verb_name(),
                    caller.tier,
                    Outcome::Denied,
                );
            }
            return empty(Outcome::Denied);
        }
    }

    match request {
        Request::Status | Request::Subsystems => {
            let Some(report) = (hooks.report)() else {
                return empty(Outcome::Unavailable);
            };
            // Display for Degraded and FailSafe includes free text. Keep it off the pipe.
            let state = match report.state {
                AgentState::Degraded(_) => "degraded",
                AgentState::FailSafe(_) => "fail_safe",
                AgentState::Running => "running",
                AgentState::Starting => "starting",
                AgentState::Enrolling => "enrolling",
                AgentState::Stopped => "stopped",
                AgentState::Stopping => "stopping",
                AgentState::Updating => "updating",
                AgentState::SafeMode => "safe_mode",
            };
            let mut reply = empty(Outcome::Ok);
            reply.state = state.into();
            if *request == Request::Subsystems {
                for row in report.subsystems.iter().take(MAX_HEALTH_ITEMS) {
                    let status = match crate::health::check_status(row).0 {
                        CheckStatus::Ok => "ok",
                        CheckStatus::Warn => "warn",
                        CheckStatus::Fail => "fail",
                    };
                    reply.subsystems.push(Row {
                        name: row.name.into(),
                        status: status.into(),
                        restarts: row.restarts,
                    });
                }
            }
            reply
        }
        Request::ConfigShow => match (hooks.config_show)(caller.tier) {
            Ok(config_text) => Reply {
                outcome: Outcome::Ok as i32,
                version: PROTOCOL_VERSION,
                config_text,
                ..Reply::default()
            },
            Err(outcome) => empty(outcome),
        },
        Request::Unlock { operation, token } => {
            let res = (hooks.unlock)(*operation, token);
            let outcome = if res.is_ok() {
                Outcome::Ok
            } else {
                res.as_ref().err().copied().unwrap_or(Outcome::Denied)
            };
            emit_audit(hooks.audit, request.verb_name(), caller.tier, outcome);
            match res {
                Ok(detail) => Reply {
                    outcome: Outcome::Ok as i32,
                    version: PROTOCOL_VERSION,
                    detail,
                    ..Reply::default()
                },
                Err(outcome) => empty(outcome),
            }
        }
        Request::SetTamperLevel { level, reason } => {
            let res = (hooks.set_tamper_level)(*level, reason);
            let outcome = if res.is_ok() {
                Outcome::Ok
            } else {
                res.as_ref().err().copied().unwrap_or(Outcome::Denied)
            };
            emit_audit(hooks.audit, request.verb_name(), caller.tier, outcome);
            match res {
                Ok(detail) => Reply {
                    outcome: Outcome::Ok as i32,
                    version: PROTOCOL_VERSION,
                    detail,
                    ..Reply::default()
                },
                Err(outcome) => empty(outcome),
            }
        }
        Request::CollectDiagnostics => match (hooks.collect_diagnostics)() {
            Ok(detail) => Reply {
                outcome: Outcome::Ok as i32,
                version: PROTOCOL_VERSION,
                detail,
                ..Reply::default()
            },
            Err(outcome) => empty(outcome),
        },
        req if req.uses_json_payload() => {
            if let Some(auth_code) = req.mutation_auth_code() {
                if let Err(outcome) = (hooks.authorize_mutation)(req, caller, auth_code) {
                    emit_audit(hooks.audit, req.verb_name(), caller.tier, outcome);
                    return empty(outcome);
                }
                let res = (hooks.admin_action)(req);
                let outcome = match &res {
                    Ok(_) => Outcome::Ok,
                    Err(o) => *o,
                };
                emit_audit(hooks.audit, req.verb_name(), caller.tier, outcome);
                match res {
                    Ok(payload_json) => Reply::json_ok(payload_json),
                    Err(outcome) => empty(outcome),
                }
            } else {
                match (hooks.admin_action)(req) {
                    Ok(payload_json) => Reply::json_ok(payload_json),
                    Err(outcome) => empty(outcome),
                }
            }
        }
        _ => empty(Outcome::InvalidRequest),
    }
}

/// Outcome reported by a cache flush hook (`palctl cache flush`, #67).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CacheFlushReport {
    /// Whether hash / file-identity caches were flushed.
    pub hash_flushed: bool,
    /// Whether catalog caches were flushed.
    pub catalog_flushed: bool,
    /// Number of cache files or entries cleared.
    pub cleared_items: u64,
}

type CommsStatusHook =
    std::sync::Arc<dyn Fn() -> crate::comms::subsystem::CommsStatusSnapshot + Send + Sync>;
type ProcessSnapshotHook = std::sync::Arc<
    dyn Fn(bool) -> Option<Vec<crate::telemetry::tree::ProcessSnapshot>> + Send + Sync,
>;
type CacheFlushHook = std::sync::Arc<dyn Fn(bool, bool) -> CacheFlushReport + Send + Sync>;
type ServiceRestartHook = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;
type GroupsRefreshHook = std::sync::Arc<dyn Fn() -> Result<usize, String> + Send + Sync>;

/// Live subsystem handles wired into local admin IPC dispatch (#67).
#[derive(Clone, Default)]
pub(crate) struct AdminRuntime {
    pub data_dir: Option<std::path::PathBuf>,
    pub policy_cache: Option<std::sync::Arc<crate::policy_cache::PolicyCache>>,
    pub inventory: Option<std::sync::Arc<crate::inventory::subsystem::InventorySubsystem>>,
    pub inventory_files: Option<crate::inventory::files::InventoryFiles>,
    pub nudge: Option<std::sync::Arc<tokio::sync::Notify>>,
    pub comms_status: Option<CommsStatusHook>,
    pub processes: Option<ProcessSnapshotHook>,
    pub on_groups_refresh: Option<GroupsRefreshHook>,
    #[cfg(test)]
    pub group_cache:
        Option<std::sync::Arc<std::sync::Mutex<crate::policy_cache::group_cache::GroupCache>>>,
    pub intake: Option<crate::pipeline::intake::Intake>,
    pub config: Option<crate::config::LoadedConfig>,
    pub on_cache_flush: Option<CacheFlushHook>,
    pub on_service_restart: Option<ServiceRestartHook>,
}

/// Durable fallback JSONL file name used if the in-memory priority event
/// intake queue is full or closed when recording a mutating admin IPC action.
const ADMIN_AUDIT_FALLBACK_FILE: &str = "admin-audit-fallback.jsonl";

impl AdminRuntime {
    #[cfg(test)]
    pub(crate) fn with_data_dir(data_dir: Option<&std::path::Path>) -> Self {
        Self {
            data_dir: data_dir.map(std::path::Path::to_path_buf),
            ..Self::default()
        }
    }

    pub(crate) fn record_audit(&self, record: AdminAuditRecord) {
        let now = crate::policy_cache::clamp_now(&crate::platform::SystemClock);
        let accepted = self.intake.as_ref().is_some_and(|intake| {
            intake.record_admin_action(record.verb, record.tier, record.outcome, now)
        });
        if accepted {
            return;
        }
        // Durable fallback so a full/closed intake queue never silently drops
        // a canonical admin.action audit record (#67).
        if let Some(dir) = &self.data_dir {
            let line = serde_json::json!({
                "timestamp_us": now.unix_micros(),
                "event_type": "admin.action",
                "verb": record.verb,
                "tier": format!("{:?}", record.tier),
                "outcome": format!("{:?}", record.outcome),
            })
            .to_string();
            let path = dir.join(ADMIN_AUDIT_FALLBACK_FILE);
            if let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                use std::io::Write as _;
                let _ = writeln!(file, "{line}");
                let _ = file.sync_data();
            } else {
                tracing::error!(
                    verb = record.verb,
                    path = %path.display(),
                    "failed to persist admin.action audit fallback after intake refusal"
                );
            }
        }
    }
}

/// Flushes the caches the agent decides from, for `cache flush`. File hashes
/// and catalogue results share one identity cache, and the policy's decisions
/// were made from it, so either flag empties both.
#[cfg(any(windows, test))]
pub(crate) fn cache_flush_hook(
    evaluator: std::sync::Arc<crate::telemetry::eval::ExecutionEvaluator>,
    policy: std::sync::Arc<crate::policy_cache::PolicyCache>,
) -> CacheFlushHook {
    std::sync::Arc::new(move |hash, catalog| {
        let mut report = CacheFlushReport::default();
        if hash || catalog {
            report.hash_flushed = hash;
            report.catalog_flushed = catalog;
            let (_, _, identities) = evaluator.cache_stats();
            report.cleared_items = u64::try_from(identities).unwrap_or(u64::MAX);
            evaluator.invalidate_identity_cache();
            policy.shrink_caches();
        }
        report
    })
}

fn parse_consistency_level(level: u32) -> crate::inventory::consistency::ConsistencyLevel {
    use crate::inventory::consistency::ConsistencyLevel;
    match level {
        0 => ConsistencyLevel::Level0,
        1 => ConsistencyLevel::Level1,
        2 => ConsistencyLevel::Level2,
        3 => ConsistencyLevel::Level3,
        _ => ConsistencyLevel::Level1,
    }
}

fn flush_on_disk_caches(
    data_dir: Option<&std::path::Path>,
    hash: bool,
    catalog: bool,
) -> CacheFlushReport {
    let mut report = CacheFlushReport::default();
    let Some(dir) = data_dir else {
        return report;
    };
    if hash {
        report.hash_flushed = true;
        for name in [
            "hash-cache.sqlite3",
            "hash-cache.sqlite3-wal",
            "hash-cache.sqlite3-shm",
            "fileid-cache.db",
        ] {
            let path = dir.join(name);
            if path.is_file() && std::fs::remove_file(&path).is_ok() {
                report.cleared_items = report.cleared_items.saturating_add(1);
            }
        }
    }
    if catalog {
        report.catalog_flushed = true;
        for name in ["catalog-cache.sqlite3", "catalog-cache.json"] {
            let path = dir.join(name);
            if path.is_file() && std::fs::remove_file(&path).is_ok() {
                report.cleared_items = report.cleared_items.saturating_add(1);
            }
        }
    }
    report
}

/// Default handler for `#67` structured JSON IPC admin verbs for portable tests.
#[cfg(test)]
pub(crate) fn handle_admin_action(
    request: &Request,
    data_dir: Option<&std::path::Path>,
) -> Result<String, Outcome> {
    handle_admin_action_with_runtime(request, &AdminRuntime::with_data_dir(data_dir))
}

/// Live handler for `#67` structured JSON IPC admin verbs backed by
/// [`AdminRuntime`].
pub(crate) fn handle_admin_action_with_runtime(
    request: &Request,
    runtime: &AdminRuntime,
) -> Result<String, Outcome> {
    let data_dir = runtime.data_dir.as_deref();
    match request {
        Request::Version => Ok(serde_json::json!({
            "agent": env!("CARGO_PKG_VERSION"),
            "event_schema": palisade_proto::events::CURRENT.to_string(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        })
        .to_string()),
        Request::Selftest => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let cache = runtime.policy_cache.clone().or_else(|| {
                crate::admin::open_local_policy_cache(data_dir, now)
                    .ok()
                    .map(std::sync::Arc::new)
            });
            let probe = crate::health::selftest::LocalSelftestProbe::offline(
                cache,
                data_dir.map(std::path::Path::to_path_buf),
                std::env::var("PALISADE_SERVER").ok(),
            );
            let report = crate::health::selftest::run(&probe, &clock);
            report.render_json().map_err(|_| Outcome::Unavailable)
        }
        Request::PolicyShow {
            rules,
            version_only,
        } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let owned_cache;
            let cache = if let Some(live) = runtime.policy_cache.as_deref() {
                live
            } else {
                owned_cache = crate::admin::open_local_policy_cache(data_dir, now)
                    .map_err(|_| Outcome::Unavailable)?;
                &owned_cache
            };
            let status = cache.status(now);
            let active = cache.current();
            let mut payload = serde_json::json!({
                "version": active.policy_version(),
                "bundle_sha256": active.bundle_sha256().map(|h| h.to_string()),
                "mode": format!("{:?}", status.mode),
                "stale": status.staleness.is_some_and(|s| s.is_stale()),
                "pending_version": status.pending_version,
            });
            if !version_only && *rules {
                let doc = active.policy();
                let rule_sets = doc.policy().document().policy.rule_sets.len();
                let rule_count: usize = doc
                    .policy()
                    .document()
                    .rule_sets
                    .iter()
                    .map(|rs| rs.rules.len())
                    .sum();
                payload["rule_set_count"] = serde_json::json!(rule_sets);
                payload["rule_count"] = serde_json::json!(rule_count);
            }
            Ok(payload.to_string())
        }
        Request::PolicyHistory => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let owned_cache;
            let cache = if let Some(live) = runtime.policy_cache.as_deref() {
                live
            } else {
                owned_cache = crate::admin::open_local_policy_cache(data_dir, now)
                    .map_err(|_| Outcome::Unavailable)?;
                &owned_cache
            };
            let status = cache.status(now);
            Ok(serde_json::json!({
                "active_version": cache.current().policy_version(),
                "load": format!("{:?}", status.load),
                "pending_version": status.pending_version,
                "last_rejection": status.last_rejection.map(|r| format!("{r:?}")),
            })
            .to_string())
        }
        Request::InventoryStats => {
            let collector = crate::admin::bundle_collect::LocalPlatformCollector {
                data_dir: data_dir.map(std::path::Path::to_path_buf),
                policy_cache: runtime.policy_cache.clone(),
            };
            let stats = crate::admin::bundle_collect::PlatformCollector::store_stats(&collector)
                .map_err(|_| Outcome::Unavailable)?;
            serde_json::to_string(&stats).map_err(|_| Outcome::Unavailable)
        }
        Request::InventoryFind { query } => {
            let matches = if let Some(files) = &runtime.inventory_files {
                files.search(query, 100)
            } else if let Some(dir) = data_dir {
                match crate::inventory::store::sqlite::diagnostic_path(dir) {
                    Ok(Some(db)) => crate::inventory::store::sqlite::search_at(&db, query, 100)
                        .unwrap_or_default(),
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            Ok(list_payload(
                serde_json::json!({ "query": query }),
                "matches",
                &matches,
            ))
        }
        Request::Identity { path } => {
            let Some(_permit) = IdentityJobPermit::try_acquire() else {
                return Err(Outcome::Unavailable);
            };
            let mut file = open_safe_identity_file(path)?;
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let mut ctx = palisade_fileid::identity::IdentityContext::untrusted(
                now.unix_micros() / 1_000_000,
            );
            ctx.max_in_memory = IPC_IDENTITY_MAX_IN_MEMORY;
            let id = palisade_fileid::identity::identify_open(
                std::path::Path::new(path),
                &mut file,
                palisade_fileid::identity::Tiers::ALL,
                &ctx,
            )
            .map_err(|_| Outcome::Unavailable)?;
            serde_json::to_string(&id).map_err(|_| Outcome::Unavailable)
        }
        Request::EventsTail { event_type, limit } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let max = if *limit == 0 { 20 } else { *limit as usize };
            let rows = data_dir
                .and_then(|d| {
                    crate::policy_cache::trace_store::DecisionTraceStore::load_from_file(d, now)
                        .ok()
                })
                .map(|store| {
                    store
                        .recent(usize::MAX, now)
                        .into_iter()
                        .filter(|t| event_type.is_empty() || t.outcome == *event_type)
                        .take(max)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(list_payload(
                serde_json::json!({ "filter": event_type }),
                "events",
                &rows,
            ))
        }
        Request::Processes { tree } => {
            let Some(processes) = runtime.processes.as_ref().and_then(|hook| hook(*tree)) else {
                return Err(Outcome::Unavailable);
            };
            Ok(encode_processes_payload(*tree, &processes))
        }
        Request::CommsStatus => {
            if let Some(hook) = &runtime.comms_status {
                let snap = hook();
                return serde_json::to_string(&snap).map_err(|_| Outcome::Unavailable);
            }
            let endpoint = std::env::var("PALISADE_SERVER").ok().map(|v| {
                crate::comms::transport::Endpoint::parse(&v)
                    .map(|e| e.to_string())
                    .unwrap_or_else(|_| "<invalid>".to_owned())
            });
            Ok(serde_json::json!({
                "endpoint": endpoint,
                "push_connected": false,
                "healthy": false,
                "failures": 0,
            })
            .to_string())
        }
        Request::UpdateStatus => {
            if let Some(dir) = data_dir
                && let Ok(Some(tx)) = crate::update::TransactionJournal::in_dir(dir).load()
            {
                return Ok(serde_json::json!({
                    "agent_version": env!("CARGO_PKG_VERSION"),
                    "state": format!("{:?}", tx.phase).to_ascii_lowercase(),
                    "from_version": tx.from_version.to_string(),
                    "to_version": tx.to_version.to_string(),
                    "started_at": tx.started_at.to_string(),
                })
                .to_string());
            }
            Ok(serde_json::json!({
                "agent_version": env!("CARGO_PKG_VERSION"),
                "state": "idle",
            })
            .to_string())
        }
        Request::RulesCounters => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            if let Some(cache) = &runtime.policy_cache {
                let report = cache.snapshot_current_hits(now);
                return Ok(list_payload(
                    serde_json::json!({
                        "policy_version": cache.current().policy_version(),
                        "bundle_hash": report.bundle_hash,
                    }),
                    "counters",
                    &report.rules,
                ));
            }
            Ok(serde_json::json!({
                "policy_version": 0,
                "counters": [],
            })
            .to_string())
        }
        Request::LogLevel {
            level,
            subsystem,
            duration_secs,
            ..
        } => {
            let parsed = match level.as_str() {
                "error" => crate::config::LogLevel::Error,
                "warn" => crate::config::LogLevel::Warn,
                "info" => crate::config::LogLevel::Info,
                "debug" => crate::config::LogLevel::Debug,
                "trace" => crate::config::LogLevel::Trace,
                _ => return Err(Outcome::InvalidRequest),
            };
            let sub = (!subsystem.is_empty()).then(|| subsystem.clone());
            if !crate::host::set_temporary_log_level(parsed, sub.clone(), *duration_secs) {
                return Err(Outcome::Unavailable);
            }
            Ok(serde_json::json!({
                "status": "applied",
                "level": level,
                "subsystem": sub,
                "duration_secs": duration_secs,
            })
            .to_string())
        }
        Request::CheckIn { rapid, .. } => {
            let notified = if let Some(nudge) = &runtime.nudge {
                nudge.notify_one();
                true
            } else {
                false
            };
            Ok(serde_json::json!({
                "status": "requested",
                "rapid": rapid,
                "notified": notified,
            })
            .to_string())
        }
        Request::PolicyRollback { .. } => {
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let Some(cache) = &runtime.policy_cache else {
                return Ok(serde_json::json!({
                    "status": "rollback_requested",
                    "rolled_back": false,
                })
                .to_string());
            };
            match cache.rollback_to_previous(now) {
                Ok(version) => Ok(serde_json::json!({
                    "status": "rolled_back",
                    "rolled_back": true,
                    "active_version": version,
                })
                .to_string()),
                Err(_) => Err(Outcome::Unavailable),
            }
        }
        Request::InventoryRescan { level, .. } => {
            let parsed = parse_consistency_level(*level);
            let queued = if let Some(inv) = &runtime.inventory {
                inv.request_consistency_check(crate::inventory::consistency::ConsistencyOptions {
                    level: parsed,
                    ..Default::default()
                });
                true
            } else {
                false
            };
            Ok(serde_json::json!({
                "status": "rescan_requested",
                "level": level,
                "queued": queued,
            })
            .to_string())
        }
        Request::CacheFlush { hash, catalog, .. } => {
            let report = if let Some(hook) = &runtime.on_cache_flush {
                hook(*hash, *catalog)
            } else {
                flush_on_disk_caches(data_dir, *hash, *catalog)
            };
            Ok(serde_json::json!({
                "status": "flushed",
                "hash": hash,
                "catalog": catalog,
                "hash_flushed": report.hash_flushed,
                "catalog_flushed": report.catalog_flushed,
                "cleared_items": report.cleared_items,
            })
            .to_string())
        }
        Request::DiagCollect {
            etl,
            duration_secs,
            include_policy,
            redact_pii,
            ..
        } => {
            let Some(dir) = data_dir else {
                return Ok(serde_json::json!({
                    "status": "collected",
                    "etl": etl,
                    "duration_secs": duration_secs,
                    "include_policy": include_policy,
                    "redact_pii": redact_pii,
                })
                .to_string());
            };
            let clock = crate::platform::SystemClock;
            let now = crate::policy_cache::clamp_now(&clock);
            let loaded = runtime.config.clone().unwrap_or_default();
            let log_dir = crate::config::log_dir().ok().flatten();
            let inputs = crate::admin::BundleInputs {
                loaded: &loaded,
                data_dir: Some(dir.to_path_buf()),
                log_dir,
                log_files: loaded.config.log_files.files,
            };
            let collector = crate::admin::bundle_collect::LocalPlatformCollector {
                data_dir: Some(dir.to_path_buf()),
                policy_cache: runtime.policy_cache.clone(),
            };
            let diag_dir = dir.join("diagnostics");
            let _ = std::fs::create_dir_all(&diag_dir);
            let stamp = now.unix_micros().max(0);
            let recipient_pk = resolve_support_public_key(
                std::env::var_os("PALISADE_SUPPORT_PUBLIC_KEY"),
                loaded.config.support_bundle.as_ref(),
            )?;
            if let Some(pk) = recipient_pk {
                let mut opts =
                    crate::admin::bundle_collect::EncryptedBundleOptions::for_public_key(pk);
                opts.include_policy = *include_policy;
                opts.redact_pii = *redact_pii;
                opts.include_etl = *etl;
                opts.etl_duration_secs = (*duration_secs).clamp(1, 600);
                let bundle = crate::admin::bundle_collect::collect_encrypted_bundle(
                    &inputs,
                    &collector,
                    &opts,
                    &clock,
                    |k| std::env::var(k).ok(),
                )
                .map_err(|_| Outcome::Unavailable)?;
                let out_path = diag_dir.join(format!("support-{stamp}.plsb"));
                std::fs::write(&out_path, &bundle.bytes).map_err(|_| Outcome::Unavailable)?;
                return Ok(serde_json::json!({
                    "status": "collected",
                    "encrypted": true,
                    "path": out_path.display().to_string(),
                    "bytes": bundle.bytes.len(),
                    "sha256": bundle.sha256.to_string(),
                    "files": bundle.files,
                    "skipped": bundle.skipped,
                    "etl": etl,
                    "duration_secs": duration_secs,
                    "include_policy": include_policy,
                    "redact_pii": redact_pii,
                })
                .to_string());
            }
            let out_dir = diag_dir.join(format!("support-{stamp}"));
            let mut report =
                crate::admin::support_bundle_with_options(&out_dir, &inputs, *redact_pii, |k| {
                    std::env::var(k).ok()
                })
                .map_err(|_| Outcome::Unavailable)?;
            let mut etl_collected = false;
            if *etl {
                let dur = (*duration_secs).clamp(1, 600);
                match crate::admin::bundle_collect::PlatformCollector::capture_etl(&collector, dur)
                {
                    Ok(Some(bytes)) if !bytes.is_empty() => {
                        if std::fs::write(out_dir.join("trace.etl"), &bytes).is_ok() {
                            report.files.push("trace.etl".to_owned());
                            etl_collected = true;
                        } else {
                            report
                                .skipped
                                .push("trace.etl: failed writing capture".to_owned());
                        }
                    }
                    Ok(_) => report
                        .skipped
                        .push("trace.etl: ETL capture unavailable".to_owned()),
                    Err(e) => report.skipped.push(format!("trace.etl: {e}")),
                }
            }
            Ok(serde_json::json!({
                "status": "collected",
                "encrypted": false,
                "path": out_dir.display().to_string(),
                "files": report.files,
                "skipped": report.skipped,
                "etl": etl_collected,
                "duration_secs": if etl_collected { *duration_secs } else { 0 },
                "include_policy": include_policy,
                "redact_pii": redact_pii,
            })
            .to_string())
        }
        Request::ServiceRestart { .. } => {
            let accepted = runtime
                .on_service_restart
                .as_ref()
                .is_some_and(|hook| hook());
            if !accepted {
                return Err(Outcome::Unavailable);
            }
            Ok(serde_json::json!({
                "status": "restart_requested",
                "accepted": true,
            })
            .to_string())
        }
        Request::GroupsRefresh { .. } => {
            let cleared_entries = if let Some(hook) = &runtime.on_groups_refresh {
                hook().map_err(|_| Outcome::Unavailable)?
            } else {
                #[cfg(test)]
                {
                    let Some(cache) = &runtime.group_cache else {
                        return Err(Outcome::Unavailable);
                    };
                    cache
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clear()
                }
                #[cfg(not(test))]
                {
                    return Err(Outcome::Unavailable);
                }
            };
            Ok(serde_json::json!({
                "status": "refresh_requested",
                "cleared_entries": cleared_entries,
            })
            .to_string())
        }
        _ => Err(Outcome::InvalidRequest),
    }
}

#[cfg(any(windows, test))]
fn encode_processes_payload(
    tree: bool,
    processes: &[crate::telemetry::tree::ProcessSnapshot],
) -> String {
    list_payload(serde_json::json!({ "tree": tree }), "processes", processes)
}

/// `head` with `rows` under `key` and their `count`, kept strictly within the
/// IPC payload JSON limit (#67): a client refuses a longer reply, and the pipe
/// closes without one. Rows that do not fit are left off the end, and
/// `total_count` and `truncated` say so.
#[cfg(any(windows, test))]
fn list_payload<T: serde::Serialize>(mut head: serde_json::Value, key: &str, rows: &[T]) -> String {
    use palisade_proto::local::MAX_PAYLOAD_JSON_BYTES;
    // Headroom for the fields added below.
    const ADDED: usize = 128;
    let budget = MAX_PAYLOAD_JSON_BYTES.saturating_sub(head.to_string().len() + ADDED);
    let mut kept = Vec::new();
    let mut used = 2usize; // `[]`
    for row in rows {
        let Ok(value) = serde_json::to_value(row) else {
            continue;
        };
        let len = value.to_string().len();
        if len > budget {
            // It fits no reply at all: the ones after it still can.
            continue;
        }
        used = used.saturating_add(len + usize::from(!kept.is_empty()));
        if used > budget {
            break;
        }
        kept.push(value);
    }
    head["count"] = kept.len().into();
    if kept.len() < rows.len() {
        head["total_count"] = rows.len().into();
        head["truncated"] = true.into();
    }
    head[key] = kept.into();
    head.to_string()
}

#[cfg(any(windows, test))]
fn resolve_support_public_key(
    env_value: Option<std::ffi::OsString>,
    configured: Option<&crate::config::SupportBundleRecipient>,
) -> Result<Option<palisade_proto::support_bundle::SupportPublicKey>, Outcome> {
    match env_value {
        Some(raw_os) => {
            let raw = raw_os.into_string().map_err(|_| Outcome::InvalidRequest)?;
            if raw.trim().is_empty() {
                return Err(Outcome::InvalidRequest);
            }
            let pk = palisade_proto::support_bundle::SupportPublicKey::parse_text(&raw)
                .map_err(|_| Outcome::InvalidRequest)?;
            Ok(Some(pk))
        }
        None => Ok(configured.map(|pin| pin.public_key)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    mod loglevel;

    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::subsystem::Criticality;
    use crate::supervisor::{SubsystemReport, SubsystemStatus};

    fn report() -> Option<HealthReport> {
        Some(HealthReport {
            state: AgentState::Degraded(vec!["private reason".into()]),
            subsystems: vec![SubsystemReport {
                name: "policy_cache",
                criticality: Criticality::Critical,
                status: SubsystemStatus::Running,
                restarts: 1,
                recent_panics: 0,
                health: None,
            }],
        })
    }

    pub(crate) fn hooks<'a>(
        rep: impl FnOnce() -> Option<HealthReport> + 'a,
        audit_log: Arc<Mutex<Vec<AdminAuditRecord>>>,
    ) -> DispatchHooks<'a> {
        DispatchHooks {
            report: Box::new(rep),
            config_show: Box::new(|tier| {
                if tier == AccessTier::System {
                    Ok("tamper.level = moderate  # default\n".into())
                } else {
                    Err(Outcome::Denied)
                }
            }),
            unlock: Box::new(|_, _| Ok("unlocked".into())),
            set_tamper_level: Box::new(|lvl, _| Ok(format!("level={}", lvl.as_str()))),
            collect_diagnostics: Box::new(|| Ok("collected".into())),
            authorize_mutation: Box::new(|_req, _caller, code| {
                if code == "VALID-BREAK-GLASS" {
                    Ok(())
                } else {
                    Err(Outcome::Denied)
                }
            }),
            admin_action: Box::new(|req| handle_admin_action(req, None)),
            audit: Box::new(move |rec| {
                audit_log.lock().unwrap().push(rec);
            }),
        }
    }

    #[test]
    fn signed_admin_and_system_tiers_are_enforced_per_verb() {
        for tier in [
            AccessTier::Interactive,
            AccessTier::Admin,
            AccessTier::System,
        ] {
            for signed_caller in [false, true] {
                for predates_listener in [false, true] {
                    let caller = CallerIdentity {
                        tier,
                        signed_caller,
                        predates_listener,
                    };
                    let log = Arc::new(Mutex::new(Vec::new()));
                    let status = dispatch(&Request::Status, caller, hooks(report, log.clone()));
                    assert_eq!(status.state, "degraded");
                    assert!(status.subsystems.is_empty());

                    let admin_ok =
                        matches!(tier, AccessTier::Admin | AccessTier::System) && signed_caller;
                    let detail = dispatch(&Request::Subsystems, caller, hooks(report, log.clone()));
                    if admin_ok && predates_listener {
                        assert_eq!(detail.subsystems[0].name, "policy_cache");
                        assert_eq!(detail.subsystems[0].restarts, 1);
                    } else {
                        assert_eq!(
                            detail,
                            empty(if admin_ok {
                                Outcome::Reconnect
                            } else {
                                Outcome::Denied
                            })
                        );
                    }

                    // SetTamperLevel requires System + signed + predates_listener.
                    let set_req = Request::SetTamperLevel {
                        level: IpcTamperLevel::Strong,
                        reason: "CHG-1".into(),
                    };
                    let set_reply = dispatch(&set_req, caller, hooks(report, log.clone()));
                    if tier == AccessTier::System && signed_caller && predates_listener {
                        assert_eq!(set_reply.outcome, Outcome::Ok as i32);
                        assert_eq!(set_reply.detail, "level=strong");
                    } else if tier == AccessTier::System && signed_caller {
                        assert_eq!(set_reply, empty(Outcome::Reconnect));
                    } else {
                        assert_eq!(set_reply, empty(Outcome::Denied));
                    }
                }
            }
        }
    }

    #[test]
    fn config_show_and_privileged_verbs_dispatch_cleanly() {
        let admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: true,
        };
        let system = CallerIdentity {
            tier: AccessTier::System,
            signed_caller: true,
            predates_listener: true,
        };
        let log = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(
            dispatch(&Request::ConfigShow, admin, hooks(report, log.clone())),
            empty(Outcome::Denied)
        );
        let cfg = dispatch(&Request::ConfigShow, system, hooks(report, log.clone()));
        assert_eq!(cfg.outcome, Outcome::Ok as i32);
        assert!(cfg.config_text.contains("tamper.level"));

        let unlock = dispatch(
            &Request::Unlock {
                operation: UnlockOperation::Stop,
                token: "TOK-1".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(unlock.outcome, Outcome::Ok as i32);
        assert_eq!(unlock.detail, "unlocked");

        let diag = dispatch(
            &Request::CollectDiagnostics,
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(diag.outcome, Outcome::Ok as i32);
        assert_eq!(diag.detail, "collected");
    }

    #[test]
    fn admin_cli_read_and_mutating_verbs_enforce_auth_and_audit() {
        let admin = CallerIdentity {
            tier: AccessTier::Admin,
            signed_caller: true,
            predates_listener: true,
        };
        let interactive = CallerIdentity {
            tier: AccessTier::Interactive,
            signed_caller: true,
            predates_listener: true,
        };
        let log = Arc::new(Mutex::new(Vec::new()));

        // Read-only commands denied to Interactive, allowed to Admin.
        assert_eq!(
            dispatch(&Request::Version, interactive, hooks(report, log.clone())),
            empty(Outcome::Denied)
        );
        let ver = dispatch(&Request::Version, admin, hooks(report, log.clone()));
        assert_eq!(ver.outcome, Outcome::Ok as i32);
        assert!(ver.payload_json.contains(env!("CARGO_PKG_VERSION")));

        let st = dispatch(&Request::Selftest, admin, hooks(report, log.clone()));
        assert_eq!(st.outcome, Outcome::Ok as i32);
        assert!(st.payload_json.contains("policy_vectors"));

        // Mutating command with missing/wrong auth code is Denied AND audited.
        let denied_flush = dispatch(
            &Request::CacheFlush {
                hash: true,
                catalog: false,
                auth_code: "WRONG".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(denied_flush, empty(Outcome::Denied));
        {
            let records = log.lock().unwrap();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].verb, "cache_flush");
            assert_eq!(records[0].outcome, Outcome::Denied);
        }

        // Mutating command with valid break-glass code succeeds AND is audited.
        let ok_flush = dispatch(
            &Request::CacheFlush {
                hash: true,
                catalog: false,
                auth_code: "VALID-BREAK-GLASS".into(),
            },
            admin,
            hooks(report, log.clone()),
        );
        assert_eq!(ok_flush.outcome, Outcome::Ok as i32);
        assert!(ok_flush.payload_json.contains("\"flushed\""));
        {
            let records = log.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert_eq!(records[1].verb, "cache_flush");
            assert_eq!(records[1].outcome, Outcome::Ok);
        }
    }

    #[tokio::test]
    async fn framing_refuses_invalid_lengths_before_reading_a_body() {
        for length in [0u32, 65_537, u32::MAX] {
            assert_eq!(
                read_request(&mut &length.to_le_bytes()[..]).await.unwrap(),
                Err(FrameError::InvalidLength(length as usize))
            );
        }
        assert!(read_request(&mut &[4, 0, 0, 0, 8][..]).await.is_err());
        let frame = Request::Subsystems.encode_frame().unwrap();
        assert_eq!(
            read_request(&mut &frame[..]).await.unwrap(),
            Ok(Request::Subsystems)
        );
    }

    #[test]
    fn request_schema_rejects_bad_payloads() {
        for invalid in [&[][..], &[8, 0], &[8, 2, 16, 1], &[8, 1, 16, 99]] {
            assert!(Request::decode(invalid).is_err());
        }
        assert_eq!(
            frame_error_reply(&FrameError::UnsupportedVersion(2)),
            empty(Outcome::UnsupportedVersion)
        );
        assert_eq!(
            frame_error_reply(&FrameError::Malformed),
            empty(Outcome::InvalidRequest)
        );
    }

    #[test]
    fn live_admin_runtime_wires_all_ipc_verbs_and_audit_emission() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        use palisade_core::platform::{ProcessKey, UtcTime};

        use crate::admin::bundle_collect::{LocalPlatformCollector, PlatformCollector};
        use crate::comms::subsystem::CommsStatusSnapshot;
        use crate::inventory::entry::{Discovery, EntryKey, EntryState, IdentitySummary, InvEntry};
        use crate::inventory::files::InventoryFiles;
        use crate::inventory::store::{InventoryStore, MemoryStore};
        use crate::inventory::subsystem::{InventorySubsystem, NoVolumes};
        use crate::pipeline::intake;
        use crate::policy_cache::group_cache::GroupCache;
        use crate::policy_cache::{BoundedSink, PolicyCache};
        use crate::telemetry::tree::{ProcInfo, ProcessTree};

        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "palisade-ipc-runtime-test-{}-{}",
            std::process::id(),
            palisade_core::platform::Clock::now_utc(&crate::platform::SystemClock).0,
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = TempDir(dir);
        // Seed on-disk hash + catalog cache files to verify CacheFlush.
        std::fs::write(tmp.0.join("hash-cache.sqlite3"), b"cache").unwrap();
        std::fs::write(tmp.0.join("catalog-cache.json"), b"{}").unwrap();

        // Seed live inventory store with one entry.
        let mut mem = MemoryStore::default();
        let key = EntryKey {
            volume_serial: 1,
            file_id: [7u8; 16],
        };
        let mut entry = InvEntry::new(
            key,
            r"C:\Program Files\Example\Tool\widget.exe".to_owned(),
            UtcTime(1_000_000),
            Discovery::InitialScan,
        );
        entry.state = EntryState::Present;
        entry.stale = false;
        entry.identity = Some(IdentitySummary {
            size: Some(4096),
            sha256: Some("a".repeat(64)),
            signer: Some("Example Vendor".to_owned()),
            product: Some("Widget Suite".to_owned()),
            ..IdentitySummary::default()
        });
        mem.put(entry).unwrap();
        let inv_files = InventoryFiles::new(Arc::new(Mutex::new(mem)));

        // Seed live ProcessTree with parent + child.
        let mut tree = ProcessTree::new(64, Duration::from_secs(60));
        let parent_key = ProcessKey {
            pid: 100,
            created: UtcTime(100),
        };
        let child_key = ProcessKey {
            pid: 200,
            created: UtcTime(200),
        };
        tree.insert(ProcInfo::new(
            parent_key,
            4,
            r"C:\Program Files\Example\parent.exe".to_owned(),
        ));
        let mut child = ProcInfo::new(
            child_key,
            100,
            r"C:\Program Files\Example\child.exe".to_owned(),
        );
        child.parent = tree.find_parent(100, None, UtcTime(200));
        tree.insert(child);
        let tree = Arc::new(Mutex::new(tree));

        // Seed live GroupCache with one user entry.
        let mut gcache = GroupCache::default();
        gcache.put("S-1-5-21-100", vec!["S-1-5-32-544".to_owned()], 100);
        let gcache = Arc::new(Mutex::new(gcache));

        let cache = Arc::new(PolicyCache::unenrolled(
            Default::default(),
            Arc::new(BoundedSink::default()),
        ));
        let inv_sub = Arc::new(InventorySubsystem::new(
            Default::default(),
            Arc::new(NoVolumes),
        ));
        let nudge = Arc::new(tokio::sync::Notify::new());
        let restart_called = Arc::new(AtomicBool::new(false));
        let restart_flag = Arc::clone(&restart_called);
        let (intake_tx, outlet_rx) = intake::channel(16, 16);

        let runtime = AdminRuntime {
            data_dir: Some(tmp.0.clone()),
            policy_cache: Some(Arc::clone(&cache)),
            inventory: Some(Arc::clone(&inv_sub)),
            inventory_files: Some(inv_files),
            nudge: Some(Arc::clone(&nudge)),
            comms_status: Some(Arc::new(|| CommsStatusSnapshot {
                endpoint: Some("https://palisade.example:8443".to_owned()),
                push_connected: true,
                healthy: true,
                detail: None,
                last_success: None,
                failures: 0,
            })),
            processes: Some(Arc::new(move |with_tree| {
                Some(tree.lock().unwrap().snapshot(with_tree, 32))
            })),
            on_groups_refresh: None,
            group_cache: Some(Arc::clone(&gcache)),
            intake: Some(intake_tx),
            config: Some(crate::config::LoadedConfig::default()),
            on_cache_flush: None,
            on_service_restart: Some(Arc::new(move || {
                restart_flag.store(true, Ordering::SeqCst);
                true
            })),
        };

        // InventoryFind matches by filename & SHA-256 prefix.
        let found: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::InventoryFind {
                    query: "widget.exe".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(found["count"], 1);
        assert_eq!(found["matches"][0]["publisher"], "Example Vendor");

        // Processes with tree=true returns child with parent ancestry.
        let procs: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(&Request::Processes { tree: true }, &runtime)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(procs["count"], 2);
        assert!(
            procs["processes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["pid"] == 200 && !p["ancestry"].as_array().unwrap().is_empty())
        );

        // CommsStatus returns live endpoint & push_connected=true.
        let comms: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(&Request::CommsStatus, &runtime).unwrap(),
        )
        .unwrap();
        assert_eq!(comms["endpoint"], "https://palisade.example:8443");
        assert_eq!(comms["push_connected"], true);

        // UpdateStatus returns idle when no journal exists.
        let upd: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(&Request::UpdateStatus, &runtime).unwrap(),
        )
        .unwrap();
        assert_eq!(upd["state"], "idle");

        // RulesCounters reads snapshot without failing.
        let counters: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(&Request::RulesCounters, &runtime).unwrap(),
        )
        .unwrap();
        assert_eq!(counters["policy_version"], 0);

        // CheckIn wakes nudge.
        let checkin: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::CheckIn {
                    rapid: true,
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(checkin["notified"], true);

        // InventoryRescan queues consistency check.
        let rescan: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::InventoryRescan {
                    level: 3,
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(rescan["queued"], true);

        // CacheFlush deletes both seeded cache files.
        let flush: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::CacheFlush {
                    hash: true,
                    catalog: true,
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(flush["cleared_items"], 2);
        assert!(!tmp.0.join("hash-cache.sqlite3").exists());
        assert!(!tmp.0.join("catalog-cache.json").exists());

        // DiagCollect writes a real redacted support bundle.
        let diag: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::DiagCollect {
                    etl: false,
                    duration_secs: 30,
                    include_policy: false,
                    redact_pii: true,
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(diag["status"], "collected");
        assert!(std::path::Path::new(diag["path"].as_str().unwrap()).exists());

        // ServiceRestart triggers callback.
        let restart: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::ServiceRestart {
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(restart["accepted"], true);
        assert!(restart_called.load(Ordering::SeqCst));

        // GroupsRefresh clears cached entries.
        let groups: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::GroupsRefresh {
                    auth_code: "ok".into(),
                },
                &runtime,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(groups["cleared_entries"], 1);
        assert!(gcache.lock().unwrap().is_empty());

        // PolicyRollback on unenrolled cache returns Unavailable.
        assert_eq!(
            handle_admin_action_with_runtime(
                &Request::PolicyRollback {
                    auth_code: "ok".into(),
                },
                &runtime,
            ),
            Err(Outcome::Unavailable)
        );

        // record_audit emits canonical EventType::AdminAction events into Intake.
        runtime.record_audit(AdminAuditRecord {
            verb: "cache_flush",
            tier: AccessTier::Admin,
            mutating: true,
            outcome: Outcome::Ok,
        });
        let ev = outlet_rx.recv(Duration::from_millis(50)).unwrap();
        assert_eq!(
            ev.event_type,
            palisade_proto::events::EventType::AdminAction
        );
        assert_eq!(ev.outcome, palisade_proto::events::Outcome::Allowed);
        assert_eq!(
            ev.admin
                .as_ref()
                .and_then(|a| a.object_id.as_ref().map(|n| n.as_str())),
            Some("cache_flush")
        );

        // LocalPlatformCollector reports policy section & perf counters cleanly.
        let collector = LocalPlatformCollector {
            data_dir: Some(tmp.0.clone()),
            policy_cache: None,
        };
        let pol = collector.policy_section(true).unwrap();
        assert!(pol.rules_included);
        let _perf = collector.perf_counters().unwrap();
        let _sys = collector.system_info().unwrap();

        // Missing hooks report Unavailable instead of faking empty/success results.
        let bare = AdminRuntime::with_data_dir(Some(&tmp.0));
        assert_eq!(
            handle_admin_action_with_runtime(&Request::Processes { tree: false }, &bare),
            Err(Outcome::Unavailable)
        );
        assert_eq!(
            handle_admin_action_with_runtime(
                &Request::ServiceRestart {
                    auth_code: "ok".into(),
                },
                &bare,
            ),
            Err(Outcome::Unavailable)
        );
        assert_eq!(
            handle_admin_action_with_runtime(
                &Request::GroupsRefresh {
                    auth_code: "ok".into(),
                },
                &bare,
            ),
            Err(Outcome::Unavailable)
        );

        // Full priority intake queue falls back durably to admin-audit-fallback.jsonl.
        let (full_tx, _full_rx) = intake::channel(1, 1);
        let fallback_rt = AdminRuntime {
            data_dir: Some(tmp.0.clone()),
            intake: Some(full_tx),
            ..AdminRuntime::default()
        };
        fallback_rt.record_audit(AdminAuditRecord {
            verb: "cache_flush",
            tier: AccessTier::Admin,
            mutating: true,
            outcome: Outcome::Ok,
        });
        fallback_rt.record_audit(AdminAuditRecord {
            verb: "service_restart",
            tier: AccessTier::Admin,
            mutating: true,
            outcome: Outcome::Ok,
        });
        let fallback_text = std::fs::read_to_string(tmp.0.join(ADMIN_AUDIT_FALLBACK_FILE)).unwrap();
        assert!(fallback_text.contains("\"service_restart\""));

        // Pinned support recipient in LoadedConfig encrypts local DiagCollect output.
        let sk = palisade_proto::support_bundle::SupportSecretKey::generate().unwrap();
        let mut cfg = crate::config::LoadedConfig::default();
        cfg.config.support_bundle = Some(crate::config::SupportBundleRecipient {
            tenant: palisade_proto::events::TenantId(
                "01950000-0000-7000-8000-000000000001".parse().unwrap(),
            ),
            public_key: sk.public_key(),
        });
        let encrypted_rt = AdminRuntime {
            data_dir: Some(tmp.0.clone()),
            config: Some(cfg),
            ..AdminRuntime::default()
        };
        let enc_diag: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::DiagCollect {
                    etl: false,
                    duration_secs: 30,
                    include_policy: false,
                    redact_pii: true,
                    auth_code: "ok".into(),
                },
                &encrypted_rt,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(enc_diag["encrypted"], true);
        assert!(enc_diag["path"].as_str().unwrap().ends_with(".plsb"));

        // Support recipient resolution distinguishes unset from empty/whitespace/malformed/non-UTF-8.
        assert_eq!(resolve_support_public_key(None, None), Ok(None));
        assert_eq!(
            resolve_support_public_key(Some(std::ffi::OsString::from("")), None),
            Err(Outcome::InvalidRequest)
        );
        assert_eq!(
            resolve_support_public_key(Some(std::ffi::OsString::from("   \t\n")), None),
            Err(Outcome::InvalidRequest)
        );
        assert_eq!(
            resolve_support_public_key(Some(std::ffi::OsString::from("not-a-valid-key")), None),
            Err(Outcome::InvalidRequest)
        );
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert_eq!(
                resolve_support_public_key(Some(bad), None),
                Err(Outcome::InvalidRequest)
            );
        }

        // Directory-mode DiagCollect honours redact_pii on usernames & SIDs in both logs and health.json.
        let health_snap = crate::health::Snapshot {
            written_at: palisade_proto::events::Timestamp::from_unix_micros(1_700_000_000_000_000)
                .unwrap(),
            agent_version: "0.1.0".to_owned(),
            detail: palisade_proto::comms::health::HealthDetail {
                native_policies: None,
                state: palisade_proto::comms::health::AgentStatus::Degraded,
                protection: palisade_proto::comms::health::ProtectionStatus::AuditOnly,
                degraded_reasons: palisade_proto::events::BoundedVec::default(),
                subsystems: palisade_proto::events::BoundedVec::new(vec![
                    palisade_proto::comms::health::SubsystemHealth {
                        name: palisade_proto::comms::health::clip("monitor").unwrap(),
                        status: palisade_proto::comms::health::CheckStatus::Warn,
                        message: palisade_proto::comms::health::clip(
                            r"path C:\Users\alice\app.exe",
                        ),
                        restarts: 0,
                    },
                ])
                .unwrap(),
                selftest: None,
            },
        };
        crate::health::write_snapshot(&tmp.0, &health_snap).unwrap();

        let log_dir = tmp.0.join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        let log_path = crate::logfile::RotatingFile::path(&log_dir, 0);
        let log_name = log_path.file_name().unwrap().to_string_lossy().into_owned();
        std::fs::write(
            &log_path,
            "user C:\\Users\\alice\\app.exe norm c:/users/alice.smith/tool.exe sid S-1-5-21-100-200-300-1001",
        )
        .unwrap();
        let pii_out = tmp.0.join("pii-dir-bundle");
        let pii_inputs = crate::admin::BundleInputs {
            loaded: &crate::config::LoadedConfig::default(),
            data_dir: Some(tmp.0.clone()),
            log_dir: Some(log_dir),
            log_files: 1,
        };
        crate::admin::support_bundle_with_options(&pii_out, &pii_inputs, true, |_| None).unwrap();
        let scrubbed_log = std::fs::read_to_string(pii_out.join("logs").join(log_name)).unwrap();
        assert!(!scrubbed_log.contains("alice"));
        assert!(!scrubbed_log.contains("alice.smith"));
        assert!(!scrubbed_log.contains("S-1-5-21-100-200-300-1001"));
        let scrubbed_health = std::fs::read_to_string(pii_out.join("health.json")).unwrap();
        assert!(
            !scrubbed_health.contains("alice"),
            "health.json leaked Windows profile username: {scrubbed_health}"
        );

        // Directory-mode DiagCollect with etl=true reports etl=false and records trace.etl in skipped.
        let dir_etl: serde_json::Value = serde_json::from_str(
            &handle_admin_action_with_runtime(
                &Request::DiagCollect {
                    etl: true,
                    duration_secs: 30,
                    include_policy: false,
                    redact_pii: true,
                    auth_code: "ok".into(),
                },
                &bare,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(dir_etl["encrypted"], false);
        assert_eq!(dir_etl["etl"], false);
        assert!(
            dir_etl["skipped"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap_or("").contains("trace.etl"))
        );

        // Large process snapshots are bounded to MAX_PAYLOAD_JSON_BYTES with explicit truncation metadata.
        let big_procs: Vec<crate::telemetry::tree::ProcessSnapshot> = (0..512u32)
            .map(|i| crate::telemetry::tree::ProcessSnapshot {
                process_key: format!("{}:1000", 1000 + i),
                pid: 1000 + i,
                parent_pid: 4,
                image_path: format!(
                    r"C:\Program Files\Contoso\Subdirectory\Component{i:04}\service-worker-{i:04}.exe"
                ),
                command_line: Some(format!("service-worker.exe --instance {i} --config path")),
                ancestry: vec!["4:1".to_owned(), "100:2".to_owned(), "200:3".to_owned()],
                alive: true,
            })
            .collect();
        let encoded = encode_processes_payload(true, &big_procs);
        assert!(encoded.len() <= palisade_proto::local::MAX_PAYLOAD_JSON_BYTES);
        let wire = Reply::json_ok(encoded.clone()).payload().unwrap();
        let reply = Reply::from_payload(&wire, &Request::Processes { tree: true }).unwrap();
        assert_eq!(reply.outcome, Outcome::Ok as i32);
        let parsed: serde_json::Value = serde_json::from_str(&reply.payload_json).unwrap();
        assert_eq!(parsed["truncated"], true);
        assert_eq!(parsed["total_count"], 512);
        assert!(parsed["count"].as_u64().unwrap() < 512);
    }

    fn trace(n: u32, outcome: &str) -> crate::policy_cache::trace_store::StoredTrace {
        let now = crate::policy_cache::clamp_now(&crate::platform::SystemClock);
        crate::policy_cache::trace_store::StoredTrace {
            event_id: Some(format!("event-{n}")),
            recorded_at: now,
            path: format!(r"C:\Tools\tool-{n}.exe"),
            path_normalised: format!("c:/tools/tool-{n}.exe"),
            sha256: None,
            policy_version: 1,
            policy_hash: None,
            outcome: outcome.to_owned(),
            rule_id: None,
            rule_name: None,
            trace: serde_json::json!({ "steps": "x".repeat(4096) }),
        }
    }

    fn write_traces(tag: &str, outcomes: &[&str]) -> crate::pipeline::testing::TrialDir {
        let dir = std::env::temp_dir().join(format!("palisade-ipc-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (n, outcome) in outcomes.iter().enumerate() {
            crate::policy_cache::trace_store::DecisionTraceStore::append_to_file(
                &dir,
                &trace(u32::try_from(n).unwrap(), outcome),
            )
            .unwrap();
        }
        crate::pipeline::testing::TrialDir(dir)
    }

    fn tail(dir: &std::path::Path, event_type: &str, limit: u32) -> serde_json::Value {
        let request = Request::EventsTail {
            event_type: event_type.into(),
            limit,
        };
        let payload = handle_admin_action(&request, Some(dir)).unwrap();
        let wire = Reply::json_ok(payload)
            .payload()
            .expect("the reply fits a frame");
        let reply = Reply::from_payload(&wire, &request).expect("the client accepts the reply");
        serde_json::from_str(&reply.payload_json).unwrap()
    }

    #[test]
    fn a_cache_flush_empties_the_identity_cache_the_agent_decides_from() {
        use crate::telemetry::eval::{ExecutionEvaluator, FileIdentifier, FsFileIdentifier};
        use palisade_core::platform::{ProcessKey, UtcTime};
        use palisade_fileid::fsctx::AdminSids;
        use palisade_fileid::hash::{FileKey, FileTime};
        use palisade_fileid::identity::{FileIdentity, Tiers};

        /// Gives files a version, as Windows does: only versioned ones are cached.
        #[derive(Debug)]
        struct Versioned(FsFileIdentifier);
        impl FileIdentifier for Versioned {
            fn identify(&self, path: &str, t: Tiers, sids: &AdminSids) -> Option<FileIdentity> {
                self.0.identify(path, t, sids)
            }
            fn file_version(&self, _: &str) -> Option<FileKey> {
                Some(FileKey::Strong {
                    volume_serial: 0x0001_0002,
                    file_id: [0x42; 16],
                    usn_journal_id: 9,
                    usn: 77,
                    last_write: FileTime(135_000_000_000_000_000),
                    size: 4096,
                })
            }
            fn identify_version(
                &self,
                path: &str,
                t: Tiers,
                sids: &AdminSids,
                _: Option<&FileKey>,
            ) -> Option<FileIdentity> {
                self.identify(path, t, sids)
            }
        }

        let (dir, policy) = crate::policy_cache::tests::live_cache("cache-flush");
        crate::policy_cache::tests::activate_edited(&policy, 1, |_| {});
        let clock = Arc::new(crate::platform::SystemClock);
        let evaluator = Arc::new(ExecutionEvaluator::new(
            Arc::clone(&policy),
            Arc::new(Versioned(FsFileIdentifier::new(clock.clone()))),
            clock,
            palisade_core::path::VolumeMap::new(),
            palisade_policy::facts::PathVariables::new(),
        ));
        let tool = dir.path().join("tool.exe");
        std::fs::write(&tool, b"a tool").unwrap();
        let key = ProcessKey {
            pid: 7,
            created: UtcTime(1),
        };
        let started = crate::telemetry::output::TelemetryEvent::ProcessStart {
            process: Box::new(crate::telemetry::tree::ProcInfo::new(
                key,
                4,
                tool.to_str().unwrap().to_owned(),
            )),
            ancestry: Vec::new(),
        };
        let _ = evaluator.evaluate_event(&started);
        assert_eq!(evaluator.cache_stats().2, 1);

        let runtime = AdminRuntime {
            on_cache_flush: Some(cache_flush_hook(Arc::clone(&evaluator), policy)),
            ..AdminRuntime::default()
        };
        let request = Request::CacheFlush {
            hash: true,
            catalog: false,
            auth_code: "ok".into(),
        };
        let reply: serde_json::Value =
            serde_json::from_str(&handle_admin_action_with_runtime(&request, &runtime).unwrap())
                .unwrap();
        assert_eq!(reply["hash_flushed"], true);
        assert_eq!(reply["cleared_items"], 1);
        assert_eq!(evaluator.cache_stats().2, 0);
    }

    #[test]
    fn a_long_event_tail_is_cut_to_a_reply_the_client_accepts() {
        let dir = write_traces("tail-size", &["blocked"; 20]);
        let reply = tail(&dir.0, "", 0);
        assert_eq!(reply["truncated"], true);
        assert_eq!(reply["total_count"], 20);
        let events = reply["events"].as_array().unwrap();
        assert_eq!(reply["count"], events.len());
        assert!((1..20).contains(&events.len()));
        assert_eq!(events[0]["event_id"], "event-19", "newest first");
    }

    #[test]
    fn the_event_tail_limit_counts_matching_events_only() {
        let dir = write_traces("tail-filter", &["blocked", "allowed", "allowed", "allowed"]);
        let reply = tail(&dir.0, "blocked", 2);
        assert_eq!(reply["count"], 1);
        assert_eq!(reply["events"][0]["event_id"], "event-0");
    }

    #[test]
    fn tiered_slot_pool_reserves_capacity_for_admin_and_system() {
        let pool = Arc::new(IpcSlotPool::default());

        // Interactive callers can hold at most MAX_INTERACTIVE_IPC_SLOTS (2).
        let i1 = pool.try_acquire(AccessTier::Interactive).unwrap();
        let i2 = pool.try_acquire(AccessTier::Interactive).unwrap();
        assert!(pool.try_acquire(AccessTier::Interactive).is_none());

        // Even with Interactive full, Admin can acquire up to MAX_NON_SYSTEM_IPC_SLOTS (6 total).
        let mut admins = Vec::new();
        for _ in 0..(MAX_NON_SYSTEM_IPC_SLOTS - MAX_INTERACTIVE_IPC_SLOTS) {
            admins.push(pool.try_acquire(AccessTier::Admin).unwrap());
        }
        assert!(pool.try_acquire(AccessTier::Admin).is_none());

        // Even with Interactive + Admin full, System still has reserved slots up to MAX_CONCURRENT_IPC (8).
        let s1 = pool.try_acquire(AccessTier::System).unwrap();
        let s2 = pool.try_acquire(AccessTier::System).unwrap();
        assert!(pool.try_acquire(AccessTier::System).is_none());

        // Dropping an Interactive lease frees an Interactive slot (and total slot).
        drop(i1);
        let i3 = pool.try_acquire(AccessTier::Interactive).unwrap();
        assert!(pool.try_acquire(AccessTier::Interactive).is_none());

        drop((i2, i3, admins, s1, s2));
        assert!(pool.try_acquire(AccessTier::Interactive).is_some());
    }

    #[test]
    fn ipc_rate_limit_isolates_interactive_floods_from_privileged_callers() {
        let limits = IpcRateLimit::default();
        let now = std::time::Instant::now();

        // Fill the entire 128-entry Interactive rate-limit table.
        for i in 0..128 {
            let sid = format!("S-1-5-21-1-2-3-{i}");
            assert!(limits.admit_at(AccessTier::Interactive, &sid, now));
            assert!(limits.admit_at(AccessTier::Interactive, &sid, now));
            // 3rd request within 500 ms for the same SID is rejected.
            assert!(!limits.admit_at(AccessTier::Interactive, &sid, now));
        }
        // 129th distinct Interactive SID is refused while table is full.
        assert!(!limits.admit_at(AccessTier::Interactive, "S-1-5-21-1-2-3-999", now));

        // Admin and System callers use the isolated privileged table and are never starved.
        assert!(limits.admit_at(AccessTier::Admin, "S-1-5-21-1-2-3-500", now));
        assert!(limits.admit_at(AccessTier::System, "S-1-5-18", now));

        // After 500 ms window expires, Interactive table resets cleanly.
        let later = now + std::time::Duration::from_millis(600);
        assert!(limits.admit_at(AccessTier::Interactive, "S-1-5-21-1-2-3-999", later));

        // Live-clock `admit` helper enforces the same per-SID 2-request cap.
        let live = IpcRateLimit::default();
        assert!(live.admit(AccessTier::Interactive, "S-1-5-21-9-9-9-1001"));
        assert!(live.admit(AccessTier::Interactive, "S-1-5-21-9-9-9-1001"));
        assert!(!live.admit(AccessTier::Interactive, "S-1-5-21-9-9-9-1001"));
        assert!(live.admit(AccessTier::System, "S-1-5-18"));
    }

    #[test]
    fn identity_request_rejects_unc_device_traversal_symlinks_and_caps_concurrency() {
        // UNC, device namespace, NT prefix, DOS devices, ADS, traversal, and relative paths
        // are all refused with InvalidRequest before touching the filesystem.
        let rejected = [
            "",
            "   ",
            "relative\\tool.exe",
            "relative/tool.exe",
            r"\\attacker.example\share\payload.exe",
            "//attacker.example/share/payload.exe",
            r"\/attacker.example\share\payload.exe",
            r"/\attacker.example/share/payload.exe",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\?\UNC\attacker\share\a.exe",
            r"\\.\PhysicalDrive0",
            r"\??\C:\Windows\System32\cmd.exe",
            "/??/tmp/tool",
            r"C:\Windows\System32\..\evil.exe",
            "/tmp/../etc/passwd",
            r"C:\Temp\CON",
            r"C:\Temp\NUL.txt",
            r"C:\Temp\COM1.exe",
            r"C:\Temp\LPT9 ",
            r"C:\Temp\tool.exe:ads",
            "C:\\Temp\\bad\0.exe",
            "C:\\Temp\\bad\n.exe",
        ];
        let rt = AdminRuntime::default();
        for bad in rejected {
            assert_eq!(
                validate_identity_path_syntax(bad),
                Err(Outcome::InvalidRequest),
                "expected syntax rejection for {bad:?}"
            );
            assert_eq!(
                handle_admin_action_with_runtime(
                    &Request::Identity {
                        path: bad.to_owned(),
                    },
                    &rt,
                ),
                Err(Outcome::InvalidRequest),
                "expected IPC InvalidRequest for {bad:?}"
            );
        }

        // Real regular local file succeeds; directory and symlink are refused.
        let dir = std::env::temp_dir().join(format!(
            "palisade-ipc-id-test-{}-{}",
            std::process::id(),
            palisade_core::platform::Clock::now_utc(&crate::platform::SystemClock).0,
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = crate::pipeline::testing::TrialDir(dir);
        let file = tmp.0.join("sample.bin");
        std::fs::write(&file, b"palisade-identity-sample").unwrap();

        // Directory is rejected.
        assert_eq!(
            handle_admin_action_with_runtime(
                &Request::Identity {
                    path: tmp.0.to_str().unwrap().to_owned(),
                },
                &rt,
            ),
            Err(Outcome::InvalidRequest)
        );

        // Symlink is rejected without following it.
        #[cfg(unix)]
        {
            let link = tmp.0.join("link.bin");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert_eq!(
                handle_admin_action_with_runtime(
                    &Request::Identity {
                        path: link.to_str().unwrap().to_owned(),
                    },
                    &rt,
                ),
                Err(Outcome::InvalidRequest)
            );
        }

        // Valid local regular file succeeds.
        let ok_json = handle_admin_action_with_runtime(
            &Request::Identity {
                path: file.to_str().unwrap().to_owned(),
            },
            &rt,
        )
        .unwrap();
        assert!(ok_json.contains("sample.bin"));

        // Concurrency cap refuses excess blocking identity jobs cleanly.
        let p1 = IdentityJobPermit::try_acquire().unwrap();
        let p2 = IdentityJobPermit::try_acquire().unwrap();
        assert!(IdentityJobPermit::try_acquire().is_none());
        assert_eq!(
            handle_admin_action_with_runtime(
                &Request::Identity {
                    path: file.to_str().unwrap().to_owned(),
                },
                &rt,
            ),
            Err(Outcome::Unavailable)
        );
        drop((p1, p2));
        assert!(IdentityJobPermit::try_acquire().is_some());
    }
}
