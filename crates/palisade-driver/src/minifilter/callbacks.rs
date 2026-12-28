//! Minifilter IRP callbacks and pre-execution blocking state machine (#110).
//!
//! Implements the portable (`no_std`, `#![forbid(unsafe_code)]`) decision core
//! for the Palisade filesystem minifilter callbacks:
//! - `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` pre-op (`SyncTypeCreateSection`
//!   with `PAGE_EXECUTE*` → pre-execution `STATUS_ACCESS_DENIED` before any code
//!   runs for EXE/DLL/SYS/CPL/ADS; `data_exec` audited by default; `blocked_exe_ux`
//!   `Fail` vs `MessageStub` without redirecting the image).
//! - `IRP_MJ_CREATE` execute-intent tracking (`FILE_EXECUTE` / `GENERIC_EXECUTE`).
//! - `IRP_MJ_WRITE`, `IRP_MJ_SET_INFORMATION` (rename / hard link / disposition),
//!   and `IRP_MJ_CLEANUP` cache invalidation + file origin/owner tracking.
//! - `VolumeContext` setup (`Fixed | Removable | Network | Optical | Virtual`).
//! - Lazy name normalization (`Opened` on cache hit, `Normalized` on cache miss).
//! - ADS enforcement (`file:stream` denied by default), `network_execution`
//!   (`Evaluate | DenyAll`), `removable_execution` (`Evaluate | SignatureRulesOnly | DenyAll`).
//! - Zero implicit admin/SYSTEM exemption apart from [`TrustedAgentList`] and
//!   active [`BreakGlassState`].

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{AccessKind, DriverFailureMode, VerdictAction, VerdictReply};

use crate::minifilter::cache::{
    CacheLookup, DEFAULT_CACHE_CAPACITY, DEFAULT_SECOND_LOOK_WINDOW_SECS, InvalidationReason,
    StreamContext, StreamContextCache, StreamKey, fnv1a_ascii_ci, normalize_stream_name,
};
use crate::minifilter::exclusions::{
    BreakGlassState, ExclusionMatch, ExclusionRegistry, TrustedAgentList, UnloadDecision,
    UnloadPolicy,
};
use crate::minifilter::port::{
    DEFAULT_MAX_IN_FLIGHT, DEFAULT_VERDICT_TIMEOUT_MS, EnqueueOutcome, FallbackReason, FilterPort,
    PortSecurityPolicy, TimeoutBatch,
};

/// `STATUS_SUCCESS` (`0x00000000`).
pub const STATUS_SUCCESS: i32 = 0;

/// `STATUS_ACCESS_DENIED` (`0xC0000022`), returned pre-execution before code runs.
pub const STATUS_ACCESS_DENIED: i32 = i32::from_le_bytes(0xC000_0022_u32.to_le_bytes());

/// Windows `PAGE_EXECUTE` section protection flag.
pub const PAGE_EXECUTE: u32 = 0x10;
/// Windows `PAGE_EXECUTE_READ` section protection flag.
pub const PAGE_EXECUTE_READ: u32 = 0x20;
/// Windows `PAGE_EXECUTE_READWRITE` section protection flag.
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
/// Windows `PAGE_EXECUTE_WRITECOPY` section protection flag.
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

/// Combined mask of all executable `PAGE_EXECUTE*` flags.
pub const PAGE_EXECUTE_MASK: u32 =
    PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

/// Windows `FILE_EXECUTE` access right checked in `IRP_MJ_CREATE`.
pub const FILE_EXECUTE: u32 = 0x0000_0020;
/// Windows `GENERIC_EXECUTE` access right checked in `IRP_MJ_CREATE`.
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;

/// Maximum attached volume contexts tracked simultaneously.
pub const MAX_VOLUMES: usize = 64;

/// Maximum execute-intent records tracked from `IRP_MJ_CREATE`.
pub const MAX_EXECUTE_INTENTS: usize = 128;

/// Maximum UTF-8 byte length stored inside an [`AgentVerdictQuery`] path buffer.
pub const MAX_QUERY_PATH_BYTES: usize = 512;

/// Maximum UTF-8 byte length stored inside an [`AgentVerdictQuery`] stream buffer.
pub const MAX_QUERY_STREAM_BYTES: usize = 64;

/// Storage media classification stored in a minifilter `VolumeContext`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VolumeKind {
    /// Local fixed internal disk (NTFS / ReFS).
    Fixed,
    /// Hot-pluggable or removable storage (USB flash, SD card, external drive).
    Removable,
    /// Network redirector / UNC / MUP share (SMB, WebDAV).
    Network,
    /// Optical media (CD/DVD/BD-ROM).
    Optical,
    /// Virtual disk, VHD, RAM disk, or container overlay volume.
    Virtual,
    /// Volume not registered in [`VolumeTable`] (for example after hitting
    /// [`MAX_VOLUMES`]); treated fail-closed under restrictive network or
    /// removable execution policies instead of defaulting to `Fixed`.
    Unknown,
}

/// Per-volume minifilter instance state (`VolumeContext`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VolumeContext {
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit volume GUID.
    pub volume_guid: [u8; 16],
    /// Storage media classification.
    pub kind: VolumeKind,
    /// Whether the filesystem supports stable 128-bit file IDs.
    pub supports_file_ids: bool,
    /// Whether the filesystem provides NTFS/ReFS USN change journals.
    pub supports_usn: bool,
}

/// Fixed-capacity table of attached minifilter volume contexts.
#[derive(Debug)]
pub struct VolumeTable {
    volumes: [Option<VolumeContext>; MAX_VOLUMES],
    len: usize,
}

impl Default for VolumeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VolumeTable {
    /// Creates an empty volume table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            volumes: [None; MAX_VOLUMES],
            len: 0,
        }
    }

    /// Attaches or updates a [`VolumeContext`] during `InstanceSetup`.
    /// Returns `false` if the table is full.
    pub fn setup(&mut self, ctx: VolumeContext) -> bool {
        for slot in &mut self.volumes {
            if let Some(existing) = slot
                && existing.volume_serial == ctx.volume_serial
            {
                *existing = ctx;
                return true;
            }
        }
        if let Some(empty) = self.volumes.iter_mut().find(|s| s.is_none()) {
            *empty = Some(ctx);
            self.len += 1;
            true
        } else {
            false
        }
    }

    /// Detaches a volume during `InstanceTeardown`.
    pub fn teardown(&mut self, volume_serial: u64) -> bool {
        for slot in &mut self.volumes {
            if let Some(existing) = slot
                && existing.volume_serial == volume_serial
            {
                *slot = None;
                self.len = self.len.saturating_sub(1);
                return true;
            }
        }
        false
    }

    /// Looks up a volume context by serial number.
    #[must_use]
    pub fn get(&self, volume_serial: u64) -> Option<VolumeContext> {
        self.volumes
            .iter()
            .flatten()
            .find(|v| v.volume_serial == volume_serial)
            .copied()
    }

    /// Number of attached volumes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether no volumes are attached.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Filter Manager filename resolution mode used for a callback invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameResolutionKind {
    /// Fast `FLT_FILE_NAME_OPENED` query used on cache hits and pass-throughs.
    Opened,
    /// Full `FLT_FILE_NAME_NORMALIZED` query performed lazily on cache misses,
    /// second-look re-evaluations, or policy evaluation.
    Normalized,
}

/// Section synchronization type from `FLT_PARAMETERS::AcquireForSectionSynchronization`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionSyncType {
    /// Non-section-creation synchronization (`SyncTypeOther`).
    SyncTypeOther,
    /// Section object creation (`SyncTypeCreateSection`).
    SyncTypeCreateSection,
}

/// Section `PageProtection` bitmask wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PageProtection(pub u32);

impl PageProtection {
    /// Returns `true` if any `PAGE_EXECUTE*` bit is set.
    #[must_use]
    pub const fn is_executable(self) -> bool {
        (self.0 & PAGE_EXECUTE_MASK) != 0
    }
}

/// Policy for non-image data sections mapped with `PAGE_EXECUTE*` (`AccessKind::DataExec`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DataExecPolicy {
    /// Default: allow the mapping while recording an audit event.
    #[default]
    AuditDefault,
    /// Enforce through the agent verdict pipeline (may return `STATUS_ACCESS_DENIED`).
    Enforce,
    /// Ignore non-image data-exec mappings without auditing.
    Ignore,
}

/// Policy for executing named NTFS alternate data streams (`file:stream`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AdsPolicy {
    /// Default: immediately deny ADS execution pre-execution (`STATUS_ACCESS_DENIED`).
    #[default]
    DenyByDefault,
    /// Forward ADS execution to the policy agent for rule evaluation.
    Evaluate,
}

/// Policy for executing binaries located on [`VolumeKind::Network`] volumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum NetworkExecutionPolicy {
    /// Evaluate network executions through the policy agent.
    #[default]
    Evaluate,
    /// Deny all executable mappings from network volumes pre-execution.
    DenyAll,
}

/// Policy for executing binaries located on [`VolumeKind::Removable`] volumes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RemovableExecutionPolicy {
    /// Evaluate removable executions through the full policy engine.
    #[default]
    Evaluate,
    /// Permit only Authenticode-signed files (evaluated by signature rules);
    /// deny unsigned binaries on removable media pre-execution.
    SignatureRulesOnly,
    /// Deny all executable mappings from removable media pre-execution.
    DenyAll,
}

/// User-experience mode when an executable is blocked pre-execution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum BlockedExeUx {
    /// Default: fail section creation with `STATUS_ACCESS_DENIED` and no extra UI dispatch.
    #[default]
    Fail,
    /// Still fail process creation with `STATUS_ACCESS_DENIED` (never redirecting the
    /// image to a stub binary!) and ask the user-mode agent to launch a notifier
    /// in the caller's Terminal Services session.
    MessageStub,
}

/// Notification request emitted to the user-mode agent under [`BlockedExeUx::MessageStub`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotifierRequest {
    /// Blocked caller PID.
    pub pid: u32,
    /// Caller Terminal Services session ID where the agent should display the toast/dialog.
    pub session_id: u32,
    /// Target volume serial.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Matching rule ID (all zeroes if implicit/policy-default).
    pub rule_id: [u8; 16],
    /// Machine-readable reason code.
    pub reason_code: u32,
    /// Invariant: the minifilter NEVER redirects the blocked image to a stub executable.
    pub redirected_image: bool,
}

/// Static and runtime configuration for [`MinifilterEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinifilterConfig {
    /// Driver fallback mode (`FailSafe` or `FailSecure`) on disconnect, timeout, or back-pressure.
    pub failure_mode: DriverFailureMode,
    /// Handling of non-image `DataExec` mappings (audited by default).
    pub data_exec_policy: DataExecPolicy,
    /// Handling of NTFS alternate data streams (`DenyByDefault`).
    pub ads_policy: AdsPolicy,
    /// Handling of network-volume execution (`Evaluate` or `DenyAll`).
    pub network_execution: NetworkExecutionPolicy,
    /// Handling of removable-volume execution (`Evaluate`, `SignatureRulesOnly`, or `DenyAll`).
    pub removable_execution: RemovableExecutionPolicy,
    /// UX behaviour when blocking an executable (`Fail` default or `MessageStub`).
    pub blocked_exe_ux: BlockedExeUx,
    /// Hard verdict timeout in milliseconds (default 5,000 ms).
    pub verdict_timeout_ms: u64,
    /// Second-look re-evaluation window in seconds (default 10 s).
    pub second_look_window_secs: u64,
    /// Unload guard policy (production refuses unload; dev-only flag required for dev unload).
    pub unload_policy: UnloadPolicy,
}

impl Default for MinifilterConfig {
    fn default() -> Self {
        Self {
            failure_mode: DriverFailureMode::FailSafe,
            data_exec_policy: DataExecPolicy::AuditDefault,
            ads_policy: AdsPolicy::DenyByDefault,
            network_execution: NetworkExecutionPolicy::Evaluate,
            removable_execution: RemovableExecutionPolicy::Evaluate,
            blocked_exe_ux: BlockedExeUx::Fail,
            verdict_timeout_ms: DEFAULT_VERDICT_TIMEOUT_MS,
            second_look_window_secs: DEFAULT_SECOND_LOOK_WINDOW_SECS,
            unload_policy: UnloadPolicy {
                allow_unload_dev_only: false,
            },
        }
    }
}

/// Identity attributes of the calling thread/process initiating an IRP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerIdentity<'a> {
    /// Caller process ID.
    pub pid: u32,
    /// Caller thread ID.
    pub tid: u32,
    /// Caller parent process ID.
    pub parent_pid: u32,
    /// Monotonic process start key (`PsGetProcessStartKey`).
    pub start_key: u64,
    /// Terminal Services session ID.
    pub session_id: u32,
    /// Token integrity level RID (`0x2000` medium, `0x3000` high, `0x4000` system).
    pub integrity_level: u32,
    /// Token elevation type (`0` default, `1` full, `2` limited).
    pub token_elevation: u32,
    /// Whether the token holds local administrator privileges (NEVER grants implicit exemption).
    pub is_admin: bool,
    /// Whether the token is `NT AUTHORITY\SYSTEM` (NEVER grants implicit exemption).
    pub is_system: bool,
    /// Caller user SID string.
    pub user_sid: &'a str,
    /// 128-bit file ID of the caller process's own primary image.
    pub process_image_file_id: [u8; 16],
    /// Normalized image path of the caller process.
    pub process_image_path: &'a str,
    /// Verified Authenticode signer of the caller process, if signed.
    pub process_signer: Option<&'a str>,
    /// Caller process creation timestamp (Windows FILETIME).
    pub creation_time: i64,
}

/// Input to `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` pre-op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionSyncRequest<'a> {
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit volume GUID.
    pub volume_guid: [u8; 16],
    /// Target 128-bit NTFS/ReFS file ID.
    pub file_id: [u8; 16],
    /// Current target file USN or last-write timestamp.
    pub usn_or_last_write: i64,
    /// Cheap `FLT_FILE_NAME_OPENED` path (used on fast-path cache hits).
    pub opened_path: &'a str,
    /// Canonical `FLT_FILE_NAME_NORMALIZED` path (queried lazily on cache miss/eval).
    pub normalized_path: &'a str,
    /// Optional NTFS alternate data stream name (excluding default `:$DATA`).
    pub stream_name: Option<&'a str>,
    /// Section synchronization type (`SyncTypeCreateSection` vs `SyncTypeOther`).
    pub sync_type: SectionSyncType,
    /// Requested section page protection flags.
    pub page_protection: PageProtection,
    /// Executable mapping classification (`ProcessImage`, `Library`, `Driver`, `DataExec`).
    pub access_kind: AccessKind,
    /// Whether the target carries a verified Authenticode signature (used by `SignatureRulesOnly`).
    pub is_signed_for_removable: bool,
    /// Whether the target is OS-signed or present in the signed boot cache (`FailSecure`).
    pub is_os_signed_or_boot_cached: bool,
    /// Identity of the requesting process/thread.
    pub caller: CallerIdentity<'a>,
}

impl SectionSyncRequest<'_> {
    /// Returns `true` when this request targets a named alternate data stream
    /// (non-empty and not the default `$DATA` stream after stripping leading
    /// `:` and trailing `:$DATA`).
    #[must_use]
    pub fn is_ads(&self) -> bool {
        normalize_stream_name(self.stream_name).is_some()
    }
}

/// Source that determined a [`SectionSyncDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionSource {
    /// Non-execute or non-`SyncTypeCreateSection` request passed straight through.
    PassThrough,
    /// Allowed because caller matched [`TrustedAgentList`].
    TrustedAgent,
    /// Allowed because a time-bounded [`BreakGlassState`] window is active.
    BreakGlass,
    /// Allowed via audited signed process exclusion (prominent warning attached).
    ProcessExclusion {
        /// Matching exclusion ID.
        exclusion_id: u32,
    },
    /// Allowed via audited path interoperability exclusion.
    PathInteropExclusion {
        /// Matching exclusion ID.
        exclusion_id: u32,
    },
    /// Decided from the in-kernel `StreamContext` cache without waking the agent.
    CacheHit,
    /// Blocked pre-execution because target is a named NTFS alternate data stream.
    AdsBlocked,
    /// Blocked pre-execution by `network_execution = DenyAll`.
    NetworkDenied,
    /// Blocked pre-execution by `removable_execution = DenyAll`.
    RemovableDenied,
    /// Blocked pre-execution by `removable_execution = SignatureRulesOnly` on an unsigned file.
    RemovableUnsignedDenied,
    /// Allowed and audited by `data_exec_policy = AuditDefault`.
    DataExecAudited,
    /// Decided by live agent verdict reply.
    AgentVerdict,
    /// Decided by [`DriverFailureMode`] fallback.
    Fallback(FallbackReason),
}

/// Final pre-op decision returned to Filter Manager for section creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionSyncDecision {
    /// `NTSTATUS` returned by the pre-op (`STATUS_SUCCESS` or `STATUS_ACCESS_DENIED`).
    pub ntstatus: i32,
    /// Effective verdict action.
    pub verdict: VerdictAction,
    /// Origin of this decision.
    pub source: DecisionSource,
    /// Name resolution mode performed (`Opened` on cache hit, `Normalized` on miss/eval).
    pub name_resolution: NameResolutionKind,
    /// Optional agent notification request emitted under [`BlockedExeUx::MessageStub`].
    pub notifier: Option<NotifierRequest>,
    /// Optional prominent warning attached when a process exclusion matched.
    pub exclusion_warning: Option<&'static str>,
    /// Whether this decision resulted from a **Second look** re-evaluation.
    pub second_look: bool,
}

impl SectionSyncDecision {
    /// Returns `true` when execution is blocked pre-execution (`STATUS_ACCESS_DENIED`).
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        self.ntstatus == STATUS_ACCESS_DENIED
    }
}

/// Pending query dispatched to the user-mode agent over `\PalisadePort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentVerdictQuery {
    /// Unique correlation ID allocated by [`FilterPort`].
    pub request_id: u64,
    /// Name resolution performed (always [`NameResolutionKind::Normalized`] on agent queries).
    pub name_resolution: NameResolutionKind,
    /// Normalized path bytes.
    path: [u8; MAX_QUERY_PATH_BYTES],
    path_len: usize,
    /// Optional stream name bytes.
    stream: [u8; MAX_QUERY_STREAM_BYTES],
    stream_len: usize,
    /// Whether target is an ADS.
    pub is_ads: bool,
    /// Target volume classification.
    pub volume_kind: VolumeKind,
    /// Kind of executable mapping.
    pub access_kind: AccessKind,
    /// Optional kernel-cached SHA-256 preserved across a **Second look** re-evaluation.
    pub cached_sha256: Option<[u8; 32]>,
    /// Whether this query is a **Second look** re-evaluation.
    pub second_look: bool,
    /// Whether `removable_execution = SignatureRulesOnly` applies to this evaluation.
    pub removable_signature_only: bool,
}

impl AgentVerdictQuery {
    /// Normalized path string carried by this query.
    #[must_use]
    pub fn normalized_path(&self) -> &str {
        self.path
            .get(..self.path_len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }

    /// Optional alternate data stream name carried by this query.
    #[must_use]
    pub fn stream_name(&self) -> Option<&str> {
        if self.stream_len == 0 {
            return None;
        }
        self.stream
            .get(..self.stream_len)
            .and_then(|b| core::str::from_utf8(b).ok())
    }
}

/// Immediate step returned by [`MinifilterEngine::on_pre_acquire_for_section_sync`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SectionSyncStep {
    /// Decided synchronously in the kernel (pass-through, cache hit, static policy block,
    /// exclusion, or fallback).
    Decided(SectionSyncDecision),
    /// Dispatched to the connected agent over `\PalisadePort`; caller must wait for
    /// [`VerdictReply`] (or timeout) and pass it to [`MinifilterEngine::complete_agent_verdict`].
    AskAgent(AgentVerdictQuery),
}

/// `IRP_MJ_CREATE` post-op input used to track execute-intent opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateEvent<'a> {
    /// Target volume serial number.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Desired access mask from `Create.SecurityContext->DesiredAccess`.
    pub desired_access: u32,
    /// Caller PID.
    pub pid: u32,
    /// Caller session ID.
    pub session_id: u32,
    /// Caller user SID string.
    pub user_sid: &'a str,
    /// Monotonic timestamp (ms).
    pub now_ms: u64,
}

/// Recorded `IRP_MJ_CREATE` execute-intent open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecuteIntentRecord {
    /// Target volume serial.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Caller PID.
    pub pid: u32,
    /// Caller session ID.
    pub session_id: u32,
    /// Hash of caller user SID.
    pub user_sid_hash: u64,
    /// Timestamp (ms) of the open.
    pub opened_at_ms: u64,
}

/// `IRP_MJ_WRITE` callback input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteEvent<'a> {
    /// Target volume serial.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Writer process ID.
    pub writer_pid: u32,
    /// Writer / owner SID string.
    pub owner_sid: &'a str,
    /// Timestamp (ms).
    pub now_ms: u64,
}

/// `IRP_MJ_SET_INFORMATION` file-mutation class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SetInfoKind {
    /// `FileRenameInformation` / `FileRenameInformationEx`.
    Rename,
    /// `FileLinkInformation` / `FileLinkInformationEx`.
    HardLink,
    /// `FileDispositionInformation` / `FileDispositionInformationEx`.
    Disposition,
    /// Non-invalidating metadata update.
    Other,
}

/// `IRP_MJ_SET_INFORMATION` callback input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetInfoEvent {
    /// Target volume serial.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Mutation kind.
    pub kind: SetInfoKind,
}

/// `IRP_MJ_CLEANUP` callback input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CleanupEvent<'a> {
    /// Target volume serial.
    pub volume_serial: u64,
    /// Target 128-bit file ID.
    pub file_id: [u8; 16],
    /// Whether this handle performed writes prior to cleanup.
    pub was_written: bool,
    /// Closing process ID.
    pub pid: u32,
    /// Closing owner/user SID string.
    pub owner_sid: &'a str,
    /// Timestamp (ms).
    pub now_ms: u64,
}

/// Cumulative callback and lazy-normalization telemetry counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MinifilterMetrics {
    /// Total `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` calls observed.
    pub section_sync_total: u64,
    /// Non-execute / non-create-section pass-throughs.
    pub section_sync_passthrough: u64,
    /// Total executable mappings denied pre-execution (`STATUS_ACCESS_DENIED`).
    pub blocked_total: u64,
    /// Total executable mappings allowed (including `AuditAllow`).
    pub allowed_total: u64,
    /// Total ADS execution attempts blocked by default.
    pub ads_blocked: u64,
    /// Total `DataExec` mappings audited by default.
    pub data_exec_audited: u64,
    /// Total network executions denied by `NetworkExecutionPolicy::DenyAll`.
    pub network_denied: u64,
    /// Total removable executions denied by `RemovableExecutionPolicy`.
    pub removable_denied: u64,
    /// Total `FLT_FILE_NAME_OPENED` fast-path resolutions.
    pub opened_name_queries: u64,
    /// Total lazy `FLT_FILE_NAME_NORMALIZED` resolutions.
    pub normalized_name_queries: u64,
    /// Total `MessageStub` user-session notifier dispatches emitted on deny.
    pub notifier_requests_emitted: u64,
    /// Total `IRP_MJ_CREATE` execute-intent opens tracked.
    pub execute_intent_opens: u64,
    /// Total write/cleanup origin/owner attributions recorded.
    pub origin_records_written: u64,
}

/// Portable, `no_std`, `#![forbid(unsafe_code)]` minifilter state machine (#110).
#[derive(Debug)]
pub struct MinifilterEngine<
    const CACHE_CAP: usize = DEFAULT_CACHE_CAPACITY,
    const MAX_IN_FLIGHT: usize = DEFAULT_MAX_IN_FLIGHT,
> {
    config: MinifilterConfig,
    volumes: VolumeTable,
    cache: StreamContextCache<CACHE_CAP>,
    port: FilterPort<MAX_IN_FLIGHT>,
    exclusions: ExclusionRegistry,
    trusted_agents: TrustedAgentList,
    break_glass: BreakGlassState,
    execute_intents: [Option<ExecuteIntentRecord>; MAX_EXECUTE_INTENTS],
    execute_intent_cursor: usize,
    metrics: MinifilterMetrics,
}

impl<const CACHE_CAP: usize, const MAX_IN_FLIGHT: usize> Default
    for MinifilterEngine<CACHE_CAP, MAX_IN_FLIGHT>
{
    fn default() -> Self {
        Self::new(MinifilterConfig::default(), PortSecurityPolicy::new())
    }
}

impl<const CACHE_CAP: usize, const MAX_IN_FLIGHT: usize>
    MinifilterEngine<CACHE_CAP, MAX_IN_FLIGHT>
{
    /// Constructs a new minifilter engine with explicit configuration and port security policy.
    #[must_use]
    pub const fn new(config: MinifilterConfig, port_security: PortSecurityPolicy) -> Self {
        Self {
            config,
            volumes: VolumeTable::new(),
            cache: StreamContextCache::new(config.second_look_window_secs),
            port: FilterPort::new(
                port_security,
                config.failure_mode,
                config.verdict_timeout_ms,
            ),
            exclusions: ExclusionRegistry::new(),
            trusted_agents: TrustedAgentList::new(),
            break_glass: BreakGlassState::new(),
            execute_intents: [None; MAX_EXECUTE_INTENTS],
            execute_intent_cursor: 0,
            metrics: MinifilterMetrics {
                section_sync_total: 0,
                section_sync_passthrough: 0,
                blocked_total: 0,
                allowed_total: 0,
                ads_blocked: 0,
                data_exec_audited: 0,
                network_denied: 0,
                removable_denied: 0,
                opened_name_queries: 0,
                normalized_name_queries: 0,
                notifier_requests_emitted: 0,
                execute_intent_opens: 0,
                origin_records_written: 0,
            },
        }
    }

    /// Read-only access to the engine configuration.
    #[must_use]
    pub const fn config(&self) -> &MinifilterConfig {
        &self.config
    }

    /// Updates the engine configuration, propagating `failure_mode` and
    /// `verdict_timeout_ms` to the port and `second_look_window_secs` to the cache.
    pub fn set_config(&mut self, config: MinifilterConfig) {
        self.config = config;
        self.port.set_failure_mode(config.failure_mode);
        self.port.set_verdict_timeout_ms(config.verdict_timeout_ms);
        self.cache
            .set_second_look_window_secs(config.second_look_window_secs);
    }

    /// Read-only access to the filter communication port.
    #[must_use]
    pub const fn port(&self) -> &FilterPort<MAX_IN_FLIGHT> {
        &self.port
    }

    /// Mutable access to the filter communication port.
    pub fn port_mut(&mut self) -> &mut FilterPort<MAX_IN_FLIGHT> {
        &mut self.port
    }

    /// Read-only access to the `StreamContext` verdict cache.
    #[must_use]
    pub const fn cache(&self) -> &StreamContextCache<CACHE_CAP> {
        &self.cache
    }

    /// Mutable access to the `StreamContext` verdict cache.
    pub fn cache_mut(&mut self) -> &mut StreamContextCache<CACHE_CAP> {
        &mut self.cache
    }

    /// Read-only access to the volume table.
    #[must_use]
    pub const fn volumes(&self) -> &VolumeTable {
        &self.volumes
    }

    /// Mutable access to the exclusion registry.
    pub fn exclusions_mut(&mut self) -> &mut ExclusionRegistry {
        &mut self.exclusions
    }

    /// Read-only access to the exclusion registry.
    #[must_use]
    pub const fn exclusions(&self) -> &ExclusionRegistry {
        &self.exclusions
    }

    /// Mutable access to the explicit trusted-agent list.
    pub fn trusted_agents_mut(&mut self) -> &mut TrustedAgentList {
        &mut self.trusted_agents
    }

    /// Mutable access to the break-glass maintenance state.
    pub fn break_glass_mut(&mut self) -> &mut BreakGlassState {
        &mut self.break_glass
    }

    /// Snapshot of cumulative minifilter metrics.
    #[must_use]
    pub const fn metrics(&self) -> MinifilterMetrics {
        self.metrics
    }

    /// Evaluates `FilterUnloadCallback` against the dev-only unload guard.
    #[must_use]
    pub const fn can_unload(&self, is_dev_build: bool, is_mandatory: bool) -> UnloadDecision {
        self.config
            .unload_policy
            .evaluate(is_dev_build, is_mandatory)
    }

    /// `InstanceSetup` callback: registers a volume context.
    pub fn on_instance_setup(&mut self, volume: VolumeContext) -> bool {
        self.volumes.setup(volume)
    }

    /// `InstanceTeardown` callback: detaches a volume context.
    pub fn on_instance_teardown(&mut self, volume_serial: u64) -> bool {
        self.volumes.teardown(volume_serial)
    }

    /// `IRP_MJ_CREATE` post-op: records opens carrying `FILE_EXECUTE` or `GENERIC_EXECUTE`.
    pub fn on_post_create(&mut self, event: CreateEvent<'_>) -> bool {
        if (event.desired_access & (FILE_EXECUTE | GENERIC_EXECUTE)) == 0 {
            return false;
        }
        let rec = ExecuteIntentRecord {
            volume_serial: event.volume_serial,
            file_id: event.file_id,
            pid: event.pid,
            session_id: event.session_id,
            user_sid_hash: fnv1a_ascii_ci(event.user_sid),
            opened_at_ms: event.now_ms,
        };
        if let Some(slot) = self.execute_intents.get_mut(self.execute_intent_cursor) {
            *slot = Some(rec);
            self.execute_intent_cursor =
                (self.execute_intent_cursor + 1) % self.execute_intents.len();
        }
        self.metrics.execute_intent_opens = self.metrics.execute_intent_opens.saturating_add(1);
        true
    }

    /// Checks whether a recent `IRP_MJ_CREATE` recorded execute intent for `(volume_serial, file_id, pid)`.
    #[must_use]
    pub fn has_execute_intent(&self, volume_serial: u64, file_id: [u8; 16], pid: u32) -> bool {
        self.execute_intents
            .iter()
            .flatten()
            .any(|r| r.volume_serial == volume_serial && r.file_id == file_id && r.pid == pid)
    }

    /// `IRP_MJ_WRITE` callback: invalidates cached verdicts/hashes, taints any
    /// matching in-flight queries, and records writer origin/owner.
    pub fn on_write(&mut self, event: WriteEvent<'_>) -> usize {
        let _ = self.port.taint_file(event.volume_serial, event.file_id);
        let removed = self.cache.record_write_origin(
            event.volume_serial,
            event.file_id,
            event.writer_pid,
            fnv1a_ascii_ci(event.owner_sid),
            event.now_ms,
            InvalidationReason::FileWrite,
        );
        self.metrics.origin_records_written = self.metrics.origin_records_written.saturating_add(1);
        removed
    }

    /// `IRP_MJ_SET_INFORMATION` callback: invalidates cached verdicts and taints
    /// matching in-flight queries on rename, hard link, or disposition.
    pub fn on_set_information(&mut self, event: SetInfoEvent) -> usize {
        let reason = match event.kind {
            SetInfoKind::Rename => InvalidationReason::Rename,
            SetInfoKind::HardLink => InvalidationReason::HardLink,
            SetInfoKind::Disposition => InvalidationReason::Disposition,
            SetInfoKind::Other => return 0,
        };
        let _ = self.port.taint_file(event.volume_serial, event.file_id);
        self.cache
            .invalidate_file(event.volume_serial, event.file_id, reason)
    }

    /// `IRP_MJ_CLEANUP` callback: when a handle closed after writing, invalidates any cached
    /// entry, taints matching in-flight queries, and records finalized origin/owner attribution.
    pub fn on_cleanup(&mut self, event: CleanupEvent<'_>) -> usize {
        if !event.was_written {
            return 0;
        }
        let _ = self.port.taint_file(event.volume_serial, event.file_id);
        let removed = self.cache.record_write_origin(
            event.volume_serial,
            event.file_id,
            event.pid,
            fnv1a_ascii_ci(event.owner_sid),
            event.now_ms,
            InvalidationReason::CleanupAfterWrite,
        );
        self.metrics.origin_records_written = self.metrics.origin_records_written.saturating_add(1);
        removed
    }

    /// Notifies the cache of a new policy generation, opening the **Second look** window.
    pub fn on_policy_generation_change(&mut self, new_generation: u64, now_ms: u64) {
        self.cache
            .on_policy_generation_change(new_generation, now_ms);
    }

    /// Marks that a policy update is in progress (forcing **Second look** on cached hits).
    pub fn begin_policy_update(&mut self, now_ms: u64) {
        self.cache.begin_policy_update(now_ms);
    }

    /// Marks completion of a policy update and advances the active generation.
    pub fn end_policy_update(&mut self, new_generation: u64, now_ms: u64) {
        self.cache.end_policy_update(new_generation, now_ms);
    }

    /// Sweeps timed-out in-flight verdict requests on `\PalisadePort`.
    pub fn poll_timeouts(&mut self, now_ms: u64) -> TimeoutBatch {
        self.port.poll_timeouts(now_ms)
    }

    /// `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` pre-op decision step.
    ///
    /// Note: Admin and `SYSTEM` callers receive **no** implicit exemption. Only
    /// [`TrustedAgentList`], active [`BreakGlassState`], and explicitly audited
    /// exclusions bypass enforcement.
    pub fn on_pre_acquire_for_section_sync(
        &mut self,
        req: &SectionSyncRequest<'_>,
        now_ms: u64,
    ) -> SectionSyncStep {
        self.metrics.section_sync_total = self.metrics.section_sync_total.saturating_add(1);

        // 1. Only intercept SyncTypeCreateSection + PAGE_EXECUTE*.
        if req.sync_type != SectionSyncType::SyncTypeCreateSection
            || !req.page_protection.is_executable()
        {
            self.metrics.section_sync_passthrough =
                self.metrics.section_sync_passthrough.saturating_add(1);
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            return SectionSyncStep::Decided(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: VerdictAction::Allow,
                source: DecisionSource::PassThrough,
                name_resolution: NameResolutionKind::Opened,
                notifier: None,
                exclusion_warning: None,
                second_look: false,
            });
        }

        // 2. Explicit trusted-agent exemption (never implicit admin/SYSTEM!).
        if self.trusted_agents.is_trusted(
            req.caller.pid,
            req.caller.start_key,
            req.caller.process_image_file_id,
            req.caller.process_signer,
        ) {
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
            return SectionSyncStep::Decided(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: VerdictAction::Allow,
                source: DecisionSource::TrustedAgent,
                name_resolution: NameResolutionKind::Opened,
                notifier: None,
                exclusion_warning: None,
                second_look: false,
            });
        }

        // 3. Explicit time-bounded break-glass exemption.
        if self.break_glass.is_active(now_ms) {
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
            return SectionSyncStep::Decided(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: VerdictAction::AuditAllow,
                source: DecisionSource::BreakGlass,
                name_resolution: NameResolutionKind::Opened,
                notifier: None,
                exclusion_warning: None,
                second_look: false,
            });
        }

        // 4. ADS enforcement: denied by default before DataExec or any agent round-trip.
        let normalized_stream = normalize_stream_name(req.stream_name);
        let is_ads = normalized_stream.is_some();
        if is_ads && self.config.ads_policy == AdsPolicy::DenyByDefault {
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            self.metrics.ads_blocked = self.metrics.ads_blocked.saturating_add(1);
            return SectionSyncStep::Decided(self.build_blocked_decision(
                req.caller.pid,
                req.caller.session_id,
                req.volume_serial,
                req.file_id,
                [0u8; 16],
                1, // ADS blocked reason code
                DecisionSource::AdsBlocked,
                NameResolutionKind::Opened,
                req.access_kind,
                false,
            ));
        }

        // 5. Volume-kind execution policies (`Network`, `Removable`, and fail-closed `Unknown`),
        // enforced before `DataExecPolicy::AuditDefault`/`Ignore` so data sections from denied
        // media cannot bypass network or removable deny rules.
        let volume_kind = self
            .volumes
            .get(req.volume_serial)
            .map_or(VolumeKind::Unknown, |v| v.kind);

        if matches!(volume_kind, VolumeKind::Network | VolumeKind::Unknown)
            && self.config.network_execution == NetworkExecutionPolicy::DenyAll
        {
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            self.metrics.network_denied = self.metrics.network_denied.saturating_add(1);
            return SectionSyncStep::Decided(self.build_blocked_decision(
                req.caller.pid,
                req.caller.session_id,
                req.volume_serial,
                req.file_id,
                [0u8; 16],
                2, // Network execution denied
                DecisionSource::NetworkDenied,
                NameResolutionKind::Opened,
                req.access_kind,
                false,
            ));
        }

        let mut removable_signature_only = false;
        if matches!(volume_kind, VolumeKind::Removable | VolumeKind::Unknown) {
            match self.config.removable_execution {
                RemovableExecutionPolicy::DenyAll => {
                    self.metrics.opened_name_queries =
                        self.metrics.opened_name_queries.saturating_add(1);
                    self.metrics.removable_denied = self.metrics.removable_denied.saturating_add(1);
                    return SectionSyncStep::Decided(self.build_blocked_decision(
                        req.caller.pid,
                        req.caller.session_id,
                        req.volume_serial,
                        req.file_id,
                        [0u8; 16],
                        3, // Removable execution denied
                        DecisionSource::RemovableDenied,
                        NameResolutionKind::Opened,
                        req.access_kind,
                        false,
                    ));
                }
                RemovableExecutionPolicy::SignatureRulesOnly => {
                    if !req.is_signed_for_removable {
                        self.metrics.opened_name_queries =
                            self.metrics.opened_name_queries.saturating_add(1);
                        self.metrics.removable_denied =
                            self.metrics.removable_denied.saturating_add(1);
                        return SectionSyncStep::Decided(self.build_blocked_decision(
                            req.caller.pid,
                            req.caller.session_id,
                            req.volume_serial,
                            req.file_id,
                            [0u8; 16],
                            4, // Removable unsigned denied
                            DecisionSource::RemovableUnsignedDenied,
                            NameResolutionKind::Opened,
                            req.access_kind,
                            false,
                        ));
                    }
                    removable_signature_only = true;
                }
                RemovableExecutionPolicy::Evaluate => {}
            }
        }

        // 6. DataExec policy: audited by default.
        if req.access_kind == AccessKind::DataExec {
            match self.config.data_exec_policy {
                DataExecPolicy::AuditDefault => {
                    self.metrics.opened_name_queries =
                        self.metrics.opened_name_queries.saturating_add(1);
                    self.metrics.data_exec_audited =
                        self.metrics.data_exec_audited.saturating_add(1);
                    self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
                    return SectionSyncStep::Decided(SectionSyncDecision {
                        ntstatus: STATUS_SUCCESS,
                        verdict: VerdictAction::AuditAllow,
                        source: DecisionSource::DataExecAudited,
                        name_resolution: NameResolutionKind::Opened,
                        notifier: None,
                        exclusion_warning: None,
                        second_look: false,
                    });
                }
                DataExecPolicy::Ignore => {
                    self.metrics.opened_name_queries =
                        self.metrics.opened_name_queries.saturating_add(1);
                    self.metrics.section_sync_passthrough =
                        self.metrics.section_sync_passthrough.saturating_add(1);
                    return SectionSyncStep::Decided(SectionSyncDecision {
                        ntstatus: STATUS_SUCCESS,
                        verdict: VerdictAction::Allow,
                        source: DecisionSource::PassThrough,
                        name_resolution: NameResolutionKind::Opened,
                        notifier: None,
                        exclusion_warning: None,
                        second_look: false,
                    });
                }
                DataExecPolicy::Enforce => {}
            }
        }

        // 7. Audited signed process exclusion check (requires path/wildcard + signer).
        if let Some(ExclusionMatch::Process {
            exclusion_id,
            warning,
        }) = self
            .exclusions
            .match_process(req.caller.process_image_path, req.caller.process_signer)
        {
            self.metrics.opened_name_queries = self.metrics.opened_name_queries.saturating_add(1);
            self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
            return SectionSyncStep::Decided(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: VerdictAction::AuditAllow,
                source: DecisionSource::ProcessExclusion { exclusion_id },
                name_resolution: NameResolutionKind::Opened,
                notifier: None,
                exclusion_warning: Some(warning),
                second_look: false,
            });
        }

        // 8. StreamContext cache fast path (uses `Opened` name on hit — lazy normalization!).
        let stream_key = StreamKey::new(req.volume_serial, req.file_id, req.stream_name);
        let (second_look, cached_sha256) =
            match self.cache.lookup(stream_key, req.usn_or_last_write, now_ms) {
                CacheLookup::Hit(ctx) => {
                    self.metrics.opened_name_queries =
                        self.metrics.opened_name_queries.saturating_add(1);
                    if ctx.verdict == VerdictAction::Deny {
                        return SectionSyncStep::Decided(self.build_blocked_decision(
                            req.caller.pid,
                            req.caller.session_id,
                            req.volume_serial,
                            req.file_id,
                            ctx.rule_id,
                            ctx.reason_code,
                            DecisionSource::CacheHit,
                            NameResolutionKind::Opened,
                            req.access_kind,
                            false,
                        ));
                    }
                    self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
                    return SectionSyncStep::Decided(SectionSyncDecision {
                        ntstatus: STATUS_SUCCESS,
                        verdict: ctx.verdict,
                        source: DecisionSource::CacheHit,
                        name_resolution: NameResolutionKind::Opened,
                        notifier: None,
                        exclusion_warning: None,
                        second_look: false,
                    });
                }
                CacheLookup::SecondLookRequired { cached, .. } => (true, cached.hash_cached),
                CacheLookup::Miss(_) => (false, None),
            };

        // 9. Cache miss or Second Look -> lazily resolve `Normalized` name.
        self.metrics.normalized_name_queries =
            self.metrics.normalized_name_queries.saturating_add(1);

        // 10. Audited path interoperability exclusion check (checked against normalized path).
        // Never apply path exclusions to named NTFS alternate data streams.
        if !is_ads
            && let Some(ExclusionMatch::PathInterop { exclusion_id }) =
                self.exclusions.match_path_interop(req.normalized_path)
        {
            self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
            return SectionSyncStep::Decided(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: VerdictAction::AuditAllow,
                source: DecisionSource::PathInteropExclusion { exclusion_id },
                name_resolution: NameResolutionKind::Normalized,
                notifier: None,
                exclusion_warning: None,
                second_look,
            });
        }

        // 11. Enqueue verdict query on `\PalisadePort` (bounded 256 in-flight + fallback).
        match self.port.enqueue_verdict(
            req.volume_serial,
            req.file_id,
            stream_key.stream_hash,
            req.usn_or_last_write,
            req.is_os_signed_or_boot_cached,
            second_look,
            req.caller.session_id,
            req.caller.pid,
            req.access_kind,
            now_ms,
        ) {
            EnqueueOutcome::Queued { request_id } => {
                let mut query = AgentVerdictQuery {
                    request_id,
                    name_resolution: NameResolutionKind::Normalized,
                    path: [0u8; MAX_QUERY_PATH_BYTES],
                    path_len: 0,
                    stream: [0u8; MAX_QUERY_STREAM_BYTES],
                    stream_len: 0,
                    is_ads,
                    volume_kind,
                    access_kind: req.access_kind,
                    cached_sha256,
                    second_look,
                    removable_signature_only,
                };
                copy_truncated(req.normalized_path, &mut query.path, &mut query.path_len);
                if let Some(stream) = normalized_stream {
                    copy_truncated(stream, &mut query.stream, &mut query.stream_len);
                }
                SectionSyncStep::AskAgent(query)
            }
            EnqueueOutcome::Fallback(fb) => {
                if fb.action == VerdictAction::Deny {
                    SectionSyncStep::Decided(self.build_blocked_decision(
                        req.caller.pid,
                        req.caller.session_id,
                        req.volume_serial,
                        req.file_id,
                        [0u8; 16],
                        5, // Fallback deny
                        DecisionSource::Fallback(fb.reason),
                        NameResolutionKind::Normalized,
                        req.access_kind,
                        second_look,
                    ))
                } else {
                    self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
                    SectionSyncStep::Decided(SectionSyncDecision {
                        ntstatus: STATUS_SUCCESS,
                        verdict: fb.action,
                        source: DecisionSource::Fallback(fb.reason),
                        name_resolution: NameResolutionKind::Normalized,
                        notifier: None,
                        exclusion_warning: None,
                        second_look,
                    })
                }
            }
        }
    }

    /// Completes a pending [`SectionSyncStep::AskAgent`] request when the agent returns
    /// a [`VerdictReply`], populating the `StreamContext` cache when cacheable.
    ///
    /// Returns `None` if `reply` is unmatched, ABI-incompatible, or its in-flight
    /// entry was tainted by a concurrent write, rename, hard-link, disposition,
    /// or post-write cleanup (refusing both to cache and to apply a stale verdict
    /// so the caller must re-evaluate).
    pub fn complete_agent_verdict(
        &mut self,
        reply: &VerdictReply,
        hash_cached: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Option<SectionSyncDecision> {
        let entry = self.port.complete_reply(reply)?;
        if entry.invalidated {
            return None;
        }
        let action = reply.verdict_action().unwrap_or(VerdictAction::Deny);

        if reply.cache_ttl_secs > 0
            || (reply.flags & palisade_core::driver_abi::REPLY_FLAG_CACHEABLE) != 0
        {
            let key = StreamKey {
                volume_serial: entry.volume_serial,
                file_id: entry.file_id,
                stream_hash: entry.stream_hash,
            };
            let ctx = StreamContext::new(
                key,
                entry.usn_or_last_write,
                action,
                reply.policy_generation,
                reply.rule_id,
                reply.reason_code,
                hash_cached,
                now_ms,
                reply.cache_ttl_secs,
            );
            self.cache.insert(ctx);
        }

        if action == VerdictAction::Deny {
            Some(self.build_blocked_decision(
                entry.pid,
                entry.session_id,
                entry.volume_serial,
                entry.file_id,
                reply.rule_id,
                reply.reason_code,
                DecisionSource::AgentVerdict,
                NameResolutionKind::Normalized,
                entry.access_kind,
                entry.second_look,
            ))
        } else {
            self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
            Some(SectionSyncDecision {
                ntstatus: STATUS_SUCCESS,
                verdict: action,
                source: DecisionSource::AgentVerdict,
                name_resolution: NameResolutionKind::Normalized,
                notifier: None,
                exclusion_warning: None,
                second_look: entry.second_look,
            })
        }
    }

    /// Convenience helper that runs `on_pre_acquire_for_section_sync` and, when the
    /// agent must be queried, invokes `agent` synchronously to obtain `(VerdictReply, Option<[u8; 32]>)`.
    ///
    /// If `agent` returns `None`, simulates a hard verdict timeout at `now_ms + verdict_timeout_ms`.
    pub fn evaluate_section_sync<F>(
        &mut self,
        req: &SectionSyncRequest<'_>,
        now_ms: u64,
        mut agent: F,
    ) -> SectionSyncDecision
    where
        F: FnMut(&AgentVerdictQuery) -> Option<(VerdictReply, Option<[u8; 32]>)>,
    {
        match self.on_pre_acquire_for_section_sync(req, now_ms) {
            SectionSyncStep::Decided(decision) => decision,
            SectionSyncStep::AskAgent(query) => {
                if let Some((reply, hash)) = agent(&query)
                    && let Some(decision) = self.complete_agent_verdict(&reply, hash, now_ms)
                {
                    return decision;
                }
                let timeout_at = now_ms.saturating_add(self.config.verdict_timeout_ms);
                let fb = self
                    .port
                    .check_request_timeout(query.request_id, timeout_at);
                match fb {
                    Some(fb) if fb.action == VerdictAction::Deny => self.build_blocked_decision(
                        req.caller.pid,
                        req.caller.session_id,
                        req.volume_serial,
                        req.file_id,
                        [0u8; 16],
                        5,
                        DecisionSource::Fallback(fb.reason),
                        NameResolutionKind::Normalized,
                        req.access_kind,
                        query.second_look,
                    ),
                    Some(fb) => {
                        self.metrics.allowed_total = self.metrics.allowed_total.saturating_add(1);
                        SectionSyncDecision {
                            ntstatus: STATUS_SUCCESS,
                            verdict: fb.action,
                            source: DecisionSource::Fallback(fb.reason),
                            name_resolution: NameResolutionKind::Normalized,
                            notifier: None,
                            exclusion_warning: None,
                            second_look: query.second_look,
                        }
                    }
                    None => self.build_blocked_decision(
                        req.caller.pid,
                        req.caller.session_id,
                        req.volume_serial,
                        req.file_id,
                        [0u8; 16],
                        5,
                        DecisionSource::Fallback(FallbackReason::Timeout),
                        NameResolutionKind::Normalized,
                        req.access_kind,
                        query.second_look,
                    ),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_blocked_decision(
        &mut self,
        pid: u32,
        session_id: u32,
        volume_serial: u64,
        file_id: [u8; 16],
        rule_id: [u8; 16],
        reason_code: u32,
        source: DecisionSource,
        name_resolution: NameResolutionKind,
        access_kind: AccessKind,
        second_look: bool,
    ) -> SectionSyncDecision {
        self.metrics.blocked_total = self.metrics.blocked_total.saturating_add(1);
        let notifier = if self.config.blocked_exe_ux == BlockedExeUx::MessageStub
            && access_kind == AccessKind::ProcessImage
        {
            self.metrics.notifier_requests_emitted =
                self.metrics.notifier_requests_emitted.saturating_add(1);
            Some(NotifierRequest {
                pid,
                session_id,
                volume_serial,
                file_id,
                rule_id,
                reason_code,
                redirected_image: false,
            })
        } else {
            None
        };
        SectionSyncDecision {
            ntstatus: STATUS_ACCESS_DENIED,
            verdict: VerdictAction::Deny,
            source,
            name_resolution,
            notifier,
            exclusion_warning: None,
            second_look,
        }
    }
}

fn copy_truncated<const N: usize>(src: &str, dst: &mut [u8; N], out_len: &mut usize) {
    let mut end = src.len().min(N);
    while end > 0 && !src.is_char_boundary(end) {
        end -= 1;
    }
    if let (Some(src_slice), Some(dst_slice)) = (src.as_bytes().get(..end), dst.get_mut(..end)) {
        dst_slice.copy_from_slice(src_slice);
        *out_len = end;
    }
}
