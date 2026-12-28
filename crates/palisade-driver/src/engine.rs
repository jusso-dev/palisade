//! The portable callback engine (#111).
//!
//! Every kernel notification callback is a thin shim (in `kernel`, Windows
//! with the `wdk` feature only) that converts the OS structures into the
//! plain inputs below and calls one [`CallbackEngine`] method. Everything
//! that decides something lives here, with no `unsafe` and no OS calls, so
//! the whole decision logic is unit-tested on every platform.
//!
//! | Callback | Method | Can block? |
//! |---|---|---|
//! | process create | [`CallbackEngine::begin_process_create`], [`CallbackEngine::finish_process_create`] | yes (`CreationStatus`) |
//! | process exit | [`CallbackEngine::on_process_exit`] | no |
//! | image load | [`CallbackEngine::on_image_load`] | **no**: observe only; blocking is at section creation (#110) |
//! | thread create | [`CallbackEngine::on_thread_create`] | no; the agent responds |
//! | object (handle) | [`CallbackEngine::on_handle`] | strips rights |
//! | registry | [`CallbackEngine::on_registry`] | yes (agent keys only) |
//!
//! The engine is not thread-safe by itself: the kernel layer holds it under
//! one lock and never calls it at a raised IRQL where the lock cannot be taken.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, BreakGlassMsg, CONFIG_FLAG_REGISTRY_PROTECTION, CONFIG_FLAG_REPORT_IFEO,
    CallbackConfigMsg, DriverFailureMode, IMAGE_FLAG_CONFLICTING_ARCH,
    IMAGE_FLAG_HAS_SECTION_VERDICT, IMAGE_FLAG_MAIN_IMAGE_MISMATCH, IMAGE_FLAG_PRIMARY_IMAGE,
    IMAGE_FLAG_SECTION_SYNC_OFF, IMAGE_FLAG_SYSTEM_MODE, IMAGE_FLAG_UNATTRIBUTED, ImageLoadMsg,
    MAX_ABI_PATH_BYTES, PROCESS_FLAG_APPCONTAINER, PROCESS_FLAG_CMDLINE_TRUNCATED,
    PROCESS_FLAG_FILE_OBJECT_MISSING, PROCESS_FLAG_IMAGE_PATH_TRUNCATED, PROCESS_FLAG_SUBSYSTEM,
    PROCESS_TAG_POLICY_PROTECTED, PROCESS_TAG_PROTECTED, PROCESS_TAG_SUBSYSTEM,
    PROCESS_TAG_TRUSTED, ProcessCreateMsg, ProcessExitMsg, ProtectProcessMsg, RegistryOperation,
    SelectorKind, SubsystemProcessMode, THREAD_FLAG_IMAGE_BACKED, THREAD_FLAG_INJECTION_ORIGIN,
    THREAD_FLAG_REMOTE, THREAD_FLAG_START_UNKNOWN, ThreadCreateMsg, VerdictAction, VerdictReply,
};

use crate::context::{ContextTable, ProcessContext};
use crate::handle::{self, HandleDecision, HandleRequest, Party, RateLimiter};
use crate::registry::{self, RegistryTarget, RegistryVerdict, RegistryWrite};
use crate::ring::{AsyncRecord, EventRing};

/// Longest break-glass window the driver honours, whatever the agent asks (4 hours).
pub const MAX_BREAK_GLASS_MS: u64 = 4 * 60 * 60 * 1_000;

/// Process tags that mark a context entry as security-protected and
/// non-evictable under table pressure (`PROCESS_TAG_SUBSYSTEM` alone is
/// evictable so untrusted subsystem processes cannot exhaust the table).
const NON_EVICTABLE_TAGS: u32 =
    PROCESS_TAG_PROTECTED | PROCESS_TAG_TRUSTED | PROCESS_TAG_POLICY_PROTECTED;

/// Process ID of the System process; it and the idle process are never
/// treated as remote-thread creators or registry tamperers.
pub const SYSTEM_PID: u32 = 4;

/// The process-create notification, converted from `PS_CREATE_NOTIFY_INFO`.
#[derive(Clone, Copy, Debug)]
pub struct ProcessCreateInfo<'a> {
    /// New process ID.
    pub pid: u32,
    /// New process start key.
    pub start_key: u64,
    /// `ParentProcessId`.
    pub parent_pid: u32,
    /// `CreatingThreadId.UniqueProcess`.
    pub creator_pid: u32,
    /// `CreatingThreadId.UniqueThread`.
    pub creator_tid: u32,
    /// Whether `FileObject` was supplied (not for pico processes).
    pub file_object_present: bool,
    /// Volume serial of the image file.
    pub volume_serial: u64,
    /// File ID of the image file (all zeroes when unknown).
    pub image_file_id: [u8; 16],
    /// `ImageFileName`, converted to UTF-8.
    pub image_path: &'a str,
    /// Whether the conversion cut `image_path`.
    pub image_path_truncated: bool,
    /// `CommandLine`, converted to UTF-8, when supplied.
    pub command_line: Option<&'a str>,
    /// Whether the OS or the conversion cut the command line.
    pub command_line_truncated: bool,
    /// `IsSubsystemProcess`.
    pub is_subsystem_process: bool,
    /// Token session ID.
    pub session_id: u32,
    /// Token integrity level RID.
    pub integrity_level: u32,
    /// Token elevation type.
    pub token_elevation: u32,
    /// Token user SID string.
    pub user_sid: &'a str,
    /// Whether the token is an AppContainer token.
    pub app_container: bool,
    /// Package family name for packaged tokens (empty when not captured).
    pub package_family: &'a str,
}

/// What to do after [`CallbackEngine::begin_process_create`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateStep {
    /// Decided without the agent: set `CreationStatus` accordingly.
    Decided(CreateOutcome),
    /// Send the filled message to the agent, wait up to the verdict timeout,
    /// then call [`CallbackEngine::finish_process_create`].
    AskAgent {
        /// Correlation ID the reply must echo.
        request_id: u64,
    },
}

/// The final process-create decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateOutcome {
    /// `false` sets `CreationStatus = STATUS_ACCESS_DENIED`.
    pub allow: bool,
    /// Whether the decision came from a fallback path.
    pub fallback: bool,
    /// Why.
    pub reason: CreateReason,
}

/// Why a process-create decision was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateReason {
    /// The agent's verdict.
    AgentVerdict,
    /// `subsystem_processes = deny`.
    SubsystemDenied,
    /// The agent is not connected; the failure mode decided.
    AgentUnavailable,
    /// The agent did not answer in time, or answered with a bad reply.
    Timeout,
}

/// The image-load notification, converted from `IMAGE_INFO` / `IMAGE_INFO_EX`.
#[derive(Clone, Copy, Debug)]
pub struct ImageLoadInfo<'a> {
    /// Process the image maps into (`0` for drivers).
    pub pid: u32,
    /// `ImageBase`.
    pub image_base: u64,
    /// `ImageSize`.
    pub image_size: u64,
    /// `SystemModeImage`.
    pub system_mode: bool,
    /// `ImageSignatureLevel`.
    pub signature_level: u8,
    /// `ImageSignatureType`.
    pub signature_type: u8,
    /// Volume serial from `IMAGE_INFO_EX::FileObject`.
    pub volume_serial: u64,
    /// File ID from `IMAGE_INFO_EX::FileObject` (all zeroes when unknown).
    pub file_id: [u8; 16],
    /// `FullImageName`, converted to UTF-8.
    pub path: &'a str,
    /// Whether the conversion cut `path`.
    pub path_truncated: bool,
    /// Whether the image architecture conflicts with the process.
    pub conflicting_architecture: bool,
    /// Whether the section-sync cache (#110) holds a verdict for this file.
    pub section_verdict_seen: bool,
}

/// A thread-create notification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadCreateInfo {
    /// `PsGetCurrentProcessId()` in the notify routine: the creator.
    pub creator_pid: u32,
    /// `PsGetCurrentThreadId()`: the creating thread.
    pub creator_tid: u32,
    /// `ProcessId` argument: where the thread runs.
    pub target_pid: u32,
    /// `ThreadId` argument.
    pub tid: u32,
    /// The thread's start address (`ThreadQuerySetWin32StartAddress`).
    pub start_address: u64,
    /// Whether `start_address` is in a `MEM_IMAGE` mapping, or `None` when
    /// it could not be read. An unreadable start is not called an injection.
    pub start_address_is_image_backed: Option<bool>,
}

/// A handle pre-operation, before the context lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleOp {
    /// Process opening or duplicating the handle.
    pub caller_pid: u32,
    /// Caller start key, or `0` when not read (the PID alone is used).
    pub caller_start_key: u64,
    /// For duplications, the process receiving the duplicated handle (`0` when
    /// not a duplication or unknown).
    pub duplicate_target_pid: u32,
    /// Start key of the process receiving the duplicated handle (`0` when unknown).
    pub duplicate_target_start_key: u64,
    /// Target process (owning process for thread objects).
    pub target_pid: u32,
    /// Target start key, or `0` when not read (the PID alone is used).
    pub target_start_key: u64,
    /// Whether the object is a thread.
    pub thread_object: bool,
    /// Whether the operation is a duplication.
    pub duplicate: bool,
    /// `KernelHandle`.
    pub kernel_handle: bool,
    /// Requested access.
    pub desired_access: u32,
}

/// Counters the kernel layer exposes through the status record.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineCounters {
    /// Process creations denied.
    pub processes_denied: u64,
    /// Process-create decisions taken by a fallback path.
    pub fallback_decisions: u64,
    /// Handle operations with rights stripped.
    pub handles_stripped: u64,
    /// Handle records the rate limiter suppressed.
    pub handle_records_suppressed: u64,
    /// Registry writes denied.
    pub registry_denied: u64,
}

/// The callback engine: context table, ring, configuration and counters.
///
/// `P` is the context-table capacity, `R` the ring capacity.
#[derive(Debug)]
pub struct CallbackEngine<const P: usize, const R: usize> {
    contexts: ContextTable<P>,
    ring: EventRing<R>,
    config: CallbackConfigMsg,
    handle_limiter: RateLimiter,
    break_glass_until_ms: Option<u64>,
    next_request_id: u64,
    agent_connected: bool,
    section_sync_active: bool,
    counters: EngineCounters,
}

impl<const P: usize, const R: usize> Default for CallbackEngine<P, R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const P: usize, const R: usize> CallbackEngine<P, R> {
    /// An engine with the default configuration and no agent connected.
    #[must_use]
    pub const fn new() -> Self {
        let config = CallbackConfigMsg::new();
        Self {
            contexts: ContextTable::new(),
            ring: EventRing::new(),
            handle_limiter: RateLimiter::new(
                config.handle_event_window_ms,
                config.handle_events_per_window,
            ),
            config,
            break_glass_until_ms: None,
            next_request_id: 1,
            agent_connected: false,
            section_sync_active: false,
            counters: EngineCounters {
                processes_denied: 0,
                fallback_decisions: 0,
                handles_stripped: 0,
                handle_records_suppressed: 0,
                registry_denied: 0,
            },
        }
    }

    /// The process context table.
    #[must_use]
    pub const fn contexts(&self) -> &ContextTable<P> {
        &self.contexts
    }

    /// The async ring.
    pub fn ring_mut(&mut self) -> &mut EventRing<R> {
        &mut self.ring
    }

    /// The async ring.
    #[must_use]
    pub const fn ring(&self) -> &EventRing<R> {
        &self.ring
    }

    /// The active configuration.
    #[must_use]
    pub const fn config(&self) -> &CallbackConfigMsg {
        &self.config
    }

    /// Counters.
    #[must_use]
    pub const fn counters(&self) -> EngineCounters {
        self.counters
    }

    /// Records whether the agent holds the filter port.
    pub fn set_agent_connected(&mut self, connected: bool) {
        self.agent_connected = connected;
    }

    /// Records whether section-sync enforcement (#110) is active, so a
    /// missing verdict is only a bypass signal when it is.
    pub fn set_section_sync_active(&mut self, active: bool) {
        self.section_sync_active = active;
    }

    /// Applies a configuration from the agent. A message for another ABI
    /// major version is ignored.
    pub fn apply_config(&mut self, config: &CallbackConfigMsg) -> bool {
        if crate::abi_major(config.abi_version) != crate::abi_major(ABI_VERSION) {
            return false;
        }
        self.config = *config;
        self.handle_limiter = RateLimiter::new(
            config.handle_event_window_ms,
            config.handle_events_per_window,
        );
        true
    }

    fn image_matches_any_rule(&self, image_file_id: &[u8; 16]) -> bool {
        if *image_file_id == [0; 16] {
            return false;
        }
        let img_kind = SelectorKind::ImageFileId as u32;
        self.config.active_rules().iter().any(|rule| {
            rule.objects != 0
                && rule.rights_mask != 0
                && ((rule.source.kind == img_kind && rule.source.file_id == *image_file_id)
                    || (rule.target.kind == img_kind && rule.target.file_id == *image_file_id))
        })
    }

    /// Evicts one non-protected process context slot to make room for a
    /// protected, trusted, or rule-matched process when the table is full.
    ///
    /// Entries carrying any [`NON_EVICTABLE_TAGS`] bit (`PROTECTED`, `TRUSTED`,
    /// `POLICY_PROTECTED`) are never evicted. Eviction priority prefers:
    /// 1. Untagged (`tags == 0`), non-rule-matched entries;
    /// 2. Subsystem-only (`PROCESS_TAG_SUBSYSTEM` without protection tags),
    ///    non-rule-matched entries;
    /// 3. When `allow_rule_matched` is `true` (used by [`Self::protect_process`]),
    ///    any remaining non-protected entry (including rule-matched ones).
    fn evict_unprotected_slot(&mut self, allow_rule_matched: bool) -> bool {
        let mut plain_victim: Option<(u32, u64)> = None;
        let mut subsystem_victim: Option<(u32, u64)> = None;
        let mut rule_victim: Option<(u32, u64)> = None;
        for ctx in self.contexts.iter() {
            if ctx.tags & NON_EVICTABLE_TAGS != 0 {
                continue;
            }
            if !self.image_matches_any_rule(&ctx.image_file_id) {
                if ctx.tags == 0 {
                    if plain_victim.is_none_or(|(_, key)| ctx.start_key < key) {
                        plain_victim = Some((ctx.pid, ctx.start_key));
                    }
                } else if subsystem_victim.is_none_or(|(_, key)| ctx.start_key < key) {
                    subsystem_victim = Some((ctx.pid, ctx.start_key));
                }
            } else if allow_rule_matched && rule_victim.is_none_or(|(_, key)| ctx.start_key < key) {
                rule_victim = Some((ctx.pid, ctx.start_key));
            }
        }
        let Some((pid, start_key)) = plain_victim.or(subsystem_victim).or(rule_victim) else {
            return false;
        };
        self.contexts.remove(pid, start_key).is_some()
    }

    /// Sets and clears protection tags on one live process instance. A
    /// process the table does not know yet (it started before the driver)
    /// gets an entry; if the table is full and the resulting entry carries
    /// protection or trust tags, an unprotected slot (including untrusted
    /// subsystem-only processes) is evicted so untrusted PID churn cannot cause
    /// self-protection to fail open. Returns `false` when the ABI major version
    /// differs, another live instance already occupies `msg.pid`, or every slot
    /// holds a protected/trusted process.
    pub fn protect_process(&mut self, msg: &ProtectProcessMsg) -> bool {
        if crate::abi_major(msg.abi_version) != crate::abi_major(ABI_VERSION) {
            return false;
        }
        if let Some(ctx) = self.contexts.get_instance_mut(msg.pid, msg.start_key) {
            ctx.tags = (ctx.tags | msg.add_tags) & !msg.remove_tags;
            return true;
        }
        if self.contexts.get(msg.pid).is_some() {
            // A different live instance already owns this PID; refuse to clobber
            // it with a stale ProtectProcess message.
            return false;
        }
        let mut ctx = ProcessContext::new(msg.pid, msg.start_key, [0; 16]);
        ctx.tags = msg.add_tags & !msg.remove_tags;
        ctx.primary_image_seen = true;
        ctx.initial_thread_seen = true;
        if self.contexts.len() >= P && ctx.tags & NON_EVICTABLE_TAGS != 0 {
            let _ = self.evict_unprotected_slot(true);
        }
        self.contexts.insert(ctx).is_ok()
    }

    /// Opens or closes a break-glass maintenance window (E09). A message for
    /// another ABI major version is ignored.
    pub fn break_glass(&mut self, msg: &BreakGlassMsg, now_ms: u64) {
        if crate::abi_major(msg.abi_version) != crate::abi_major(ABI_VERSION) {
            return;
        }
        self.break_glass_until_ms = (msg.active != 0)
            .then(|| now_ms.saturating_add(u64::from(msg.duration_ms).min(MAX_BREAK_GLASS_MS)));
    }

    /// Whether a break-glass window is open at `now_ms`.
    #[must_use]
    pub fn break_glass_active(&self, now_ms: u64) -> bool {
        self.break_glass_until_ms
            .is_some_and(|until| now_ms < until)
    }

    /// The context-table view of a process. With a non-zero `start_key`,
    /// an entry for another instance of the PID is ignored, so a reused PID
    /// never inherits protection or trust.
    fn party(&self, pid: u32, start_key: u64) -> Party {
        self.contexts
            .get(pid)
            .filter(|c| start_key == 0 || c.start_key == start_key)
            .map_or(Party::unknown(pid), |c| Party {
                pid,
                start_key: c.start_key,
                tags: c.tags,
                image_file_id: c.known_image().copied(),
            })
    }

    fn fallback(&self, reason: CreateReason) -> CreateOutcome {
        // Section-sync (#110) has already validated the image identity under
        // its own failure mode, so `fail_safe` keeps availability here. Only
        // `fail_secure` denies a launch whose context rules went unevaluated.
        CreateOutcome {
            allow: self.config.failure() == DriverFailureMode::FailSafe,
            fallback: true,
            reason,
        }
    }

    /// Records a new process and fills `out` with the `ProcessCreate`
    /// message for the agent. `out` is caller-owned so the kernel layer
    /// decides where the 1.3 KiB message lives.
    pub fn begin_process_create(
        &mut self,
        info: &ProcessCreateInfo<'_>,
        out: &mut ProcessCreateMsg,
    ) -> CreateStep {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);

        *out = ProcessCreateMsg::new(request_id, info.pid, info.parent_pid, info.creator_pid);
        out.creator_tid = info.creator_tid;
        out.start_key = info.start_key;
        out.session_id = info.session_id;
        out.integrity_level = info.integrity_level;
        out.token_elevation = info.token_elevation;
        out.volume_serial = info.volume_serial;
        out.image_file_id = info.image_file_id;
        out.set_image_path_truncating(info.image_path);
        if info.image_path_truncated {
            out.flags |= PROCESS_FLAG_IMAGE_PATH_TRUNCATED;
        }
        out.set_cmdline_truncating(info.command_line.unwrap_or(""));
        if info.command_line_truncated {
            out.flags |= PROCESS_FLAG_CMDLINE_TRUNCATED;
        }
        if !out.set_user_sid(info.user_sid) {
            out.set_user_sid("");
        }
        if !out.set_package_family(info.package_family) {
            out.set_package_family("");
        }
        if info.app_container {
            out.flags |= PROCESS_FLAG_APPCONTAINER;
        }
        if !info.file_object_present {
            out.flags |= PROCESS_FLAG_FILE_OBJECT_MISSING;
        }
        if info.is_subsystem_process {
            out.flags |= PROCESS_FLAG_SUBSYSTEM;
        }
        if let Some(parent) = self.contexts.get(info.parent_pid) {
            out.parent_start_key = parent.start_key;
            out.parent_image_file_id = parent.image_file_id;
        }
        if let Some(creator) = self.contexts.get(info.creator_pid) {
            out.creator_start_key = creator.start_key;
            out.creator_image_file_id = creator.image_file_id;
        }

        let mut ctx = ProcessContext::new(info.pid, info.start_key, info.image_file_id);
        ctx.parent_pid = info.parent_pid;
        ctx.parent_start_key = out.parent_start_key;
        ctx.creator_pid = info.creator_pid;
        if info.is_subsystem_process {
            ctx.tags |= PROCESS_TAG_SUBSYSTEM;
        }
        if self.contexts.len() >= P
            && self.contexts.get(info.pid).is_none()
            && self.image_matches_any_rule(&info.image_file_id)
        {
            let _ = self.evict_unprotected_slot(false);
        }
        // A full table only loses attribution; it never blocks a launch.
        let _ = self.contexts.insert(ctx);

        if info.is_subsystem_process && self.config.subsystem() == SubsystemProcessMode::Deny {
            let outcome = CreateOutcome {
                allow: false,
                fallback: false,
                reason: CreateReason::SubsystemDenied,
            };
            self.settle(info.pid, info.start_key, outcome, None);
            return CreateStep::Decided(outcome);
        }
        if !self.agent_connected {
            let outcome = self.fallback(CreateReason::AgentUnavailable);
            self.settle(info.pid, info.start_key, outcome, None);
            return CreateStep::Decided(outcome);
        }
        CreateStep::AskAgent { request_id }
    }

    /// Applies the agent's reply (or `None` on timeout) to a pending
    /// process creation.
    pub fn finish_process_create(
        &mut self,
        pid: u32,
        start_key: u64,
        request_id: u64,
        reply: Option<&VerdictReply>,
    ) -> CreateOutcome {
        let action = reply
            .filter(|r| {
                r.request_id == request_id
                    && crate::abi_major(r.abi_version) == crate::abi_major(ABI_VERSION)
            })
            .and_then(VerdictReply::verdict_action);
        let outcome = match action {
            Some(VerdictAction::Deny) => CreateOutcome {
                allow: false,
                fallback: false,
                reason: CreateReason::AgentVerdict,
            },
            Some(VerdictAction::Allow | VerdictAction::AuditAllow) => CreateOutcome {
                allow: true,
                fallback: false,
                reason: CreateReason::AgentVerdict,
            },
            None => self.fallback(CreateReason::Timeout),
        };
        self.settle(pid, start_key, outcome, reply.map(|r| r.rule_id));
        outcome
    }

    fn settle(&mut self, pid: u32, start_key: u64, outcome: CreateOutcome, rule: Option<[u8; 16]>) {
        if outcome.fallback {
            self.counters.fallback_decisions += 1;
        }
        if outcome.allow {
            if let (Some(ctx), Some(rule)) = (self.contexts.get_instance_mut(pid, start_key), rule)
            {
                ctx.verdict_rule = rule;
            }
        } else {
            self.counters.processes_denied += 1;
            self.contexts.remove(pid, start_key);
        }
    }

    /// Process exit: drops the context entry and queues an exit record.
    pub fn on_process_exit(&mut self, pid: u32, start_key: u64, exit_status: u32) -> Option<u64> {
        let removed = self.contexts.remove(pid, start_key);
        let mut msg = ProcessExitMsg::new(0, pid, start_key);
        msg.exit_status = exit_status;
        if let Some(ctx) = removed {
            msg.image_file_id = ctx.image_file_id;
        }
        self.ring.push(AsyncRecord::ProcessExit(msg))
    }

    /// Image load: attributes the image and queues an `ImageLoad` record.
    /// Never blocks: the return value is the record's sequence number, or
    /// `None` when the ring dropped it.
    pub fn on_image_load(&mut self, info: &ImageLoadInfo<'_>) -> Option<u64> {
        let mut msg = ImageLoadMsg::new(0, info.pid, info.image_base, info.image_size);
        msg.signature_level = info.signature_level;
        msg.signature_type = info.signature_type;
        msg.volume_serial = info.volume_serial;
        msg.file_id = info.file_id;
        msg.set_path_truncating(info.path);
        if info.system_mode {
            msg.flags |= IMAGE_FLAG_SYSTEM_MODE;
        }
        if info.section_verdict_seen {
            msg.flags |= IMAGE_FLAG_HAS_SECTION_VERDICT;
        }
        if !self.section_sync_active {
            msg.flags |= IMAGE_FLAG_SECTION_SYNC_OFF;
        }
        if info.conflicting_architecture {
            msg.flags |= IMAGE_FLAG_CONFLICTING_ARCH;
        }
        if !info.system_mode {
            match self.contexts.get_mut(info.pid) {
                Some(ctx) => {
                    msg.start_key = ctx.start_key;
                    if !ctx.primary_image_seen {
                        // The first image mapped into a new process is its main image.
                        ctx.primary_image_seen = true;
                        msg.flags |= IMAGE_FLAG_PRIMARY_IMAGE;
                        let expected = ctx.image_file_id;
                        if expected != [0; 16]
                            && info.file_id != [0; 16]
                            && expected != info.file_id
                        {
                            msg.flags |= IMAGE_FLAG_MAIN_IMAGE_MISMATCH;
                        }
                    }
                }
                None => msg.flags |= IMAGE_FLAG_UNATTRIBUTED,
            }
        }
        self.ring.push(AsyncRecord::ImageLoad(msg))
    }

    /// Whether a new thread is remote: created by another process, and not
    /// the initial thread of a new process (which its creator makes). The
    /// kernel layer calls this before querying the start address, so local
    /// threads cost nothing.
    pub fn is_remote_thread(&mut self, creator_pid: u32, target_pid: u32) -> bool {
        if let Some(ctx) = self.contexts.get_mut(target_pid)
            && !ctx.initial_thread_seen
        {
            ctx.initial_thread_seen = true;
            if creator_pid == ctx.creator_pid || creator_pid == ctx.parent_pid {
                return false;
            }
        }
        creator_pid != target_pid && creator_pid > SYSTEM_PID
    }

    /// Thread creation: queues a record for remote threads only. Returns
    /// the record's sequence number, or `None` when the thread is local,
    /// the initial thread of a new process, or the ring dropped it.
    pub fn on_thread_create(&mut self, info: &ThreadCreateInfo) -> Option<u64> {
        if self.is_remote_thread(info.creator_pid, info.target_pid) {
            self.record_remote_thread(info)
        } else {
            None
        }
    }

    /// Queues the record for a thread [`Self::is_remote_thread`] accepted.
    /// A start address outside any image mapping is an injection origin.
    pub fn record_remote_thread(&mut self, info: &ThreadCreateInfo) -> Option<u64> {
        let flags = THREAD_FLAG_REMOTE
            | match info.start_address_is_image_backed {
                Some(true) => THREAD_FLAG_IMAGE_BACKED,
                Some(false) => THREAD_FLAG_INJECTION_ORIGIN,
                None => THREAD_FLAG_START_UNKNOWN,
            };
        let msg = ThreadCreateMsg {
            abi_version: ABI_VERSION,
            flags,
            sequence: 0,
            creator_pid: info.creator_pid,
            creator_tid: info.creator_tid,
            target_pid: info.target_pid,
            tid: info.tid,
            creator_start_key: self
                .contexts
                .get(info.creator_pid)
                .map_or(0, |c| c.start_key),
            target_start_key: self
                .contexts
                .get(info.target_pid)
                .map_or(0, |c| c.start_key),
            start_address: info.start_address,
        };
        self.ring.push(AsyncRecord::ThreadCreate(msg))
    }

    /// Handle pre-operation: returns the access mask to grant.
    pub fn on_handle(&mut self, op: &HandleOp, now_ms: u64) -> HandleDecision {
        let duplicate_target = (op.duplicate && op.duplicate_target_pid != 0)
            .then(|| self.party(op.duplicate_target_pid, op.duplicate_target_start_key));
        let req = HandleRequest {
            caller: self.party(op.caller_pid, op.caller_start_key),
            duplicate_target,
            target: self.party(op.target_pid, op.target_start_key),
            thread_object: op.thread_object,
            duplicate: op.duplicate,
            kernel_handle: op.kernel_handle,
            desired_access: op.desired_access,
        };
        let decision = handle::evaluate(
            &req,
            self.config.active_rules(),
            self.break_glass_active(now_ms),
        );
        if decision.stripped_access != 0 {
            self.counters.handles_stripped += 1;
        }
        if decision.is_notable() {
            match self.handle_limiter.admit(now_ms) {
                Some(suppressed) => {
                    let rec = handle::record(&req, &decision, suppressed);
                    self.ring.push(AsyncRecord::HandleAccess(rec));
                }
                None => self.counters.handle_records_suppressed += 1,
            }
        }
        decision
    }

    fn evaluate_registry_target(
        &mut self,
        write: &RegistryWrite<'_>,
        target: RegistryTarget,
        now_ms: u64,
    ) -> RegistryVerdict {
        if target == RegistryTarget::ImageExecutionOptions
            && self.config.flags & CONFIG_FLAG_REPORT_IFEO == 0
        {
            return RegistryVerdict::Allow;
        }
        let caller = self.party(write.caller_pid, write.caller_start_key);
        let break_glass = self.break_glass_active(now_ms);
        let verdict = registry::decide(
            target,
            write.caller_pid,
            caller.tags,
            self.config.flags & CONFIG_FLAG_REGISTRY_PROTECTION != 0,
            break_glass,
        );
        if verdict == RegistryVerdict::Deny {
            self.counters.registry_denied += 1;
        }
        if verdict != RegistryVerdict::Allow {
            let rec = registry::record(
                &RegistryWrite {
                    caller_start_key: caller.start_key,
                    ..*write
                },
                target,
                verdict,
                break_glass,
            );
            self.ring.push(AsyncRecord::RegistryAccess(rec));
        }
        verdict
    }

    /// Registry pre-operation for a write. Returns the verdict; a reported
    /// or denied write is queued as a record.
    pub fn on_registry(&mut self, write: &RegistryWrite<'_>, now_ms: u64) -> RegistryVerdict {
        let target = registry::classify(write.key_path);
        self.evaluate_registry_target(write, target, now_ms)
    }

    /// Registry pre-operation for whole-subtree mutations (`RestoreKey`,
    /// `ReplaceKey`, `UnLoadKey`), blocking writes targeting ancestors of
    /// protected keys in addition to the protected keys themselves.
    pub fn on_registry_subtree(
        &mut self,
        write: &RegistryWrite<'_>,
        now_ms: u64,
    ) -> RegistryVerdict {
        let target = registry::classify_subtree_op(write.key_path);
        self.evaluate_registry_target(write, target, now_ms)
    }

    /// Registry pre-operation for `RenameKey`, checking both the source key
    /// path (including ancestors of protected keys) and the destination key
    /// path formed by replacing the source leaf with `new_name`.
    pub fn on_registry_rename(
        &mut self,
        write: &RegistryWrite<'_>,
        new_name: &str,
        now_ms: u64,
    ) -> RegistryVerdict {
        let src_target = registry::classify_subtree_op(write.key_path);
        if src_target == RegistryTarget::AgentKey {
            return self.evaluate_registry_target(write, src_target, now_ms);
        }
        let dest =
            registry::rename_destination_path::<MAX_ABI_PATH_BYTES>(write.key_path, new_name);
        let dest_target = registry::classify_subtree_op(dest.as_str());
        if dest_target == RegistryTarget::AgentKey {
            let dest_write = RegistryWrite {
                key_path: dest.as_str(),
                ..*write
            };
            return self.evaluate_registry_target(&dest_write, dest_target, now_ms);
        }
        if src_target == RegistryTarget::ImageExecutionOptions {
            return self.evaluate_registry_target(write, src_target, now_ms);
        }
        if dest_target == RegistryTarget::ImageExecutionOptions {
            let dest_write = RegistryWrite {
                key_path: dest.as_str(),
                ..*write
            };
            return self.evaluate_registry_target(&dest_write, dest_target, now_ms);
        }
        RegistryVerdict::Allow
    }

    /// Registry pre-operation when the key object's kernel path could not be
    /// resolved (for example `CmCallbackGetKeyObjectIDEx` failed).
    ///
    /// Fails closed for untrusted user-mode callers when registry protection
    /// is enabled and break-glass is inactive, while preserving safe System,
    /// trusted, break-glass, and unprotected operations.
    pub fn on_registry_unresolvable(
        &mut self,
        caller_pid: u32,
        caller_start_key: u64,
        operation: RegistryOperation,
        now_ms: u64,
    ) -> RegistryVerdict {
        let write = RegistryWrite {
            caller_pid,
            caller_start_key,
            operation,
            key_path: "<unresolvable>",
            value_name: "",
        };
        self.evaluate_registry_target(&write, RegistryTarget::AgentKey, now_ms)
    }
}

#[cfg(test)]
mod tests;
