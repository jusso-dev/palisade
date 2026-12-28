//! Kernel bindings for the #111 notification callbacks (Windows x64/ARM64,
//! `wdk` feature only).
//!
//! Each callback converts the OS structures into the plain inputs of
//! [`crate::engine::CallbackEngine`] and applies its decision. No policy
//! logic lives here. The bindings are declared by hand because the driver
//! may not depend on any third-party crate (`cargo xtask check-deps`).
//!
//! `DriverEntry` (the minifilter layer, #110) calls [`register_callbacks`]
//! after `FltRegisterFilter`; a partial failure has already been rolled back
//! in reverse order when it returns. The unload routine (development builds
//! only) calls [`unregister_callbacks`], which removes them in reverse order.
//!
//! The filter port (#110) connects the agent through [`AgentHooks`]: until
//! it does, process creation takes the configured failure mode and the
//! async records wait in the ring for [`drain`].
//!
//! IRQL: every callback here runs at `PASSIVE_LEVEL` (`APC_LEVEL` at most
//! for object callbacks), so the engine is guarded by a push lock inside a
//! critical region. The lock is never held across the agent round trip.

#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI64, Ordering};

use palisade_core::driver_abi::{
    BreakGlassMsg, CallbackConfigMsg, MAX_ABI_CMDLINE_BYTES, MAX_ABI_PATH_BYTES, MAX_ABI_SID_BYTES,
    ProcessCreateMsg, ProtectProcessMsg, RegistryOperation, RingStatusMsg, VerdictReply,
};

use crate::engine::{
    CallbackEngine, CreateStep, HandleOp, ImageLoadInfo, ProcessCreateInfo, ThreadCreateInfo,
};
use crate::registration::{
    self, CallbackApi, CallbackKind, OBJECT_CALLBACK_ALTITUDE, REGISTRY_CALLBACK_ALTITUDE,
    Registered,
};
use crate::registry::{
    RegistryVerdict, RegistryWrite, join_registry_path, normalize_registry_relative_utf16,
    normalize_registry_utf16,
};
use crate::ring::AsyncRecord;
use crate::text::Utf8Buf;

type NtStatus = i32;
type Handle = *mut c_void;
type PEprocess = *mut c_void;

const STATUS_SUCCESS: NtStatus = 0;
#[allow(clippy::cast_possible_wrap)]
const STATUS_ACCESS_DENIED: NtStatus = 0xC000_0022_u32 as i32;
#[allow(clippy::cast_possible_wrap)]
const STATUS_INSUFFICIENT_RESOURCES: NtStatus = 0xC000_009A_u32 as i32;

const KERNEL_MODE: i8 = 0;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
const TOKEN_QUERY: u32 = 0x0008;
const PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS: i32 = 0;
const PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE: usize = 0x1;
const OB_FLT_REGISTRATION_VERSION: u16 = 0x0100;
const OB_OPERATION_HANDLE_CREATE: u32 = 0x1;
const OB_OPERATION_HANDLE_DUPLICATE: u32 = 0x2;
const OB_PREOP_SUCCESS: i32 = 0;
const FILE_ID_INFORMATION_CLASS: u32 = 59;
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;
const MEMORY_BASIC_INFORMATION_CLASS: u32 = 0;
const MEM_IMAGE: u32 = 0x0100_0000;
const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_SESSION_ID_CLASS: u32 = 12;
const TOKEN_ELEVATION_TYPE_CLASS: u32 = 18;
const TOKEN_INTEGRITY_LEVEL_CLASS: u32 = 25;
const TOKEN_IS_APP_CONTAINER_CLASS: u32 = 29;

/// Engine sizes: 1024 live processes, 512 queued records (about 0.4 MiB
/// of non-paged memory together).
type Engine = CallbackEngine<1024, 512>;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ClientId {
    unique_process: Handle,
    unique_thread: Handle,
}

#[repr(C)]
struct PsCreateNotifyInfo {
    size: usize,
    flags: u32,
    parent_process_id: Handle,
    creating_thread_id: ClientId,
    file_object: *mut c_void,
    image_file_name: *const UnicodeString,
    command_line: *const UnicodeString,
    creation_status: NtStatus,
}

#[repr(C)]
struct ImageInfo {
    properties: u32,
    image_base: *mut c_void,
    image_selector: u32,
    image_size: usize,
    image_section_number: u32,
}

#[repr(C)]
struct ImageInfoEx {
    size: usize,
    image_info: ImageInfo,
    file_object: *mut c_void,
}

#[repr(C)]
struct ObOperationRegistration {
    object_type: *mut *mut c_void,
    operations: u32,
    pre_operation:
        Option<unsafe extern "system" fn(*mut c_void, *mut ObPreOperationInformation) -> i32>,
    post_operation: *mut c_void,
}

#[repr(C)]
struct ObCallbackRegistration {
    version: u16,
    operation_registration_count: u16,
    altitude: UnicodeString,
    registration_context: *mut c_void,
    operation_registration: *mut ObOperationRegistration,
}

#[repr(C)]
struct ObPreOperationInformation {
    operation: u32,
    flags: u32,
    object: *mut c_void,
    object_type: *mut c_void,
    call_context: *mut c_void,
    parameters: *mut ObPreAccess,
}

/// The common prefix of `OB_PRE_CREATE_HANDLE_INFORMATION` and
/// `OB_PRE_DUPLICATE_HANDLE_INFORMATION`.
#[repr(C)]
struct ObPreAccess {
    desired_access: u32,
    original_desired_access: u32,
}

/// `OB_PRE_DUPLICATE_HANDLE_INFORMATION` (WDK `wdm.h`).
#[repr(C)]
struct ObPreDuplicateInfo {
    desired_access: u32,
    original_desired_access: u32,
    source_process: PEprocess,
    target_process: PEprocess,
}

#[repr(C)]
struct IoStatusBlock {
    status: usize,
    information: usize,
}

#[repr(C)]
#[derive(Default)]
struct FileIdInformation {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base_address: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

/// Common prefix of object-bearing registry pre-operation structures
/// (`RegNtPreDeleteKey`, `RegNtPreSetValueKey`, `RegNtPreDeleteValueKey`,
/// `RegNtPreRenameKey`, `RegNtPreUnLoadKey`, `RegNtPreSetKeySecurity`,
/// `RegNtPreRestoreKey`, `RegNtPreReplaceKey`). Value operations carry
/// `ValueName` and `RegNtPreRenameKey` carries `NewName` as their second field.
#[repr(C)]
struct RegPreInfo {
    object: *mut c_void,
    name: *const UnicodeString,
}

/// `REG_PRE_CREATE_KEY_INFORMATION` (`RegNtPreCreateKey`).
#[repr(C)]
struct RegPreCreateInfo {
    complete_name: *const UnicodeString,
}

/// Prefix of `REG_CREATE_KEY_INFORMATION` (`RegNtPreCreateKeyEx`).
#[repr(C)]
struct RegPreCreateExInfo {
    complete_name: *const UnicodeString,
    root_object: *mut c_void,
}

const REG_NT_PRE_DELETE_KEY: usize = 0;
const REG_NT_PRE_SET_VALUE_KEY: usize = 1;
const REG_NT_PRE_DELETE_VALUE_KEY: usize = 2;
const REG_NT_PRE_RENAME_KEY: usize = 4;
const REG_NT_PRE_CREATE_KEY: usize = 10;
const REG_NT_PRE_CREATE_KEY_EX: usize = 26;
const REG_NT_PRE_UNLOAD_KEY: usize = 34;
const REG_NT_PRE_SET_KEY_SECURITY: usize = 38;
const REG_NT_PRE_RESTORE_KEY: usize = 41;
const REG_NT_PRE_REPLACE_KEY: usize = 45;

unsafe extern "system" {
    static PsProcessType: *mut *mut c_void;
    static PsThreadType: *mut *mut c_void;
    static IoFileObjectType: *mut *mut c_void;

    fn PsSetCreateProcessNotifyRoutineEx2(
        notify_type: i32,
        routine: *mut c_void,
        remove: u8,
    ) -> NtStatus;
    fn PsSetLoadImageNotifyRoutineEx(
        routine: unsafe extern "system" fn(*const UnicodeString, Handle, *mut ImageInfo),
        flags: usize,
    ) -> NtStatus;
    fn PsRemoveLoadImageNotifyRoutine(
        routine: unsafe extern "system" fn(*const UnicodeString, Handle, *mut ImageInfo),
    ) -> NtStatus;
    fn PsSetCreateThreadNotifyRoutine(
        routine: unsafe extern "system" fn(Handle, Handle, u8),
    ) -> NtStatus;
    fn PsRemoveCreateThreadNotifyRoutine(
        routine: unsafe extern "system" fn(Handle, Handle, u8),
    ) -> NtStatus;
    fn ObRegisterCallbacks(
        registration: *const ObCallbackRegistration,
        handle: *mut *mut c_void,
    ) -> NtStatus;
    fn ObUnRegisterCallbacks(handle: *mut c_void);
    fn CmRegisterCallbackEx(
        function: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> NtStatus,
        altitude: *const UnicodeString,
        driver: *mut c_void,
        context: *mut c_void,
        cookie: *mut i64,
        reserved: *mut c_void,
    ) -> NtStatus;
    fn CmUnRegisterCallback(cookie: i64) -> NtStatus;
    fn CmCallbackGetKeyObjectIDEx(
        cookie: *const i64,
        object: *mut c_void,
        object_id: *mut usize,
        object_name: *mut *const UnicodeString,
        flags: u32,
    ) -> NtStatus;
    fn CmCallbackReleaseKeyObjectIDEx(object_name: *const UnicodeString);

    fn PsGetProcessStartKey(process: PEprocess) -> u64;
    fn PsGetProcessId(process: PEprocess) -> Handle;
    fn PsGetProcessExitStatus(process: PEprocess) -> NtStatus;
    fn PsGetThreadProcessId(thread: *mut c_void) -> Handle;
    fn PsGetCurrentProcessId() -> Handle;
    fn PsGetCurrentThreadId() -> Handle;
    fn IoGetCurrentProcess() -> PEprocess;
    fn IoThreadToProcess(thread: *mut c_void) -> PEprocess;
    fn PsLookupProcessByProcessId(pid: Handle, process: *mut PEprocess) -> NtStatus;
    fn PsLookupThreadByThreadId(tid: Handle, thread: *mut *mut c_void) -> NtStatus;
    fn ObfDereferenceObject(object: *mut c_void) -> isize;
    fn ObOpenObjectByPointer(
        object: *mut c_void,
        attributes: u32,
        access_state: *mut c_void,
        desired_access: u32,
        object_type: *mut c_void,
        access_mode: i8,
        handle: *mut Handle,
    ) -> NtStatus;
    fn ZwClose(handle: Handle) -> NtStatus;
    fn ZwQueryInformationFile(
        file: Handle,
        iosb: *mut IoStatusBlock,
        info: *mut c_void,
        length: u32,
        class: u32,
    ) -> NtStatus;
    fn ZwQueryInformationThread(
        thread: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn ZwQueryVirtualMemory(
        process: Handle,
        base: *mut c_void,
        class: u32,
        info: *mut c_void,
        length: usize,
        return_length: *mut usize,
    ) -> NtStatus;
    fn ZwOpenProcessTokenEx(
        process: Handle,
        desired_access: u32,
        attributes: u32,
        token: *mut Handle,
    ) -> NtStatus;
    fn ZwQueryInformationToken(
        token: Handle,
        class: u32,
        info: *mut c_void,
        length: u32,
        return_length: *mut u32,
    ) -> NtStatus;
    fn RtlConvertSidToUnicodeString(
        out: *mut UnicodeString,
        sid: *mut c_void,
        allocate: u8,
    ) -> NtStatus;
    fn RtlSubAuthorityCountSid(sid: *mut c_void) -> *mut u8;
    fn RtlSubAuthoritySid(sid: *mut c_void, index: u32) -> *mut u32;
    fn KeQueryInterruptTimePrecise(qpc: *mut u64) -> u64;
    fn KeEnterCriticalRegion();
    fn KeLeaveCriticalRegion();
    fn ExAcquirePushLockExclusiveEx(lock: *mut usize, flags: u32);
    fn ExReleasePushLockExclusiveEx(lock: *mut usize, flags: u32);
}

/// Sends a `ProcessCreate` to the agent and waits for the verdict, up to
/// `timeout_ms`. Returns `false` on timeout or a broken port.
pub type SendProcessCreate = fn(&ProcessCreateMsg, &mut VerdictReply, u32) -> bool;

/// Whether the section-sync cache (#110) holds a verdict for a file.
pub type SectionVerdictLookup = fn(volume_serial: u64, file_id: &[u8; 16]) -> bool;

/// Hooks the filter port (#110) installs when the agent connects.
#[derive(Clone, Copy)]
pub struct AgentHooks {
    /// Process-create round trip.
    pub send_process_create: SendProcessCreate,
    /// Section-sync verdict lookup, when section-sync enforcement is active.
    pub section_verdict: Option<SectionVerdictLookup>,
}

struct State {
    engine: Engine,
    registered: Registered,
    ob_handle: *mut c_void,
    hooks: Option<AgentHooks>,
}

struct Shared {
    lock: UnsafeCell<usize>,
    state: UnsafeCell<State>,
}

// SAFETY: `state` is only reached through `with_state`, which holds the
// exclusive push lock for the whole access.
unsafe impl Sync for Shared {}

static SHARED: Shared = Shared {
    lock: UnsafeCell::new(0),
    state: UnsafeCell::new(State {
        engine: CallbackEngine::new(),
        registered: Registered::new(),
        ob_handle: ptr::null_mut(),
        hooks: None,
    }),
};

/// Cookie written directly by `CmRegisterCallbackEx` before the callback can
/// fire, avoiding a race where early notifications observe a zero cookie.
static CM_COOKIE: AtomicI64 = AtomicI64::new(0);

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> T {
    // SAFETY: callers run at IRQL <= APC_LEVEL, where a push lock may be
    // taken inside a critical region. The lock serialises every access to
    // `state`, so the `&mut` below is unique for the closure's duration.
    unsafe {
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusiveEx(SHARED.lock.get(), 0);
        let result = f(&mut *SHARED.state.get());
        ExReleasePushLockExclusiveEx(SHARED.lock.get(), 0);
        KeLeaveCriticalRegion();
        result
    }
}

fn handle_to_u32(h: Handle) -> u32 {
    u32::try_from(h as usize).unwrap_or(0)
}

fn now_ms() -> u64 {
    let mut qpc = 0u64;
    // SAFETY: `qpc` is a valid out pointer for the call.
    let ticks = unsafe { KeQueryInterruptTimePrecise(&mut qpc) };
    ticks / 10_000
}

/// Converts a kernel `UNICODE_STRING` without allocating.
///
/// # Safety
///
/// `s` is null or points to a valid `UNICODE_STRING` whose buffer holds
/// `length` bytes for the duration of the call.
unsafe fn utf8_of<const N: usize>(s: *const UnicodeString) -> Utf8Buf<N> {
    if s.is_null() {
        return Utf8Buf::new();
    }
    // SAFETY: the caller guarantees `s` is valid.
    let s = unsafe { &*s };
    if s.buffer.is_null() {
        return Utf8Buf::new();
    }
    let count = usize::from(s.length) / 2;
    let base = s.buffer;
    // SAFETY: the buffer holds `count` UTF-16 code units; `read_unaligned`
    // avoids UB if a kernel caller supplies an unaligned `UNICODE_STRING` buffer.
    Utf8Buf::from_utf16_iter((0..count).map(|i| unsafe { ptr::read_unaligned(base.add(i)) }))
}

/// The volume serial and file ID of a file object, or zeroes.
///
/// # Safety
///
/// `file_object` is null or a referenced `FILE_OBJECT`.
unsafe fn file_id_of(file_object: *mut c_void) -> (u64, [u8; 16]) {
    if file_object.is_null() {
        return (0, [0; 16]);
    }
    let mut handle: Handle = ptr::null_mut();
    // SAFETY: `file_object` is a referenced file object and `IoFileObjectType`
    // is the kernel's exported type; the handle is a kernel handle.
    let status = unsafe {
        ObOpenObjectByPointer(
            file_object,
            OBJ_KERNEL_HANDLE,
            ptr::null_mut(),
            0,
            *IoFileObjectType,
            KERNEL_MODE,
            &mut handle,
        )
    };
    if status < 0 {
        return (0, [0; 16]);
    }
    let mut info = FileIdInformation::default();
    let mut iosb = IoStatusBlock {
        status: 0,
        information: 0,
    };
    // SAFETY: `handle` is open and `info` is a correctly sized out buffer.
    let status = unsafe {
        ZwQueryInformationFile(
            handle,
            &mut iosb,
            (&raw mut info).cast(),
            u32::try_from(core::mem::size_of::<FileIdInformation>()).unwrap_or(0),
            FILE_ID_INFORMATION_CLASS,
        )
    };
    // SAFETY: `handle` was opened above and is closed once.
    unsafe { ZwClose(handle) };
    if status < 0 {
        (0, [0; 16])
    } else {
        (info.volume_serial_number, info.file_id)
    }
}

/// Token facts for a new process.
struct TokenFacts {
    session_id: u32,
    integrity_rid: u32,
    elevation_type: u32,
    app_container: bool,
    sid: Utf8Buf<MAX_ABI_SID_BYTES>,
}

/// Reads `class` from `token` into `buf`. Returns the byte length written on success.
///
/// # Safety
///
/// `token` is an open token handle.
unsafe fn query_token(token: Handle, class: u32, buf: &mut [u64; 32]) -> Option<u32> {
    let mut len = 0u32;
    // SAFETY: `buf` is a 256-byte, 8-aligned out buffer.
    let status =
        unsafe { ZwQueryInformationToken(token, class, buf.as_mut_ptr().cast(), 256, &mut len) };
    (status >= 0).then_some(len)
}

/// # Safety
///
/// `process` is a referenced `EPROCESS`.
unsafe fn token_facts(process: PEprocess) -> TokenFacts {
    let mut facts = TokenFacts {
        session_id: 0,
        integrity_rid: 0,
        elevation_type: 0,
        app_container: false,
        sid: Utf8Buf::new(),
    };
    let mut process_handle: Handle = ptr::null_mut();
    // SAFETY: `process` is referenced by the notify routine's caller.
    let status = unsafe {
        ObOpenObjectByPointer(
            process,
            OBJ_KERNEL_HANDLE,
            ptr::null_mut(),
            0,
            *PsProcessType,
            KERNEL_MODE,
            &mut process_handle,
        )
    };
    if status < 0 {
        return facts;
    }
    let mut token: Handle = ptr::null_mut();
    // SAFETY: `process_handle` is a kernel handle opened above.
    let status =
        unsafe { ZwOpenProcessTokenEx(process_handle, TOKEN_QUERY, OBJ_KERNEL_HANDLE, &mut token) };
    // SAFETY: closed once.
    unsafe { ZwClose(process_handle) };
    if status < 0 {
        return facts;
    }
    let mut buf = [0u64; 32];
    let ptr_size = core::mem::size_of::<*mut c_void>();
    // SAFETY: `token` is open; every read is within the returned length in
    // `buf`, and SID pointers are read directly as `*mut c_void` to preserve
    // pointer provenance without integer-to-pointer casts.
    unsafe {
        if query_token(token, TOKEN_SESSION_ID_CLASS, &mut buf).is_some_and(|n| n >= 4) {
            facts.session_id = *buf.as_ptr().cast::<u32>();
        }
        if query_token(token, TOKEN_ELEVATION_TYPE_CLASS, &mut buf).is_some_and(|n| n >= 4) {
            facts.elevation_type = *buf.as_ptr().cast::<u32>();
        }
        if query_token(token, TOKEN_IS_APP_CONTAINER_CLASS, &mut buf).is_some_and(|n| n >= 4) {
            facts.app_container = *buf.as_ptr().cast::<u32>() != 0;
        }
        if query_token(token, TOKEN_INTEGRITY_LEVEL_CLASS, &mut buf)
            .is_some_and(|n| usize::try_from(n).unwrap_or(0) >= ptr_size)
        {
            // TOKEN_MANDATORY_LABEL: the label SID pointer comes first.
            let sid = *buf.as_ptr().cast::<*mut c_void>();
            if !sid.is_null() {
                let count = *RtlSubAuthorityCountSid(sid);
                if count > 0 {
                    facts.integrity_rid = *RtlSubAuthoritySid(sid, u32::from(count) - 1);
                }
            }
        }
        if query_token(token, TOKEN_USER_CLASS, &mut buf)
            .is_some_and(|n| usize::try_from(n).unwrap_or(0) >= ptr_size)
        {
            // TOKEN_USER: the user SID pointer comes first.
            let sid = *buf.as_ptr().cast::<*mut c_void>();
            let mut text_units = [0u16; MAX_ABI_SID_BYTES];
            let mut text = UnicodeString {
                length: 0,
                maximum_length: u16::try_from(MAX_ABI_SID_BYTES * 2).unwrap_or(0),
                buffer: text_units.as_mut_ptr(),
            };
            if !sid.is_null() && RtlConvertSidToUnicodeString(&mut text, sid, 0) >= 0 {
                facts.sid = utf8_of(&text);
            }
        }
        ZwClose(token);
    }
    facts
}

unsafe extern "system" fn process_notify(
    process: PEprocess,
    pid: Handle,
    create_info: *mut PsCreateNotifyInfo,
) {
    let pid = handle_to_u32(pid);
    // SAFETY: `process` is the referenced EPROCESS the kernel passed.
    let start_key = unsafe { PsGetProcessStartKey(process) };
    if create_info.is_null() {
        // SAFETY: as above.
        let status = unsafe { PsGetProcessExitStatus(process) };
        #[allow(clippy::cast_sign_loss)]
        with_state(|s| s.engine.on_process_exit(pid, start_key, status as u32));
        return;
    }
    // SAFETY: a non-null `create_info` is valid until the routine returns.
    let ci = unsafe { &mut *create_info };
    // SAFETY: the names are valid `UNICODE_STRING`s or null.
    let image: Utf8Buf<MAX_ABI_PATH_BYTES> = unsafe { utf8_of(ci.image_file_name) };
    // SAFETY: as above.
    let cmdline: Utf8Buf<MAX_ABI_CMDLINE_BYTES> = unsafe { utf8_of(ci.command_line) };
    // SAFETY: `file_object` is null (pico processes) or referenced.
    let (volume_serial, image_file_id) = unsafe { file_id_of(ci.file_object) };
    // SAFETY: `process` is referenced.
    let token = unsafe { token_facts(process) };
    let info = ProcessCreateInfo {
        pid,
        start_key,
        parent_pid: handle_to_u32(ci.parent_process_id),
        creator_pid: handle_to_u32(ci.creating_thread_id.unique_process),
        creator_tid: handle_to_u32(ci.creating_thread_id.unique_thread),
        file_object_present: !ci.file_object.is_null(),
        volume_serial,
        image_file_id,
        image_path: image.as_str(),
        image_path_truncated: image.truncated(),
        command_line: (!ci.command_line.is_null()).then(|| cmdline.as_str()),
        command_line_truncated: cmdline.truncated(),
        is_subsystem_process: ci.flags & 0x2 != 0,
        session_id: token.session_id,
        integrity_level: token.integrity_rid,
        token_elevation: token.elevation_type,
        user_sid: token.sid.as_str(),
        app_container: token.app_container,
        package_family: "",
    };
    let mut msg = ProcessCreateMsg::new(0, 0, 0, 0);
    let (step, hooks, timeout) = with_state(|s| {
        s.engine.set_agent_connected(s.hooks.is_some());
        (
            s.engine.begin_process_create(&info, &mut msg),
            s.hooks,
            s.engine.config().verdict_timeout_ms,
        )
    });
    let outcome = match (step, hooks) {
        (CreateStep::Decided(o), _) => o,
        (CreateStep::AskAgent { request_id }, Some(h)) => {
            let mut reply =
                VerdictReply::new(0, palisade_core::driver_abi::VerdictAction::Allow, 0, 0);
            let answered = (h.send_process_create)(&msg, &mut reply, timeout);
            with_state(|s| {
                s.engine.finish_process_create(
                    pid,
                    start_key,
                    request_id,
                    answered.then_some(&reply),
                )
            })
        }
        (CreateStep::AskAgent { request_id }, None) => with_state(|s| {
            s.engine
                .finish_process_create(pid, start_key, request_id, None)
        }),
    };
    if !outcome.allow {
        ci.creation_status = STATUS_ACCESS_DENIED;
    }
}

unsafe extern "system" fn image_notify(
    full_name: *const UnicodeString,
    pid: Handle,
    image_info: *mut ImageInfo,
) {
    if image_info.is_null() {
        return;
    }
    // SAFETY: a non-null `image_info` is valid for the routine's duration.
    let ii = unsafe { &*image_info };
    let props = ii.properties;
    let system_mode = props & (1 << 8) != 0;
    let extended = props & (1 << 10) != 0;
    let file_object = if extended {
        // SAFETY: with `ExtendedInfoPresent`, `ImageInfo` is the field of an
        // `IMAGE_INFO_EX`, which this pointer arithmetic recovers.
        unsafe {
            let ex = image_info
                .cast::<u8>()
                .sub(core::mem::offset_of!(ImageInfoEx, image_info))
                .cast::<ImageInfoEx>();
            (*ex).file_object
        }
    } else {
        ptr::null_mut()
    };
    // SAFETY: `file_object` is null or referenced by the loader.
    let (volume_serial, file_id) = unsafe { file_id_of(file_object) };
    // SAFETY: `full_name` is null or a valid `UNICODE_STRING`.
    let path: Utf8Buf<MAX_ABI_PATH_BYTES> = unsafe { utf8_of(full_name) };
    let info = ImageLoadInfo {
        pid: handle_to_u32(pid),
        image_base: ii.image_base as u64,
        image_size: ii.image_size as u64,
        system_mode,
        signature_level: u8::try_from((props >> 12) & 0xF).unwrap_or(0),
        signature_type: u8::try_from((props >> 16) & 0x7).unwrap_or(0),
        volume_serial,
        file_id,
        path: path.as_str(),
        path_truncated: path.truncated(),
        conflicting_architecture: props & (1 << 11) != 0,
        section_verdict_seen: false,
    };
    // Never blocks: the ring drops on overflow.
    with_state(|s| {
        let lookup = s.hooks.and_then(|h| h.section_verdict);
        s.engine.set_section_sync_active(lookup.is_some());
        let seen = lookup.is_some_and(|f| f(volume_serial, &file_id));
        s.engine.on_image_load(&ImageLoadInfo {
            section_verdict_seen: seen,
            ..info
        })
    });
}

/// Whether `address` in `target_pid` lies in an image mapping, or `None`
/// when it could not be read.
fn image_backed(target_pid: u32, tid: Handle) -> (u64, Option<bool>) {
    let mut thread: *mut c_void = ptr::null_mut();
    // SAFETY: `tid` is the new thread's ID; a successful lookup references it.
    if unsafe { PsLookupThreadByThreadId(tid, &mut thread) } < 0 {
        return (0, None);
    }
    let mut thread_handle: Handle = ptr::null_mut();
    // SAFETY: `thread` is referenced; the handle is a kernel handle.
    let opened = unsafe {
        ObOpenObjectByPointer(
            thread,
            OBJ_KERNEL_HANDLE,
            ptr::null_mut(),
            0,
            *PsThreadType,
            KERNEL_MODE,
            &mut thread_handle,
        )
    };
    // SAFETY: drops the lookup's reference.
    unsafe { ObfDereferenceObject(thread) };
    if opened < 0 {
        return (0, None);
    }
    let mut start: usize = 0;
    // SAFETY: `start` is a pointer-sized out buffer.
    let status = unsafe {
        ZwQueryInformationThread(
            thread_handle,
            THREAD_QUERY_SET_WIN32_START_ADDRESS,
            (&raw mut start).cast(),
            u32::try_from(core::mem::size_of::<usize>()).unwrap_or(0),
            ptr::null_mut(),
        )
    };
    // SAFETY: closed once.
    unsafe { ZwClose(thread_handle) };
    if status < 0 {
        return (0, None);
    }
    let mut process: PEprocess = ptr::null_mut();
    // SAFETY: a successful lookup references the process.
    if unsafe { PsLookupProcessByProcessId(target_pid as usize as Handle, &mut process) } < 0 {
        return (start as u64, None);
    }
    let mut process_handle: Handle = ptr::null_mut();
    // SAFETY: `process` is referenced.
    let opened = unsafe {
        ObOpenObjectByPointer(
            process,
            OBJ_KERNEL_HANDLE,
            ptr::null_mut(),
            0,
            *PsProcessType,
            KERNEL_MODE,
            &mut process_handle,
        )
    };
    // SAFETY: drops the lookup's reference.
    unsafe { ObfDereferenceObject(process) };
    if opened < 0 {
        return (start as u64, None);
    }
    let mut mbi = MemoryBasicInformation::default();
    // SAFETY: `mbi` is a correctly sized out buffer.
    let status = unsafe {
        ZwQueryVirtualMemory(
            process_handle,
            start as *mut c_void,
            MEMORY_BASIC_INFORMATION_CLASS,
            (&raw mut mbi).cast(),
            core::mem::size_of::<MemoryBasicInformation>(),
            ptr::null_mut(),
        )
    };
    // SAFETY: closed once.
    unsafe { ZwClose(process_handle) };
    if status < 0 {
        (start as u64, None)
    } else {
        (start as u64, Some(mbi.kind == MEM_IMAGE))
    }
}

/// The classic thread notify routine runs in the creating thread's context,
/// so the current process is the creator (the `Ex` non-system variant runs
/// on the new thread and could not name the creator).
unsafe extern "system" fn thread_notify(pid: Handle, tid: Handle, create: u8) {
    if create == 0 {
        return;
    }
    // SAFETY: plain queries of the current thread.
    let (creator_pid, creator_tid) = unsafe {
        (
            handle_to_u32(PsGetCurrentProcessId()),
            handle_to_u32(PsGetCurrentThreadId()),
        )
    };
    let target_pid = handle_to_u32(pid);
    if !with_state(|s| s.engine.is_remote_thread(creator_pid, target_pid)) {
        return;
    }
    let (start_address, backed) = image_backed(target_pid, tid);
    let info = ThreadCreateInfo {
        creator_pid,
        creator_tid,
        target_pid,
        tid: handle_to_u32(tid),
        start_address,
        start_address_is_image_backed: backed,
    };
    with_state(|s| s.engine.record_remote_thread(&info));
}

unsafe extern "system" fn object_pre(
    _context: *mut c_void,
    info: *mut ObPreOperationInformation,
) -> i32 {
    if info.is_null() {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: a non-null `info` is valid for the callback's duration.
    let info = unsafe { &mut *info };
    if info.parameters.is_null() {
        return OB_PREOP_SUCCESS;
    }
    // SAFETY: the kernel's exported object types; compared, not dereferenced further.
    let thread_object = unsafe { info.object_type == *PsThreadType };
    // SAFETY: `object` is the referenced process or thread being opened.
    let target_process = unsafe {
        if thread_object {
            IoThreadToProcess(info.object)
        } else {
            info.object
        }
    };
    // SAFETY: plain queries of referenced objects and the current process.
    let (caller_pid, caller_start_key, target_pid, target_start_key) = unsafe {
        (
            handle_to_u32(PsGetCurrentProcessId()),
            PsGetProcessStartKey(IoGetCurrentProcess()),
            if thread_object {
                handle_to_u32(PsGetThreadProcessId(info.object))
            } else {
                handle_to_u32(PsGetProcessId(target_process))
            },
            PsGetProcessStartKey(target_process),
        )
    };
    let duplicate = info.operation == OB_OPERATION_HANDLE_DUPLICATE;
    let (desired_access, duplicate_target_pid, duplicate_target_start_key) = if duplicate {
        // SAFETY: for `OB_OPERATION_HANDLE_DUPLICATE`, `info.parameters` points
        // to `OB_PRE_DUPLICATE_HANDLE_INFORMATION`.
        let dup = unsafe { &*info.parameters.cast::<ObPreDuplicateInfo>() };
        let (dup_pid, dup_key) = if dup.target_process.is_null() {
            (0, 0)
        } else {
            // SAFETY: `dup.target_process` is a referenced EPROCESS supplied by Ob.
            unsafe {
                (
                    handle_to_u32(PsGetProcessId(dup.target_process)),
                    PsGetProcessStartKey(dup.target_process),
                )
            }
        };
        (dup.desired_access, dup_pid, dup_key)
    } else {
        // SAFETY: `info.parameters` points to `OB_PRE_CREATE_HANDLE_INFORMATION`,
        // whose prefix matches `ObPreAccess`.
        let create = unsafe { &*info.parameters };
        (create.desired_access, 0, 0)
    };
    let op = HandleOp {
        caller_pid,
        caller_start_key,
        duplicate_target_pid,
        duplicate_target_start_key,
        target_pid,
        target_start_key,
        thread_object,
        duplicate,
        kernel_handle: info.flags & 0x1 != 0,
        desired_access,
    };
    let now = now_ms();
    let decision = with_state(|s| s.engine.on_handle(&op, now));
    // SAFETY: `info.parameters` is valid and non-null, and no shared reference
    // to it remains live across this write.
    unsafe {
        (*info.parameters).desired_access = decision.granted_access;
    }
    OB_PREOP_SUCCESS
}

/// Converts a kernel registry `UNICODE_STRING` into a normalised UTF-8 buffer,
/// collapsing consecutive `\` separators and trimming trailing `\` separators
/// while streaming UTF-16 code units so overlong backslash runs cannot truncate
/// a protected suffix.
///
/// # Safety
///
/// `s` is null or points to a valid `UNICODE_STRING` whose buffer holds
/// `length` bytes for the duration of the call.
unsafe fn utf8_registry_of<const N: usize>(s: *const UnicodeString) -> Utf8Buf<N> {
    if s.is_null() {
        return Utf8Buf::new();
    }
    // SAFETY: the caller guarantees `s` is valid.
    let s = unsafe { &*s };
    if s.buffer.is_null() {
        return Utf8Buf::new();
    }
    let count = usize::from(s.length) / 2;
    let base = s.buffer;
    // SAFETY: the buffer holds `count` UTF-16 code units; `read_unaligned`
    // avoids UB if a kernel caller supplies an unaligned `UNICODE_STRING` buffer.
    normalize_registry_utf16((0..count).map(|i| unsafe { ptr::read_unaligned(base.add(i)) }))
}

/// Converts a relative registry `UNICODE_STRING` (such as `RenameKey::NewName`)
/// while stripping leading `\` separators, collapsing consecutive `\`
/// separators, and trimming trailing `\` separators before truncation.
///
/// # Safety
///
/// `s` is null or points to a valid `UNICODE_STRING` whose buffer holds
/// `length` bytes for the duration of the call.
unsafe fn utf8_registry_relative_of<const N: usize>(s: *const UnicodeString) -> Utf8Buf<N> {
    if s.is_null() {
        return Utf8Buf::new();
    }
    // SAFETY: the caller guarantees `s` is valid.
    let s = unsafe { &*s };
    if s.buffer.is_null() {
        return Utf8Buf::new();
    }
    let count = usize::from(s.length) / 2;
    let base = s.buffer;
    // SAFETY: the buffer holds `count` UTF-16 code units; `read_unaligned`
    // avoids UB if a kernel caller supplies an unaligned `UNICODE_STRING` buffer.
    normalize_registry_relative_utf16(
        (0..count).map(|i| unsafe { ptr::read_unaligned(base.add(i)) }),
    )
}

/// Resolves a kernel registry key object into a normalised UTF-8 path via
/// `CmCallbackGetKeyObjectIDEx`.
///
/// # Safety
///
/// `object` is null or a valid registry key object for the current callback.
unsafe fn key_name_of<const N: usize>(cookie: &i64, object: *mut c_void) -> Option<Utf8Buf<N>> {
    if object.is_null() {
        return None;
    }
    let mut name: *const UnicodeString = ptr::null();
    // SAFETY: `object` is a valid key object supplied by the registry callback.
    if unsafe { CmCallbackGetKeyObjectIDEx(cookie, object, ptr::null_mut(), &mut name, 0) } < 0 {
        return None;
    }
    // SAFETY: `name` was returned by the kernel and is released immediately below.
    let key = unsafe { utf8_registry_of(name) };
    // SAFETY: releases the name returned above, once.
    unsafe { CmCallbackReleaseKeyObjectIDEx(name) };
    Some(key)
}

fn current_registry_caller() -> (u32, u64, u64) {
    // SAFETY: plain queries of the current process.
    let (caller_pid, caller_start_key) = unsafe {
        (
            handle_to_u32(PsGetCurrentProcessId()),
            PsGetProcessStartKey(IoGetCurrentProcess()),
        )
    };
    (caller_pid, caller_start_key, now_ms())
}

unsafe extern "system" fn registry_pre(
    _context: *mut c_void,
    class: *mut c_void,
    argument: *mut c_void,
) -> NtStatus {
    if argument.is_null() {
        return STATUS_SUCCESS;
    }
    let cookie = CM_COOKIE.load(Ordering::Acquire);
    if cookie == 0 {
        return STATUS_SUCCESS;
    }
    let verdict = match class as usize {
        REG_NT_PRE_DELETE_KEY
        | REG_NT_PRE_SET_VALUE_KEY
        | REG_NT_PRE_DELETE_VALUE_KEY
        | REG_NT_PRE_SET_KEY_SECURITY => {
            // SAFETY: each of these pre-operation structures begins with `Object: PVOID`,
            // and value operations carry `ValueName: *const UnicodeString` as their second field.
            let pre = unsafe { &*argument.cast::<RegPreInfo>() };
            let (operation, has_value_name) = match class as usize {
                REG_NT_PRE_DELETE_KEY => (RegistryOperation::DeleteKey, false),
                REG_NT_PRE_SET_VALUE_KEY => (RegistryOperation::SetValue, true),
                REG_NT_PRE_DELETE_VALUE_KEY => (RegistryOperation::DeleteValue, true),
                REG_NT_PRE_SET_KEY_SECURITY => (RegistryOperation::SetSecurity, false),
                _ => return STATUS_SUCCESS,
            };
            let (caller_pid, caller_start_key, now) = current_registry_caller();
            // SAFETY: `pre.object` is the registry key object of this callback, or null.
            match unsafe { key_name_of::<MAX_ABI_PATH_BYTES>(&cookie, pre.object) } {
                Some(key) => {
                    let value_name: Utf8Buf<64> = if has_value_name {
                        // SAFETY: value operations carry a valid `*const UnicodeString` or null.
                        unsafe { utf8_of(pre.name) }
                    } else {
                        Utf8Buf::new()
                    };
                    let write = RegistryWrite {
                        caller_pid,
                        caller_start_key,
                        operation,
                        key_path: key.as_str(),
                        value_name: value_name.as_str(),
                    };
                    with_state(|s| s.engine.on_registry(&write, now))
                }
                None => with_state(|s| {
                    s.engine
                        .on_registry_unresolvable(caller_pid, caller_start_key, operation, now)
                }),
            }
        }
        REG_NT_PRE_RENAME_KEY => {
            // SAFETY: `REG_RENAME_KEY_INFORMATION` begins with `(Object, NewName)`.
            let pre = unsafe { &*argument.cast::<RegPreInfo>() };
            let (caller_pid, caller_start_key, now) = current_registry_caller();
            // SAFETY: `pre.object` is the registry key object of this callback, or null.
            match unsafe { key_name_of::<MAX_ABI_PATH_BYTES>(&cookie, pre.object) } {
                Some(key) => {
                    // SAFETY: `NewName` is a valid `*const UnicodeString` or null.
                    let new_name: Utf8Buf<MAX_ABI_PATH_BYTES> =
                        unsafe { utf8_registry_relative_of(pre.name) };
                    let write = RegistryWrite {
                        caller_pid,
                        caller_start_key,
                        operation: RegistryOperation::RenameKey,
                        key_path: key.as_str(),
                        value_name: "",
                    };
                    with_state(|s| s.engine.on_registry_rename(&write, new_name.as_str(), now))
                }
                None => with_state(|s| {
                    s.engine.on_registry_unresolvable(
                        caller_pid,
                        caller_start_key,
                        RegistryOperation::RenameKey,
                        now,
                    )
                }),
            }
        }
        REG_NT_PRE_RESTORE_KEY | REG_NT_PRE_REPLACE_KEY | REG_NT_PRE_UNLOAD_KEY => {
            // SAFETY: `REG_RESTORE_KEY_INFORMATION`, `REG_REPLACE_KEY_INFORMATION`, and
            // `REG_UNLOAD_KEY_INFORMATION` all begin with `Object: PVOID`.
            let pre = unsafe { &*argument.cast::<RegPreInfo>() };
            let operation = if class as usize == REG_NT_PRE_UNLOAD_KEY {
                RegistryOperation::DeleteKey
            } else {
                RegistryOperation::SetValue
            };
            let (caller_pid, caller_start_key, now) = current_registry_caller();
            // SAFETY: `pre.object` is the registry key object of this callback, or null.
            match unsafe { key_name_of::<MAX_ABI_PATH_BYTES>(&cookie, pre.object) } {
                Some(key) => {
                    let write = RegistryWrite {
                        caller_pid,
                        caller_start_key,
                        operation,
                        key_path: key.as_str(),
                        value_name: "",
                    };
                    with_state(|s| s.engine.on_registry_subtree(&write, now))
                }
                None => with_state(|s| {
                    s.engine
                        .on_registry_unresolvable(caller_pid, caller_start_key, operation, now)
                }),
            }
        }
        REG_NT_PRE_CREATE_KEY => {
            // SAFETY: `argument` points to `REG_PRE_CREATE_KEY_INFORMATION`.
            let pre = unsafe { &*argument.cast::<RegPreCreateInfo>() };
            let (caller_pid, caller_start_key, now) = current_registry_caller();
            // SAFETY: `complete_name` is a valid `UNICODE_STRING` or null.
            let key: Utf8Buf<MAX_ABI_PATH_BYTES> = unsafe { utf8_registry_of(pre.complete_name) };
            let write = RegistryWrite {
                caller_pid,
                caller_start_key,
                operation: RegistryOperation::CreateKey,
                key_path: key.as_str(),
                value_name: "",
            };
            with_state(|s| s.engine.on_registry(&write, now))
        }
        REG_NT_PRE_CREATE_KEY_EX => {
            // SAFETY: `argument` points to `REG_CREATE_KEY_INFORMATION`.
            let pre = unsafe { &*argument.cast::<RegPreCreateExInfo>() };
            let (caller_pid, caller_start_key, now) = current_registry_caller();
            // SAFETY: `complete_name` is a valid `UNICODE_STRING` or null.
            let complete: Utf8Buf<MAX_ABI_PATH_BYTES> =
                unsafe { utf8_registry_of(pre.complete_name) };
            let key: Option<Utf8Buf<MAX_ABI_PATH_BYTES>> =
                if pre.root_object.is_null() || complete.as_str().starts_with('\\') {
                    Some(complete)
                } else {
                    // SAFETY: `root_object` is a valid key object supplied by Cm.
                    unsafe { key_name_of::<MAX_ABI_PATH_BYTES>(&cookie, pre.root_object) }
                        .map(|root| join_registry_path(root.as_str(), complete.as_str()))
                };
            match key {
                Some(key) => {
                    let write = RegistryWrite {
                        caller_pid,
                        caller_start_key,
                        operation: RegistryOperation::CreateKey,
                        key_path: key.as_str(),
                        value_name: "",
                    };
                    with_state(|s| s.engine.on_registry(&write, now))
                }
                None => with_state(|s| {
                    s.engine.on_registry_unresolvable(
                        caller_pid,
                        caller_start_key,
                        RegistryOperation::CreateKey,
                        now,
                    )
                }),
            }
        }
        _ => return STATUS_SUCCESS,
    };
    if verdict == RegistryVerdict::Deny {
        STATUS_ACCESS_DENIED
    } else {
        STATUS_SUCCESS
    }
}

const fn ascii_units<const N: usize>(s: &str) -> [u16; N] {
    let bytes = s.as_bytes();
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N && i < bytes.len() {
        out[i] = bytes[i] as u16;
        i += 1;
    }
    out
}

static OB_ALTITUDE: [u16; 6] = ascii_units(OBJECT_CALLBACK_ALTITUDE);
static CM_ALTITUDE: [u16; 6] = ascii_units(REGISTRY_CALLBACK_ALTITUDE);

fn unicode(units: &'static [u16]) -> UnicodeString {
    let bytes = u16::try_from(units.len() * 2).unwrap_or(0);
    UnicodeString {
        length: bytes,
        maximum_length: bytes,
        buffer: units.as_ptr().cast_mut(),
    }
}

struct KernelApi {
    driver_object: *mut c_void,
}

impl CallbackApi for KernelApi {
    fn register(&mut self, kind: CallbackKind) -> Result<(), i32> {
        // SAFETY: each call registers a routine defined in this module with
        // the signature the kernel expects; the routines live for the
        // driver's lifetime.
        let status = unsafe {
            match kind {
                CallbackKind::ProcessNotify => PsSetCreateProcessNotifyRoutineEx2(
                    PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS,
                    process_notify as *mut c_void,
                    0,
                ),
                CallbackKind::ImageNotify => PsSetLoadImageNotifyRoutineEx(
                    image_notify,
                    PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE,
                ),
                CallbackKind::ThreadNotify => PsSetCreateThreadNotifyRoutine(thread_notify),
                CallbackKind::ObjectCallbacks => {
                    let mut ops = [
                        ObOperationRegistration {
                            object_type: PsProcessType,
                            operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                            pre_operation: Some(object_pre),
                            post_operation: ptr::null_mut(),
                        },
                        ObOperationRegistration {
                            object_type: PsThreadType,
                            operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
                            pre_operation: Some(object_pre),
                            post_operation: ptr::null_mut(),
                        },
                    ];
                    let reg = ObCallbackRegistration {
                        version: OB_FLT_REGISTRATION_VERSION,
                        operation_registration_count: 2,
                        altitude: unicode(&OB_ALTITUDE),
                        registration_context: ptr::null_mut(),
                        operation_registration: ops.as_mut_ptr(),
                    };
                    let mut handle: *mut c_void = ptr::null_mut();
                    let status = ObRegisterCallbacks(&reg, &mut handle);
                    if status >= 0 {
                        with_state(|s| s.ob_handle = handle);
                    }
                    status
                }
                CallbackKind::RegistryCallback => {
                    let altitude = unicode(&CM_ALTITUDE);
                    let status = CmRegisterCallbackEx(
                        registry_pre,
                        &altitude,
                        self.driver_object,
                        ptr::null_mut(),
                        CM_COOKIE.as_ptr(),
                        ptr::null_mut(),
                    );
                    if status < 0 {
                        CM_COOKIE.store(0, Ordering::Release);
                    }
                    status
                }
            }
        };
        if status < 0 { Err(status) } else { Ok(()) }
    }

    fn unregister(&mut self, kind: CallbackKind) {
        // SAFETY: each call removes a routine this module registered.
        unsafe {
            match kind {
                CallbackKind::ProcessNotify => {
                    PsSetCreateProcessNotifyRoutineEx2(
                        PS_CREATE_PROCESS_NOTIFY_SUBSYSTEMS,
                        process_notify as *mut c_void,
                        1,
                    );
                }
                CallbackKind::ImageNotify => {
                    PsRemoveLoadImageNotifyRoutine(image_notify);
                }
                CallbackKind::ThreadNotify => {
                    PsRemoveCreateThreadNotifyRoutine(thread_notify);
                }
                CallbackKind::ObjectCallbacks => {
                    let handle =
                        with_state(|s| core::mem::replace(&mut s.ob_handle, ptr::null_mut()));
                    if !handle.is_null() {
                        ObUnRegisterCallbacks(handle);
                    }
                }
                CallbackKind::RegistryCallback => {
                    let cookie = CM_COOKIE.swap(0, Ordering::AcqRel);
                    if cookie != 0 {
                        CmUnRegisterCallback(cookie);
                    }
                }
            }
        }
    }
}

/// Registers every callback. Called from `DriverEntry` after
/// `FltRegisterFilter` (#110). On failure, everything already registered
/// has been removed again in reverse order, and the `NTSTATUS` is returned.
pub fn register_callbacks(driver_object: *mut c_void, with_registry: bool) -> i32 {
    let mut api = KernelApi { driver_object };
    match registration::register_all(&mut api, with_registry) {
        Ok(done) => {
            with_state(|s| s.registered = done);
            STATUS_SUCCESS
        }
        Err(e) if e.status < 0 => e.status,
        Err(_) => STATUS_INSUFFICIENT_RESOURCES,
    }
}

/// Removes every registered callback in reverse order (unload, development builds only).
pub fn unregister_callbacks() {
    let mut registered = with_state(|s| core::mem::take(&mut s.registered));
    registered.unregister_all(&mut KernelApi {
        driver_object: ptr::null_mut(),
    });
}

/// Installs or removes the agent hooks when the filter port connects or disconnects.
pub fn set_agent_hooks(hooks: Option<AgentHooks>) {
    with_state(|s| s.hooks = hooks);
}

/// Applies a `CallbackConfig` message from the agent.
pub fn apply_config(config: &CallbackConfigMsg) -> bool {
    with_state(|s| s.engine.apply_config(config))
}

/// Applies a `ProtectProcess` message from the agent.
pub fn protect_process(msg: &ProtectProcessMsg) -> bool {
    with_state(|s| s.engine.protect_process(msg))
}

/// Applies a `BreakGlass` message from the agent.
pub fn break_glass(msg: &BreakGlassMsg) {
    let now = now_ms();
    with_state(|s| s.engine.break_glass(msg, now));
}

/// Moves up to `out.len()` queued records into `out`, oldest first, and
/// returns how many were moved with the ring status.
pub fn drain(out: &mut [Option<AsyncRecord>]) -> (usize, RingStatusMsg) {
    with_state(|s| {
        let mut n = 0;
        for slot in out.iter_mut() {
            match s.engine.ring_mut().pop() {
                Some(rec) => {
                    *slot = Some(rec);
                    n += 1;
                }
                None => break,
            }
        }
        (n, s.engine.ring().status())
    })
}
