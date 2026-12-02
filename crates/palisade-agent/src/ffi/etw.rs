//! A real-time ETW session for the process monitor (#59).
//!
//! Thin wrappers over `StartTraceW`, `EnableTraceEx2`, `ControlTraceW`,
//! `OpenTraceW`, `ProcessTrace` and `CloseTrace`. The record callback copies
//! each record's header fields and user data into a
//! [`RawEvent`](crate::telemetry::kernel::RawEvent) and hands it to a
//! closure; it interprets nothing. Decoding is in the portable
//! `telemetry::kernel`, which is tested and fuzzed on every OS.
//!
//! The session is one global named session, so [`Session::start`] stops a
//! stale session of the same name (left by a crash) and starts again.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CTX_CLOSE_PENDING, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_SYSTEM_RESOURCES, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED,
    ERROR_SUCCESS, ERROR_WMI_GUID_NOT_FOUND, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_DISABLE_PROVIDER,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER,
    EVENT_HEADER_FLAG_CLASSIC_HEADER, EVENT_RECORD, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_QUERY,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE,
    ProcessTrace, QueryAllTracesW, StartTraceW, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use crate::telemetry::kernel::RawEvent;
use crate::telemetry::session::{
    NT_KERNEL_LOGGER_NAME, ProviderEnableError, SYSTEM_TRACE_CONTROL_GUID,
};

/// `INVALID_PROCESSTRACE_HANDLE`.
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

/// `WNODE_HEADER.ClientContext` 1: query performance counter timestamps
/// are not wanted; 1 is the system time (100 ns `FILETIME`s).
const CLOCK_SYSTEM_TIME: u32 = 1;

/// Buffer sizes for the session, in KiB and counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Buffers {
    pub(crate) size_kb: u32,
    pub(crate) min: u32,
    pub(crate) max: u32,
}

/// What the OS reports about a running session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionStats {
    pub(crate) buffers: u32,
    pub(crate) free_buffers: u32,
    pub(crate) events_lost: u32,
    pub(crate) realtime_buffers_lost: u32,
    pub(crate) log_buffers_lost: u32,
}

fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain([0]).collect()
}

fn guid(value: u128) -> GUID {
    GUID::from_u128(value)
}

fn win32(code: WIN32_ERROR, what: &str) -> io::Error {
    let e = io::Error::from_raw_os_error(i32::try_from(code).unwrap_or(i32::MAX));
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// `EVENT_TRACE_PROPERTIES` followed by room for the session name, as the
/// OS requires, in a buffer aligned for the structure.
struct Properties {
    words: Vec<u64>,
}

impl Properties {
    fn new(name: &[u16], buffers: Option<Buffers>) -> Self {
        let head = size_of::<EVENT_TRACE_PROPERTIES>();
        let total = head + name.len() * 2;
        let words = vec![0_u64; total.div_ceil(8)];
        let mut p = Self { words };
        let props = p.props_mut();
        props.Wnode.BufferSize = u32::try_from(total).unwrap_or(u32::MAX);
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = CLOCK_SYSTEM_TIME;
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = u32::try_from(head).unwrap_or(u32::MAX);
        if let Some(b) = buffers {
            props.BufferSize = b.size_kb;
            props.MinimumBuffers = b.min;
            props.MaximumBuffers = b.max;
            props.FlushTimer = 1;
        }
        p
    }

    fn props_mut(&mut self) -> &mut EVENT_TRACE_PROPERTIES {
        // SAFETY: `words` holds at least `size_of::<EVENT_TRACE_PROPERTIES>()`
        // bytes, is 8-byte aligned (enough for the structure, whose largest
        // field is 8 bytes) and zero-initialised, which is a valid value of
        // this plain-data structure. The borrow of `self` keeps it unique.
        unsafe { &mut *self.words.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() }
    }

    fn as_mut_ptr(&mut self) -> *mut EVENT_TRACE_PROPERTIES {
        self.words.as_mut_ptr().cast()
    }
}

/// Runs `ControlTraceW` with `code` on the session `name`.
fn control(name: &[u16], code: EVENT_TRACE_CONTROL) -> (WIN32_ERROR, SessionStats) {
    let mut props = Properties::new(name, None);
    // SAFETY: `name` is NUL-terminated; `props` is a live, writable,
    // aligned buffer whose `Wnode.BufferSize` is its size and which has
    // room for the name at `LoggerNameOffset`, as the call requires.
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            props.as_mut_ptr(),
            code,
        )
    };
    let p = props.props_mut();
    let stats = SessionStats {
        buffers: p.NumberOfBuffers,
        free_buffers: p.FreeBuffers,
        events_lost: p.EventsLost,
        realtime_buffers_lost: p.RealTimeBuffersLost,
        log_buffers_lost: p.LogBuffersLost,
    };
    (status, stats)
}

/// A running real-time session. Stopped on drop.
pub(crate) struct Session {
    name: Vec<u16>,
    handle: CONTROLTRACE_HANDLE,
}

impl Session {
    /// Starts the session `name`, stopping a stale one of the same name.
    pub(crate) fn start(name: &str, buffers: Buffers) -> io::Result<Self> {
        Self::start_with_properties(name, buffers, None, 0)
    }

    /// Starts the classic `NT Kernel Logger` fallback session with
    /// `enable_flags` (`EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_IMAGE_LOAD`).
    pub(crate) fn start_kernel_logger(buffers: Buffers, enable_flags: u32) -> io::Result<Self> {
        Self::start_with_properties(
            NT_KERNEL_LOGGER_NAME,
            buffers,
            Some(SYSTEM_TRACE_CONTROL_GUID),
            enable_flags,
        )
    }

    fn start_with_properties(
        name: &str,
        buffers: Buffers,
        wnode_guid: Option<u128>,
        enable_flags: u32,
    ) -> io::Result<Self> {
        let name = wide(name);
        for attempt in 0..2 {
            let mut props = Properties::new(&name, Some(buffers));
            {
                let p = props.props_mut();
                if let Some(g) = wnode_guid {
                    p.Wnode.Guid = guid(g);
                }
                p.EnableFlags = enable_flags;
            }
            let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: `handle` is a live local the OS writes; `name` is
            // NUL-terminated; `props` is set up as in `control`.
            let status = unsafe { StartTraceW(&raw mut handle, name.as_ptr(), props.as_mut_ptr()) };
            match status {
                ERROR_SUCCESS => return Ok(Self { name, handle }),
                ERROR_ALREADY_EXISTS if attempt == 0 => {
                    let (stop, _) = control(&name, EVENT_TRACE_CONTROL_STOP);
                    if stop != ERROR_SUCCESS && stop != ERROR_WMI_INSTANCE_NOT_FOUND {
                        return Err(win32(stop, "stop the stale trace session"));
                    }
                }
                ERROR_NO_SYSTEM_RESOURCES => {
                    return Err(win32(
                        ERROR_NO_SYSTEM_RESOURCES,
                        "ETW session limit reached (start the trace session)",
                    ));
                }
                other => return Err(win32(other, "start the trace session")),
            }
        }
        Err(win32(ERROR_ALREADY_EXISTS, "start the trace session"))
    }

    /// Enables `provider` with `keywords` at the information level.
    #[cfg(test)]
    pub(crate) fn enable(&self, provider: u128, keywords: u64) -> io::Result<()> {
        let status = self.enable_status(provider, keywords);
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(win32(status, "enable the provider"))
        }
    }

    /// Enables `provider` with `keywords` and classifies OS errors so the
    /// session manager can distinguish an unavailable provider on older builds
    /// from permission errors.
    pub(crate) fn enable_classified(
        &self,
        provider: u128,
        keywords: u64,
    ) -> Result<(), ProviderEnableError> {
        let status = self.enable_status(provider, keywords);
        match status {
            ERROR_SUCCESS => Ok(()),
            ERROR_NOT_FOUND
            | ERROR_WMI_GUID_NOT_FOUND
            | ERROR_NOT_SUPPORTED
            | ERROR_INVALID_PARAMETER => Err(ProviderEnableError::Unavailable(
                win32(status, "enable the provider").to_string(),
            )),
            ERROR_ACCESS_DENIED => Err(ProviderEnableError::AccessDenied(
                win32(status, "enable the provider").to_string(),
            )),
            other => Err(ProviderEnableError::Other(
                win32(other, "enable the provider").to_string(),
            )),
        }
    }

    fn enable_status(&self, provider: u128, keywords: u64) -> WIN32_ERROR {
        let id = guid(provider);
        // SAFETY: `self.handle` is a running session; `id` is a live local;
        // no enable parameters are passed (null is allowed).
        unsafe {
            EnableTraceEx2(
                self.handle,
                &raw const id,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                u8::try_from(TRACE_LEVEL_INFORMATION).unwrap_or(4),
                keywords,
                0,
                0,
                std::ptr::null(),
            )
        }
    }

    /// Disables `provider` on this running session.
    pub(crate) fn disable(&self, provider: u128) -> io::Result<()> {
        let id = guid(provider);
        // SAFETY: `self.handle` is a running session; `id` is a live local;
        // no enable parameters are passed (null is allowed).
        let status = unsafe {
            EnableTraceEx2(
                self.handle,
                &raw const id,
                EVENT_CONTROL_CODE_DISABLE_PROVIDER,
                0,
                0,
                0,
                0,
                std::ptr::null(),
            )
        };
        if status == ERROR_SUCCESS || status == ERROR_WMI_INSTANCE_NOT_FOUND {
            Ok(())
        } else {
            Err(win32(status, "disable the provider"))
        }
    }

    /// The session's loss counters.
    pub(crate) fn stats(&self) -> io::Result<SessionStats> {
        let (status, stats) = control(&self.name, EVENT_TRACE_CONTROL_QUERY);
        if status == ERROR_SUCCESS {
            Ok(stats)
        } else {
            Err(win32(status, "query the trace session"))
        }
    }

    /// Stops the acceptance-test session and reads its final loss counters,
    /// including the last flush.
    #[cfg(test)]
    pub(crate) fn stop_with_stats(&self) -> io::Result<SessionStats> {
        let (status, stats) = control(&self.name, EVENT_TRACE_CONTROL_STOP);
        if status == ERROR_SUCCESS {
            Ok(stats)
        } else {
            Err(win32(status, "stop the trace session"))
        }
    }

    /// A handle that stops the session from another thread.
    pub(crate) fn stopper(&self) -> Stopper {
        Stopper {
            name: self.name.clone(),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = control(&self.name, EVENT_TRACE_CONTROL_STOP);
    }
}

/// Stops a session by name, which ends its `ProcessTrace` loop.
#[derive(Clone, Debug)]
pub(crate) struct Stopper {
    name: Vec<u16>,
}

impl Stopper {
    /// Stops the session. Stopping one that has already stopped is fine.
    pub(crate) fn stop(&self) {
        let _ = control(&self.name, EVENT_TRACE_CONTROL_STOP);
    }
}

/// The per-consumer state the callback reaches through `UserContext`.
struct Context<'a> {
    on_event: &'a mut dyn FnMut(RawEvent),
}

unsafe extern "system" fn record_callback(record: *mut EVENT_RECORD) {
    // SAFETY: the OS passes a valid record for the duration of the call.
    let Some(record) = (unsafe { record.as_ref() }) else {
        return;
    };
    // SAFETY: `UserContext` is the `Context` that `consume` set in the
    // log file's `Context`, which outlives `ProcessTrace`, the only caller
    // of this callback; ETW calls it on that one thread, so the mutable
    // borrow is unique.
    let Some(context) = (unsafe { record.UserContext.cast::<Context<'_>>().as_mut() }) else {
        return;
    };
    let h = &record.EventHeader;
    let g = h.ProviderId;
    let provider = u128::from(g.data1) << 96
        | u128::from(g.data2) << 80
        | u128::from(g.data3) << 64
        | u128::from(u64::from_be_bytes(g.data4));
    let pointer_size = if u32::from(h.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    };
    let id = if u32::from(h.Flags) & EVENT_HEADER_FLAG_CLASSIC_HEADER != 0 {
        u16::from(h.EventDescriptor.Opcode)
    } else {
        h.EventDescriptor.Id
    };
    if crate::telemetry::kernel::is_auxiliary_record(provider, id) {
        return;
    }
    let len = usize::from(record.UserDataLength);
    let data = if len == 0 || record.UserData.is_null() {
        Vec::new()
    } else {
        // SAFETY: the OS guarantees `UserData` points at `UserDataLength`
        // readable bytes for the duration of the call; they are copied.
        unsafe { std::slice::from_raw_parts(record.UserData.cast::<u8>(), len) }.to_vec()
    };
    let raw = RawEvent {
        provider,
        id,
        version: h.EventDescriptor.Version,
        pointer_size,
        header_pid: h.ProcessId,
        header_tid: h.ThreadId,
        timestamp: u64::try_from(h.TimeStamp).unwrap_or(0),
        data,
    };
    // A panic must not unwind into the OS.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (context.on_event)(raw)));
}

/// Consumes the real-time session `name` on this thread, calling
/// `on_event` for each record, until the session stops.
pub(crate) fn consume(name: &str, on_event: &mut dyn FnMut(RawEvent)) -> io::Result<()> {
    let mut name = wide(name);
    let mut context = Context { on_event };
    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: name.as_mut_ptr(),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(record_callback),
        },
        Context: (&raw mut context).cast(),
        ..EVENT_TRACE_LOGFILEW::default()
    };
    // SAFETY: `logfile` is a live, initialised structure; `name` and
    // `context` outlive the handle, which is closed below before either is
    // dropped.
    let handle = unsafe { OpenTraceW(&raw mut logfile) };
    if handle.Value == INVALID_PROCESSTRACE_HANDLE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: one valid handle; no time window (null start and end). The
    // call returns when the session stops.
    let status = unsafe { ProcessTrace(&raw const handle, 1, std::ptr::null(), std::ptr::null()) };
    // SAFETY: `handle` came from `OpenTraceW` and is closed once.
    let close = unsafe {
        CloseTrace(PROCESSTRACE_HANDLE {
            Value: handle.Value,
        })
    };
    if status != ERROR_SUCCESS && status != ERROR_CTX_CLOSE_PENDING {
        return Err(win32(status, "consume the trace session"));
    }
    if close != ERROR_SUCCESS && close != ERROR_CTX_CLOSE_PENDING {
        return Err(win32(close, "close the trace session"));
    }
    Ok(())
}

/// Active ETW session summary returned by [`query_active_sessions`] (#65).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveEtwSessions {
    pub(crate) active: usize,
    pub(crate) palisade_active: bool,
    pub(crate) kernel_logger_active: bool,
}

/// Queries the machine's active ETW sessions via `QueryAllTracesW` (#65).
pub(crate) fn query_active_sessions(palisade_session: &str) -> io::Result<ActiveEtwSessions> {
    const MAX_SLOTS: usize = 128;
    const NAME_UNITS: usize = 256;
    const LOGFILE_UNITS: usize = 256;

    let head = size_of::<EVENT_TRACE_PROPERTIES>();
    let logger_offset = head;
    let logfile_offset = head + NAME_UNITS * 2;
    let total_bytes = logfile_offset + LOGFILE_UNITS * 2;
    let words_per_slot = total_bytes.div_ceil(8);

    let mut backing: Vec<Vec<u64>> = (0..MAX_SLOTS)
        .map(|_| {
            let mut words = vec![0_u64; words_per_slot];
            // SAFETY: `words` is 8-byte aligned and holds at least
            // `size_of::<EVENT_TRACE_PROPERTIES>()` zero-initialised bytes.
            let props = unsafe { &mut *words.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
            props.Wnode.BufferSize = u32::try_from(total_bytes).unwrap_or(u32::MAX);
            props.LoggerNameOffset = u32::try_from(logger_offset).unwrap_or(u32::MAX);
            props.LogFileNameOffset = u32::try_from(logfile_offset).unwrap_or(u32::MAX);
            words
        })
        .collect();
    let mut ptrs: Vec<*mut EVENT_TRACE_PROPERTIES> = backing
        .iter_mut()
        .map(|words| words.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>())
        .collect();
    let mut count = 0_u32;
    // SAFETY: `ptrs` holds `MAX_SLOTS` pointers to distinct, live, aligned
    // `EVENT_TRACE_PROPERTIES` buffers backed by `backing`, which stays alive
    // and unmoved across the call; `count` is a live writable `u32`.
    let status = unsafe {
        QueryAllTracesW(
            ptrs.as_mut_ptr(),
            u32::try_from(ptrs.len()).unwrap_or(u32::MAX),
            &raw mut count,
        )
    };
    if status != ERROR_SUCCESS && status != ERROR_MORE_DATA {
        return Err(win32(status, "query active ETW sessions"));
    }
    let active = usize::try_from(count).unwrap_or(MAX_SLOTS);
    let inspected = active.min(backing.len());
    let mut palisade_active = false;
    let mut kernel_logger_active = false;
    for words in backing.iter().take(inspected) {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        // SAFETY: `words` holds an initialized `EVENT_TRACE_PROPERTIES` header.
        let props = unsafe { &*words.as_ptr().cast::<EVENT_TRACE_PROPERTIES>() };
        let offset = usize::try_from(props.LoggerNameOffset).unwrap_or(bytes.len());
        let Some(tail) = bytes.get(offset..) else {
            continue;
        };
        let units: Vec<u16> = tail
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_ne_bytes(c))
            .take_while(|&u| u != 0)
            .collect();
        if let Ok(name) = String::from_utf16(&units) {
            if name.eq_ignore_ascii_case(palisade_session) {
                palisade_active = true;
            }
            if name.eq_ignore_ascii_case("NT Kernel Logger") {
                kernel_logger_active = true;
            }
        }
    }
    Ok(ActiveEtwSessions {
        active,
        palisade_active,
        kernel_logger_active,
    })
}
