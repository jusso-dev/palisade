//! Owned Windows Event Log subscriptions and bounded event/bookmark rendering.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    AUDIT_POLICY_INFORMATION, AuditFree, AuditQuerySystemPolicy,
};
use windows_sys::Win32::System::EventLog::{
    EVT_CHANNEL_CONFIG_PROPERTY_ID, EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_0,
    EvtChannelConfigEnabled, EvtChannelLoggingConfigMaxSize, EvtClose, EvtCreateBookmark,
    EvtGetChannelConfigProperty, EvtNextChannelPath, EvtOpenChannelConfig, EvtOpenChannelEnum,
    EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSaveChannelConfig,
    EvtSetChannelConfigProperty, EvtSubscribe, EvtSubscribeActionDeliver as DELIVER,
    EvtSubscribeActionError as ERROR, EvtSubscribeStartAfterBookmark,
    EvtSubscribeStartAtOldestRecord, EvtSubscribeStrict, EvtSubscribeToFutureEvents,
    EvtUpdateBookmark, EvtVarTypeBoolean, EvtVarTypeUInt64,
};

struct Handle(EVT_HANDLE);
impl Handle {
    fn own(value: EVT_HANDLE) -> io::Result<Self> {
        if value == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(value))
        }
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: only handles returned by an owning Evt* call enter this type.
        unsafe {
            EvtClose(self.0);
        }
    }
}

fn wide(s: &str) -> io::Result<Vec<u16>> {
    if s.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL in Event Log argument",
        ));
    }
    Ok(s.encode_utf16().chain([0]).collect())
}

fn string(words: &[u16]) -> io::Result<String> {
    let body = words.strip_suffix(&[0]).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unterminated Event Log output")
    })?;
    String::from_utf16(body).map_err(io::Error::other)
}

/// Absolute system directory supplied by the OS, independent of process search paths.
pub(crate) fn system_directory() -> io::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut words = vec![0u16; 32768];
    // SAFETY: words is writable for the full supplied number of UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(words.as_mut_ptr(), 32768) };
    if n == 0 {
        return Err(io::Error::last_os_error());
    }
    if n as usize >= words.len() {
        return Err(io::Error::other("invalid system directory length"));
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&words[..n as usize]));
    if !path.is_absolute() {
        return Err(io::Error::other("relative system directory"));
    }
    Ok(path)
}

pub(crate) fn channels() -> io::Result<Vec<String>> {
    // SAFETY: null session selects the local Event Log; flags are reserved.
    let enumeration = Handle::own(unsafe { EvtOpenChannelEnum(0, 0) })?;
    let mut found = Vec::new();
    let mut buffer = vec![0u16; 256];
    loop {
        let mut used = 0;
        let size = u32::try_from(buffer.len()).map_err(io::Error::other)?;
        // SAFETY: writable buffer has size UTF-16 units; used is an out parameter.
        if unsafe { EvtNextChannelPath(enumeration.0, size, buffer.as_mut_ptr(), &raw mut used) }
            != 0
        {
            found.push(string(
                buffer
                    .get(..used as usize)
                    .ok_or_else(|| io::Error::other("invalid channel name length"))?,
            )?);
            continue;
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error().map(i32::cast_unsigned) {
            Some(ERROR_NO_MORE_ITEMS) => return Ok(found),
            Some(ERROR_INSUFFICIENT_BUFFER) if used > size && used <= 32_768 => {
                buffer.resize(used as usize, 0)
            }
            _ => return Err(e),
        }
    }
}

fn open_channel_config(channel: &str) -> io::Result<Option<Handle>> {
    let channel = wide(channel)?;
    // SAFETY: null session selects the local Event Log; channel is NUL-terminated UTF-16.
    let raw = unsafe { EvtOpenChannelConfig(0, channel.as_ptr(), 0) };
    if raw == 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error().map(i32::cast_unsigned) == Some(ERROR_EVT_CHANNEL_NOT_FOUND) {
            return Ok(None);
        }
        return Err(e);
    }
    Ok(Some(Handle(raw)))
}

fn get_channel_scalar(
    cfg: &Handle,
    property: EVT_CHANNEL_CONFIG_PROPERTY_ID,
) -> io::Result<EVT_VARIANT> {
    let mut variant = EVT_VARIANT::default();
    let mut used = 0u32;
    let buf_size = u32::try_from(std::mem::size_of::<EVT_VARIANT>()).map_err(io::Error::other)?;
    // SAFETY: cfg.0 is a live channel config handle; variant is writable for buf_size bytes.
    let ok = unsafe {
        EvtGetChannelConfigProperty(
            cfg.0,
            property,
            0,
            buf_size,
            &raw mut variant,
            &raw mut used,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(variant)
}

/// Reads the current enablement and maximum size of an Event Log channel (#58).
/// Returns `Ok(None)` when the channel does not exist.
pub(crate) fn read_channel_config(
    channel: &str,
) -> io::Result<Option<crate::eventlog::channel_mgmt::ChannelConfig>> {
    let Some(cfg) = open_channel_config(channel)? else {
        return Ok(None);
    };
    let enabled_var = get_channel_scalar(&cfg, EvtChannelConfigEnabled)?;
    let enabled = if enabled_var.Type == EvtVarTypeBoolean.cast_unsigned() {
        // SAFETY: Type == EvtVarTypeBoolean guarantees BooleanVal is the active union member.
        unsafe { enabled_var.Anonymous.BooleanVal != 0 }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected EVT_VARIANT type for EvtChannelConfigEnabled",
        ));
    };
    let size_var = get_channel_scalar(&cfg, EvtChannelLoggingConfigMaxSize)?;
    let max_size_bytes = if size_var.Type == EvtVarTypeUInt64.cast_unsigned() {
        // SAFETY: Type == EvtVarTypeUInt64 guarantees UInt64Val is the active union member.
        unsafe { size_var.Anonymous.UInt64Val }
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected EVT_VARIANT type for EvtChannelLoggingConfigMaxSize",
        ));
    };
    Ok(Some(crate::eventlog::channel_mgmt::ChannelConfig {
        enabled,
        max_size_bytes,
    }))
}

/// Enables or disables an Event Log channel and persists the change (#58).
pub(crate) fn set_channel_enabled(channel: &str, enabled: bool) -> io::Result<()> {
    let cfg = open_channel_config(channel)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "event log channel not found"))?;
    let variant = EVT_VARIANT {
        Anonymous: EVT_VARIANT_0 {
            BooleanVal: i32::from(enabled),
        },
        Count: 0,
        Type: EvtVarTypeBoolean.cast_unsigned(),
    };
    // SAFETY: cfg.0 is a live channel config handle; variant is initialized for EvtVarTypeBoolean.
    if unsafe { EvtSetChannelConfigProperty(cfg.0, EvtChannelConfigEnabled, 0, &raw const variant) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: cfg.0 is a live channel config handle; flags must be 0.
    if unsafe { EvtSaveChannelConfig(cfg.0, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets the maximum log size (in bytes) of an Event Log channel and persists it (#58).
pub(crate) fn set_channel_max_size(channel: &str, max_size_bytes: u64) -> io::Result<()> {
    let cfg = open_channel_config(channel)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "event log channel not found"))?;
    let variant = EVT_VARIANT {
        Anonymous: EVT_VARIANT_0 {
            UInt64Val: max_size_bytes,
        },
        Count: 0,
        Type: EvtVarTypeUInt64.cast_unsigned(),
    };
    // SAFETY: cfg.0 is a live channel config handle; variant is initialized for EvtVarTypeUInt64.
    if unsafe {
        EvtSetChannelConfigProperty(cfg.0, EvtChannelLoggingConfigMaxSize, 0, &raw const variant)
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: cfg.0 is a live channel config handle; flags must be 0.
    if unsafe { EvtSaveChannelConfig(cfg.0, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct AuditPolicyBuf(*mut AUDIT_POLICY_INFORMATION);
impl Drop for AuditPolicyBuf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 was allocated by AuditQuerySystemPolicy and is freed once.
            unsafe { AuditFree(self.0.cast()) };
        }
    }
}

/// Queries the system audit policy flags (`POLICY_AUDIT_EVENT_*`) for one
/// audit subcategory GUID via `AuditQuerySystemPolicy` (#207).
pub(crate) fn query_audit_subcategory(subcategory: &windows_sys::core::GUID) -> io::Result<u32> {
    let mut ptr: *mut AUDIT_POLICY_INFORMATION = ptr::null_mut();
    // SAFETY: subcategory points to 1 valid GUID; ptr receives a buffer owned by AuditFree.
    let ok = unsafe { AuditQuerySystemPolicy(subcategory, 1, &raw mut ptr) };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    let guard = AuditPolicyBuf(ptr);
    if guard.0.is_null() {
        return Err(io::Error::other("AuditQuerySystemPolicy returned null"));
    }
    // SAFETY: AuditQuerySystemPolicy succeeded for count=1 and guard.0 is non-null.
    Ok(unsafe { (*guard.0).AuditingInformation })
}

fn render(handle: EVT_HANDLE, flag: u32, max_bytes: u32) -> io::Result<String> {
    let mut bytes = 0;
    let mut properties = 0;
    // SAFETY: null buffer with size zero asks Windows for the required byte count.
    let ok = unsafe {
        EvtRender(
            0,
            handle,
            flag,
            0,
            ptr::null_mut(),
            &raw mut bytes,
            &raw mut properties,
        )
    };
    let err = io::Error::last_os_error();
    if ok != 0 || err.raw_os_error().map(i32::cast_unsigned) != Some(ERROR_INSUFFICIENT_BUFFER) {
        return Err(err);
    }
    if bytes < 2 || !bytes.is_multiple_of(2) || bytes > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "event rendering exceeds its bound",
        ));
    }
    let mut buffer = vec![0u16; (bytes / 2) as usize];
    // SAFETY: the aligned buffer is exactly bytes long and belongs to this call.
    if unsafe {
        EvtRender(
            0,
            handle,
            flag,
            bytes,
            buffer.as_mut_ptr().cast(),
            &raw mut bytes,
            &raw mut properties,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    string(
        buffer
            .get(..(bytes / 2) as usize)
            .ok_or_else(|| io::Error::other("invalid rendered length"))?,
    )
}

pub(crate) struct Record {
    pub(crate) bookmark: String,
    pub(crate) xml: io::Result<String>,
}

fn record(event: EVT_HANDLE) -> io::Result<Record> {
    // SAFETY: a null bookmark string creates a new empty bookmark.
    let mark = Handle::own(unsafe { EvtCreateBookmark(ptr::null()) })?;
    // SAFETY: both native handles are live until this callback returns.
    if unsafe { EvtUpdateBookmark(mark.0, event) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Record {
        bookmark: render(mark.0, EvtRenderBookmark, 65_536)?,
        xml: render(event, EvtRenderEventXml, 2 * 1024 * 1024),
    })
}

type Callback = dyn Fn(io::Result<Record>) + Send + Sync;
static CALLBACKS: OnceLock<Mutex<HashMap<usize, Arc<Callback>>>> = OnceLock::new();
static NEXT: AtomicUsize = AtomicUsize::new(1);

unsafe extern "system" fn notify(action: i32, context: *const c_void, event: EVT_HANDLE) -> u32 {
    // The context is an integer registry key. No Rust allocation or pointer is
    // dereferenced, including if Windows calls back while a subscription closes.
    let callback = CALLBACKS.get().and_then(|r| {
        r.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&context.addr())
            .cloned()
    });
    if let Some(callback) = callback {
        // Rust panics must never unwind across the system callback. Turn a
        // rendering/consumer panic into a latched interruption for this channel.
        let call = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let result = match action {
                DELIVER => record(event),
                ERROR => Err(io::Error::from_raw_os_error(
                    i32::try_from(event).unwrap_or(-1),
                )),
                _ => return,
            };
            callback(result);
        }));
        if call.is_err() {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                callback(Err(io::Error::other("native callback panicked")))
            }));
            tracing::error!("native event callback panicked");
        }
    }
    0
}

pub(crate) struct Subscription {
    key: usize,
    _handle: Handle,
}
impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(reg) = CALLBACKS.get() {
            reg.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.key);
        }
    }
}

impl Subscription {
    pub(crate) fn start(
        channel: &str,
        saved: Option<&str>,
        backfill_days: Option<u16>,
        callback: Arc<Callback>,
    ) -> io::Result<Self> {
        let channel = wide(channel)?;
        let saved = saved.map(wide).transpose()?;
        let mark = saved
            .as_ref()
            .map(|s| {
                // SAFETY: s is live and NUL terminated; Windows copies the bookmark.
                Handle::own(unsafe { EvtCreateBookmark(s.as_ptr()) })
            })
            .transpose()?;
        let (flag, query) = if mark.is_some() {
            (EvtSubscribeStartAfterBookmark, "*".to_owned())
        } else if backfill_days == Some(0) {
            (EvtSubscribeToFutureEvents, "*".to_owned())
        } else if let Some(days) = backfill_days {
            let millis = u64::from(days) * 86_400_000;
            (
                EvtSubscribeStartAtOldestRecord,
                format!("*[System[TimeCreated[timediff(@SystemTime) <= {millis}]]]"),
            )
        } else {
            (EvtSubscribeStartAtOldestRecord, "*".to_owned())
        };
        let query = wide(&query)?;
        let key = NEXT.fetch_add(1, Ordering::Relaxed);
        let reg = CALLBACKS.get_or_init(Mutex::default);
        reg.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, callback);
        // SAFETY: strings and optional bookmark are valid for the call; the
        // callback uses the integer key, with no borrowed caller data.
        let handle = Handle::own(unsafe {
            EvtSubscribe(
                0,
                ptr::null_mut(),
                channel.as_ptr(),
                query.as_ptr(),
                mark.as_ref().map_or(0, |h| h.0),
                ptr::without_provenance(key),
                Some(notify),
                flag | EvtSubscribeStrict,
            )
        });
        match handle {
            Ok(handle) => Ok(Self {
                key,
                _handle: handle,
            }),
            Err(e) => {
                reg.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&key);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventlog::os_ids::EVENT_NS;

    /// Read-only exercise of native callback delivery, bookmark rendering,
    /// strict resubscription, and callback teardown. System has retained
    /// service records on a running Windows reference machine.
    #[test]
    fn resubscribes_after_a_real_system_log_bookmark() {
        let channels = channels().unwrap();
        assert!(channels.iter().any(|name| name == "System"));
        let subscribe = |saved: Option<&str>| {
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            let subscription = Subscription::start(
                "System",
                saved,
                // Bookmark replay queries every record. Use the same stream to
                // capture its expected successor, regardless of event timestamps.
                None,
                Arc::new(move |r| {
                    let _ = tx.try_send(r);
                }),
            )
            .unwrap();
            (subscription, rx)
        };
        let receive = |rx: &std::sync::mpsc::Receiver<io::Result<Record>>| {
            let record = rx
                .recv_timeout(std::time::Duration::from_secs(15))
                .expect("retained System events")
                .unwrap();
            let xml = record.xml.unwrap();
            // System providers have unrelated payloads. This transport test
            // compares their common source record IDs without mapping the body.
            let root = palisade_fileid::package::xml::parse(xml.as_bytes()).unwrap();
            let id = root
                .child(&[EVENT_NS], "System")
                .unwrap()
                .child(&[EVENT_NS], "EventRecordID")
                .unwrap()
                .text
                .parse::<u64>()
                .unwrap();
            (record.bookmark, id)
        };
        let (subscription, records) = subscribe(None);
        let (mark, first) = receive(&records);
        let following = receive(&records);
        drop(subscription);
        let (_subscription, replayed) = subscribe(Some(&mark));
        let resumed = receive(&replayed);
        assert!(following.1 > first);
        assert_eq!(
            resumed, following,
            "native restart after System record {first} must return its exact successor"
        );
    }
}
