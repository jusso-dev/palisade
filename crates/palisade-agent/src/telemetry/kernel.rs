//! Decoding the kernel process provider's ETW records (#59).
//!
//! The ETW consumer (`ffi::etw`, Windows only) copies each record's header
//! fields and user data out of the OS buffer and hands them over as a
//! [`RawEvent`]. This module turns the user data into a [`KernelEvent`].
//! It has no `unsafe` code and no OS calls, so it runs, is tested and is
//! fuzzed on every OS.
//!
//! The layouts are the provider's manifest templates, bound by provider
//! GUID ([`KERNEL_PROCESS`]), event ID and event version:
//!
//! | ID | Event | Versions |
//! |---|---|---|
//! | 1 | process start | 0 to 4 |
//! | 2 | process stop | 0 to 2 |
//! | 5 | image load | 0 |
//! | 6 | image unload | 0 |
//!
//! Fail closed (ADR 0018): a record that is short, has an unknown version,
//! a string without its terminator or text that is not valid UTF-16 is an
//! error, never a guessed value. A newer version than this module knows is
//! [`DecodeError::UnknownVersion`]: later versions append fields, but this
//! module does not assume that, so a new OS build is reported, not misread.
//! Trailing bytes after the last known field are also an error.

#![cfg_attr(not(windows), allow(dead_code))]

use std::fmt;

use palisade_core::platform::{Elevation, IntegrityLevel, UtcTime};
use palisade_fileid::fsctx::Sid;

use crate::platform::nt;

/// The kernel process provider's GUID, `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
/// Bind by GUID; the provider's name is for display only.
pub const KERNEL_PROCESS: u128 = 0x22fb_2cd6_0e7b_422b_a0c7_2fad_1fd0_e716;

/// The kernel file provider's GUID, `{EDD08927-9CC4-4E65-B970-C2560FB5C289}`.
pub const KERNEL_FILE: u128 = 0xedd0_8927_9cc4_4e65_b970_c256_0fb5_c289;

/// The classic NT kernel logger process event class GUID,
/// `{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}` (fallback for older builds).
pub const NT_KERNEL_PROCESS: u128 = 0x3d6f_a8d0_fe05_11d0_9dda_00c0_4fd7_ba7c;

/// The classic NT kernel logger image-load event class GUID,
/// `{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}` (fallback for older builds).
pub const NT_KERNEL_IMAGE: u128 = 0x2cb1_5d1d_5fc1_11d2_abe1_00a0_c911_f518;

/// The provider's keyword for process start and stop events.
pub const KEYWORD_PROCESS: u64 = 0x10;
/// The provider's keyword for image load and unload events.
pub const KEYWORD_IMAGE: u64 = 0x40;

/// Kernel-File keyword for file-name rundown and creation mappings.
pub const KEYWORD_FILE_FILENAME: u64 = 0x10;
/// Kernel-File keyword for file create/open events.
pub const KEYWORD_FILE_CREATE: u64 = 0x80;
/// Kernel-File keyword for file write events.
pub const KEYWORD_FILE_WRITE: u64 = 0x200;
/// Kernel-File keyword for delete-path events.
pub const KEYWORD_FILE_DELETE_PATH: u64 = 0x400;
/// Kernel-File keyword for rename/set-link path events.
pub const KEYWORD_FILE_RENAME_SETLINK_PATH: u64 = 0x800;
/// Kernel-File keyword for new-file creation events.
pub const KEYWORD_FILE_CREATE_NEW_FILE: u64 = 0x1000;
/// Combined Kernel-File keyword mask for create, write, rename, and delete
/// provenance monitoring (#59, #60, #70).
pub const KEYWORD_FILE_MONITOR: u64 = KEYWORD_FILE_FILENAME
    | KEYWORD_FILE_CREATE
    | KEYWORD_FILE_WRITE
    | KEYWORD_FILE_DELETE_PATH
    | KEYWORD_FILE_RENAME_SETLINK_PATH
    | KEYWORD_FILE_CREATE_NEW_FILE;

/// The process start event ID.
pub const EVENT_PROCESS_START: u16 = 1;
/// The process stop event ID.
pub const EVENT_PROCESS_STOP: u16 = 2;
/// The image load event ID.
pub const EVENT_IMAGE_LOAD: u16 = 5;
/// The image unload event ID.
pub const EVENT_IMAGE_UNLOAD: u16 = 6;

/// Kernel-File `NameCreate` event ID.
pub const EVENT_FILE_NAME_CREATE: u16 = 10;
/// Kernel-File `NameDelete` event ID.
pub const EVENT_FILE_NAME_DELETE: u16 = 11;
/// Kernel-File `Create` event ID.
pub const EVENT_FILE_CREATE: u16 = 12;
/// Kernel-File `Close` event ID.
pub const EVENT_FILE_CLOSE: u16 = 14;
/// Kernel-File `Write` event ID.
pub const EVENT_FILE_WRITE: u16 = 16;
/// Kernel-File `Rename` (handle-only) event ID.
pub const EVENT_FILE_RENAME: u16 = 19;
/// Kernel-File `SetDelete` (handle-only) event ID.
pub const EVENT_FILE_SET_DELETE: u16 = 18;
/// Kernel-File `DeletePath` event ID.
pub const EVENT_FILE_DELETE_PATH: u16 = 26;
/// Kernel-File `RenamePath` event ID.
pub const EVENT_FILE_RENAME_PATH: u16 = 27;
/// Kernel-File `CreateNewFile` event ID.
pub const EVENT_FILE_CREATE_NEW_FILE: u16 = 30;

/// Classic NT kernel logger opcode for process start (`EVENT_TRACE_TYPE_START`).
pub const OPCODE_NT_PROCESS_START: u16 = 1;
/// Classic NT kernel logger opcode for process stop (`EVENT_TRACE_TYPE_END`).
pub const OPCODE_NT_PROCESS_END: u16 = 2;
/// Classic NT kernel logger opcode for image unload (`EVENT_TRACE_TYPE_END`).
pub const OPCODE_NT_IMAGE_UNLOAD: u16 = 2;
/// Classic NT kernel logger opcode for image load (`EVENT_TRACE_TYPE_LOAD`).
pub const OPCODE_NT_IMAGE_LOAD: u16 = 10;

// EventTraceGuid / EVENT_TRACE_TYPE_INFO is ETW's synthetic trace header.
const EVENT_TRACE_GUID: u128 = 0x68fd_d900_4a3e_11d1_84f4_0000_f804_64e3;

/// Rundown enumerates existing objects. The monitor tracks live starts, stops
/// and image loads. ProcessInPrivateSet and SetLinkPath also share monitored
/// keywords. Unknown provider/ID pairs still go through the strict decoder.
pub(crate) fn is_auxiliary_record(provider: u128, id: u16) -> bool {
    matches!(
        (provider, id),
        (EVENT_TRACE_GUID, 0)
            | (KERNEL_PROCESS, 15 | 27)
            | (NT_KERNEL_PROCESS | NT_KERNEL_IMAGE, 3 | 4)
            | (KERNEL_FILE, 28)
    )
}

/// The longest string field accepted, in UTF-16 code units: the longest
/// path or name the OS writes (`UNICODE_STRING` holds 32,767 units).
pub const MAX_STRING_UNITS: usize = 32_767;

/// The largest user data accepted, in bytes. ETW events are at most
/// 64 KiB.
pub const MAX_USER_DATA: usize = 64 * 1024;

/// One ETW record, as the consumer copied it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawEvent {
    /// The provider GUID, as a `u128` in the text order of the GUID.
    pub provider: u128,
    /// The event ID.
    pub id: u16,
    /// The event version.
    pub version: u8,
    /// The pointer size of the process that logged it: 4 or 8. Kernel
    /// providers log with the kernel's pointer size.
    pub pointer_size: u8,
    /// The process ID in the record header.
    pub header_pid: u32,
    /// The thread ID in the record header.
    pub header_tid: u32,
    /// The header timestamp, as a `FILETIME` (100 ns since 1601).
    pub timestamp: u64,
    /// The user data.
    pub data: Vec<u8>,
}

/// A process start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessStart {
    /// The new process's ID.
    pub pid: u32,
    /// The OS's process sequence number (version 3 and later): unique per
    /// boot, so it identifies the process even when the ID is reused.
    pub sequence: Option<u64>,
    /// When the process was created, by the system's clock.
    pub created: UtcTime,
    /// When the start was logged, by the trace's clock. That clock drifts from
    /// the system's, and other records of the trace only carry it.
    pub logged: UtcTime,
    /// The parent process ID the OS recorded. A creator can name any
    /// process it may open as the parent, so this can differ from the
    /// creator ([`RawEvent::header_pid`]).
    pub parent_pid: u32,
    /// The parent's sequence number (version 3 and later).
    pub parent_sequence: Option<u64>,
    /// The session ID.
    pub session_id: u32,
    /// User SID carried by a classic NT kernel logger start record.
    pub user_sid: Option<String>,
    /// The process flags (version 1 and later).
    pub flags: Option<u32>,
    /// The token elevation type (version 3 and later).
    pub elevation: Option<Elevation>,
    /// Whether the token is elevated (version 3 and later).
    pub elevated: Option<bool>,
    /// The integrity level, from the mandatory label (version 3 and later).
    pub integrity: Option<IntegrityLevel>,
    /// The image path, as an NT device path.
    pub image_name: String,
    /// The image header checksum (version 2 and later).
    pub image_checksum: Option<u32>,
    /// The image header time stamp (version 2 and later).
    pub time_date_stamp: Option<u32>,
    /// The package full name, for packaged processes (version 2 and later).
    pub package_full_name: Option<String>,
    /// The package-relative app ID (version 2 and later).
    pub package_app_id: Option<String>,
    /// The mitigation flags (version 4 and later).
    pub security_mitigations: Option<u32>,
    /// The process ID of the thread that logged the event: the creator.
    pub creator_pid: u32,
}

/// A process stop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessStop {
    /// The process ID.
    pub pid: u32,
    /// The sequence number (version 2 and later).
    pub sequence: Option<u64>,
    /// When the process was created.
    pub created: UtcTime,
    /// When it exited.
    pub exited: UtcTime,
    /// The exit code.
    pub exit_code: u32,
    /// The image file name, as the kernel records it (ANSI, 15 characters
    /// at most). For display only.
    pub image_name: String,
}

/// An image load or unload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageEvent {
    /// The process the image was mapped into. 0 or 4 for a kernel-mode
    /// image (a driver).
    pub pid: u32,
    /// The base address.
    pub base: u64,
    /// The mapped size.
    pub size: u64,
    /// The image header checksum.
    pub checksum: u32,
    /// The image header time stamp.
    pub time_date_stamp: u32,
    /// The image's preferred base.
    pub default_base: u64,
    /// The image path, as an NT device path.
    pub image_name: String,
    /// When the event was logged.
    pub timestamp: UtcTime,
}

impl ImageEvent {
    /// Whether the image is kernel mode (a driver): mapped into the idle or
    /// system process.
    #[must_use]
    pub const fn is_kernel(&self) -> bool {
        self.pid == 0 || self.pid == 4
    }
}

/// Which kernel file record was decoded from [`KERNEL_FILE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileRecordKind {
    /// A file-key-to-name mapping was added (`NameCreate`, ID 10).
    NameCreate,
    /// A file-key-to-name mapping was removed (`NameDelete`, ID 11).
    NameDelete,
    /// A file was created or opened (`Create` ID 12 / `CreateNewFile` ID 30).
    Create,
    /// A file object was closed (`Close`, ID 14).
    Close,
    /// Bytes were written to a file (`Write`, ID 16).
    Write,
    /// A file was renamed (`Rename` ID 19 / `RenamePath` ID 27).
    Rename,
    /// A file was marked or unlinked for deletion (`SetDelete` ID 20 / `DeletePath` ID 26).
    Delete,
}

/// A decoded record from the kernel file provider ([`KERNEL_FILE`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEvent {
    /// The kind of file record.
    pub kind: FileRecordKind,
    /// The process ID from the ETW record header (the acting process).
    pub pid: u32,
    /// The issuing thread ID (from the payload when present, else the header).
    pub tid: u32,
    /// The kernel `FILE_OBJECT` address, when present (`0` otherwise).
    pub file_object: u64,
    /// The kernel file key (`FsContext`), when present (`0` otherwise).
    pub file_key: u64,
    /// The NT file path, when carried directly by the record.
    pub file_name: Option<String>,
    /// The byte offset of a write, when applicable.
    pub byte_offset: Option<u64>,
    /// The I/O size in bytes of a write, when applicable.
    pub io_size: Option<u32>,
    /// When the event was logged.
    pub timestamp: UtcTime,
}

/// A decoded kernel process or file event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelEvent {
    /// A process started.
    ProcessStart(ProcessStart),
    /// A process stopped.
    ProcessStop(ProcessStop),
    /// An image was mapped.
    ImageLoad(ImageEvent),
    /// An image was unmapped.
    ImageUnload(ImageEvent),
    /// A kernel file-system record (`Kernel-File`).
    FileEvent(FileEvent),
}

/// Why a record could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not the kernel process provider.
    WrongProvider,
    /// An event ID this module does not decode.
    UnknownEvent(u16),
    /// A version of a known event that this module does not know.
    UnknownVersion {
        /// The event ID.
        id: u16,
        /// The version.
        version: u8,
    },
    /// A pointer size other than 4 or 8.
    BadPointerSize(u8),
    /// The user data is larger than [`MAX_USER_DATA`].
    TooLarge,
    /// The record is malformed; the field and why.
    Malformed(&'static str, &'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongProvider => f.write_str("not a kernel process provider event"),
            Self::UnknownEvent(id) => write!(f, "unknown kernel process event {id}"),
            Self::UnknownVersion { id, version } => {
                write!(f, "unknown version {version} of kernel process event {id}")
            }
            Self::BadPointerSize(n) => write!(f, "pointer size {n}"),
            Self::TooLarge => write!(f, "user data larger than {MAX_USER_DATA} bytes"),
            Self::Malformed(field, why) => write!(f, "malformed {field}: {why}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// A cursor over user data.
struct Reader<'a> {
    bytes: &'a [u8],
    pointer_size: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], DecodeError> {
        if self.bytes.len() < n {
            return Err(DecodeError::Malformed(field, "truncated"));
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    fn u32(&mut self, field: &'static str) -> Result<u32, DecodeError> {
        let b = self.take(4, field)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self, field: &'static str) -> Result<u64, DecodeError> {
        let b = self.take(8, field)?;
        let mut word = [0_u8; 8];
        word.copy_from_slice(b);
        Ok(u64::from_le_bytes(word))
    }

    fn pointer(&mut self, field: &'static str) -> Result<u64, DecodeError> {
        if self.pointer_size == 4 {
            self.u32(field).map(u64::from)
        } else {
            self.u64(field)
        }
    }

    fn filetime(&mut self, field: &'static str) -> Result<UtcTime, DecodeError> {
        self.u64(field).map(nt::filetime_to_utc)
    }

    /// A NUL-terminated UTF-16 string.
    fn unicode(&mut self, field: &'static str) -> Result<String, DecodeError> {
        let mut units = Vec::new();
        loop {
            let b = self.take(2, field)?;
            let unit = u16::from_le_bytes([b[0], b[1]]);
            if unit == 0 {
                break;
            }
            if units.len() == MAX_STRING_UNITS {
                return Err(DecodeError::Malformed(field, "too long"));
            }
            units.push(unit);
        }
        String::from_utf16(&units).map_err(|_| DecodeError::Malformed(field, "not valid UTF-16"))
    }

    /// A NUL-terminated ANSI string. Only ASCII is accepted: the code page
    /// is not known here, and a guess could misread a name.
    fn ansi(&mut self, field: &'static str) -> Result<String, DecodeError> {
        let end = self
            .bytes
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::Malformed(field, "no terminator"))?;
        if end > MAX_STRING_UNITS {
            return Err(DecodeError::Malformed(field, "too long"));
        }
        let text = self.take(end, field)?;
        self.take(1, field)?;
        if !text.is_ascii() {
            return Err(DecodeError::Malformed(field, "not ASCII"));
        }
        Ok(text.iter().map(|&b| char::from(b)).collect())
    }

    /// A SID, in its binary form.
    fn sid(&mut self, field: &'static str) -> Result<Sid, DecodeError> {
        let (sid, used) =
            Sid::from_bytes(self.bytes).map_err(|_| DecodeError::Malformed(field, "bad SID"))?;
        self.take(used, field)?;
        Ok(sid)
    }

    /// A classic MOF `UserSID`: either a 4-byte zero (null SID) or an inline
    /// `TOKEN_USER` (`2 * pointer_size` header) followed by a binary SID.
    fn mof_sid(&mut self, field: &'static str) -> Result<Option<Sid>, DecodeError> {
        let head = self
            .bytes
            .get(..4)
            .ok_or(DecodeError::Malformed(field, "truncated"))?;
        if head == [0, 0, 0, 0] {
            self.take(4, field)?;
            return Ok(None);
        }
        // Skip the inline `SID_AND_ATTRIBUTES` (`pointer + u32 + pad`).
        let header = self
            .pointer_size
            .checked_mul(2)
            .ok_or(DecodeError::Malformed(field, "overflow"))?;
        self.take(header, field)?;
        self.sid(field).map(Some)
    }

    fn finish(&self) -> Result<(), DecodeError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Malformed("record", "trailing bytes"))
        }
    }
}

/// `SECURITY_MANDATORY_LABEL_AUTHORITY`.
const MANDATORY_LABEL_AUTHORITY: u64 = 16;

fn integrity_of(sid: &Sid) -> Result<IntegrityLevel, DecodeError> {
    match (sid.authority(), sid.sub_authorities()) {
        (MANDATORY_LABEL_AUTHORITY, [rid]) => Ok(nt::integrity_from_rid(*rid)),
        _ => Err(DecodeError::Malformed(
            "MandatoryLabel",
            "not an integrity SID",
        )),
    }
}

fn elevation_of(value: u32) -> Result<Elevation, DecodeError> {
    nt::elevation_type(value)
        .map_err(|_| DecodeError::Malformed("ProcessTokenElevationType", "unknown value"))
}

fn optional(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// Decodes one record from [`KERNEL_PROCESS`], [`KERNEL_FILE`], or the classic
/// NT kernel logger providers ([`NT_KERNEL_PROCESS`], [`NT_KERNEL_IMAGE`]).
///
/// # Errors
///
/// [`DecodeError`] for a record of another provider, an unknown event or
/// version, or malformed user data.
pub fn decode(raw: &RawEvent) -> Result<KernelEvent, DecodeError> {
    if !matches!(
        raw.provider,
        KERNEL_PROCESS | KERNEL_FILE | NT_KERNEL_PROCESS | NT_KERNEL_IMAGE
    ) {
        return Err(DecodeError::WrongProvider);
    }
    if raw.data.len() > MAX_USER_DATA {
        return Err(DecodeError::TooLarge);
    }
    let pointer_size = match raw.pointer_size {
        4 => 4,
        8 => 8,
        other => return Err(DecodeError::BadPointerSize(other)),
    };
    let mut r = Reader {
        bytes: &raw.data,
        pointer_size,
    };
    let unknown = || DecodeError::UnknownVersion {
        id: raw.id,
        version: raw.version,
    };
    let event = match raw.provider {
        KERNEL_PROCESS => match raw.id {
            EVENT_PROCESS_START => {
                if raw.version > 4 {
                    return Err(unknown());
                }
                KernelEvent::ProcessStart(process_start(&mut r, raw)?)
            }
            EVENT_PROCESS_STOP => {
                if raw.version > 2 {
                    return Err(unknown());
                }
                KernelEvent::ProcessStop(process_stop(&mut r, raw.version)?)
            }
            EVENT_IMAGE_LOAD | EVENT_IMAGE_UNLOAD => {
                if raw.version != 0 {
                    return Err(unknown());
                }
                let image = image(&mut r, raw.timestamp)?;
                if raw.id == EVENT_IMAGE_LOAD {
                    KernelEvent::ImageLoad(image)
                } else {
                    KernelEvent::ImageUnload(image)
                }
            }
            other => return Err(DecodeError::UnknownEvent(other)),
        },
        KERNEL_FILE => KernelEvent::FileEvent(kernel_file(&mut r, raw)?),
        NT_KERNEL_PROCESS => nt_kernel_process(&mut r, raw)?,
        NT_KERNEL_IMAGE => nt_kernel_image(&mut r, raw)?,
        _ => return Err(DecodeError::WrongProvider),
    };
    r.finish()?;
    Ok(event)
}

fn process_start(r: &mut Reader<'_>, raw: &RawEvent) -> Result<ProcessStart, DecodeError> {
    let v = raw.version;
    let pid = r.u32("ProcessID")?;
    let sequence = if v >= 3 {
        Some(r.u64("ProcessSequenceNumber")?)
    } else {
        None
    };
    let created = r.filetime("CreateTime")?;
    let parent_pid = r.u32("ParentProcessID")?;
    let parent_sequence = if v >= 3 {
        Some(r.u64("ParentProcessSequenceNumber")?)
    } else {
        None
    };
    let session_id = r.u32("SessionID")?;
    let flags = if v >= 1 { Some(r.u32("Flags")?) } else { None };
    let (elevation, elevated, integrity) = if v >= 3 {
        let elevation = elevation_of(r.u32("ProcessTokenElevationType")?)?;
        let elevated = match r.u32("ProcessTokenIsElevated")? {
            0 => false,
            1 => true,
            _ => {
                return Err(DecodeError::Malformed(
                    "ProcessTokenIsElevated",
                    "not 0 or 1",
                ));
            }
        };
        let integrity = integrity_of(&r.sid("MandatoryLabel")?)?;
        (Some(elevation), Some(elevated), Some(integrity))
    } else {
        (None, None, None)
    };
    let image_name = r.unicode("ImageName")?;
    let (image_checksum, time_date_stamp, package_full_name, package_app_id) = if v >= 2 {
        (
            Some(r.u32("ImageChecksum")?),
            Some(r.u32("TimeDateStamp")?),
            optional(r.unicode("PackageFullName")?),
            optional(r.unicode("PackageRelativeAppId")?),
        )
    } else {
        (None, None, None, None)
    };
    let security_mitigations = if v >= 4 {
        Some(r.u32("SecurityMitigations")?)
    } else {
        None
    };
    Ok(ProcessStart {
        pid,
        sequence,
        created,
        logged: nt::filetime_to_utc(raw.timestamp),
        parent_pid,
        parent_sequence,
        session_id,
        user_sid: None,
        flags,
        elevation,
        elevated,
        integrity,
        image_name,
        image_checksum,
        time_date_stamp,
        package_full_name,
        package_app_id,
        security_mitigations,
        creator_pid: raw.header_pid,
    })
}

fn process_stop(r: &mut Reader<'_>, v: u8) -> Result<ProcessStop, DecodeError> {
    let pid = r.u32("ProcessID")?;
    let sequence = if v >= 2 {
        Some(r.u64("ProcessSequenceNumber")?)
    } else {
        None
    };
    let created = r.filetime("CreateTime")?;
    let exited = r.filetime("ExitTime")?;
    let exit_code = r.u32("ExitCode")?;
    r.u32("TokenElevationType")?;
    r.u32("HandleCount")?;
    r.u64("CommitCharge")?;
    r.u64("CommitPeak")?;
    if v >= 1 {
        r.u64("CPUCycleCount")?;
        for field in [
            "ReadOperationCount",
            "WriteOperationCount",
            "ReadTransferKiloBytes",
            "WriteTransferKiloBytes",
            "HardFaultCount",
        ] {
            r.u32(field)?;
        }
    }
    let image_name = r.ansi("ImageName")?;
    Ok(ProcessStop {
        pid,
        sequence,
        created,
        exited,
        exit_code,
        image_name,
    })
}

fn image(r: &mut Reader<'_>, timestamp: u64) -> Result<ImageEvent, DecodeError> {
    Ok(ImageEvent {
        base: r.pointer("ImageBase")?,
        size: r.pointer("ImageSize")?,
        pid: r.u32("ProcessID")?,
        checksum: r.u32("ImageCheckSum")?,
        time_date_stamp: r.u32("TimeDateStamp")?,
        default_base: r.pointer("DefaultBase")?,
        image_name: r.unicode("ImageName")?,
        timestamp: nt::filetime_to_utc(timestamp),
    })
}

fn kernel_file(r: &mut Reader<'_>, raw: &RawEvent) -> Result<FileEvent, DecodeError> {
    let name_event = matches!(raw.id, EVENT_FILE_NAME_CREATE | EVENT_FILE_NAME_DELETE);
    if raw.version > 1 || (name_event && raw.version != 0) {
        return Err(DecodeError::UnknownVersion {
            id: raw.id,
            version: raw.version,
        });
    }
    let kind = match raw.id {
        EVENT_FILE_NAME_CREATE => FileRecordKind::NameCreate,
        EVENT_FILE_NAME_DELETE => FileRecordKind::NameDelete,
        EVENT_FILE_CREATE | EVENT_FILE_CREATE_NEW_FILE => FileRecordKind::Create,
        EVENT_FILE_CLOSE => FileRecordKind::Close,
        EVENT_FILE_WRITE => FileRecordKind::Write,
        EVENT_FILE_RENAME | EVENT_FILE_RENAME_PATH => FileRecordKind::Rename,
        EVENT_FILE_SET_DELETE | EVENT_FILE_DELETE_PATH => FileRecordKind::Delete,
        other => return Err(DecodeError::UnknownEvent(other)),
    };
    let mut event = FileEvent {
        kind,
        pid: raw.header_pid,
        tid: raw.header_tid,
        file_object: 0,
        file_key: 0,
        file_name: None,
        byte_offset: None,
        io_size: None,
        timestamp: nt::filetime_to_utc(raw.timestamp),
    };
    if name_event {
        event.file_key = r.pointer("FileKey")?;
        event.file_name = optional(r.unicode("FileName")?);
        return Ok(event);
    }
    if kind == FileRecordKind::Write {
        event.byte_offset = Some(r.u64("ByteOffset")?);
    }
    r.pointer("Irp")?;
    // Kernel-File v0 has a pointer-sized ThreadId before FileObject. Never
    // truncate it into a matching header TID. V1 carries a u32 after the pointers.
    if raw.version == 0 {
        event.tid = u32::try_from(r.pointer("ThreadId")?).unwrap_or(0);
    }
    event.file_object = r.pointer("FileObject")?;
    if kind != FileRecordKind::Create {
        event.file_key = r.pointer("FileKey")?;
    }
    if matches!(kind, FileRecordKind::Rename | FileRecordKind::Delete) {
        r.pointer("ExtraInformation")?;
    }
    if raw.version == 1 {
        event.tid = r.u32("IssuingThreadId")?;
    }
    match kind {
        FileRecordKind::Create => {
            r.u32("CreateOptions")?;
            r.u32("CreateAttributes")?;
            r.u32("ShareAccess")?;
            event.file_name = optional(r.unicode("FileName")?);
        }
        FileRecordKind::Write => {
            event.io_size = Some(r.u32("IoSize")?);
            r.u32("IoFlags")?;
            if raw.version == 1 {
                r.u32("ExtraFlags")?;
            }
        }
        FileRecordKind::Rename | FileRecordKind::Delete => {
            r.u32("InfoClass")?;
            if matches!(raw.id, EVENT_FILE_RENAME_PATH | EVENT_FILE_DELETE_PATH) {
                event.file_name = optional(r.unicode("FilePath")?);
            }
        }
        _ => {}
    }
    Ok(event)
}

fn nt_kernel_process(r: &mut Reader<'_>, raw: &RawEvent) -> Result<KernelEvent, DecodeError> {
    if !matches!(raw.version, 3 | 4) {
        return Err(DecodeError::UnknownVersion {
            id: raw.id,
            version: raw.version,
        });
    }
    if !matches!(raw.id, OPCODE_NT_PROCESS_START | OPCODE_NT_PROCESS_END) {
        return Err(DecodeError::UnknownEvent(raw.id));
    }
    r.pointer("UniqueProcessKey")?;
    let pid = r.u32("ProcessId")?;
    let parent_pid = r.u32("ParentId")?;
    let session_id = r.u32("SessionId")?;
    let exit_code = r.u32("ExitStatus")?;
    r.pointer("DirectoryTableBase")?;
    let flags = if raw.version >= 4 {
        Some(r.u32("Flags")?)
    } else {
        None
    };
    let user_sid = r.mof_sid("UserSID")?;
    let image_name = r.ansi("ImageFileName")?;
    let _command_line = r.unicode("CommandLine")?;
    let ts = nt::filetime_to_utc(raw.timestamp);
    if raw.id == OPCODE_NT_PROCESS_START {
        Ok(KernelEvent::ProcessStart(ProcessStart {
            pid,
            sequence: None,
            created: ts,
            logged: ts,
            parent_pid,
            parent_sequence: None,
            session_id,
            user_sid: user_sid.map(|sid| sid.to_string()),
            flags,
            elevation: None,
            elevated: None,
            integrity: None,
            image_name,
            image_checksum: None,
            time_date_stamp: None,
            package_full_name: None,
            package_app_id: None,
            security_mitigations: None,
            creator_pid: raw.header_pid,
        }))
    } else {
        Ok(KernelEvent::ProcessStop(ProcessStop {
            pid,
            sequence: None,
            // Classic NT kernel logger stop events do not carry `CreateTime`.
            created: UtcTime(0),
            exited: ts,
            exit_code,
            image_name,
        }))
    }
}

fn nt_kernel_image(r: &mut Reader<'_>, raw: &RawEvent) -> Result<KernelEvent, DecodeError> {
    if raw.version != 2 {
        return Err(DecodeError::UnknownVersion {
            id: raw.id,
            version: raw.version,
        });
    }
    if !matches!(raw.id, OPCODE_NT_IMAGE_LOAD | OPCODE_NT_IMAGE_UNLOAD) {
        return Err(DecodeError::UnknownEvent(raw.id));
    }
    let base = r.pointer("ImageBase")?;
    let size = r.pointer("ImageSize")?;
    let pid = r.u32("ProcessId")?;
    let checksum = r.u32("ImageChecksum")?;
    let time_date_stamp = r.u32("TimeDateStamp")?;
    r.u32("Reserved0")?;
    let default_base = r.pointer("DefaultBase")?;
    for field in ["Reserved1", "Reserved2", "Reserved3", "Reserved4"] {
        r.u32(field)?;
    }
    let image_name = r.unicode("FileName")?;
    let ev = ImageEvent {
        pid,
        base,
        size,
        checksum,
        time_date_stamp,
        default_base,
        image_name,
        timestamp: nt::filetime_to_utc(raw.timestamp),
    };
    if raw.id == OPCODE_NT_IMAGE_LOAD {
        Ok(KernelEvent::ImageLoad(ev))
    } else {
        Ok(KernelEvent::ImageUnload(ev))
    }
}

/// Builds records in the provider's layouts, for tests, fuzz seeds and the
/// simulator.
pub mod encode {
    use super::{
        EVENT_FILE_CLOSE, EVENT_FILE_CREATE, EVENT_FILE_DELETE_PATH, EVENT_FILE_NAME_CREATE,
        EVENT_FILE_NAME_DELETE, EVENT_FILE_RENAME, EVENT_FILE_RENAME_PATH, EVENT_FILE_SET_DELETE,
        EVENT_FILE_WRITE, EVENT_IMAGE_LOAD, EVENT_PROCESS_START, EVENT_PROCESS_STOP, KERNEL_FILE,
        KERNEL_PROCESS, NT_KERNEL_IMAGE, NT_KERNEL_PROCESS, OPCODE_NT_IMAGE_LOAD,
        OPCODE_NT_IMAGE_UNLOAD, OPCODE_NT_PROCESS_END, OPCODE_NT_PROCESS_START,
    };
    use super::{FileEvent, FileRecordKind, ImageEvent, ProcessStart, ProcessStop, RawEvent};

    /// `FILETIME` of a [`palisade_core::platform::UtcTime`].
    #[must_use]
    pub fn filetime(utc: palisade_core::platform::UtcTime) -> u64 {
        let ft = i128::from(utc.0) * 10 + 116_444_736_000_000_000;
        u64::try_from(ft).unwrap_or(0)
    }

    fn unicode(out: &mut Vec<u8>, text: &str) {
        for unit in text.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }

    fn mandatory_label(out: &mut Vec<u8>, rid: u32) {
        out.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 16]);
        out.extend_from_slice(&rid.to_le_bytes());
    }

    const fn integrity_rid(level: palisade_core::platform::IntegrityLevel) -> u32 {
        use palisade_core::platform::IntegrityLevel as L;
        match level {
            L::Untrusted => 0,
            L::Low => 0x1000,
            L::Medium => 0x2000,
            L::MediumPlus => 0x2100,
            L::High => 0x3000,
            L::System => 0x4000,
            L::Protected => 0x5000,
        }
    }

    const fn elevation_code(e: palisade_core::platform::Elevation) -> u32 {
        use palisade_core::platform::Elevation as E;
        match e {
            E::Default => 1,
            E::Full => 2,
            E::Limited => 3,
        }
    }

    /// A process start record of `version` (0 to 4). Fields the version
    /// does not carry are left out; fields it carries but `start` leaves
    /// `None` are written as zero or empty.
    #[must_use]
    pub fn process_start(start: &ProcessStart, version: u8, timestamp: u64) -> RawEvent {
        let mut d = Vec::new();
        d.extend_from_slice(&start.pid.to_le_bytes());
        if version >= 3 {
            d.extend_from_slice(&start.sequence.unwrap_or(0).to_le_bytes());
        }
        d.extend_from_slice(&filetime(start.created).to_le_bytes());
        d.extend_from_slice(&start.parent_pid.to_le_bytes());
        if version >= 3 {
            d.extend_from_slice(&start.parent_sequence.unwrap_or(0).to_le_bytes());
        }
        d.extend_from_slice(&start.session_id.to_le_bytes());
        if version >= 1 {
            d.extend_from_slice(&start.flags.unwrap_or(0).to_le_bytes());
        }
        if version >= 3 {
            let e = start
                .elevation
                .unwrap_or(palisade_core::platform::Elevation::Default);
            d.extend_from_slice(&elevation_code(e).to_le_bytes());
            d.extend_from_slice(&u32::from(start.elevated.unwrap_or(false)).to_le_bytes());
            let level = start
                .integrity
                .unwrap_or(palisade_core::platform::IntegrityLevel::Medium);
            mandatory_label(&mut d, integrity_rid(level));
        }
        unicode(&mut d, &start.image_name);
        if version >= 2 {
            d.extend_from_slice(&start.image_checksum.unwrap_or(0).to_le_bytes());
            d.extend_from_slice(&start.time_date_stamp.unwrap_or(0).to_le_bytes());
            unicode(&mut d, start.package_full_name.as_deref().unwrap_or(""));
            unicode(&mut d, start.package_app_id.as_deref().unwrap_or(""));
        }
        if version >= 4 {
            d.extend_from_slice(&start.security_mitigations.unwrap_or(0).to_le_bytes());
        }
        RawEvent {
            provider: KERNEL_PROCESS,
            id: EVENT_PROCESS_START,
            version,
            pointer_size: 8,
            header_pid: start.creator_pid,
            header_tid: 1,
            timestamp,
            data: d,
        }
    }

    /// A process stop record of `version` (0 to 2).
    #[must_use]
    pub fn process_stop(stop: &ProcessStop, version: u8, timestamp: u64) -> RawEvent {
        let mut d = Vec::new();
        d.extend_from_slice(&stop.pid.to_le_bytes());
        if version >= 2 {
            d.extend_from_slice(&stop.sequence.unwrap_or(0).to_le_bytes());
        }
        d.extend_from_slice(&filetime(stop.created).to_le_bytes());
        d.extend_from_slice(&filetime(stop.exited).to_le_bytes());
        d.extend_from_slice(&stop.exit_code.to_le_bytes());
        d.extend_from_slice(&[0; 4 + 4 + 8 + 8]);
        if version >= 1 {
            d.extend_from_slice(&[0; 8 + 5 * 4]);
        }
        d.extend_from_slice(stop.image_name.as_bytes());
        d.push(0);
        RawEvent {
            provider: KERNEL_PROCESS,
            id: EVENT_PROCESS_STOP,
            version,
            pointer_size: 8,
            header_pid: stop.pid,
            header_tid: 1,
            timestamp,
            data: d,
        }
    }

    /// An image load record with pointers of `pointer_size` bytes (4 or 8).
    #[must_use]
    pub fn image_load(image: &ImageEvent, pointer_size: u8) -> RawEvent {
        let mut d = Vec::new();
        let pointer = |d: &mut Vec<u8>, v: u64| {
            if pointer_size == 4 {
                d.extend_from_slice(&u32::try_from(v).unwrap_or(0).to_le_bytes());
            } else {
                d.extend_from_slice(&v.to_le_bytes());
            }
        };
        pointer(&mut d, image.base);
        pointer(&mut d, image.size);
        d.extend_from_slice(&image.pid.to_le_bytes());
        d.extend_from_slice(&image.checksum.to_le_bytes());
        d.extend_from_slice(&image.time_date_stamp.to_le_bytes());
        pointer(&mut d, image.default_base);
        unicode(&mut d, &image.image_name);
        RawEvent {
            provider: KERNEL_PROCESS,
            id: EVENT_IMAGE_LOAD,
            version: 0,
            pointer_size,
            header_pid: image.pid,
            header_tid: 1,
            timestamp: filetime(image.timestamp),
            data: d,
        }
    }

    fn push_ptr(d: &mut Vec<u8>, pointer_size: u8, v: u64) {
        if pointer_size == 4 {
            d.extend_from_slice(&u32::try_from(v).unwrap_or(0).to_le_bytes());
        } else {
            d.extend_from_slice(&v.to_le_bytes());
        }
    }

    /// Encodes a [`FileEvent`] with 4- or 8-byte pointers. Name mappings use
    /// the v0 template and I/O records use v1.
    #[must_use]
    pub fn file_event(event: &FileEvent, pointer_size: u8) -> RawEvent {
        let mut d = Vec::new();
        let id = match event.kind {
            FileRecordKind::NameCreate => {
                push_ptr(&mut d, pointer_size, event.file_key);
                unicode(&mut d, event.file_name.as_deref().unwrap_or(""));
                EVENT_FILE_NAME_CREATE
            }
            FileRecordKind::NameDelete => {
                push_ptr(&mut d, pointer_size, event.file_key);
                unicode(&mut d, event.file_name.as_deref().unwrap_or(""));
                EVENT_FILE_NAME_DELETE
            }
            FileRecordKind::Create => {
                push_ptr(&mut d, pointer_size, 0); // Irp
                push_ptr(&mut d, pointer_size, event.file_object);
                d.extend_from_slice(&event.tid.to_le_bytes());
                d.extend_from_slice(&0_u32.to_le_bytes()); // CreateOptions
                d.extend_from_slice(&0_u32.to_le_bytes()); // CreateAttributes
                d.extend_from_slice(&0_u32.to_le_bytes()); // ShareAccess
                unicode(&mut d, event.file_name.as_deref().unwrap_or(""));
                EVENT_FILE_CREATE
            }
            FileRecordKind::Close => {
                push_ptr(&mut d, pointer_size, 0); // Irp
                push_ptr(&mut d, pointer_size, event.file_object);
                push_ptr(&mut d, pointer_size, event.file_key);
                d.extend_from_slice(&event.tid.to_le_bytes());
                EVENT_FILE_CLOSE
            }
            FileRecordKind::Write => {
                d.extend_from_slice(&event.byte_offset.unwrap_or(0).to_le_bytes());
                push_ptr(&mut d, pointer_size, 0); // Irp
                push_ptr(&mut d, pointer_size, event.file_object);
                push_ptr(&mut d, pointer_size, event.file_key);
                d.extend_from_slice(&event.tid.to_le_bytes());
                d.extend_from_slice(&event.io_size.unwrap_or(0).to_le_bytes());
                d.extend_from_slice(&0_u32.to_le_bytes()); // IoFlags
                d.extend_from_slice(&0_u32.to_le_bytes()); // ExtraFlags (v1)
                EVENT_FILE_WRITE
            }
            FileRecordKind::Rename => {
                push_ptr(&mut d, pointer_size, 0); // Irp
                push_ptr(&mut d, pointer_size, event.file_object);
                push_ptr(&mut d, pointer_size, event.file_key);
                push_ptr(&mut d, pointer_size, 0); // ExtraInformation
                d.extend_from_slice(&event.tid.to_le_bytes());
                d.extend_from_slice(&0_u32.to_le_bytes()); // InfoClass
                if let Some(name) = &event.file_name {
                    unicode(&mut d, name);
                    EVENT_FILE_RENAME_PATH
                } else {
                    EVENT_FILE_RENAME
                }
            }
            FileRecordKind::Delete => {
                push_ptr(&mut d, pointer_size, 0); // Irp
                push_ptr(&mut d, pointer_size, event.file_object);
                push_ptr(&mut d, pointer_size, event.file_key);
                push_ptr(&mut d, pointer_size, 0); // ExtraInformation
                d.extend_from_slice(&event.tid.to_le_bytes());
                d.extend_from_slice(&0_u32.to_le_bytes()); // InfoClass
                if let Some(name) = &event.file_name {
                    unicode(&mut d, name);
                    EVENT_FILE_DELETE_PATH
                } else {
                    EVENT_FILE_SET_DELETE
                }
            }
        };
        RawEvent {
            provider: KERNEL_FILE,
            id,
            version: u8::from(!matches!(
                id,
                EVENT_FILE_NAME_CREATE | EVENT_FILE_NAME_DELETE
            )),
            pointer_size,
            header_pid: event.pid,
            header_tid: event.tid,
            timestamp: filetime(event.timestamp),
            data: d,
        }
    }

    /// Encodes a classic NT kernel logger process start or stop record (v3 or v4).
    #[must_use]
    pub fn nt_process(
        start: &ProcessStart,
        is_start: bool,
        exit_code: u32,
        version: u8,
        pointer_size: u8,
        user_sid_bytes: Option<&[u8]>,
        command_line: &str,
    ) -> RawEvent {
        let mut d = Vec::new();
        push_ptr(&mut d, pointer_size, 0x1000); // UniqueProcessKey
        d.extend_from_slice(&start.pid.to_le_bytes());
        d.extend_from_slice(&start.parent_pid.to_le_bytes());
        d.extend_from_slice(&start.session_id.to_le_bytes());
        d.extend_from_slice(&exit_code.to_le_bytes());
        push_ptr(&mut d, pointer_size, 0x2000); // DirectoryTableBase
        if version >= 4 {
            d.extend_from_slice(&start.flags.unwrap_or(0).to_le_bytes());
        }
        match user_sid_bytes {
            Some(sid) => {
                // Non-zero TOKEN_USER header (`2 * pointer_size`) followed by binary SID.
                push_ptr(&mut d, pointer_size, 1);
                push_ptr(&mut d, pointer_size, 0);
                d.extend_from_slice(sid);
            }
            None => d.extend_from_slice(&0_u32.to_le_bytes()),
        }
        d.extend_from_slice(start.image_name.as_bytes());
        d.push(0);
        unicode(&mut d, command_line);
        RawEvent {
            provider: NT_KERNEL_PROCESS,
            id: if is_start {
                OPCODE_NT_PROCESS_START
            } else {
                OPCODE_NT_PROCESS_END
            },
            version,
            pointer_size,
            header_pid: start.creator_pid,
            header_tid: 1,
            timestamp: filetime(start.created),
            data: d,
        }
    }

    /// Encodes a classic NT kernel logger image load or unload record (v2).
    #[must_use]
    pub fn nt_image(image: &ImageEvent, is_load: bool, pointer_size: u8) -> RawEvent {
        let mut d = Vec::new();
        push_ptr(&mut d, pointer_size, image.base);
        push_ptr(&mut d, pointer_size, image.size);
        d.extend_from_slice(&image.pid.to_le_bytes());
        d.extend_from_slice(&image.checksum.to_le_bytes());
        d.extend_from_slice(&image.time_date_stamp.to_le_bytes());
        d.extend_from_slice(&0_u32.to_le_bytes()); // Reserved0
        push_ptr(&mut d, pointer_size, image.default_base);
        d.extend_from_slice(&[0_u8; 16]); // Reserved1..4
        unicode(&mut d, &image.image_name);
        RawEvent {
            provider: NT_KERNEL_IMAGE,
            id: if is_load {
                OPCODE_NT_IMAGE_LOAD
            } else {
                OPCODE_NT_IMAGE_UNLOAD
            },
            version: 2,
            pointer_size,
            header_pid: image.pid,
            header_tid: 1,
            timestamp: filetime(image.timestamp),
            data: d,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> ProcessStart {
        ProcessStart {
            pid: 4242,
            sequence: Some(901),
            created: UtcTime(1_795_000_000_000_000),
            logged: nt::filetime_to_utc(0),
            parent_pid: 1000,
            parent_sequence: Some(77),
            session_id: 1,
            user_sid: None,
            flags: Some(0),
            elevation: Some(Elevation::Limited),
            elevated: Some(false),
            integrity: Some(IntegrityLevel::Medium),
            image_name: "\\Device\\HarddiskVolume3\\Windows\\System32\\cmd.exe".into(),
            image_checksum: Some(0x1234),
            time_date_stamp: Some(0x5678),
            package_full_name: None,
            package_app_id: None,
            security_mitigations: Some(3),
            creator_pid: 1000,
        }
    }

    /// What a decode of `version` keeps of `start`.
    fn as_version(mut s: ProcessStart, v: u8) -> ProcessStart {
        if v < 1 {
            s.flags = None;
        }
        if v < 2 {
            s.image_checksum = None;
            s.time_date_stamp = None;
        }
        if v < 3 {
            s.sequence = None;
            s.parent_sequence = None;
            s.elevation = None;
            s.elevated = None;
            s.integrity = None;
        }
        if v < 4 {
            s.security_mitigations = None;
        }
        s
    }

    #[test]
    fn selection_skips_known_bookkeeping_and_preserves_unknown_descriptors() {
        assert!(is_auxiliary_record(EVENT_TRACE_GUID, 0));
        assert!(is_auxiliary_record(KERNEL_PROCESS, 15));
        assert!(is_auxiliary_record(KERNEL_FILE, 28));
        assert!(!is_auxiliary_record(EVENT_TRACE_GUID, 32));
        assert!(!is_auxiliary_record(KERNEL_FILE, 255));
        assert!(!is_auxiliary_record(0, EVENT_PROCESS_START));
        for (provider, id) in [
            (KERNEL_PROCESS, EVENT_PROCESS_START),
            (KERNEL_FILE, EVENT_FILE_WRITE),
            (NT_KERNEL_PROCESS, OPCODE_NT_PROCESS_END),
            (NT_KERNEL_IMAGE, OPCODE_NT_IMAGE_LOAD),
        ] {
            assert!(!is_auxiliary_record(provider, id));
            let raw = RawEvent {
                provider,
                id,
                version: u8::MAX,
                pointer_size: 8,
                header_pid: 0,
                header_tid: 0,
                timestamp: 0,
                data: Vec::new(),
            };
            assert!(matches!(
                decode(&raw),
                Err(DecodeError::UnknownVersion { .. })
            ));
        }
    }

    #[test]
    fn every_process_start_version_round_trips() {
        for v in 0..=4 {
            let raw = encode::process_start(&start(), v, 0);
            let got = decode(&raw).unwrap();
            assert_eq!(
                got,
                KernelEvent::ProcessStart(as_version(start(), v)),
                "v{v}"
            );
        }
    }

    #[test]
    fn package_names_are_kept() {
        let mut s = start();
        s.package_full_name = Some("App_1.0.0.0_x64__abc".into());
        s.package_app_id = Some("App".into());
        let raw = encode::process_start(&s, 2, 0);
        let KernelEvent::ProcessStart(got) = decode(&raw).unwrap() else {
            panic!()
        };
        assert_eq!(
            got.package_full_name.as_deref(),
            Some("App_1.0.0.0_x64__abc")
        );
        assert_eq!(got.package_app_id.as_deref(), Some("App"));
    }

    #[test]
    fn every_process_stop_version_round_trips() {
        let stop = ProcessStop {
            pid: 9,
            sequence: Some(5),
            created: UtcTime(1_000_000),
            exited: UtcTime(2_000_000),
            exit_code: 259,
            image_name: "cmd.exe".into(),
        };
        for v in 0..=2 {
            let raw = encode::process_stop(&stop, v, 0);
            let mut want = stop.clone();
            if v < 2 {
                want.sequence = None;
            }
            assert_eq!(decode(&raw).unwrap(), KernelEvent::ProcessStop(want));
        }
    }

    #[test]
    fn image_loads_decode_in_both_pointer_sizes() {
        let image = ImageEvent {
            pid: 4,
            base: 0x1000,
            size: 0x2000,
            checksum: 7,
            time_date_stamp: 8,
            default_base: 0x4000,
            image_name: "\\SystemRoot\\System32\\drivers\\x.sys".into(),
            timestamp: UtcTime(1_795_000_000_000_000),
        };
        for ptr in [4, 8] {
            let raw = encode::image_load(&image, ptr);
            let KernelEvent::ImageLoad(got) = decode(&raw).unwrap() else {
                panic!()
            };
            assert_eq!(got, image);
            assert!(got.is_kernel());
            let mut unload = raw.clone();
            unload.id = EVENT_IMAGE_UNLOAD;
            assert!(matches!(decode(&unload), Ok(KernelEvent::ImageUnload(_))));
        }
        let user = ImageEvent { pid: 100, ..image };
        assert!(!user.is_kernel());
    }

    #[test]
    fn unknown_inputs_are_refused() {
        let mut raw = encode::process_start(&start(), 4, 0);
        raw.provider = 1;
        assert_eq!(decode(&raw), Err(DecodeError::WrongProvider));
        let mut raw = encode::process_start(&start(), 4, 0);
        raw.version = 5;
        assert_eq!(
            decode(&raw),
            Err(DecodeError::UnknownVersion { id: 1, version: 5 })
        );
        let mut raw = encode::process_start(&start(), 4, 0);
        raw.id = 3;
        assert_eq!(decode(&raw), Err(DecodeError::UnknownEvent(3)));
        let mut raw = encode::process_start(&start(), 4, 0);
        raw.pointer_size = 2;
        assert_eq!(decode(&raw), Err(DecodeError::BadPointerSize(2)));
        let mut raw = encode::process_start(&start(), 4, 0);
        raw.data = vec![0; MAX_USER_DATA + 1];
        assert_eq!(decode(&raw), Err(DecodeError::TooLarge));
        let mut raw = encode::process_stop(
            &ProcessStop {
                pid: 1,
                sequence: None,
                created: UtcTime(0),
                exited: UtcTime(0),
                exit_code: 0,
                image_name: "a".into(),
            },
            0,
            0,
        );
        raw.version = 3;
        assert!(matches!(
            decode(&raw),
            Err(DecodeError::UnknownVersion { .. })
        ));
        let mut img = encode::image_load(
            &ImageEvent {
                pid: 1,
                base: 0,
                size: 0,
                checksum: 0,
                time_date_stamp: 0,
                default_base: 0,
                image_name: "a".into(),
                timestamp: UtcTime(0),
            },
            8,
        );
        img.version = 1;
        assert!(matches!(
            decode(&img),
            Err(DecodeError::UnknownVersion { .. })
        ));
    }

    #[test]
    fn malformed_records_fail_closed() {
        let good = encode::process_start(&start(), 4, 0);
        // Every truncation fails.
        for n in 0..good.data.len() {
            let mut raw = good.clone();
            raw.data.truncate(n);
            assert!(decode(&raw).is_err(), "truncated to {n}");
        }
        // Trailing bytes.
        let mut raw = good.clone();
        raw.data.push(0);
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed("record", "trailing bytes"))
        );
        // A lone surrogate in the image name.
        let mut raw = encode::process_start(&start(), 0, 0);
        let at = 4 + 8 + 4 + 4;
        raw.data[at..at + 2].copy_from_slice(&0xd800_u16.to_le_bytes());
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed("ImageName", "not valid UTF-16"))
        );
    }

    #[test]
    fn token_fields_are_checked() {
        let v3 = encode::process_start(&start(), 3, 0);
        // Offsets: pid 4, seq 8, created 8, ppid 4, pseq 8, session 4,
        // flags 4, then elevation type, is-elevated, label.
        let elevation_at = 4 + 8 + 8 + 4 + 8 + 4 + 4;
        let mut raw = v3.clone();
        raw.data[elevation_at..elevation_at + 4].copy_from_slice(&9_u32.to_le_bytes());
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed(
                "ProcessTokenElevationType",
                "unknown value"
            ))
        );
        let mut raw = v3.clone();
        raw.data[elevation_at + 4..elevation_at + 8].copy_from_slice(&2_u32.to_le_bytes());
        assert!(matches!(
            decode(&raw),
            Err(DecodeError::Malformed("ProcessTokenIsElevated", _))
        ));
        // A label that is not a mandatory label SID.
        let mut raw = v3.clone();
        raw.data[elevation_at + 8 + 7] = 5;
        assert!(matches!(
            decode(&raw),
            Err(DecodeError::Malformed(
                "MandatoryLabel",
                "not an integrity SID"
            ))
        ));
        let mut raw = v3;
        raw.data[elevation_at + 8] = 2;
        assert!(matches!(
            decode(&raw),
            Err(DecodeError::Malformed("MandatoryLabel", "bad SID"))
        ));
        // An elevated token decodes.
        let mut s = start();
        s.elevated = Some(true);
        s.elevation = Some(Elevation::Full);
        s.integrity = Some(IntegrityLevel::High);
        let KernelEvent::ProcessStart(got) = decode(&encode::process_start(&s, 3, 0)).unwrap()
        else {
            panic!()
        };
        assert_eq!(got.elevated, Some(true));
        assert_eq!(got.integrity, Some(IntegrityLevel::High));
    }

    #[test]
    fn ansi_names_must_be_terminated_ascii() {
        let stop = ProcessStop {
            pid: 1,
            sequence: None,
            created: UtcTime(0),
            exited: UtcTime(0),
            exit_code: 0,
            image_name: "a".into(),
        };
        let mut raw = encode::process_stop(&stop, 0, 0);
        raw.data.pop();
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed("ImageName", "no terminator"))
        );
        let mut raw = encode::process_stop(&stop, 0, 0);
        let n = raw.data.len();
        raw.data[n - 2] = 0xe9;
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed("ImageName", "not ASCII"))
        );
        let mut raw = encode::process_stop(&stop, 0, 0);
        raw.data.pop();
        raw.data.pop();
        raw.data
            .extend(std::iter::repeat_n(b'a', MAX_STRING_UNITS + 1));
        raw.data.push(0);
        assert_eq!(
            decode(&raw),
            Err(DecodeError::Malformed("ImageName", "too long"))
        );
    }

    #[test]
    fn overlong_unicode_strings_are_refused() {
        // A whole record that long is over the size limit first.
        let mut s = start();
        s.image_name = "a".repeat(MAX_STRING_UNITS + 1);
        assert_eq!(
            decode(&encode::process_start(&s, 0, 0)),
            Err(DecodeError::TooLarge)
        );
        let mut bytes = Vec::new();
        for _ in 0..=MAX_STRING_UNITS {
            bytes.extend_from_slice(&u16::from(b'a').to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        let mut r = Reader {
            bytes: &bytes,
            pointer_size: 8,
        };
        assert_eq!(
            r.unicode("ImageName"),
            Err(DecodeError::Malformed("ImageName", "too long"))
        );
    }

    #[test]
    fn errors_display() {
        for e in [
            DecodeError::WrongProvider,
            DecodeError::UnknownEvent(1),
            DecodeError::UnknownVersion { id: 1, version: 9 },
            DecodeError::BadPointerSize(3),
            DecodeError::TooLarge,
            DecodeError::Malformed("a", "b"),
        ] {
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn kernel_file_manifest_write_versions_preserve_writer_and_size() {
        // x64 Kernel-File event 16 from the published provider manifest.
        // Literal payloads keep these cases independent of encode::file_event.
        // V0 places the pointer-sized ThreadId before FileObject. V1 moves the
        // 32-bit IssuingThreadId after FileKey and ends with ExtraFlags.
        let v0 = [37_u32, 0, 1, 0, 77, 0, 2, 3, 4, 5, 512, 6];
        let v1 = [37_u32, 0, 1, 0, 2, 3, 4, 5, 77, 512, 6, 7];
        for (version, words) in [(0, v0), (1, v1)] {
            let raw = RawEvent {
                provider: KERNEL_FILE,
                id: 16,
                version,
                pointer_size: 8,
                header_pid: 123,
                header_tid: 99, // The thread issuing the write may differ.
                timestamp: 0,
                data: words.into_iter().flat_map(u32::to_le_bytes).collect(),
            };
            let KernelEvent::FileEvent(write) = decode(&raw).unwrap() else {
                panic!("expected Kernel-File write");
            };
            assert_eq!((write.pid, write.tid), (123, 77));
            assert_eq!(write.file_object, 0x3_0000_0002);
            assert_eq!(write.file_key, 0x5_0000_0004);
            assert_eq!(write.byte_offset, Some(37));
            assert_eq!(write.io_size, Some(512));
            if version == 0 {
                let mut wide_tid = raw;
                wide_tid.data[20] = 1; // High half of ThreadId is nonzero.
                let KernelEvent::FileEvent(write) = decode(&wide_tid).unwrap() else {
                    panic!("expected Kernel-File write");
                };
                assert_eq!(write.tid, 0);
            }
        }
    }

    #[test]
    fn kernel_file_records_round_trip_in_both_pointer_sizes() {
        let ts = UtcTime(1_795_000_000_000_000);
        let cases = [
            FileEvent {
                kind: FileRecordKind::NameCreate,
                pid: 42,
                tid: 7,
                file_object: 0,
                file_key: 0x1000,
                file_name: Some("\\Device\\HarddiskVolume3\\Temp\\a.exe".into()),
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::NameDelete,
                pid: 42,
                tid: 7,
                file_object: 0,
                file_key: 0x1000,
                file_name: Some("\\Device\\HarddiskVolume3\\Temp\\a.exe".into()),
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Create,
                pid: 42,
                tid: 7,
                file_object: 0x2000,
                file_key: 0,
                file_name: Some("\\Device\\HarddiskVolume3\\Temp\\drop.dll".into()),
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Write,
                pid: 42,
                tid: 8,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: None,
                byte_offset: Some(4096),
                io_size: Some(512),
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Rename,
                pid: 42,
                tid: 9,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: Some("\\Device\\HarddiskVolume3\\Temp\\renamed.dll".into()),
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Rename,
                pid: 42,
                tid: 9,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: None,
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Delete,
                pid: 42,
                tid: 9,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: Some("\\Device\\HarddiskVolume3\\Temp\\renamed.dll".into()),
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Delete,
                pid: 42,
                tid: 9,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: None,
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
            FileEvent {
                kind: FileRecordKind::Close,
                pid: 42,
                tid: 10,
                file_object: 0x2000,
                file_key: 0x1000,
                file_name: None,
                byte_offset: None,
                io_size: None,
                timestamp: ts,
            },
        ];
        for ptr in [4, 8] {
            for ev in &cases {
                let raw = encode::file_event(ev, ptr);
                assert_eq!(decode(&raw).unwrap(), KernelEvent::FileEvent(ev.clone()));
                // Every truncation fails closed.
                for n in 0..raw.data.len() {
                    let mut cut = raw.clone();
                    cut.data.truncate(n);
                    assert!(decode(&cut).is_err(), "{:?} ptr={ptr} cut={n}", ev.kind);
                }
                // Trailing byte fails closed.
                let mut extra = raw.clone();
                extra.data.push(0);
                assert_eq!(
                    decode(&extra),
                    Err(DecodeError::Malformed("record", "trailing bytes"))
                );
            }
        }
        // CreateNewFile (ID 30) decodes like Create.
        let mut create_new = encode::file_event(&cases[2], 8);
        create_new.id = EVENT_FILE_CREATE_NEW_FILE;
        assert_eq!(
            decode(&create_new).unwrap(),
            KernelEvent::FileEvent(cases[2].clone())
        );
        // Unknown version and unknown ID fail closed.
        let mut bad_ver = encode::file_event(&cases[2], 8);
        bad_ver.version = 2;
        assert!(matches!(
            decode(&bad_ver),
            Err(DecodeError::UnknownVersion { .. })
        ));
        let mut bad_id = encode::file_event(&cases[2], 8);
        bad_id.id = 99;
        assert_eq!(decode(&bad_id), Err(DecodeError::UnknownEvent(99)));
    }

    #[test]
    fn nt_kernel_logger_classic_process_and_image_records_decode() {
        let ts = UtcTime(1_795_000_000_000_000);
        let mut s = start();
        s.image_name = "cmd.exe".into();
        s.created = ts;
        let sid_bytes = "S-1-5-18".parse::<Sid>().unwrap().to_bytes();

        for ptr in [4, 8] {
            for version in [3, 4] {
                for sid in [None, Some(sid_bytes.as_slice())] {
                    let raw = encode::nt_process(&s, true, 0, version, ptr, sid, "cmd /c dir");
                    let KernelEvent::ProcessStart(got) = decode(&raw).unwrap() else {
                        panic!()
                    };
                    assert_eq!(got.pid, s.pid);
                    assert_eq!(got.parent_pid, s.parent_pid);
                    assert_eq!(got.session_id, s.session_id);
                    assert_eq!(got.user_sid.as_deref(), sid.map(|_| "S-1-5-18"));
                    assert_eq!(got.image_name, "cmd.exe");
                    assert_eq!(got.created, ts);
                    assert_eq!(got.creator_pid, s.creator_pid);
                    if version == 4 {
                        assert_eq!(got.flags, s.flags);
                    } else {
                        assert_eq!(got.flags, None);
                    }
                    // Truncation fails closed.
                    for n in 0..raw.data.len() {
                        let mut cut = raw.clone();
                        cut.data.truncate(n);
                        assert!(decode(&cut).is_err(), "ptr={ptr} v={version} cut={n}");
                    }
                }
                let stop_raw = encode::nt_process(&s, false, 7, version, ptr, None, "");
                let KernelEvent::ProcessStop(stop) = decode(&stop_raw).unwrap() else {
                    panic!()
                };
                assert_eq!(stop.pid, s.pid);
                assert_eq!(stop.exit_code, 7);
                assert_eq!(stop.exited, ts);
                assert_eq!(stop.image_name, "cmd.exe");
            }

            let img = ImageEvent {
                pid: 4,
                base: 0x1000,
                size: 0x4000,
                checksum: 0xaa,
                time_date_stamp: 0xbb,
                default_base: 0x1000,
                image_name: "\\SystemRoot\\System32\\drivers\\d.sys".into(),
                timestamp: ts,
            };
            let load_raw = encode::nt_image(&img, true, ptr);
            assert_eq!(
                decode(&load_raw).unwrap(),
                KernelEvent::ImageLoad(img.clone())
            );
            let unload_raw = encode::nt_image(&img, false, ptr);
            assert_eq!(decode(&unload_raw).unwrap(), KernelEvent::ImageUnload(img));
            let mut bad_ver = load_raw.clone();
            bad_ver.version = 1;
            assert!(matches!(
                decode(&bad_ver),
                Err(DecodeError::UnknownVersion { .. })
            ));
        }
    }
}
