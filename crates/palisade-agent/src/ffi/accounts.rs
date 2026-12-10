//! Local group membership and local user calls for admin removal and
//! privileged-group protection (#161), through the network management API
//! (`NetLocalGroup*`, `NetUser*`), plus the session calls that ask removed
//! users to sign out.
//!
//! Every SID crosses this boundary as bytes (`Sid::to_bytes`), and every
//! buffer the OS allocates is freed by `NetBuffer` or `WTSFreeMemory`.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH, NERR_Success,
    NetApiBufferFree, NetLocalGroupAddMembers, NetLocalGroupDelMembers, NetUserEnum,
    NetUserGetInfo, NetUserModalsGet, NetUserSetInfo, UF_ACCOUNTDISABLE, UF_DONT_EXPIRE_PASSWD,
    USER_INFO_3, USER_INFO_1008, USER_MODALS_INFO_2,
};
use windows_sys::Win32::Security::GetLengthSid;
use windows_sys::Win32::System::RemoteDesktop::{WTS_CURRENT_SERVER_HANDLE, WTSLogoffSession};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

/// `ERROR_MEMBER_IN_ALIAS`: already a member.
const MEMBER_IN_ALIAS: u32 = 1378;
/// `ERROR_MEMBER_NOT_IN_ALIAS`: not a member.
const MEMBER_NOT_IN_ALIAS: u32 = 1377;
/// The most users [`users`] returns.
const MAX_USERS: usize = 10_000;

/// A buffer the network management API allocated, freed on drop.
struct NetBuffer(*mut u8);

impl Drop for NetBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a `Net*` call and is freed
            // once, here.
            let _ = unsafe { NetApiBufferFree(self.0.cast_const().cast()) };
        }
    }
}

fn status(code: u32) -> io::Result<()> {
    if code == NERR_Success {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(
            i32::try_from(code).unwrap_or(i32::MAX),
        ))
    }
}

fn wide(text: &str) -> io::Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "name contains a NUL character",
        ));
    }
    Ok(text.encode_utf16().chain([0]).collect())
}

/// Reads the NUL-terminated UTF-16 string at `p`, at most 1024 units.
///
/// # Safety
///
/// `p` is null or points at a NUL-terminated UTF-16 string that stays
/// alive for the call.
unsafe fn read_wide(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut len = 0_usize;
    // SAFETY: the caller guarantees a NUL-terminated string at `p`; the
    // walk stops at the terminator or the 1024-unit cap.
    while len < 1024 && unsafe { p.add(len).read() } != 0 {
        len += 1;
    }
    // SAFETY: the `len` units before the terminator are initialised and
    // alive for the call.
    let units = unsafe { std::slice::from_raw_parts(p, len) };
    String::from_utf16(units).ok()
}

/// Adds (`add`) or removes the member with binary SID `sid` to or from the
/// local group `group` (its bare name). Already a member, or not a
/// member, is success.
pub(crate) fn change_member(group: &str, sid: &[u8], add: bool) -> io::Result<()> {
    let group = wide(group)?;
    let mut words = super::aligned_sid(sid);
    let entry = LOCALGROUP_MEMBERS_INFO_0 {
        lgrmi0_sid: words.as_mut_ptr().cast(),
    };
    // SAFETY: `group` is a NUL-terminated UTF-16 name and `entry` one
    // level-0 record whose SID points into `words`, a DWORD-aligned binary
    // SID; both stay alive for the call. A null server is this computer.
    let code = unsafe {
        if add {
            NetLocalGroupAddMembers(
                std::ptr::null(),
                group.as_ptr(),
                0,
                (&raw const entry).cast(),
                1,
            )
        } else {
            NetLocalGroupDelMembers(
                std::ptr::null(),
                group.as_ptr(),
                0,
                (&raw const entry).cast(),
                1,
            )
        }
    };
    match code {
        MEMBER_IN_ALIAS if add => Ok(()),
        MEMBER_NOT_IN_ALIAS if !add => Ok(()),
        c => status(c),
    }
}

/// One local user, as `NetUserEnum` level 3 reports it.
pub(crate) struct RawUser {
    pub(crate) name: String,
    pub(crate) rid: u32,
    pub(crate) flags: u32,
    /// Seconds since the password was set.
    pub(crate) password_age: u32,
    /// UTC seconds of the last sign-in on this computer; 0 for never.
    pub(crate) last_logon: u32,
}

/// Every normal local user account.
pub(crate) fn users() -> io::Result<Vec<RawUser>> {
    let mut out = Vec::new();
    let mut resume = 0_u32;
    loop {
        let mut buf = NetBuffer(std::ptr::null_mut());
        let (mut read, mut total) = (0_u32, 0_u32);
        // SAFETY: a null server is this computer; the OS writes a buffer
        // it allocates into `buf.0` (freed by `NetBuffer`) and the counts
        // and resume handle into live locals.
        let code = unsafe {
            NetUserEnum(
                std::ptr::null(),
                3,
                FILTER_NORMAL_ACCOUNT,
                &raw mut buf.0,
                MAX_PREFERRED_LENGTH,
                &raw mut read,
                &raw mut total,
                &raw mut resume,
            )
        };
        if code != NERR_Success && code != ERROR_MORE_DATA {
            return Err(status(code)
                .err()
                .unwrap_or_else(|| io::Error::other("NetUserEnum")));
        }
        let count = usize::try_from(read).unwrap_or(0);
        if !buf.0.is_null() {
            let entries: *const USER_INFO_3 = buf.0.cast_const().cast();
            for i in 0..count {
                if out.len() == MAX_USERS {
                    break;
                }
                // SAFETY: the OS returned `read` contiguous, aligned
                // `USER_INFO_3` records at `buf.0`, alive until `buf` drops.
                let u = unsafe { entries.add(i).read() };
                // SAFETY: `usri3_name` is a NUL-terminated string inside
                // the same buffer.
                let Some(name) = (unsafe { read_wide(u.usri3_name) }) else {
                    continue;
                };
                out.push(RawUser {
                    name,
                    rid: u.usri3_user_id,
                    flags: u.usri3_flags,
                    password_age: u.usri3_password_age,
                    last_logon: u.usri3_last_logon,
                });
            }
        }
        if code == NERR_Success {
            return Ok(out);
        }
        if count == 0 {
            return Err(io::Error::other(
                "the OS reported more users but returned none",
            ));
        }
    }
}

/// Whether `flags` (a user's `usri_flags`) say the account is disabled,
/// and whether its password never expires.
pub(crate) const fn user_flags(flags: u32) -> (bool, bool) {
    (
        flags & UF_ACCOUNTDISABLE != 0,
        flags & UF_DONT_EXPIRE_PASSWD != 0,
    )
}

/// Enables or disables the local user `name`.
pub(crate) fn set_enabled(name: &str, enabled: bool) -> io::Result<()> {
    let w = wide(name)?;
    let mut buf = NetBuffer(std::ptr::null_mut());
    // SAFETY: `w` is a NUL-terminated name; the OS writes a level-1008
    // record it allocates into `buf.0`, freed by `NetBuffer`.
    status(unsafe { NetUserGetInfo(std::ptr::null(), w.as_ptr(), 1008, &raw mut buf.0) })?;
    if buf.0.is_null() {
        return Err(io::Error::other("NetUserGetInfo returned no record"));
    }
    // SAFETY: the call succeeded, so `buf.0` holds one aligned
    // `USER_INFO_1008`, alive until `buf` drops.
    let flags = unsafe { buf.0.cast::<USER_INFO_1008>().read() }.usri1008_flags;
    let info = USER_INFO_1008 {
        usri1008_flags: if enabled {
            flags & !UF_ACCOUNTDISABLE
        } else {
            flags | UF_ACCOUNTDISABLE
        },
    };
    let mut bad_field = 0_u32;
    // SAFETY: `w` is a NUL-terminated name and `info` a live level-1008
    // record; `bad_field` is a live local.
    status(unsafe {
        NetUserSetInfo(
            std::ptr::null(),
            w.as_ptr(),
            1008,
            (&raw const info).cast(),
            &raw mut bad_field,
        )
    })
}

/// The binary SID of this computer's account domain.
pub(crate) fn account_domain_sid() -> io::Result<Vec<u8>> {
    let mut buf = NetBuffer(std::ptr::null_mut());
    // SAFETY: a null server is this computer; the OS writes a level-2
    // record it allocates into `buf.0`, freed by `NetBuffer`.
    status(unsafe { NetUserModalsGet(std::ptr::null(), 2, &raw mut buf.0) })?;
    if buf.0.is_null() {
        return Err(io::Error::other("NetUserModalsGet returned no record"));
    }
    // SAFETY: the call succeeded, so `buf.0` holds one aligned
    // `USER_MODALS_INFO_2`, alive until `buf` drops.
    let info = unsafe { buf.0.cast::<USER_MODALS_INFO_2>().read() };
    if info.usrmod2_domain_id.is_null() {
        return Err(io::Error::other("no account domain SID"));
    }
    // SAFETY: `usrmod2_domain_id` is a valid SID inside the OS buffer.
    let len = usize::try_from(unsafe { GetLengthSid(info.usrmod2_domain_id) }).unwrap_or(0);
    // SAFETY: a valid SID is `len` contiguous bytes; they are copied out
    // before `buf` drops.
    let bytes = unsafe {
        std::slice::from_raw_parts(info.usrmod2_domain_id.cast::<u8>().cast_const(), len)
    };
    Ok(bytes.to_vec())
}

/// Signs session `session` out, without waiting.
pub(crate) fn logoff_session(session: u32) -> bool {
    // SAFETY: the local-server pseudo-handle and a plain session ID.
    unsafe { WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, session, 0) != 0 }
}

/// Ends process `pid`.
pub(crate) fn terminate_process(pid: u32) -> bool {
    // SAFETY: plain values in, a new handle (or null) out.
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: `handle` is an open process handle with `PROCESS_TERMINATE`.
    let ok = unsafe { TerminateProcess(handle, 1) } != 0;
    // SAFETY: `handle` was opened above and is closed once, here.
    let _ = unsafe { CloseHandle(handle) };
    ok
}

/// The active interactive sessions whose user token has the user SID
/// `sid` (binary), using `WTSQueryUserToken`.
pub(crate) fn sessions_of(sid: &[u8]) -> Vec<u32> {
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    let Ok(ids) = super::active_session_ids() else {
        return Vec::new();
    };
    ids.into_iter()
        .filter(|&id| {
            let mut raw: HANDLE = std::ptr::null_mut();
            // SAFETY: `raw` is a live, writable handle slot; the agent runs
            // as LocalSystem, which the call needs.
            if unsafe { WTSQueryUserToken(id, &raw mut raw) } == 0 {
                return false;
            }
            let token = super::Token(raw);
            token
                .information(windows_sys::Win32::Security::TokenUser)
                .ok()
                .and_then(|r| {
                    crate::platform::nt::token_user(crate::platform::nt::Record::new(
                        &r.bytes, r.base,
                    ))
                    .ok()
                })
                .is_some_and(|user| {
                    palisade_fileid::fsctx::sid::Sid::from_bytes(sid)
                        .is_ok_and(|(s, _)| s.to_string() == user)
                })
        })
        .collect()
}

/// Shows a message box in session `session`, without waiting for it.
pub(crate) fn notify_session(session: u32, title: &str, text: &str) -> bool {
    use windows_sys::Win32::System::RemoteDesktop::WTSSendMessageW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK};
    let (Ok(t), Ok(m)) = (wide(title), wide(text)) else {
        return false;
    };
    let mut response = 0;
    // SAFETY: both strings are NUL-terminated UTF-16; the lengths are in
    // bytes without the terminator; `bWait` is false so the call returns at
    // once; `response` is a live local.
    unsafe {
        WTSSendMessageW(
            WTS_CURRENT_SERVER_HANDLE,
            session,
            t.as_ptr(),
            super::u32_len((t.len() - 1) * 2),
            m.as_ptr(),
            super::u32_len((m.len() - 1) * 2),
            MB_OK | MB_ICONINFORMATION,
            0,
            &raw mut response,
            0,
        ) != 0
    }
}
