//! Resolve the machine WinHTTP configuration or a policy-authorised PAC URL.
//! These calls run on a blocking worker and never alter process or system settings.
#![allow(unsafe_code)]

use std::{ffi::c_void, io, ptr};
use windows_sys::Win32::{
    Foundation::GlobalFree,
    Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
        WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY, WINHTTP_PROXY_INFO, WinHttpCloseHandle,
        WinHttpGetDefaultProxyConfiguration, WinHttpGetProxyForUrl, WinHttpOpen,
        WinHttpSetTimeouts,
    },
    System::Memory::GlobalSize,
};

struct Session(*mut c_void);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: this is the unique non-null handle returned by WinHttpOpen.
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

struct Info(WINHTTP_PROXY_INFO);
impl Drop for Info {
    fn drop(&mut self) {
        for field in [self.0.lpszProxy, self.0.lpszProxyBypass] {
            if !field.is_null() {
                // SAFETY: WinHTTP allocates both output strings with GlobalAlloc.
                unsafe {
                    GlobalFree(field.cast());
                }
            }
        }
    }
}

impl Info {
    fn string(&self, value: *const u16) -> io::Result<String> {
        if value.is_null() {
            return Ok(String::new());
        }
        // SAFETY: this pointer belongs to this successful WINHTTP_PROXY_INFO.
        let len = unsafe { GlobalSize(value.cast_mut().cast()) } / size_of::<u16>();
        if len == 0 || len > 65_536 {
            return Err(io::Error::other("invalid WinHTTP proxy string length"));
        }
        // SAFETY: only the initialised UTF-16 string through its terminator is
        // read. The allocation bound prevents reading past its last element.
        let mut units = Vec::new();
        for i in 0..len {
            // SAFETY: i is inside the allocation and no earlier unit was the terminator.
            let unit = unsafe { *value.add(i) };
            if unit == 0 {
                return String::from_utf16(&units).map_err(io::Error::other);
            }
            units.push(unit);
        }
        Err(io::Error::other("unterminated WinHTTP proxy string"))
    }
}

pub(crate) fn resolve(url: &str, pac_url: Option<&str>) -> io::Result<Option<(String, String)>> {
    let mut info = Info(WINHTTP_PROXY_INFO::default());
    let result = if let Some(pac) = pac_url {
        // SAFETY: a synchronous, direct session is sufficient to resolve PAC.
        // No user agent, proxy or bypass strings are needed for opening it.
        let raw = unsafe {
            WinHttpOpen(
                ptr::null(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let session = Session(raw);
        // SAFETY: live session and positive millisecond timeout values.
        if unsafe { WinHttpSetTimeouts(session.0, 3000, 3000, 3000, 3000) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let pac: Vec<_> = pac.encode_utf16().chain(Some(0)).collect();
        let url: Vec<_> = url.encode_utf16().chain(Some(0)).collect();
        let mut options = WINHTTP_AUTOPROXY_OPTIONS {
            dwFlags: WINHTTP_AUTOPROXY_CONFIG_URL | WINHTTP_AUTOPROXY_RUN_OUTPROCESS_ONLY,
            lpszAutoConfigUrl: pac.as_ptr(),
            // Resolving a configuration script must never send machine credentials to its origin.
            fAutoLogonIfChallenged: 0,
            ..Default::default()
        };
        // SAFETY: both terminated strings and options remain live across the
        // synchronous call; WinHTTP writes only to the provided output record.
        unsafe { WinHttpGetProxyForUrl(session.0, url.as_ptr(), &mut options, &mut info.0) }
    } else {
        // SAFETY: zero-initialised output, freed by Info after a successful call.
        unsafe { WinHttpGetDefaultProxyConfiguration(&mut info.0) }
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    match info.0.dwAccessType {
        WINHTTP_ACCESS_TYPE_NO_PROXY => Ok(None),
        WINHTTP_ACCESS_TYPE_NAMED_PROXY => Ok(Some((
            info.string(info.0.lpszProxy)?,
            info.string(info.0.lpszProxyBypass)?,
        ))),
        _ => Err(io::Error::other("unsupported WinHTTP proxy configuration")),
    }
}
