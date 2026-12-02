//! Resolve WinHTTP routes and authenticate to configured forward proxies using SSPI.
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

use windows_sys::Win32::Foundation::{
    SEC_E_OK, SEC_I_COMPLETE_AND_CONTINUE, SEC_I_COMPLETE_NEEDED, SEC_I_CONTINUE_NEEDED,
};
use windows_sys::Win32::Security::{
    Authentication::Identity::{
        AcquireCredentialsHandleW, CompleteAuthToken, DeleteSecurityContext, FreeCredentialsHandle,
        ISC_REQ_CONNECTION, InitializeSecurityContextW, SECBUFFER_TOKEN, SECBUFFER_VERSION,
        SECPKG_CRED_OUTBOUND, SECURITY_NATIVE_DREP, SecBuffer, SecBufferDesc,
    },
    Credentials::SecHandle,
};
use zeroize::Zeroizing;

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

/// One outbound SSPI context, owned by one connection to an administrator's proxy.
pub(crate) struct ProxySspi {
    credentials: SecHandle,
    context: Option<SecHandle>,
    target: Vec<u16>,
}

impl ProxySspi {
    pub(crate) fn new(package: &'static str, proxy_host: &str) -> io::Result<Self> {
        let mut credentials = SecHandle::default();
        let mut expiry = 0;
        let package: Vec<_> = package.encode_utf16().chain(Some(0)).collect();
        // SAFETY: package is terminated, output is writable, and null principal
        // and auth data select the current service logon's existing credentials.
        let status = unsafe {
            AcquireCredentialsHandleW(
                ptr::null(),
                package.as_ptr(),
                SECPKG_CRED_OUTBOUND,
                ptr::null(),
                ptr::null(),
                None,
                ptr::null(),
                &raw mut credentials,
                &raw mut expiry,
            )
        };
        if status != SEC_E_OK {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(Self {
            credentials,
            context: None,
            target: format!("HTTP/{proxy_host}")
                .encode_utf16()
                .chain(Some(0))
                .collect(),
        })
    }

    /// Advance this connection's opaque SSPI exchange. The flag marks local completion.
    pub(crate) fn step(
        &mut self,
        mut challenge: Vec<u8>,
    ) -> io::Result<(Zeroizing<Vec<u8>>, bool)> {
        // Caller-owned output avoids handing any allocator-owned pointers across FFI.
        const MAX_TOKEN: u32 = 65536;
        let mut token = Zeroizing::new(vec![0; MAX_TOKEN as usize]);
        let buffer = |bytes: &mut [u8]| -> io::Result<SecBuffer> {
            Ok(SecBuffer {
                cbBuffer: u32::try_from(bytes.len()).map_err(io::Error::other)?,
                BufferType: SECBUFFER_TOKEN,
                pvBuffer: bytes.as_mut_ptr().cast(),
            })
        };
        let descriptor = |b: &mut SecBuffer| SecBufferDesc {
            ulVersion: SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: b,
        };
        let mut input = buffer(&mut challenge)?;
        let input_desc = descriptor(&mut input);
        let mut output = buffer(&mut token)?;
        let mut output_desc = descriptor(&mut output);
        let mut next = SecHandle::default();
        let mut attrs = 0;
        // SAFETY: handles belong exclusively to self; SPN and all buffer descriptors
        // remain live for the call. Initial input/context are null. No delegation.
        let status = unsafe {
            InitializeSecurityContextW(
                &raw const self.credentials,
                self.context
                    .as_ref()
                    .map_or(ptr::null(), std::ptr::from_ref),
                self.target.as_ptr(),
                ISC_REQ_CONNECTION,
                0,
                SECURITY_NATIVE_DREP,
                if challenge.is_empty() {
                    ptr::null()
                } else {
                    &raw const input_desc
                },
                0,
                &raw mut next,
                &raw mut output_desc,
                &raw mut attrs,
                ptr::null_mut(),
            )
        };
        if !matches!(
            status,
            SEC_E_OK | SEC_I_CONTINUE_NEEDED | SEC_I_COMPLETE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE
        ) {
            return Err(io::Error::from_raw_os_error(status));
        }
        self.context = Some(next);
        if matches!(status, SEC_I_COMPLETE_NEEDED | SEC_I_COMPLETE_AND_CONTINUE) {
            // SAFETY: provider returned a valid context requiring completion and
            // the original writable output token is still live.
            let complete = unsafe { CompleteAuthToken(&raw const next, &raw const output_desc) };
            if complete != SEC_E_OK {
                return Err(io::Error::from_raw_os_error(complete));
            }
        }
        if output.cbBuffer > MAX_TOKEN {
            return Err(io::Error::other("SSPI output exceeds proxy token limit"));
        }
        token.truncate(output.cbBuffer as usize);
        Ok((token, matches!(status, SEC_E_OK | SEC_I_COMPLETE_NEEDED)))
    }
}

impl Drop for ProxySspi {
    fn drop(&mut self) {
        // SAFETY: release the unique initialized context before its outbound
        // credential handle, including on failed handshakes and cancellation.
        unsafe {
            if let Some(context) = &self.context {
                DeleteSecurityContext(context);
            }
            FreeCredentialsHandle(&raw const self.credentials);
        }
    }
}
