//! Windows IP-interface change subscription. The callback only wakes observers.
#![allow(unsafe_code)]

use std::{io, sync::OnceLock};
use tokio::sync::watch;
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

static CHANGES: OnceLock<watch::Sender<()>> = OnceLock::new();

unsafe extern "system" fn changed(
    _: *const core::ffi::c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    if let Some(sender) = CHANGES.get() {
        sender.send_replace(());
    }
}

pub(crate) struct Subscription(usize);

impl Subscription {
    pub(crate) fn open() -> io::Result<(Self, watch::Receiver<()>)> {
        let receiver = CHANGES.get_or_init(|| watch::channel(()).0).subscribe();
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: output lives through the call. The callback borrows no Windows
        // buffer or application context and only touches process-lifetime state.
        let result = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(changed),
                std::ptr::null(),
                false,
                &mut handle,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result.cast_signed()));
        }
        Ok((Self(handle as usize), receiver))
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: this guard uniquely owns the notification handle. Its drop
        // runs outside the Windows callback.
        let result = unsafe { CancelMibChangeNotify2(self.0 as HANDLE) };
        if result != 0 {
            tracing::warn!(
                code = result,
                "could not close interface-change subscription"
            );
        }
    }
}
