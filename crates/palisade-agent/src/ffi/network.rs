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

/// Returns active non-loopback 6-byte hardware MAC addresses formatted as
/// lowercase `aa:bb:cc:dd:ee:ff` strings, deduplicated and capped at
/// [`palisade_proto::comms::MAX_ADDRESSES`] (#57, #223).
pub(crate) fn adapter_macs() -> Vec<String> {
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
            GetAdaptersAddresses, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
        },
        NetworkManagement::Ndis::IfOperStatusUp,
        Networking::WinSock::AF_UNSPEC,
    };

    const FLAGS: u32 = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    const MAX_BUF: u32 = 1024 * 1024;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let mut ok = false;
    for _ in 0..3 {
        if size > MAX_BUF {
            return Vec::new();
        }
        buf.resize((size as usize).div_ceil(size_of::<u64>()), 0);
        // SAFETY: `buf` is a live writable 8-byte-aligned buffer of at least
        // `size` bytes; `GetAdaptersAddresses` writes linked
        // `IP_ADAPTER_ADDRESSES_LH` records within `buf` or reports
        // `ERROR_BUFFER_OVERFLOW` with the required byte count in `size`.
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                FLAGS,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut size,
            )
        };
        if status == 0 {
            ok = true;
            break;
        }
        if status != ERROR_BUFFER_OVERFLOW {
            return Vec::new();
        }
    }
    if !ok || buf.is_empty() {
        return Vec::new();
    }
    let mut macs = Vec::new();
    let mut ptr = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let start = buf.as_ptr() as usize;
    let end = start.saturating_add(buf.len() * size_of::<u64>());
    let mut visited = 0usize;
    while !ptr.is_null() && visited < 256 {
        let addr = ptr as usize;
        if !addr.is_multiple_of(align_of::<IP_ADAPTER_ADDRESSES_LH>())
            || addr < start
            || addr.saturating_add(size_of::<IP_ADAPTER_ADDRESSES_LH>()) > end
        {
            break;
        }
        visited += 1;
        // SAFETY: `ptr` is verified to lie inside `buf` with enough room for
        // `IP_ADAPTER_ADDRESSES_LH` initialized by `GetAdaptersAddresses`.
        let entry = unsafe { &*ptr };
        if entry.OperStatus == IfOperStatusUp
            && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK
            && entry.PhysicalAddressLength == 6
        {
            let b = &entry.PhysicalAddress[..6];
            if b.iter().any(|&x| x != 0) {
                let formatted = format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    b[0], b[1], b[2], b[3], b[4], b[5]
                );
                if !macs.contains(&formatted) {
                    macs.push(formatted);
                    if macs.len() >= palisade_proto::comms::MAX_ADDRESSES {
                        break;
                    }
                }
            }
        }
        ptr = entry.Next.cast_const();
    }
    macs
}
