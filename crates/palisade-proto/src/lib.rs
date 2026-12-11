#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
// This crate decodes untrusted wire messages, so unchecked indexing is flagged.
#![warn(clippy::indexing_slicing)]

pub mod approvals;
pub mod comms;
pub mod discovery;
pub mod driver;
pub mod driver_wire;
pub mod elevation_events;
pub mod encode;
pub mod eventlog;
pub mod events;
pub mod evidence_pack;
pub mod local;
pub mod mapping;
pub mod otlp;
pub mod pki;
pub mod policy_bundle;
pub mod secrets;
pub mod sntp;
pub mod support_bundle;
pub mod syslog;
pub mod tray;
pub mod update;

macro_rules! impl_display {
    ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
        impl std::fmt::Display for $ty {
            fn fmt(&self, $f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let $s = self;
                $body
            }
        }
    };
    ($ty:ty { $($pat:pat => $fmt:literal),+ $(,)? }) => {
        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    $($pat => write!(f, $fmt),)+
                }
            }
        }
    };
}
pub(crate) use impl_display;

macro_rules! impl_display_error {
    ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
        $crate::impl_display!($ty, |$s, $f| $body);
        impl std::error::Error for $ty {}
    };
    ($ty:ty { $($tt:tt)* }) => {
        $crate::impl_display!($ty { $($tt)* });
        impl std::error::Error for $ty {}
    };
}
pub(crate) use impl_display_error;

/// Bounds-checked big-endian reader over untrusted byte slices.
pub(crate) struct ByteReader<'a>(pub(crate) &'a [u8]);

impl<'a> ByteReader<'a> {
    pub(crate) fn take<E>(&mut self, n: usize, trunc: E) -> Result<&'a [u8], E> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(trunc)?;
        self.0 = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize, E>(&mut self, trunc: E) -> Result<[u8; N], E> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, trunc)?);
        Ok(out)
    }

    pub(crate) fn u8<E>(&mut self, trunc: E) -> Result<u8, E> {
        let [b] = self.array(trunc)?;
        Ok(b)
    }

    pub(crate) fn u32_be<E>(&mut self, trunc: E) -> Result<u32, E> {
        Ok(u32::from_be_bytes(self.array(trunc)?))
    }

    pub(crate) fn u64_be<E>(&mut self, trunc: E) -> Result<u64, E> {
        Ok(u64::from_be_bytes(self.array(trunc)?))
    }

    pub(crate) fn finish<E>(self, trailing: E) -> Result<(), E> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(trailing)
        }
    }
}
