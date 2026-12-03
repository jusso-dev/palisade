#![doc = include_str!("../README.md")]
// This crate parses untrusted files, so unchecked indexing is flagged in
// library code. Unit tests index fixtures they built themselves.
#![warn(clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::indexing_slicing))]

macro_rules! impl_display {
    ($ty:ty => { $($pat:pat => $fmt:literal $(, $arg:expr)*);* $(;)? }) => {
        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                match self { $($pat => write!(f, $fmt $(, $arg)*)),* }
            }
        }
    };
}
pub(crate) use impl_display;

macro_rules! impl_display_error {
    ($ty:ty => { $($pat:pat => $fmt:literal $(, $arg:expr)*);* $(;)? }) => {
        $crate::impl_display!($ty => { $($pat => $fmt $(, $arg)*);* });
        impl ::std::error::Error for $ty {}
    };
}
pub(crate) use impl_display_error;

pub mod archive;
pub mod authenticode;
pub mod catalog;
#[cfg(all(windows, feature = "file-security"))]
#[path = "win/security.rs"]
pub mod file_security;
pub mod filetype;
pub mod fsctx;
pub mod hash;
pub mod identity;
pub mod installer;
pub mod package;
pub mod pe;
pub mod script;
#[cfg(feature = "content-rules")]
pub mod tags;
#[cfg(all(windows, feature = "os-trust"))]
pub mod win;
