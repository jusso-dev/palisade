#![doc = include_str!("../README.md")]
// Kernel code has no standard library. Tests still link `std` for the harness.
#![cfg_attr(not(test), no_std)]

#[cfg(test)]
extern crate std;

pub mod context;
pub mod engine;
pub mod handle;
#[cfg(all(
    feature = "wdk",
    target_os = "windows",
    target_pointer_width = "64",
    not(test)
))]
pub mod kernel;
pub mod minifilter;
pub mod registration;
pub mod registry;
pub mod release;
pub mod ring;
pub mod text;

/// Major version of a packed ABI version word.
#[must_use]
pub const fn abi_major(version: u32) -> u16 {
    palisade_core::driver_abi::split_abi_version(version).0
}
