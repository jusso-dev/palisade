#![doc = include_str!("../README.md")]
// This crate parses untrusted files, so unchecked indexing is flagged in
// library code. Unit tests index fixtures they built themselves.
#![warn(clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::indexing_slicing))]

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
