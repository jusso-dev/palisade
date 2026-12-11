//! Portable Palisade filesystem minifilter architecture and pre-execution
//! blocking engine (#110).
//!
//! Every component in this module is `no_std`, allocation-free, and
//! `#![forbid(unsafe_code)]`, separating deterministic kernel policy enforcement
//! from the thin Windows Filter Manager FFI shim:
//!
//! - [`port`]: `\PalisadePort` single-connection security (SYSTEM-only ACL,
//!   signer-level check, allowed-client list), bounded in-flight queue (256),
//!   5-second timeout fallback (`FailSafe` / `FailSecure`), and automatic
//!   reconnect recovery.
//! - [`cache`]: `StreamContext` verdict cache with write/rename/link/disposition/
//!   generation invalidation and **Second look** re-evaluation.
//! - [`callbacks`]: `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` pre-execution
//!   blocking (`STATUS_ACCESS_DENIED`), `IRP_MJ_CREATE` execute-intent tracking,
//!   `IRP_MJ_WRITE`/`SET_INFORMATION`/`CLEANUP` invalidation and origin/owner
//!   tracking, `VolumeContext`, lazy name normalization, ADS/network/removable
//!   policies, and `blocked_exe_ux`.
//! - [`exclusions`]: Audited signed process exclusions, justified path
//!   interoperability exclusions, trusted-agent & break-glass exemptions,
//!   NX pool tags (`PlsD`/`PlsC`), and dev-only unload guard.

#![forbid(unsafe_code)]

pub mod cache;
pub mod callbacks;
pub mod exclusions;
pub mod port;

#[cfg(test)]
mod tests;
