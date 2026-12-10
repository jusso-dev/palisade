//! Optional, read-only osquery extension tables for Palisade (#371).
//!
//! The extension runs beside `osqueryd`, never inside `palisade-agent`. It
//! reads the agent's local admin IPC (#56, #67) and turns the replies into
//! the rows of four tables ([`tables::TABLES`]):
//!
//! - `palisade_status`: coarse agent state, mode and policy version;
//! - `palisade_decisions`: recent allow, block and audit decisions;
//! - `palisade_inventory`: file identity for each `path` constraint;
//! - `palisade_rules`: the effective policy summary and rule hit totals.
//!
//! It can only ask read-only questions: [`ipc::ReadRequest`] has no
//! mutating verb, and [`ipc::query`] refuses any request the protocol
//! calls mutating before a byte is sent. Every reply is bounded by the
//! protocol's frame limit, checked against the canonical reply shape, and
//! every cell is cleaned of control characters and capped in length.

#![forbid(unsafe_code)]

pub mod ipc;
#[cfg(windows)]
pub mod pipe;
pub mod tables;

use std::fmt;

/// Why a table could not be generated.
#[derive(Debug)]
pub enum Error {
    /// A constraint or argument is outside what the extension accepts.
    InvalidArgument(&'static str),
    /// A mutating request was refused before it was sent. Unreachable
    /// through [`ipc::ReadRequest`]; kept as a second line of defence.
    Mutating,
    /// The transport to the agent failed.
    Io(std::io::Error),
    /// The reply frame or its payload was not well formed.
    Malformed,
    /// The agent refused the caller.
    Denied,
    /// The agent could not answer right now.
    Unavailable,
    /// The agent speaks another protocol version.
    UnsupportedVersion,
    /// The agent rejected the request as invalid.
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(what) => write!(f, "invalid argument: {what}"),
            Self::Mutating => f.write_str("refused a mutating request: the extension is read-only"),
            Self::Io(e) => write!(f, "agent IPC failed: {e}"),
            Self::Malformed => f.write_str("malformed reply from the agent"),
            Self::Denied => f.write_str("the agent denied the request"),
            Self::Unavailable => f.write_str("the agent could not answer the request"),
            Self::UnsupportedVersion => f.write_str("local IPC protocol version mismatch"),
            Self::Rejected => f.write_str("the agent rejected the request as invalid"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}
