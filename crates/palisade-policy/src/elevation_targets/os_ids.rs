//! OS identifiers the admin task matchers compare byte for byte (#152).
//!
//! Control panel canonical names carry the OS vendor's name as a fixed
//! prefix (`control.exe /name <prefix>DeviceManager`), so this one file is
//! excluded from the banned-terms scan (`docs/banned-terms.txt`). The
//! catalogue stores only the part after the prefix.

#![forbid(unsafe_code)]

/// The prefix of every control panel canonical name.
pub const CANONICAL_NAME_PREFIX: &str = "Microsoft.";
