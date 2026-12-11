//! Driver signing, attestation, early-launch, ABI negotiation, crash triage,
//! and release engineering (#112).
//!
//! Every module under `release` is `no_std`-compatible and forbids `unsafe`
//! code, so release-pipeline checks, INF/SBOM generation, static HVCI
//! verification, ELAM metadata validation, ABI negotiation, crash secondary
//! data encoding, and staged upgrade/uninstall state machines all run cleanly
//! on every host platform as well as inside the portable driver library.
//!
//! - [`inf`]: Deterministic minifilter and optional ELAM INF generation,
//!   reproducible build specifications, SBOM/hash manifests, and
//!   reproducibility diffing.
//! - [`hvci`]: Static Memory Integrity (HVCI) readiness checks (PE section
//!   flags, page alignment, NX-pool-only allocator checks, `/INTEGRITYCHECK`,
//!   `/guard:cf`, `/CETCOMPAT`) and signing chain / EKU validation.
//! - [`elam`]: Optional ELAM driver certificate-hash resource encoding,
//!   report-only boot-driver classification callback, install-time opt-out
//!   (`PALISADE_ENABLE_SERVICE_PROTECTION=0`), and handle-callback fallback.
//! - [`abi`]: Driver/agent ABI version negotiation supporting `N-1` agents
//!   within a major version and fail-safe pass-through with telemetry on
//!   mismatch.
//! - [`crash`]: Pool tag registry (`PlsD`, `PlsC`), `KeRegisterBugCheckReasonCallback`
//!   secondary data binary codec for `!analyze`, WPP/TraceLogging diagnostic
//!   level control, and the boot-read WinRE `Disabled` safe kill switch.
//! - [`upgrade`]: MSI/`InfDefaultInstall` staging plans, reboot-swap `.sys`
//!   upgrade state machine, and E18 authorised-code uninstall flow.

#![forbid(unsafe_code)]

use core::fmt;

pub mod abi;
pub mod crash;
pub mod elam;
pub mod hvci;
pub mod inf;
pub mod upgrade;

#[cfg(test)]
mod tests;

/// A four-part Windows driver version (`major.minor.patch.build`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DriverVersion {
    /// Major release version.
    pub major: u16,
    /// Minor release version.
    pub minor: u16,
    /// Patch level.
    pub patch: u16,
    /// Build or CI sequence number.
    pub build: u16,
}

impl DriverVersion {
    /// Creates a new four-part driver version.
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16, build: u16) -> Self {
        Self {
            major,
            minor,
            patch,
            build,
        }
    }

    /// Encodes the four components in little-endian wire order (8 bytes).
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        let [a0, a1] = self.major.to_le_bytes();
        let [b0, b1] = self.minor.to_le_bytes();
        let [c0, c1] = self.patch.to_le_bytes();
        let [d0, d1] = self.build.to_le_bytes();
        [a0, a1, b0, b1, c0, c1, d0, d1]
    }

    /// Decodes four little-endian `u16` components.
    #[must_use]
    pub const fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self {
            major: u16::from_le_bytes([bytes[0], bytes[1]]),
            minor: u16::from_le_bytes([bytes[2], bytes[3]]),
            patch: u16::from_le_bytes([bytes[4], bytes[5]]),
            build: u16::from_le_bytes([bytes[6], bytes[7]]),
        }
    }
}

impl fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.patch, self.build
        )
    }
}

/// Fixed-capacity `no_std` UTF-8 text buffer implementing [`core::fmt::Write`].
///
/// Used to render deterministic INF files, manifests, ELAM resource scripts,
/// and crash triage summaries without heap allocation.
#[derive(Clone, Debug)]
pub struct FixedTextBuf<const N: usize> {
    bytes: [u8; N],
    len: usize,
    overflowed: bool,
}

impl<const N: usize> Default for FixedTextBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FixedTextBuf<N> {
    /// Creates an empty text buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
            overflowed: false,
        }
    }

    /// Written UTF-8 text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|slice| core::str::from_utf8(slice).ok())
            .unwrap_or("")
    }

    /// Written UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }

    /// Current byte length.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no bytes have been written.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if a write could not fit in the fixed capacity.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }
}

impl<const N: usize> fmt::Write for FixedTextBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let src = s.as_bytes();
        let Some(end) = self.len.checked_add(src.len()) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };
        let Some(dest) = self.bytes.get_mut(self.len..end) else {
            self.overflowed = true;
            return Err(fmt::Error);
        };
        dest.copy_from_slice(src);
        self.len = end;
        Ok(())
    }
}

/// Writes a 32-byte digest as lowercase hexadecimal.
pub(crate) fn write_hex_lower(digest: &[u8; 32], out: &mut impl fmt::Write) -> fmt::Result {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in digest {
        let hi = HEX[usize::from(byte >> 4)] as char;
        let lo = HEX[usize::from(byte & 0x0f)] as char;
        out.write_char(hi)?;
        out.write_char(lo)?;
    }
    Ok(())
}
