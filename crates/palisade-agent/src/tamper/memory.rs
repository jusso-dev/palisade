//! In-memory secret protection and crash-dump exclusion for the agent (#227).
//!
//! - [`LockedSecret`] holds sensitive key material in a zeroising, redacted
//!   buffer. On Windows it delegates to `ffi::security::LockedBytes`, which
//!   pins the buffer's pages in physical RAM via `VirtualLock` before copying
//!   secret bytes in and wipes them before calling `VirtualUnlock` on drop.
//! - [`harden_process_crash_dumps`] excludes the agent executable from
//!   Windows Error Reporting (WER) crash dump collection via
//!   `WerAddExcludedApplication` so full-memory crash dumps cannot capture
//!   in-flight keys or break-glass tokens.

#![forbid(unsafe_code)]

use std::{fmt, io};

#[cfg(not(windows))]
use zeroize::{Zeroize as _, Zeroizing};

/// What [`LockedSecret`]'s `Debug` and `Display` print instead of the secret.
pub const REDACTED: &str = "[REDACTED]";

/// Sensitive key material held in zeroising memory (and page-locked via
/// `VirtualLock` on Windows).
///
/// Deliberately not `Clone` or `PartialEq` so secret bytes are not copied
/// casually or compared in non-constant time.
pub struct LockedSecret {
    #[cfg(windows)]
    inner: crate::ffi::security::LockedBytes,
    #[cfg(not(windows))]
    inner: Zeroizing<Box<[u8]>>,
}

impl LockedSecret {
    /// Moves `source` into a protected buffer and wipes `source`.
    #[must_use]
    pub fn new(source: Vec<u8>) -> Self {
        #[cfg(windows)]
        {
            Self {
                inner: crate::ffi::security::LockedBytes::new(source),
            }
        }
        #[cfg(not(windows))]
        {
            let mut source = source;
            let mut buf = vec![0u8; source.len()].into_boxed_slice();
            buf.copy_from_slice(&source);
            source.zeroize();
            Self {
                inner: Zeroizing::new(buf),
            }
        }
    }

    /// Copies `source` into a protected buffer.
    #[must_use]
    pub fn from_slice(source: &[u8]) -> Self {
        #[cfg(windows)]
        {
            Self {
                inner: crate::ffi::security::LockedBytes::from_slice(source),
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                inner: Zeroizing::new(source.to_vec().into_boxed_slice()),
            }
        }
    }

    /// Exposes the secret bytes. Keep borrows short and never log them.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        #[cfg(windows)]
        {
            self.inner.as_slice()
        }
        #[cfg(not(windows))]
        {
            &self.inner
        }
    }

    /// Length of the held secret in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.expose().len()
    }

    /// Whether the held secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.expose().is_empty()
    }

    /// Whether the buffer's pages are locked in physical RAM (`VirtualLock` on
    /// Windows). Always `false` on non-Windows targets.
    #[must_use]
    pub const fn is_page_locked(&self) -> bool {
        #[cfg(windows)]
        {
            self.inner.is_locked()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl fmt::Debug for LockedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for LockedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Excludes the current process from OS crash-dump collection (#227).
///
/// On Windows, calls `WerAddExcludedApplication` (trying `bAllUsers = TRUE`
/// first and falling back to current-user scope when unprivileged). On other
/// platforms (development / test builds), this is a no-op returning `Ok(())`.
///
/// # Errors
///
/// Returns the OS error if Windows Error Reporting rejects the exclusion.
pub fn exclude_process_from_crash_dumps() -> io::Result<()> {
    #[cfg(windows)]
    {
        crate::ffi::security::exclude_current_process_from_wer()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Best-effort process crash-dump exclusion called during agent startup (#227).
///
/// Logs a warning if the OS refuses exclusion so startup never fails closed in
/// constrained environments.
pub fn harden_process_crash_dumps() {
    if let Err(error) = exclude_process_from_crash_dumps() {
        tracing::warn!(%error, "could not exclude agent from crash dumps");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_secret_round_trips_and_redacts_formatting() {
        let canary = b"canary-device-key-material-98765";
        let secret = LockedSecret::new(canary.to_vec());
        assert_eq!(secret.expose(), canary);
        assert_eq!(secret.len(), canary.len());
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), REDACTED);
        assert_eq!(format!("{secret}"), REDACTED);
        assert!(!format!("{secret:?}").contains("canary"));

        let from_slice = LockedSecret::from_slice(canary);
        assert_eq!(from_slice.expose(), canary);
        assert_eq!(format!("{from_slice:?}"), REDACTED);
    }

    #[test]
    fn crash_dump_exclusion_succeeds() {
        assert!(exclude_process_from_crash_dumps().is_ok());
        harden_process_crash_dumps();
    }
}
