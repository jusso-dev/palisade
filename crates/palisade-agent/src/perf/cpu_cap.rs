//! OS-level CPU hard-cap backstop (`perf.cpu_hard_cap_pct`, #65).
//!
//! Cooperative scheduling in [`super::governor`] and [`super::throttle`] is the
//! primary mechanism for keeping the agent within its CPU budget because OS
//! job-object rate control is coarse. When `perf.cpu_hard_cap_pct` is set in
//! policy, [`CpuCapBackend`] installs a hard CPU rate ceiling on the agent
//! process tree (a Windows Job Object with `JOB_OBJECT_CPU_RATE_CONTROL`) as an
//! upper backstop.

use std::fmt;

/// The minimum valid CPU hard cap, in basis points (`0.01%`).
pub const MIN_CPU_CAP_BP: u32 = 1;
/// The maximum valid CPU hard cap, in basis points (`100%`).
pub const MAX_CPU_CAP_BP: u32 = 10_000;

/// An error returned by a [`CpuCapBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuCapError(pub String);

impl CpuCapError {
    /// Creates an error with `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CpuCapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CpuCapError {}

/// Applies or clears an OS-enforced CPU hard ceiling on the agent process tree.
///
/// Implementations must be idempotent and safe to call whenever the running
/// policy changes `perf.cpu_hard_cap_pct`.
pub trait CpuCapBackend: Send + Sync {
    /// Applies a hard CPU ceiling of `cpu_bp` basis points (`1..=10_000`, where
    /// `100` is `1%` and `10_000` is `100%` of the machine).
    ///
    /// # Errors
    ///
    /// Returns [`CpuCapError`] if `cpu_bp` is out of range or the OS rejects
    /// the cap.
    fn set_hard_cap_bp(&self, cpu_bp: u32) -> Result<(), CpuCapError>;

    /// Removes any previously applied CPU hard ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`CpuCapError`] if the OS fails to clear the cap.
    fn clear_hard_cap(&self) -> Result<(), CpuCapError>;
}

/// Validates that `cpu_bp` is within `1..=10_000` basis points.
///
/// # Errors
///
/// Returns [`CpuCapError`] if `cpu_bp` is `0` or above `10_000`.
pub fn validate_cpu_cap_bp(cpu_bp: u32) -> Result<(), CpuCapError> {
    if !(MIN_CPU_CAP_BP..=MAX_CPU_CAP_BP).contains(&cpu_bp) {
        return Err(CpuCapError::new(format!(
            "cpu_hard_cap_pct basis points {cpu_bp} outside {MIN_CPU_CAP_BP}..={MAX_CPU_CAP_BP}"
        )));
    }
    Ok(())
}

/// A no-op backend for platforms without Job Object CPU rate control, or for
/// unit tests that do not need an OS cap.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCpuCapBackend;

impl CpuCapBackend for NoopCpuCapBackend {
    fn set_hard_cap_bp(&self, cpu_bp: u32) -> Result<(), CpuCapError> {
        validate_cpu_cap_bp(cpu_bp)
    }

    fn clear_hard_cap(&self) -> Result<(), CpuCapError> {
        Ok(())
    }
}

/// Windows Job Object (`JOB_OBJECT_CPU_RATE_CONTROL`) CPU hard-cap backend.
///
/// Lazily creates an anonymous job object and assigns the current agent process
/// to it on the first hard-cap application so child processes inherit the
/// ceiling. Clearing the cap disables rate control on the job object while
/// keeping the handle open for future policy updates.
#[cfg(windows)]
pub struct WindowsJobCpuCapBackend {
    job: std::sync::Mutex<Option<crate::ffi::CpuCapJob>>,
}

#[cfg(windows)]
impl fmt::Debug for WindowsJobCpuCapBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let assigned = self
            .job
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        f.debug_struct("WindowsJobCpuCapBackend")
            .field("assigned", &assigned)
            .finish()
    }
}

#[cfg(windows)]
impl Default for WindowsJobCpuCapBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl WindowsJobCpuCapBackend {
    /// Creates an unassigned Windows Job Object CPU cap backend.
    #[must_use]
    pub fn new() -> Self {
        Self {
            job: std::sync::Mutex::new(None),
        }
    }
}

#[cfg(windows)]
impl CpuCapBackend for WindowsJobCpuCapBackend {
    fn set_hard_cap_bp(&self, cpu_bp: u32) -> Result<(), CpuCapError> {
        validate_cpu_cap_bp(cpu_bp)?;
        let mut slot = self
            .job
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let job = match slot.as_mut() {
            Some(existing) => existing,
            None => {
                let created = crate::ffi::CpuCapJob::create_and_assign_current()
                    .map_err(|e| CpuCapError::new(format!("assign job object: {e}")))?;
                slot.insert(created)
            }
        };
        job.set_cpu_hard_cap(cpu_bp)
            .map_err(|e| CpuCapError::new(format!("set job CPU hard cap ({cpu_bp} bp): {e}")))
    }

    fn clear_hard_cap(&self) -> Result<(), CpuCapError> {
        let mut slot = self
            .job
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(job) = slot.as_mut() {
            job.clear_cpu_hard_cap()
                .map_err(|e| CpuCapError::new(format!("clear job CPU hard cap: {e}")))?;
        }
        Ok(())
    }
}

/// Returns the default [`CpuCapBackend`] for the current platform.
#[must_use]
pub fn platform_backend() -> std::sync::Arc<dyn CpuCapBackend> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(WindowsJobCpuCapBackend::new())
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(NoopCpuCapBackend)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_basis_point_bounds() {
        assert!(validate_cpu_cap_bp(1).is_ok());
        assert!(validate_cpu_cap_bp(2_500).is_ok());
        assert!(validate_cpu_cap_bp(10_000).is_ok());
        assert!(validate_cpu_cap_bp(0).is_err());
        assert!(validate_cpu_cap_bp(10_001).is_err());
    }

    #[test]
    fn noop_backend_validates_and_clears() {
        let backend = NoopCpuCapBackend;
        assert!(backend.set_hard_cap_bp(1_500).is_ok());
        assert!(backend.set_hard_cap_bp(0).is_err());
        assert!(backend.set_hard_cap_bp(10_001).is_err());
        assert!(backend.clear_hard_cap().is_ok());
        let err = CpuCapError::new("denied");
        assert_eq!(err.to_string(), "denied");
    }
}
