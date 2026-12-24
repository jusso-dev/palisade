//! Orders what the service and an uninstall do to the deployed policy.
//!
//! They are two processes. The service may be in the middle of a deployment
//! when an uninstall removes the policies, and what it then activates would
//! outlive the agent. Whoever changes the OS holds this lock, and the service
//! looks for an uninstall again once it has it.

#![forbid(unsafe_code)]

use std::fs::{File, TryLockError};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

const LOCK_FILE: &str = "deploy.lock";

/// The right to change Palisade's OS policies. The OS releases it when the
/// process ends, however that happens.
#[derive(Debug)]
pub(crate) struct DeployLock {
    _file: File,
}

impl DeployLock {
    /// Takes the lock in `dir`, which only administrators may write.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::TimedOut`] if another process holds it for longer
    /// than `wait`, or the error of using the file.
    pub(crate) fn acquire(dir: &Path, wait: Duration) -> io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(LOCK_FILE))?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::Error(e)) => return Err(e),
                Err(TryLockError::WouldBlock) if started.elapsed() >= wait => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "another process of Palisade is changing the native policy",
                    ));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_at_a_time() {
        let dir = crate::native::tool::tests::temp("lock");
        let soon = Duration::from_millis(80);
        let held = DeployLock::acquire(&dir.join("native"), soon).unwrap();
        let error = DeployLock::acquire(&dir.join("native"), soon).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        drop(held);
        DeployLock::acquire(&dir.join("native"), soon).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
