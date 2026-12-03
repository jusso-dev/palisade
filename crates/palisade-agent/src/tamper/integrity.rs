//! Binary SHA-256 / Authenticode self-integrity verification and protected
//! backup-copy restoration (#220).
//!
//! At startup and periodically (default every 5 minutes, or immediately when
//! a directory watch fires), the agent hashes every tracked Palisade binary in
//! the install directory and verifies its Authenticode publisher signature when
//! a [`SignatureVerifier`] is configured. A missing, corrupted, or re-signed
//! image raises `tamper.binary.integrity_failed`. If a verified protected
//! backup copy exists, the file is atomically restored and
//! `tamper.file.restored` is emitted.

#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use palisade_core::platform::Clock;
use sha2::{Digest as _, Sha256};

use super::events::{
    IntegrityFailureReason, RestoreKind, TamperEvent, TamperEventKind, TamperSink,
};

/// Maximum single binary size hashed during self-integrity verification (256 MiB).
pub const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Platform seam for Authenticode publisher signature verification.
pub trait SignatureVerifier: Send + Sync {
    /// Returns `Ok(true)` if `path` carries a valid Authenticode signature
    /// issued to `expected_publisher`, `Ok(false)` if invalid or wrong signer.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `path` cannot be opened or read.
    fn verify_publisher(&self, path: &Path, expected_publisher: &str) -> io::Result<bool>;
}

/// One installed Palisade image tracked by [`IntegrityChecker`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryRecord {
    /// File name relative to the install directory (must be a single normal
    /// path component, e.g. `"palisade-agent.exe"`).
    pub name: String,
    /// Expected SHA-256 digest of the file contents.
    pub sha256: [u8; 32],
    /// Optional pinned Authenticode publisher subject.
    pub required_publisher: Option<String>,
}

/// Outcome for a single tracked binary during an integrity pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryCheckOutcome {
    /// Binary file name.
    pub name: String,
    /// Failure reason, if verification failed.
    pub failure: Option<IntegrityFailureReason>,
    /// Whether the binary was restored from the protected backup copy.
    pub restored: bool,
}

/// Aggregate result of an integrity verification pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IntegrityReport {
    /// Per-binary outcomes.
    pub entries: Vec<BinaryCheckOutcome>,
}

impl IntegrityReport {
    /// Number of binaries that failed verification.
    #[must_use]
    pub fn failed_count(&self) -> usize {
        self.entries.iter().filter(|e| e.failure.is_some()).count()
    }

    /// Number of binaries successfully restored from backup.
    #[must_use]
    pub fn restored_count(&self) -> usize {
        self.entries.iter().filter(|e| e.restored).count()
    }

    /// Whether every tracked binary passed verification without error.
    #[must_use]
    pub fn all_ok(&self) -> bool {
        self.failed_count() == 0
    }
}

/// Verifies tracked Palisade binaries and restores corrupted or deleted ones
/// from a protected backup directory (#220).
pub struct IntegrityChecker {
    install_dir: PathBuf,
    backup_dir: Option<PathBuf>,
    manifest: Vec<BinaryRecord>,
    verifier: Option<Box<dyn SignatureVerifier>>,
}

impl std::fmt::Debug for IntegrityChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntegrityChecker")
            .field("install_dir", &self.install_dir)
            .field("backup_dir", &self.backup_dir)
            .field("manifest_len", &self.manifest.len())
            .finish_non_exhaustive()
    }
}

impl IntegrityChecker {
    /// Creates an integrity checker for `install_dir` and `manifest`.
    #[must_use]
    pub fn new(install_dir: PathBuf, manifest: Vec<BinaryRecord>) -> Self {
        Self {
            install_dir,
            backup_dir: None,
            manifest,
            verifier: None,
        }
    }

    /// Configures a protected backup directory used to restore tampered files.
    #[must_use]
    pub fn with_backup_dir(mut self, dir: PathBuf) -> Self {
        self.backup_dir = Some(dir);
        self
    }

    /// Configures an Authenticode signature verifier.
    #[must_use]
    pub fn with_verifier(mut self, verifier: Box<dyn SignatureVerifier>) -> Self {
        self.verifier = Some(verifier);
        self
    }

    /// Verifies every binary in the manifest, emitting
    /// `tamper.binary.integrity_failed` on failure and restoring from backup
    /// (emitting `tamper.file.restored`) whenever a verified backup copy is
    /// available.
    pub fn verify_and_restore(
        &self,
        events: &dyn TamperSink,
        clock: &dyn Clock,
    ) -> IntegrityReport {
        let mut report = IntegrityReport::default();
        for record in &self.manifest {
            if !is_safe_file_name(&record.name) {
                continue;
            }
            let target = self.install_dir.join(&record.name);
            let failure = self.check_one(&target, record);
            let mut restored = false;
            if let Some(reason) = failure {
                tracing::error!(
                    binary = %record.name,
                    ?reason,
                    "binary self-integrity check failed"
                );
                let _ = events.emit(TamperEvent {
                    kind: TamperEventKind::BinaryIntegrityFailed { reason },
                    at: clock.now_utc().0,
                });
                if let Some(backup_dir) = &self.backup_dir {
                    let backup = backup_dir.join(&record.name);
                    if self.check_one(&backup, record).is_none()
                        && atomic_copy(&backup, &target).is_ok()
                        && self.check_one(&target, record).is_none()
                    {
                        restored = true;
                        tracing::warn!(
                            binary = %record.name,
                            "restored binary from protected backup"
                        );
                        let _ = events.emit(TamperEvent {
                            kind: TamperEventKind::FileRestored {
                                kind: RestoreKind::Binary,
                            },
                            at: clock.now_utc().0,
                        });
                    }
                }
            }
            report.entries.push(BinaryCheckOutcome {
                name: record.name.clone(),
                failure,
                restored,
            });
        }
        report
    }

    fn check_one(&self, path: &Path, record: &BinaryRecord) -> Option<IntegrityFailureReason> {
        let digest = match sha256_file(path) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Some(IntegrityFailureReason::Missing);
            }
            Err(_) => return Some(IntegrityFailureReason::Unreadable),
        };
        if digest != record.sha256 {
            return Some(IntegrityFailureReason::HashMismatch);
        }
        if let (Some(publisher), Some(verifier)) = (
            record.required_publisher.as_deref(),
            self.verifier.as_deref(),
        ) {
            match verifier.verify_publisher(path, publisher) {
                Ok(true) => {}
                Ok(false) => return Some(IntegrityFailureReason::SignatureInvalid),
                Err(_) => return Some(IntegrityFailureReason::Unreadable),
            }
        }
        None
    }
}

/// Verifies a protected non-binary file (e.g. policy cache or configuration)
/// against `expected_sha256` and restores it from `backup` if altered or
/// deleted, emitting `tamper.file.restored` on restoration (#220).
///
/// Returns `Ok(true)` if the file was restored, `Ok(false)` if it was already
/// intact, or an `Err` if both target and backup failed verification or could
/// not be restored.
pub fn verify_or_restore_protected_file(
    target: &Path,
    backup: &Path,
    expected_sha256: [u8; 32],
    kind: RestoreKind,
    events: &dyn TamperSink,
    clock: &dyn Clock,
) -> io::Result<bool> {
    if sha256_file(target).is_ok_and(|d| d == expected_sha256) {
        return Ok(false);
    }
    let backup_hash = sha256_file(backup)?;
    if backup_hash != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "protected backup copy failed SHA-256 verification",
        ));
    }
    atomic_copy(backup, target)?;
    let restored_hash = sha256_file(target)?;
    if restored_hash != expected_sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "restored file failed post-copy SHA-256 verification",
        ));
    }
    let _ = events.emit(TamperEvent {
        kind: TamperEventKind::FileRestored { kind },
        at: clock.now_utc().0,
    });
    Ok(true)
}

/// Computes the SHA-256 digest of a file bounded by [`MAX_BINARY_BYTES`].
///
/// # Errors
///
/// Returns an I/O error if the file cannot be read or exceeds [`MAX_BINARY_BYTES`].
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > MAX_BINARY_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds self-integrity size bound",
            ));
        }
        hasher.update(&buf[..n]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    Ok(out)
}

/// Writes `source` to a sibling temporary file in `dest`'s directory and
/// atomically renames it into place.
fn atomic_copy(source: &Path, dest: &Path) -> io::Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no parent"))?;
    fs::create_dir_all(parent)?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;
    let tmp = parent.join(format!(".{name}.palisade-restore-{}", std::process::id()));
    let mut src = File::open(source)?;
    let mut dst = File::create(&tmp)?;
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
    }
    dst.sync_all()?;
    drop(dst);
    match fs::rename(&tmp, dest) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['/', '\\', '\0']) && name != "." && name != ".."
}

/// Windows Authenticode verifier backed by `palisade_fileid::win::trust`.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsSignatureVerifier;

#[cfg(windows)]
impl SignatureVerifier for WindowsSignatureVerifier {
    fn verify_publisher(&self, path: &Path, expected_publisher: &str) -> io::Result<bool> {
        let file = File::open(path)?;
        Ok(crate::policy_cache::builtin::signed_image(&file, true)
            .is_some_and(|(_, publisher)| publisher == expected_publisher))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tamper::events::BoundedTamperSink;
    use palisade_core::{
        platform::{MonotonicTime, UtcTime},
        test_util::MockClock,
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("palisade-integrity-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct StubVerifier {
        valid_bytes: Vec<u8>,
        publisher: String,
    }
    impl SignatureVerifier for StubVerifier {
        fn verify_publisher(&self, path: &Path, expected_publisher: &str) -> io::Result<bool> {
            let data = fs::read(path)?;
            Ok(data == self.valid_bytes && expected_publisher == self.publisher)
        }
    }

    #[test]
    fn verifies_hash_and_signature_and_restores_from_protected_backup() {
        let tmp = TempDir::new("restore");
        let install = tmp.0.join("install");
        let backup = tmp.0.join("backup");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&backup).unwrap();

        let good_bytes = b"MZ-palisade-signed-agent-image".to_vec();
        let good_path = install.join("palisade-agent.exe");
        let backup_path = backup.join("palisade-agent.exe");
        fs::write(&good_path, &good_bytes).unwrap();
        fs::write(&backup_path, &good_bytes).unwrap();
        let digest = sha256_file(&good_path).unwrap();

        let checker = IntegrityChecker::new(
            install.clone(),
            vec![BinaryRecord {
                name: "palisade-agent.exe".into(),
                sha256: digest,
                required_publisher: Some("CN=Palisade".into()),
            }],
        )
        .with_backup_dir(backup.clone())
        .with_verifier(Box::new(StubVerifier {
            valid_bytes: good_bytes.clone(),
            publisher: "CN=Palisade".into(),
        }));

        let sink = BoundedTamperSink::default();
        let clock = MockClock::new(UtcTime(1_000_000), MonotonicTime(0));

        // Clean pass: no tamper events.
        let clean = checker.verify_and_restore(&sink, &clock);
        assert!(clean.all_ok());
        assert!(sink.drain().is_empty());

        // Tamper with installed binary -> detected and restored from backup.
        fs::write(&good_path, b"corrupted-binary").unwrap();
        let tampered = checker.verify_and_restore(&sink, &clock);
        assert_eq!(tampered.failed_count(), 1);
        assert_eq!(tampered.restored_count(), 1);
        assert_eq!(
            tampered.entries[0].failure,
            Some(IntegrityFailureReason::HashMismatch)
        );
        assert_eq!(fs::read(&good_path).unwrap(), good_bytes);

        let events = sink.drain();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind.name(), "tamper.binary.integrity_failed");
        assert_eq!(events[1].kind.name(), "tamper.file.restored");

        // Delete installed binary -> Missing + restored from backup.
        fs::remove_file(&good_path).unwrap();
        let deleted = checker.verify_and_restore(&sink, &clock);
        assert_eq!(
            deleted.entries[0].failure,
            Some(IntegrityFailureReason::Missing)
        );
        assert!(deleted.entries[0].restored);
        assert_eq!(fs::read(&good_path).unwrap(), good_bytes);
    }

    #[test]
    fn signature_mismatch_raises_integrity_failed_and_refuses_corrupt_backup() {
        let tmp = TempDir::new("sig");
        let install = tmp.0.join("install");
        let backup = tmp.0.join("backup");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&backup).unwrap();

        let bytes = b"unsigned-copy".to_vec();
        fs::write(install.join("pal.exe"), &bytes).unwrap();
        fs::write(backup.join("pal.exe"), &bytes).unwrap();
        let digest = sha256_file(&install.join("pal.exe")).unwrap();

        let checker = IntegrityChecker::new(
            install,
            vec![BinaryRecord {
                name: "pal.exe".into(),
                sha256: digest,
                required_publisher: Some("CN=Palisade".into()),
            }],
        )
        .with_backup_dir(backup)
        .with_verifier(Box::new(StubVerifier {
            valid_bytes: b"different-signed-bytes".to_vec(),
            publisher: "CN=Palisade".into(),
        }));

        let sink = BoundedTamperSink::default();
        let clock = MockClock::new(UtcTime(2_000_000), MonotonicTime(0));
        let report = checker.verify_and_restore(&sink, &clock);
        assert_eq!(
            report.entries[0].failure,
            Some(IntegrityFailureReason::SignatureInvalid)
        );
        assert!(!report.entries[0].restored);
        let events = sink.drain();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind.name(), "tamper.binary.integrity_failed");
    }

    #[test]
    fn protected_cache_file_restores_only_from_verified_backup() {
        let tmp = TempDir::new("cache");
        let target = tmp.0.join("active.bundle");
        let backup = tmp.0.join("active.bundle.bak");
        let good = b"signed-policy-envelope";
        fs::write(&backup, good).unwrap();
        let hash = sha256_file(&backup).unwrap();

        let sink = BoundedTamperSink::default();
        let clock = MockClock::new(UtcTime(3_000_000), MonotonicTime(0));

        // Missing target -> restored and emits tamper.file.restored.
        assert!(
            verify_or_restore_protected_file(
                &target,
                &backup,
                hash,
                RestoreKind::PolicyCache,
                &sink,
                &clock
            )
            .unwrap()
        );
        assert_eq!(fs::read(&target).unwrap(), good);
        assert_eq!(sink.drain()[0].kind.name(), "tamper.file.restored");

        // Intact target -> returns false, no event.
        assert!(
            !verify_or_restore_protected_file(
                &target,
                &backup,
                hash,
                RestoreKind::PolicyCache,
                &sink,
                &clock
            )
            .unwrap()
        );
        assert!(sink.drain().is_empty());
    }
}
