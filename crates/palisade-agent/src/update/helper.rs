//! Standalone updater helper engine (`palisade-updater`), watchdog, rollback,
//! and power-loss recovery (#66).
//!
//! All Windows-specific SCM, MSI, and file-ACL calls sit behind portable traits
//! ([`ServiceOps`], [`MsiRunner`], [`CommitProbe`], [`Waiter`]) so every state
//! transition, watchdog timeout, snapshot/restore, rollback, and power-loss
//! recovery path is deterministically unit-tested on Linux and macOS as well as
//! Windows.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use palisade_core::platform::Clock;
use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use palisade_proto::update::{
    AgentVersion, Arch, PackageDigests, Sha512Hex, UpdateManifest, UpdateReport, UpdateState,
};
use serde::{Deserialize, Serialize};

use super::Health;
use super::authenticode::{PackageVerifier, PublisherPin};
use super::history::{
    LocalUpdateRecord, UpdateEvent, UpdateHistoryStore, UpdateSource, UpdateTimings, clip_reason,
};
use super::hooks::{HookChain, HookContext, HookOutcome};
use super::journal::{CommitWindow, TransactionJournal, TransactionPhase, UpdateTransaction};
use super::snapshot::{RollbackCache, file_digests, write_atomic};

/// Default timeout for `msiexec` execution under the helper watchdog (5 minutes).
pub const DEFAULT_MSI_TIMEOUT: Duration = Duration::from_secs(300);
/// Default timeout for stopping or starting a Windows service (30 seconds).
pub const DEFAULT_SERVICE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default polling interval while waiting for health-verified commit (5 seconds).
pub const DEFAULT_COMMIT_POLL: Duration = Duration::from_secs(5);
/// Primary Windows service name managed by the updater.
pub const AGENT_SERVICE: &str = "PalisadeAgent";
/// Mutual watchdog service name stopped/restarted around updates.
pub const WATCHDOG_SERVICE: &str = "PalisadeWatchdog";

/// How `msiexec` should install a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MsiInstallMode {
    /// Standard major upgrade: `msiexec /i <msi> /qn /norestart`.
    MajorUpgrade,
    /// In-place reinstall / minor upgrade / rollback:
    /// `msiexec /i <msi> /qn REINSTALL=ALL REINSTALLMODE=vomus /norestart`.
    Reinstall,
    /// Major downgrade gated by the installed verifier in the prior MSI.
    #[serde(skip)]
    Recovery(Uuid7),
}

impl MsiInstallMode {
    /// Builds the `msiexec` argument list for `msi_path` (never including
    /// secret tokens directly on logged command lines unless explicitly needed).
    #[must_use]
    pub fn msiexec_args(&self, msi_path: &Path) -> Vec<String> {
        let mut args = vec![
            "/i".to_owned(),
            msi_path.display().to_string(),
            "/qn".to_owned(),
            "/norestart".to_owned(),
        ];
        if matches!(self, Self::Reinstall) {
            args.push("REINSTALL=ALL".to_owned());
            args.push("REINSTALLMODE=vomus".to_owned());
        }
        if let Self::Recovery(transaction) = self {
            // Cost the prior MSI's versioned service components for installation
            // even while the newer product's key files are still present.
            // REINSTALL=ALL would select only features of an installed product.
            args.push("REINSTALLMODE=amus".to_owned());
            args.push("ALLOWDOWNGRADE=1".to_owned());
            args.push(format!("PALISADE_RECOVERY={transaction}"));
        }
        args
    }
}

/// Exit outcome of an `msiexec` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiExitCode {
    /// Exit code 0: completed cleanly.
    Success,
    /// Exit code 3010 (`ERROR_SUCCESS_REBOOT_REQUIRED`): installed, reboot needed.
    RebootRequired,
    /// Non-zero failure code.
    Failed(i32),
    /// Killed by the helper watchdog after exceeding `msi_timeout`.
    TimedOut,
}

impl MsiExitCode {
    /// Interprets a raw Windows Installer exit code.
    #[must_use]
    pub const fn from_raw(code: i32) -> Self {
        match code {
            0 => Self::Success,
            3010 => Self::RebootRequired,
            other => Self::Failed(other),
        }
    }

    /// Whether the installer completed successfully (with or without pending reboot).
    #[must_use]
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success | Self::RebootRequired)
    }
}

impl fmt::Display for MsiExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => f.write_str("msiexec succeeded (0)"),
            Self::RebootRequired => f.write_str("msiexec succeeded, reboot required (3010)"),
            Self::Failed(code) => write!(f, "msiexec failed with exit code {code}"),
            Self::TimedOut => f.write_str("msiexec timed out under watchdog"),
        }
    }
}

/// Platform service-control operations required by `palisade-updater`.
pub trait ServiceOps {
    /// Redeems an authorised tamper-protection unlock token so the service
    /// permits `STOP` during the update window.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if unlock fails.
    fn unlock_for_update(&mut self, token: &str) -> Result<(), String>;

    /// Stops `service_name` and waits up to `timeout` for it to reach `Stopped`.
    /// Missing services (`NotInstalled`) are treated as already stopped.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if stopping fails or times out.
    fn stop_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String>;

    /// Starts `service_name` and waits up to `timeout` for it to reach `Running`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if starting fails or times out.
    fn start_service(&mut self, service_name: &str, timeout: Duration) -> Result<(), String>;

    /// Returns whether `service_name` is currently in the `Running` state.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if the service manager cannot be queried.
    fn is_running(&self, service_name: &str) -> Result<bool, String>;

    /// Returns the currently installed agent version on disk, if determinable.
    fn installed_version(&self) -> Option<AgentVersion>;

    /// Matches the currently installed product and package registration.
    fn matches_installed_msi(&self, _msi: &super::authenticode::RecoveryMsi) -> bool {
        false
    }

    /// Redeems the sealed grant against the verified releases and live enrollment.
    fn redeem_recovery(
        &self,
        _dir: &Path,
        _rollout: Uuid7,
        _scope: &palisade_proto::pki::unlock::recovery::RecoveryScope,
        _journal: crate::tamper::state::JournalRecovery,
    ) -> Result<(), String> {
        Err("unsupported recovery verifier".into())
    }
}

/// Platform MSI execution under a watchdog timeout.
pub trait MsiRunner {
    /// Runs `msiexec` for `msi_path` with `mode` and aborts if it does not exit
    /// within `timeout`.
    ///
    /// # Errors
    ///
    /// Returns a diagnostic message if spawning `msiexec` fails.
    fn run_msi(
        &mut self,
        msi_path: &Path,
        mode: MsiInstallMode,
        timeout: Duration,
    ) -> Result<MsiExitCode, String>;
}

/// Probes whether the newly started agent has met all commit criteria
/// (`Running` + server check-in + self-tests passed).
pub trait CommitProbe {
    /// Reads current post-update health for `expected_version` after `installed_at`.
    fn probe(&mut self, expected_version: AgentVersion, installed_at: Timestamp) -> Health;
}

/// Abstraction over sleeping between commit-poll iterations so unit tests
/// advance a fake clock instantaneously with zero wall-clock sleeps.
pub trait Waiter {
    /// Waits for `duration`.
    fn sleep(&mut self, duration: Duration);
}

/// Real wall-clock waiter used by the `palisade-updater` binary.
#[derive(Clone, Copy, Debug, Default)]
pub struct ThreadWaiter;

impl Waiter for ThreadWaiter {
    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// Serialisable plan handed from the agent to `palisade-updater --apply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperPlan {
    /// Independently established device transaction and verified release identities.
    /// Older plans and journals omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_scope: Option<palisade_proto::pki::unlock::recovery::RecoveryScope>,
    /// Protected agent data directory.
    pub data_dir: PathBuf,
    /// Running version before update (`N`).
    pub from_version: AgentVersion,
    /// Target version being installed (`N+1`).
    pub to_version: AgentVersion,
    /// Running release authenticated by the manager under the pinned update root.
    pub rollback_manifest: UpdateManifest,
    /// Rollout identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout: Option<Uuid7>,
    /// Verified staged MSI file path.
    pub staged_msi: PathBuf,
    /// Expected package size in bytes.
    pub expected_size: u64,
    /// Expected SHA-256 digest of the staged MSI.
    pub expected_sha256: Sha256Hex,
    /// Expected SHA-512 digest of the staged MSI.
    pub expected_sha512: Sha512Hex,
    /// Expected Authenticode publisher Common Name pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_cn: Option<String>,
    /// Expected Authenticode signer SPKI SHA-256 pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_spki_sha256: Option<String>,
    /// Commit timeout in seconds (default 600).
    pub commit_timeout_secs: u32,
    /// Watchdog timeout for `msiexec` in seconds (default 300).
    pub msi_timeout_secs: u32,
    /// MSI installation mode (`major_upgrade` or `reinstall`).
    pub install_mode: MsiInstallMode,
    /// Optional path to a SYSTEM-only file holding the authorised tamper-protection
    /// unlock token (wiped immediately after reading; never passed on argv).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlock_token_file: Option<PathBuf>,
    /// Time spent downloading the package before handing off to the helper, in ms.
    #[serde(default)]
    pub download_ms: u64,
}

impl HelperPlan {
    /// Expected package digests from this plan.
    #[must_use]
    pub const fn expected_digests(&self) -> PackageDigests {
        PackageDigests {
            size: self.expected_size,
            sha256: self.expected_sha256,
            sha512: self.expected_sha512,
        }
    }

    /// Authenticode publisher pin built from this plan.
    #[must_use]
    pub fn publisher_pin(&self) -> PublisherPin {
        PublisherPin {
            publisher_cn: self.publisher_cn.clone(),
            signer_spki_sha256: self.signer_spki_sha256.clone(),
            require_sha2: true,
        }
    }

    /// Saves the plan atomically to `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if encoding or writing fails.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(path, &bytes)
    }

    /// Loads a plan from `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading or parsing fails.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Final result of running an update or power-loss recovery through [`UpdaterRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperOutcome {
    /// Final reported state (`Succeeded`, `RolledBack`, or `Failed`).
    pub state: UpdateState,
    /// Version actively running after the helper finishes (`N+1` on commit, `N` on rollback).
    pub active_version: AgentVersion,
    /// Whether the MSI reported that a host reboot is required.
    pub reboot_required: bool,
    /// Phase timings in milliseconds.
    pub timings: UpdateTimings,
    /// Optional failure or rollback detail.
    pub reason: Option<String>,
    /// Typed event emitted for this terminal outcome.
    pub event: UpdateEvent,
}

/// Copies `source_exe` (the installed `palisade-updater` binary) into an
/// isolated staging subdirectory under `<data_dir>/update/runner/` so the MSI
/// can replace the installed binaries cleanly without file-in-use conflicts.
///
/// On Windows, the parent `<data_dir>` carries a SYSTEM-and-Administrators-only
/// protected DACL; on Unix, permissions are restricted to `0700` / `0700`.
///
/// # Errors
///
/// Returns an I/O error if creating the directory or copying the executable fails.
pub fn stage_helper_binary(
    data_dir: &Path,
    source_exe: &Path,
    run_id: &str,
) -> io::Result<PathBuf> {
    if run_id.is_empty()
        || !run_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid helper run identifier",
        ));
    }
    let dir = data_dir.join("update").join("runner").join(run_id);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let file_name = source_exe
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("palisade-updater"));
    let dest = dir.join(file_name);
    fs::copy(source_exe, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dest)
}

/// Executes the full self-update lifecycle and power-loss recovery.
pub struct UpdaterRunner<S, M, P, V, C, W> {
    services: S,
    msi: M,
    probe: P,
    verifier: V,
    clock: C,
    waiter: W,
    hooks: HookChain,
    installed_spool: Option<PathBuf>,
    service_timeout: Duration,
    commit_poll: Duration,
}

impl<S, M, P, V, C, W> UpdaterRunner<S, M, P, V, C, W>
where
    S: ServiceOps,
    M: MsiRunner,
    P: CommitProbe,
    V: PackageVerifier,
    C: Clock,
    W: Waiter,
{
    /// Creates a new updater runner from its platform backends and clock.
    #[must_use]
    pub fn new(services: S, msi: M, probe: P, verifier: V, clock: C, waiter: W) -> Self {
        Self {
            services,
            msi,
            probe,
            verifier,
            clock,
            waiter,
            hooks: HookChain::new(),
            installed_spool: None,
            service_timeout: DEFAULT_SERVICE_TIMEOUT,
            commit_poll: DEFAULT_COMMIT_POLL,
        }
    }

    /// Includes the installed pipeline spool when it lives outside the configured data directory.
    #[must_use]
    pub fn with_installed_spool(mut self, path: Option<PathBuf>) -> Self {
        self.installed_spool = path;
        self
    }

    fn stop_writers(&mut self) -> Result<(), String> {
        for name in [WATCHDOG_SERVICE, AGENT_SERVICE] {
            self.services
                .stop_service(name, self.service_timeout)
                .map_err(|e| format!("cannot stop {name}: {e}"))?;
        }
        Ok(())
    }

    /// Attaches a pre/post update hook chain.
    #[must_use]
    pub fn with_hooks(mut self, hooks: HookChain) -> Self {
        self.hooks = hooks;
        self
    }

    /// Overrides the polling interval used while waiting for health-verified commit.
    #[must_use]
    pub const fn with_commit_poll(mut self, poll: Duration) -> Self {
        self.commit_poll = poll;
        self
    }

    /// Overrides the service stop/start timeout.
    #[must_use]
    pub const fn with_service_timeout(mut self, timeout: Duration) -> Self {
        self.service_timeout = timeout;
        self
    }

    /// Accesses the underlying service controller (useful for assertions in tests).
    #[must_use]
    pub const fn services(&self) -> &S {
        &self.services
    }

    /// Accesses the underlying MSI runner (useful for assertions in tests).
    #[must_use]
    pub const fn msi(&self) -> &M {
        &self.msi
    }

    fn now_ts(&self) -> Timestamp {
        let micros = self.clock.now_utc().0;
        Timestamp::from_unix_micros(micros).unwrap_or(if micros < 0 {
            Timestamp::MIN
        } else {
            Timestamp::MAX
        })
    }

    fn elapsed_ms(&self, start_mono: u64) -> u64 {
        self.clock.monotonic().0.saturating_sub(start_mono) / 1_000
    }

    /// Executes `plan` end-to-end: re-verify package + Authenticode pin, run
    /// pre-update hooks, unlock and stop writers, take store snapshot, run MSI
    /// under watchdog, start new service, wait for health-verified commit, and
    /// automatically roll back on failure or commit timeout.
    pub fn apply(&mut self, plan: &HelperPlan) -> HelperOutcome {
        let started_at = self.now_ts();
        let total_start = self.clock.monotonic().0;
        let cache = RollbackCache::new(&plan.data_dir);
        let journal = TransactionJournal::in_dir(&plan.data_dir);
        let history = UpdateHistoryStore::in_dir(&plan.data_dir);

        let _owner = match journal.lock().and_then(|lock| {
            if journal.load()?.is_some_and(|tx| !tx.is_terminal()) {
                return Err(io::Error::other("previous update requires recovery"));
            }
            Ok(lock)
        }) {
            Ok(lock) => lock,
            Err(e) => {
                return Self::failed_outcome(
                    plan,
                    UpdateTimings::default(),
                    e.to_string(),
                    started_at,
                );
            }
        };

        // 1. Re-verify staged package digests (T-update-04) and Authenticode publisher pin (T-update-01/09).
        match file_digests(&plan.staged_msi) {
            Ok(actual) if actual == plan.expected_digests() => {}
            Ok(_) => {
                let _ = fs::remove_file(&plan.staged_msi);
                return self.finish_failed(
                    plan,
                    &history,
                    &journal,
                    started_at,
                    UpdateTimings {
                        total_ms: self.elapsed_ms(total_start),
                        download_ms: plan.download_ms,
                        ..UpdateTimings::default()
                    },
                    "staged package digest changed after verification".to_owned(),
                );
            }
            Err(e) => {
                return self.finish_failed(
                    plan,
                    &history,
                    &journal,
                    started_at,
                    UpdateTimings {
                        total_ms: self.elapsed_ms(total_start),
                        download_ms: plan.download_ms,
                        ..UpdateTimings::default()
                    },
                    format!("cannot read staged package: {e}"),
                );
            }
        }
        let pin = plan.publisher_pin();
        let candidate = match self.verifier.verify_package(&plan.staged_msi, &pin) {
            Ok(candidate) => candidate,
            Err(sig_err) => {
                let _ = fs::remove_file(&plan.staged_msi);
                return self.finish_failed(
                    plan,
                    &history,
                    &journal,
                    started_at,
                    UpdateTimings {
                        total_ms: self.elapsed_ms(total_start),
                        download_ms: plan.download_ms,
                        ..UpdateTimings::default()
                    },
                    sig_err.to_string(),
                );
            }
        };

        let rollback_ready = cache
            .verified_previous(&plan.rollback_manifest, plan.from_version, Arch::current())
            .map_err(|e| e.to_string())
            .and_then(|path| {
                if self.services.installed_version() != Some(plan.from_version) {
                    return Err("installed version differs from rollback release".into());
                }
                let previous = self
                    .verifier
                    .verify_package(&path, &pin)
                    .map_err(|e| e.to_string())?;
                if let Some(scope) = plan.recovery_scope {
                    candidate.recovery_msi(plan.to_version, plan.rollback_manifest.arch)?;
                    let prior =
                        previous.recovery_msi(plan.from_version, plan.rollback_manifest.arch)?;
                    if !self.services.matches_installed_msi(prior)
                        || scope.arch != prior.arch
                        || scope.destination != (&plan.rollback_manifest).into()
                        || scope.source.version != plan.to_version
                        || scope.source.sha256 != plan.expected_sha256
                        || scope.source.sha512 != plan.expected_sha512
                        || plan.rollout.is_none()
                    {
                        return Err(
                            "installed release or transaction differs from recovery plan".into(),
                        );
                    }
                }
                plan.recovery_scope
                    .map(|_| palisade_proto::pki::unlock::random_nonce())
                    .transpose()
                    .map_err(|_| "cannot generate local recovery journal identity".to_owned())
            });
        let recovery_instance = match rollback_ready {
            Ok(instance) => instance,
            Err(reason) => {
                return self.finish_failed(
                    plan,
                    &history,
                    &journal,
                    started_at,
                    UpdateTimings {
                        total_ms: self.elapsed_ms(total_start),
                        download_ms: plan.download_ms,
                        ..UpdateTimings::default()
                    },
                    format!("rollback preflight failed: {reason}"),
                );
            }
        };

        // 2. Run pre_update hooks before mutating service or store.
        let hook_ctx = HookContext {
            from_version: plan.from_version,
            to_version: plan.to_version,
            data_dir: plan.data_dir.clone(),
            package_path: plan.staged_msi.clone(),
            is_downgrade: plan.to_version < plan.from_version,
            now: started_at,
        };
        if let Err(hook_err) = self.hooks.run_pre_update(&hook_ctx) {
            return self.finish_failed(
                plan,
                &history,
                &journal,
                started_at,
                UpdateTimings {
                    total_ms: self.elapsed_ms(total_start),
                    download_ms: plan.download_ms,
                    ..UpdateTimings::default()
                },
                hook_err.to_string(),
            );
        }

        // Staging recovery restarts N. Keep this phase until cold capture has completed.
        let mut tx = UpdateTransaction {
            recovery_instance,
            publisher_pin: Some(plan.publisher_pin()),
            recovery_scope: plan.recovery_scope,
            from_version: plan.from_version,
            to_version: plan.to_version,
            rollout: plan.rollout,
            staged_msi: plan.staged_msi.clone(),
            rollback_manifest: Some(plan.rollback_manifest.clone()),
            package_sha256: plan.expected_sha256,
            started_at,
            commit_timeout_secs: Some(plan.commit_timeout_secs),
            phase: TransactionPhase::Staging,
        };
        if let Err(e) = journal.save(&tx) {
            let _ = self.hooks.run_post_update(&hook_ctx, HookOutcome::Failed);
            return self.finish_failed(
                plan,
                &history,
                &journal,
                started_at,
                UpdateTimings {
                    total_ms: self.elapsed_ms(total_start),
                    download_ms: plan.download_ms,
                    ..UpdateTimings::default()
                },
                format!("cannot write update journal: {e}"),
            );
        }
        let install_start = self.clock.monotonic().0;
        if let Some(token_path) = &plan.unlock_token_file {
            let token_result = read_and_wipe_token(token_path);
            match token_result {
                Ok(token) if !token.is_empty() => {
                    if let Err(e) = self.services.unlock_for_update(&token) {
                        let _ = self.hooks.run_post_update(&hook_ctx, HookOutcome::Failed);
                        return self.finish_failed(
                            plan,
                            &history,
                            &journal,
                            started_at,
                            UpdateTimings {
                                total_ms: self.elapsed_ms(total_start),
                                download_ms: plan.download_ms,
                                install_ms: self.elapsed_ms(install_start),
                                commit_ms: 0,
                            },
                            format!("tamper unlock failed: {e}"),
                        );
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    let _ = self.hooks.run_post_update(&hook_ctx, HookOutcome::Failed);
                    return self.finish_failed(
                        plan,
                        &history,
                        &journal,
                        started_at,
                        UpdateTimings {
                            total_ms: self.elapsed_ms(total_start),
                            download_ms: plan.download_ms,
                            install_ms: self.elapsed_ms(install_start),
                            commit_ms: 0,
                        },
                        format!("cannot read tamper unlock token: {e}"),
                    );
                }
            }
        }

        // Journal Installing only after every writer has stopped and the full
        // snapshot is published. Any earlier interruption leaves N's store intact.
        let prepare = self.stop_writers().and_then(|()| {
            cache
                .capture(
                    plan.from_version,
                    self.now_ts(),
                    self.installed_spool.as_deref(),
                )
                .map_err(|e| format!("cannot snapshot pre-update store: {e}"))?;
            tx.phase = TransactionPhase::Installing;
            journal
                .save(&tx)
                .map_err(|e| format!("cannot journal install: {e}"))
        });
        if let Err(e) = prepare {
            let _ = self
                .services
                .start_service(AGENT_SERVICE, self.service_timeout);
            let _ = self
                .services
                .start_service(WATCHDOG_SERVICE, self.service_timeout);
            let _ = self.hooks.run_post_update(&hook_ctx, HookOutcome::Failed);
            return self.finish_failed(
                plan,
                &history,
                &journal,
                started_at,
                UpdateTimings {
                    total_ms: self.elapsed_ms(total_start),
                    download_ms: plan.download_ms,
                    install_ms: self.elapsed_ms(install_start),
                    commit_ms: 0,
                },
                e,
            );
        }

        // Run msiexec under watchdog timeout.
        let msi_timeout = Duration::from_secs(u64::from(plan.msi_timeout_secs.max(1)));
        let msi_result = self
            .msi
            .run_msi(&plan.staged_msi, plan.install_mode, msi_timeout);
        let install_ms = self.elapsed_ms(install_start);

        let reboot_required = match msi_result {
            Ok(MsiExitCode::Success) => false,
            Ok(MsiExitCode::RebootRequired) => true,
            Ok(code) => {
                return self.rollback_and_finish(
                    &mut tx,
                    &cache,
                    &journal,
                    &history,
                    &hook_ctx,
                    total_start,
                    plan.download_ms,
                    install_ms,
                    code.to_string(),
                );
            }
            Err(e) => {
                return self.rollback_and_finish(
                    &mut tx,
                    &cache,
                    &journal,
                    &history,
                    &hook_ctx,
                    total_start,
                    plan.download_ms,
                    install_ms,
                    format!("msiexec launch failed: {e}"),
                );
            }
        };

        // 6. Start the new service and enter health-verified commit window.
        if let Err(e) = self
            .services
            .start_service(AGENT_SERVICE, self.service_timeout)
        {
            return self.rollback_and_finish(
                &mut tx,
                &cache,
                &journal,
                &history,
                &hook_ctx,
                total_start,
                plan.download_ms,
                install_ms,
                format!("new {AGENT_SERVICE} failed to start: {e}"),
            );
        }
        let _ = self
            .services
            .start_service(WATCHDOG_SERVICE, self.service_timeout);

        let installed_at = self.now_ts();
        let commit_start = self.clock.monotonic().0;
        let window = CommitWindow {
            installed_at,
            timeout_secs: plan.commit_timeout_secs,
        };
        let deadline = self.commit_deadline(window);
        tx.phase = TransactionPhase::VerifyingCommit {
            installed_at,
            commit_timeout_secs: plan.commit_timeout_secs,
        };

        // Publish the request before accepting any candidate evidence.
        let decision = journal
            .save(&tx)
            .map_err(|e| format!("cannot journal commit window: {e}"))
            .and_then(|()| self.await_commit(plan.to_version, window, installed_at, deadline))
            .and_then(|()| {
                tx.phase = TransactionPhase::Committed;
                journal
                    .save(&tx)
                    .map_err(|e| format!("cannot journal healthy commit: {e}"))
            });
        match decision {
            Ok(()) => {
                let commit_ms = self.elapsed_ms(commit_start);
                let total_ms = self.elapsed_ms(total_start);
                let timings = UpdateTimings {
                    total_ms,
                    download_ms: plan.download_ms,
                    install_ms,
                    commit_ms,
                };
                self.clean_committed(&cache, &tx);
                let _ = journal.clear();

                let finished_at = self.now_ts();
                let summary = format!("committed: {}", timings.summary());
                let _ = history.record(
                    LocalUpdateRecord {
                        from_version: plan.from_version,
                        to_version: plan.to_version,
                        state: UpdateState::Succeeded,
                        source: UpdateSource::SelfUpdate,
                        started_at,
                        finished_at,
                        timings,
                        rollout: plan.rollout,
                        package_sha256: Some(plan.expected_sha256),
                        reason: Some(summary.clone()),
                    },
                    Some(UpdateReport {
                        version: plan.to_version,
                        state: UpdateState::Succeeded,
                        reason: clip_reason(&summary),
                    }),
                );
                let _ = self
                    .hooks
                    .run_post_update(&hook_ctx, HookOutcome::Committed);
                HelperOutcome {
                    state: UpdateState::Succeeded,
                    active_version: plan.to_version,
                    reboot_required,
                    timings,
                    reason: None,
                    event: UpdateEvent::UpdateSucceeded {
                        from_version: plan.from_version,
                        to_version: plan.to_version,
                        timings,
                        package_sha256: Some(plan.expected_sha256),
                        at: finished_at,
                    },
                }
            }
            Err(missing) => self.rollback_and_finish(
                &mut tx,
                &cache,
                &journal,
                &history,
                &hook_ctx,
                total_start,
                plan.download_ms,
                install_ms,
                format!("commit timed out: {missing}"),
            ),
        }
    }

    /// Recovers from an interrupted update (such as power loss or unexpected
    /// reboot at any transaction phase), converging the host to either a
    /// healthy `N+1` or a restored `N`. An incomplete store restore retains
    /// its journal so a subsequent recovery can safely finish before N opens it.
    ///
    /// Returns `Ok(None)` if no incomplete update transaction exists.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the transaction journal cannot be read.
    pub fn recover_interrupted(
        &mut self,
        data_dir: &Path,
        msi_timeout: Duration,
    ) -> io::Result<Option<HelperOutcome>> {
        let journal = TransactionJournal::in_dir(data_dir);
        let _owner = journal.lock()?;
        let Some(mut tx) = journal.load()? else {
            return Ok(None);
        };
        if tx.is_terminal() {
            if matches!(tx.phase, TransactionPhase::Committed) {
                // Resumed cleanup may encounter a reused staging name.
                let cache = RollbackCache::new(data_dir);
                if file_digests(&tx.staged_msi).is_ok_and(|d| d.sha256 == tx.package_sha256) {
                    self.clean_committed(&cache, &tx);
                } else {
                    let _ = cache.clear_snapshot();
                }
            }
            let _ = journal.clear();
            return Ok(None);
        }

        let total_start = self.clock.monotonic().0;
        let cache = RollbackCache::new(data_dir);
        let history = UpdateHistoryStore::in_dir(data_dir);
        let hook_ctx = HookContext {
            from_version: tx.from_version,
            to_version: tx.to_version,
            data_dir: data_dir.to_path_buf(),
            package_path: tx.staged_msi.clone(),
            is_downgrade: tx.to_version < tx.from_version,
            now: self.now_ts(),
        };

        let outcome = match tx.phase.clone() {
            TransactionPhase::Staging | TransactionPhase::Snapshotted => {
                // Installation never began. N may have stopped for cold capture: clean up
                // and make sure N is running.
                let _ = fs::remove_file(&tx.staged_msi);
                let _ = cache.clear_snapshot();
                if !self.services.is_running(AGENT_SERVICE).unwrap_or(false) {
                    let _ = self
                        .services
                        .start_service(AGENT_SERVICE, self.service_timeout);
                }
                let _ = self
                    .services
                    .start_service(WATCHDOG_SERVICE, self.service_timeout);
                let finished_at = self.now_ts();
                let timings = UpdateTimings {
                    total_ms: self.elapsed_ms(total_start),
                    ..UpdateTimings::default()
                };
                let reason =
                    "recovered after power loss before install; stayed on previous version"
                        .to_owned();
                tx.phase = TransactionPhase::Failed {
                    reason: reason.clone(),
                };
                let _ = journal.save(&tx);
                let _ = journal.clear();
                let _ = history.record(
                    LocalUpdateRecord {
                        from_version: tx.from_version,
                        to_version: tx.to_version,
                        state: UpdateState::Failed,
                        source: UpdateSource::SelfUpdate,
                        started_at: tx.started_at,
                        finished_at,
                        timings,
                        rollout: tx.rollout,
                        package_sha256: Some(tx.package_sha256),
                        reason: Some(reason.clone()),
                    },
                    Some(UpdateReport {
                        version: tx.to_version,
                        state: UpdateState::Failed,
                        reason: clip_reason(&reason),
                    }),
                );
                let _ = self.hooks.run_post_update(&hook_ctx, HookOutcome::Failed);
                HelperOutcome {
                    state: UpdateState::Failed,
                    active_version: tx.from_version,
                    reboot_required: false,
                    timings,
                    reason: Some(reason.clone()),
                    event: UpdateEvent::UpdateFailed {
                        from_version: tx.from_version,
                        to_version: tx.to_version,
                        timings,
                        reason,
                        at: finished_at,
                    },
                }
            }
            TransactionPhase::StoppingService
            | TransactionPhase::Installing
            | TransactionPhase::VerifyingCommit { .. } => {
                // With no verification record yet, only a journal carrying the signed
                // timeout can open a window. Persist it before starting or probing.
                let window = if self.services.installed_version() != Some(tx.to_version) {
                    None
                } else if let Some(window) = tx.commit_window() {
                    Some(window)
                } else if let Some(timeout_secs) = tx.commit_timeout_secs {
                    // MSI completed before its completion time was journaled. Bound the
                    // remaining budget by the durable transaction start, and require
                    // fresh evidence from recovery. Round down to whole journal seconds.
                    let recovered_at = self.now_ts();
                    let remaining = CommitWindow {
                        installed_at: tx.started_at,
                        timeout_secs,
                    }
                    .remaining(recovered_at);
                    tx.phase = TransactionPhase::VerifyingCommit {
                        installed_at: recovered_at,
                        commit_timeout_secs: u32::try_from(remaining.as_secs()).unwrap_or(0),
                    };
                    journal.save(&tx)?;
                    tx.commit_window()
                } else {
                    None
                };
                if let Some(window) = window.filter(|w| !w.remaining(self.now_ts()).is_zero()) {
                    let deadline = self.commit_deadline(window);
                    let mut evidence_since = window.installed_at;
                    if !self.services.is_running(AGENT_SERVICE).unwrap_or(false) {
                        // The stopped instance's snapshot and check-in cannot prove the new one.
                        evidence_since = self.now_ts().max(evidence_since);
                        let _ = self
                            .services
                            .start_service(AGENT_SERVICE, self.service_timeout);
                    }
                    let _ = self
                        .services
                        .start_service(WATCHDOG_SERVICE, self.service_timeout);
                    if self
                        .await_commit(tx.to_version, window, evidence_since, deadline)
                        .is_ok()
                    {
                        let timings = UpdateTimings {
                            total_ms: self.elapsed_ms(total_start),
                            commit_ms: u64::try_from(
                                (self.now_ts().unix_micros() - window.installed_at.unix_micros())
                                    / 1_000,
                            )
                            .unwrap_or(0),
                            ..UpdateTimings::default()
                        };
                        tx.phase = TransactionPhase::Committed;
                        journal.save(&tx)?;
                        self.clean_committed(&cache, &tx);
                        let _ = journal.clear();
                        let finished_at = self.now_ts();
                        let summary =
                            format!("committed after power-loss recovery: {}", timings.summary());
                        let _ = history.record(
                            LocalUpdateRecord {
                                from_version: tx.from_version,
                                to_version: tx.to_version,
                                state: UpdateState::Succeeded,
                                source: UpdateSource::SelfUpdate,
                                started_at: tx.started_at,
                                finished_at,
                                timings,
                                rollout: tx.rollout,
                                package_sha256: Some(tx.package_sha256),
                                reason: Some(summary.clone()),
                            },
                            Some(UpdateReport {
                                version: tx.to_version,
                                state: UpdateState::Succeeded,
                                reason: clip_reason(&summary),
                            }),
                        );
                        let _ = self
                            .hooks
                            .run_post_update(&hook_ctx, HookOutcome::Committed);
                        return Ok(Some(HelperOutcome {
                            state: UpdateState::Succeeded,
                            active_version: tx.to_version,
                            reboot_required: false,
                            timings,
                            reason: None,
                            event: UpdateEvent::UpdateSucceeded {
                                from_version: tx.from_version,
                                to_version: tx.to_version,
                                timings,
                                package_sha256: Some(tx.package_sha256),
                                at: finished_at,
                            },
                        }));
                    }
                }
                // Either N+1 was not cleanly installed or failed health checks: roll back to N.
                self.rollback_with_timeout(
                    &mut tx,
                    &cache,
                    &journal,
                    &history,
                    &hook_ctx,
                    total_start,
                    0,
                    0,
                    "recovered after power loss during update".to_owned(),
                    msi_timeout,
                )
            }
            TransactionPhase::RollingBack { reason }
            | TransactionPhase::RestoringStore { reason }
            | TransactionPhase::StoreRestored { reason } => self.rollback_with_timeout(
                &mut tx,
                &cache,
                &journal,
                &history,
                &hook_ctx,
                total_start,
                0,
                0,
                reason,
                msi_timeout,
            ),
            TransactionPhase::Committed
            | TransactionPhase::RolledBack { .. }
            | TransactionPhase::Failed { .. } => {
                let _ = journal.clear();
                return Ok(None);
            }
        };

        if outcome.state == UpdateState::Failed && !tx.is_terminal() {
            return Err(io::Error::other(
                outcome
                    .reason
                    .unwrap_or_else(|| "incomplete rollback".into()),
            ));
        }
        Ok(Some(outcome))
    }

    // A crash before this point still has the old store snapshot. A crash
    // during cleanup has a durable Committed decision and can repeat cleanup.
    fn clean_committed(&self, cache: &RollbackCache, tx: &UpdateTransaction) {
        if tx.staged_msi.is_file() {
            let _ = cache.cache_previous_msi(
                tx.to_version,
                &tx.staged_msi,
                tx.package_sha256,
                self.now_ts(),
            );
            let _ = fs::remove_file(&tx.staged_msi);
        }
        let _ = cache.clear_snapshot();
    }

    fn commit_deadline(&self, window: CommitWindow) -> u64 {
        let remaining = window.remaining(self.now_ts());
        self.clock
            .monotonic()
            .0
            .saturating_add(u64::try_from(remaining.as_micros()).unwrap_or(u64::MAX))
    }

    fn await_commit(
        &mut self,
        expected_version: AgentVersion,
        window: CommitWindow,
        evidence_since: Timestamp,
        deadline: u64,
    ) -> Result<(), String> {
        let remaining = |this: &Self| {
            Duration::from_micros(deadline.saturating_sub(this.clock.monotonic().0))
                .min(window.remaining(this.now_ts()))
        };
        let mut health = Health::default();
        loop {
            if !remaining(self).is_zero() {
                health = self.probe.probe(expected_version, evidence_since);
                if health.ok() && !remaining(self).is_zero() {
                    return Ok(());
                }
            }
            let left = remaining(self);
            if left.is_zero() {
                if health.ok() {
                    return Err("commit window expired".into());
                }
                let missing = [
                    (!health.running).then_some("not running"),
                    (!health.checked_in).then_some("no check-in"),
                    (!health.self_tests).then_some("self-tests failed"),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(", ");
                return Err(missing);
            }
            self.waiter.sleep(left.min(self.commit_poll));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_and_finish(
        &mut self,
        tx: &mut UpdateTransaction,
        cache: &RollbackCache,
        journal: &TransactionJournal,
        history: &UpdateHistoryStore,
        hook_ctx: &HookContext,
        total_start: u64,
        download_ms: u64,
        install_ms: u64,
        reason: String,
    ) -> HelperOutcome {
        self.rollback_with_timeout(
            tx,
            cache,
            journal,
            history,
            hook_ctx,
            total_start,
            download_ms,
            install_ms,
            reason,
            DEFAULT_MSI_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_with_timeout(
        &mut self,
        tx: &mut UpdateTransaction,
        cache: &RollbackCache,
        journal: &TransactionJournal,
        history: &UpdateHistoryStore,
        hook_ctx: &HookContext,
        total_start: u64,
        download_ms: u64,
        install_ms: u64,
        reason: String,
        msi_timeout: Duration,
    ) -> HelperOutcome {
        let rollback_start = self.clock.monotonic().0;
        let result = self.resume_rollback(tx, cache, journal, &reason, msi_timeout);
        let commit_ms = self.elapsed_ms(rollback_start);
        let total_ms = self.elapsed_ms(total_start);
        let timings = UpdateTimings {
            total_ms,
            download_ms,
            install_ms,
            commit_ms,
        };
        let finished_at = self.now_ts();

        let (state, active_version, detail, event, hook_outcome) = match result {
            Ok(()) => {
                let _ = fs::remove_file(&tx.staged_msi);
                let detail = format!("{reason}; rolled back cleanly ({})", timings.summary());
                tx.phase = TransactionPhase::RolledBack {
                    reason: detail.clone(),
                };
                let _ = journal.save(tx);
                let _ = journal.clear();
                let event = UpdateEvent::UpdateRolledBack {
                    from_version: tx.from_version,
                    to_version: tx.to_version,
                    timings,
                    reason: detail.clone(),
                    at: finished_at,
                };
                (
                    UpdateState::RolledBack,
                    tx.from_version,
                    detail,
                    event,
                    HookOutcome::RolledBack,
                )
            }
            Err(e) => {
                // Keep the durable phase, package, verified snapshot and displaced originals for retry.
                let detail = format!("{reason}; rollback incomplete: {e} ({})", timings.summary());
                let event = UpdateEvent::UpdateFailed {
                    from_version: tx.from_version,
                    to_version: tx.to_version,
                    timings,
                    reason: detail.clone(),
                    at: finished_at,
                };
                (
                    UpdateState::Failed,
                    self.services.installed_version().unwrap_or(tx.from_version),
                    detail,
                    event,
                    HookOutcome::Failed,
                )
            }
        };
        let _ = history.record(
            LocalUpdateRecord {
                from_version: tx.from_version,
                to_version: tx.to_version,
                state,
                source: UpdateSource::SelfUpdate,
                started_at: tx.started_at,
                finished_at,
                timings,
                rollout: tx.rollout,
                package_sha256: Some(tx.package_sha256),
                reason: Some(detail.clone()),
            },
            Some(UpdateReport {
                version: tx.to_version,
                state,
                reason: clip_reason(&detail),
            }),
        );
        let _ = self.hooks.run_post_update(hook_ctx, hook_outcome);
        HelperOutcome {
            state,
            active_version,
            reboot_required: false,
            timings,
            reason: Some(detail),
            event,
        }
    }

    fn resume_rollback(
        &mut self,
        tx: &mut UpdateTransaction,
        cache: &RollbackCache,
        journal: &TransactionJournal,
        reason: &str,
        msi_timeout: Duration,
    ) -> Result<(), String> {
        if !matches!(
            tx.phase,
            TransactionPhase::RestoringStore { .. } | TransactionPhase::StoreRestored { .. }
        ) {
            tx.phase = TransactionPhase::RollingBack {
                reason: reason.into(),
            };
            journal.save(tx).map_err(|e| e.to_string())?;
            self.restore_previous_msi(tx, cache, msi_timeout)?;
            tx.phase = TransactionPhase::RestoringStore {
                reason: reason.into(),
            };
            journal.save(tx).map_err(|e| e.to_string())?;
        }
        if matches!(tx.phase, TransactionPhase::RestoringStore { .. }) {
            // Re-establish quiescence, including legacy installs and interrupted restores.
            self.stop_writers()?;
            cache
                .restore(self.installed_spool.as_deref(), Some(tx.from_version))
                .map_err(|e| format!("store snapshot restore failed: {e}"))?;
            tx.phase = TransactionPhase::StoreRestored {
                reason: reason.into(),
            };
            journal.save(tx).map_err(|e| e.to_string())?;
        }
        self.services
            .start_service(AGENT_SERVICE, self.service_timeout)?;
        let _ = self
            .services
            .start_service(WATCHDOG_SERVICE, self.service_timeout);
        Ok(())
    }

    fn restore_previous_msi(
        &mut self,
        tx: &UpdateTransaction,
        cache: &RollbackCache,
        timeout: Duration,
    ) -> Result<(), String> {
        let Some(manifest) = &tx.rollback_manifest else {
            return if tx.recovery_scope.is_none()
                && self.services.installed_version() == Some(tx.from_version)
            {
                Ok(())
            } else {
                Err("missing verified rollback release in journal".into())
            };
        };

        // The child verifier and Windows Installer must see the same bytes.
        // Keep both files read-only until msiexec exits.
        #[cfg(windows)]
        let _packages = if tx.recovery_scope.is_some() {
            use std::os::windows::fs::OpenOptionsExt;
            let mut read = fs::OpenOptions::new();
            read.read(true)
                .share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
            Some((
                read.open(&tx.staged_msi).map_err(|e| e.to_string())?,
                read.open(cache.previous_msi_path())
                    .map_err(|e| e.to_string())?,
            ))
        } else {
            None
        };
        let path = cache
            .verified_previous(manifest, tx.from_version, Arch::current())
            .map_err(|e| format!("cached previous MSI invalid: {e}"))?;
        let (mode, expected) = if let Some(scope) = tx.recovery_scope {
            let pin = tx
                .publisher_pin
                .as_ref()
                .filter(|p| p.require_sha2 && p.is_configured())
                .ok_or("unsupported recovery: missing journal publisher pin")?;
            let verified = self
                .verifier
                .verify_package(&path, pin)
                .map_err(|e| e.to_string())?;
            let prior = verified.recovery_msi(tx.from_version, manifest.arch)?;
            if self.services.matches_installed_msi(prior) {
                // MSI never replaced N, or completed just before a crash.
                return Ok(());
            }
            super::recovery::authorize(
                cache.data_dir(),
                scope.transaction,
                false,
                &path,
                &self.services,
                &self.verifier,
            )?;
            (
                MsiInstallMode::Recovery(scope.transaction),
                Some(prior.clone()),
            )
        } else {
            match self.services.installed_version() {
                Some(installed) if installed == tx.from_version => return Ok(()),
                Some(installed) if installed < tx.from_version => (MsiInstallMode::Reinstall, None),
                _ => return Err("unsupported recovery: cannot downgrade without a scoped journal and verified installed candidate".into()),
            }
        };
        self.stop_writers()?;
        let code = self.msi.run_msi(&path, mode, timeout)?;
        if !code.is_success() {
            return Err(format!("previous MSI {code}"));
        }
        if expected.is_some_and(|msi| !self.services.matches_installed_msi(&msi)) {
            return Err(
                "rollback MSI finished without registering the verified prior release".into(),
            );
        }
        Ok(())
    }

    fn finish_failed(
        &self,
        plan: &HelperPlan,
        history: &UpdateHistoryStore,
        journal: &TransactionJournal,
        started_at: Timestamp,
        timings: UpdateTimings,
        reason: String,
    ) -> HelperOutcome {
        let _ = journal.clear();
        let finished_at = self.now_ts();
        let full_reason = format!("{reason} ({})", timings.summary());
        let _ = history.record(
            LocalUpdateRecord {
                from_version: plan.from_version,
                to_version: plan.to_version,
                state: UpdateState::Failed,
                source: UpdateSource::SelfUpdate,
                started_at,
                finished_at,
                timings,
                rollout: plan.rollout,
                package_sha256: Some(plan.expected_sha256),
                reason: Some(full_reason.clone()),
            },
            Some(UpdateReport {
                version: plan.to_version,
                state: UpdateState::Failed,
                reason: clip_reason(&full_reason),
            }),
        );
        Self::failed_outcome(plan, timings, full_reason, finished_at)
    }

    fn failed_outcome(
        plan: &HelperPlan,
        timings: UpdateTimings,
        full_reason: String,
        finished_at: Timestamp,
    ) -> HelperOutcome {
        HelperOutcome {
            state: UpdateState::Failed,
            active_version: plan.from_version,
            reboot_required: false,
            timings,
            reason: Some(full_reason.clone()),
            event: UpdateEvent::UpdateFailed {
                from_version: plan.from_version,
                to_version: plan.to_version,
                timings,
                reason: full_reason,
                at: finished_at,
            },
        }
    }
}

fn read_and_wipe_token(path: &Path) -> io::Result<String> {
    let raw = fs::read_to_string(path)?;
    // Overwrite and remove the token file immediately after reading.
    let zeros = vec![b'0'; raw.len()];
    let _ = fs::write(path, zeros);
    let _ = fs::remove_file(path);
    Ok(raw.trim().to_owned())
}

/// File written on every authenticated check-in so `palisade-updater` can
/// verify that the newly installed agent checked in after `installed_at`.
pub const CHECKIN_MARKER_FILE: &str = "last-checkin.json";

#[derive(Serialize, Deserialize)]
struct CheckInMarker {
    version: AgentVersion,
    at: Timestamp,
}

/// Records an authenticated check-in marker in `<data_dir>/update/last-checkin.json`.
pub fn record_checkin_marker(data_dir: &Path, version: AgentVersion, at: Timestamp) {
    let path = data_dir.join("update").join(CHECKIN_MARKER_FILE);
    if let Ok(bytes) = serde_json::to_vec(&CheckInMarker { version, at }) {
        let _ = write_atomic(&path, &bytes);
    }
}

/// Returns whether `version` has recorded an authenticated check-in at or after `since`.
#[must_use]
pub fn has_checked_in_since(data_dir: &Path, version: AgentVersion, since: Timestamp) -> bool {
    has_checked_in_between(data_dir, version, since, Timestamp::MAX)
}

pub(super) fn has_checked_in_between(
    data_dir: &Path,
    version: AgentVersion,
    since: Timestamp,
    now: Timestamp,
) -> bool {
    fs::read(data_dir.join("update").join(CHECKIN_MARKER_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<CheckInMarker>(&b).ok())
        .is_some_and(|m| m.version == version && (since..=now).contains(&m.at))
}

/// A fresh snapshot must carry fresh, explicit results for all three candidate checks.
#[cfg(any(windows, test))]
pub(crate) fn passes_candidate_checks(
    snapshot: &crate::health::Snapshot,
    version: AgentVersion,
    installed_at: Timestamp,
    now: Timestamp,
) -> bool {
    use palisade_proto::comms::health::{AgentStatus, CheckStatus};
    let detail = &snapshot.detail;
    let Some(tests) = &detail.selftest else {
        return false;
    };
    snapshot.agent_version == version.to_string()
        && (installed_at..=now).contains(&snapshot.written_at)
        && (installed_at..=snapshot.written_at).contains(&tests.ran_at)
        && now.unix_micros() - tests.ran_at.unix_micros() < 120_000_000
        && detail.state == AgentStatus::Running
        && detail
            .subsystems
            .iter()
            .any(|row| row.name.as_str() == crate::telemetry::NAME && row.status == CheckStatus::Ok)
        && detail
            .subsystems
            .iter()
            .all(|row| row.status != CheckStatus::Fail)
        && ["etw_liveness", "policy_vectors", "spool_rw"]
            .iter()
            .all(|&name| {
                let mut rows = tests.checks.iter().filter(|row| row.name.as_str() == name);
                rows.next().is_some_and(|row| row.status == CheckStatus::Ok)
                    && rows.next().is_none()
            })
}
