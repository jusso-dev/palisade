//! The agent side of a self-service install (#145).
//!
//! [`SelfServiceInstaller::install`] runs the install flow for a
//! `CatalogueInstall{item_id}` request from the tray:
//!
//! 1. Ask the server for a grant, which checks visibility, approval and
//!    seats. When the server cannot be reached, fall back to a cached
//!    offline entitlement, only for items marked `offline_allowed`.
//! 2. Check the grant itself: an installing source must carry a SHA-256
//!    pin, URLs must be HTTPS, and the trust scope must be bounded.
//! 3. Download the installer into a SYSTEM-owned staging folder, hashing
//!    it as it streams. A mismatch deletes the file, raises a tamper alert
//!    and fails the install: it never runs.
//! 4. Apply the grant: the item's application rules as an overlay, and/or
//!    an install window bound to the staged installer's process tree (#9
//!    chained origin). Never a blanket allow.
//! 5. Run the installer, reporting progress.
//! 6. Close the install window (whatever happened) and evaluate the
//!    detection rule.
//! 7. Report success or failure to the server.
//!
//! [`SelfServiceInstaller::uninstall`] runs the item's uninstall command
//! and reports success only once the detection rule no longer matches.
//!
//! Every OS and network interaction goes through a trait, so the flow is
//! tested with fakes on every platform.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::detect::{Detection, DetectionHost, DetectionRule, evaluate};

/// Largest installer accepted (4 GiB).
pub const MAX_INSTALLER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Longest install window the agent will open (4 hours).
pub const MAX_WINDOW_SECS: u32 = 4 * 60 * 60;
/// Installer exit codes that mean success (0, and the Windows Installer
/// "restart required" and "restart initiated" codes).
pub const SUCCESS_EXIT_CODES: &[i32] = &[0, 3010, 1641];
/// Streaming buffer size.
const CHUNK: usize = 64 * 1024;

/// Where the installer comes from. Matches the server's `install_source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InstallSource {
    /// A blob served by the management server.
    Uploaded {
        /// Server-side blob identifier.
        blob_id: String,
        /// File name.
        file_name: String,
        /// SHA-256 pin.
        sha256: String,
    },
    /// An HTTPS download.
    Url {
        /// The HTTPS URL.
        url: String,
        /// File name.
        file_name: String,
        /// SHA-256 pin.
        sha256: String,
    },
    /// A package-manager manifest.
    PackageManager {
        /// Manifest identifier.
        manifest_id: String,
        /// Manifest version.
        version: String,
        /// SHA-256 pin of the resolved installer.
        sha256: String,
    },
    /// No install: run rights to an already-defined application.
    ExistingApplication {
        /// The application definition identifier.
        application_id: String,
    },
}

impl InstallSource {
    /// The pinned digest, if anything is installed.
    #[must_use]
    pub fn sha256(&self) -> Option<&str> {
        match self {
            Self::Uploaded { sha256, .. }
            | Self::Url { sha256, .. }
            | Self::PackageManager { sha256, .. } => Some(sha256),
            Self::ExistingApplication { .. } => None,
        }
    }

    /// The staged file name.
    #[must_use]
    pub fn file_name(&self) -> String {
        match self {
            Self::Uploaded { file_name, .. } | Self::Url { file_name, .. } => file_name.clone(),
            Self::PackageManager { manifest_id, .. } => format!("{manifest_id}.exe"),
            Self::ExistingApplication { .. } => String::new(),
        }
    }
}

/// Elevation for the installer or app (#12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Elevation {
    /// No elevation: the installer runs as the user.
    #[default]
    None,
    /// The installer runs elevated.
    InstallerOnly,
    /// The installed app is elevated for a duration.
    AppForDuration {
        /// Duration in seconds.
        duration_secs: u32,
    },
}

/// The trust the device applies for an install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantScope {
    /// Application rules granted to the device.
    #[serde(default)]
    pub application_rule_ids: Vec<String>,
    /// Install window length, if one is opened.
    #[serde(default)]
    pub install_window_secs: Option<u32>,
    /// The window covers only the installer's process tree.
    pub process_tree_only: bool,
}

/// A grant to install one item version, from the server or the offline
/// entitlement cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallGrant {
    /// Item identifier.
    pub item_id: String,
    /// Version.
    pub version: String,
    /// Where the installer comes from.
    pub install_source: InstallSource,
    /// Installer arguments.
    #[serde(default)]
    pub install_args: Vec<String>,
    /// Uninstall command line, if any.
    #[serde(default)]
    pub uninstall_command: Option<String>,
    /// Trust scope.
    pub scope: GrantScope,
    /// Elevation.
    #[serde(default)]
    pub elevation: Elevation,
    /// Detection rule.
    #[serde(default)]
    pub detection_rule: Option<DetectionRule>,
}

/// An offline entitlement from the policy bundle
/// (`catalogue.entitlements[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entitlement {
    /// The grant to apply.
    #[serde(flatten)]
    pub grant: InstallGrant,
    /// Device the entitlement is for.
    pub device_id: String,
    /// Unix seconds after which it is void.
    pub expires_at: i64,
}

/// The cached offline entitlements. Only `offline_allowed` items are ever
/// put in the bundle, so anything found here may install offline.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntitlementCache {
    entries: Vec<Entitlement>,
}

impl EntitlementCache {
    /// Replaces the cache with the bundle's entitlements.
    pub fn replace(&mut self, entries: Vec<Entitlement>) {
        self.entries = entries;
    }

    /// The live entitlement for `item_id` on `device_id`.
    #[must_use]
    pub fn find(&self, item_id: &str, device_id: &str, now: i64) -> Option<&InstallGrant> {
        self.entries
            .iter()
            .find(|e| e.grant.item_id == item_id && e.device_id == device_id && now < e.expires_at)
            .map(|e| &e.grant)
    }
}

/// The server's answer to an install request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerDecision {
    /// Go ahead with this grant.
    Granted(Box<InstallGrant>),
    /// An approval request was created.
    ApprovalRequired {
        /// The request.
        request_id: String,
    },
    /// No seats left.
    NoLicences {
        /// What to show the user.
        message: String,
    },
}

/// Why a server call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerError {
    /// The server cannot be reached: the offline cache may be used.
    Unreachable,
    /// The item is not visible or not installable for this device and
    /// user. Never falls back to the cache.
    Refused(String),
}

/// The install result reported to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum InstallResult {
    /// Installed and detected.
    Success,
    /// The installer did not match its pin.
    HashMismatch {
        /// The digest computed.
        actual_sha256: String,
    },
    /// Any other failure.
    Failure {
        /// What went wrong.
        reason: String,
    },
}

/// The management server, as the installer sees it.
pub trait CatalogueServer {
    /// Brokers an install for this device and user.
    ///
    /// # Errors
    ///
    /// [`ServerError`] when the server is unreachable or refuses.
    fn request_install(
        &self,
        item_id: &str,
        device_id: &str,
        user_id: &str,
    ) -> Result<ServerDecision, ServerError>;

    /// Reports an install result. Best effort: a failure is retried later
    /// by the caller's event pipeline.
    fn report_result(&self, grant: &InstallGrant, result: &InstallResult);

    /// Reports an uninstall.
    fn report_uninstall(&self, item_id: &str);
}

/// Fetches installer bytes.
pub trait Downloader {
    /// A stream of the installer's bytes.
    ///
    /// # Errors
    ///
    /// When the download cannot start.
    fn open(&self, source: &InstallSource) -> Result<Box<dyn Read + Send>, String>;
}

/// The install window to open: bound to one staged file, so only the
/// process created from it (and its children, through chained origin)
/// gain install trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowRequest {
    /// Item identifier.
    pub item_id: String,
    /// The staged installer.
    pub root_path: PathBuf,
    /// The staged installer's verified digest.
    pub root_sha256: String,
    /// Length in seconds.
    pub duration_secs: u32,
}

/// Applies and removes trust on the device.
pub trait GrantApplier {
    /// Adds exactly `rule_ids` to the device's rule overlay.
    ///
    /// # Errors
    ///
    /// When the overlay cannot be applied.
    fn apply_rule_overlay(&self, item_id: &str, rule_ids: &[String]) -> Result<(), String>;

    /// Opens an install window over one installer's process tree,
    /// returning a handle to close it with.
    ///
    /// # Errors
    ///
    /// When the window cannot be opened.
    fn open_install_window(&self, req: &WindowRequest) -> Result<u64, String>;

    /// Closes an install window early.
    fn close_install_window(&self, handle: u64);

    /// Removes the item's rule overlay (on uninstall).
    fn remove_rule_overlay(&self, item_id: &str);
}

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// Program.
    pub program: PathBuf,
    /// Arguments.
    pub args: Vec<String>,
    /// Run elevated (installer-only elevation, #12), instead of as the
    /// signed-in user.
    pub elevated: bool,
    /// For uninstall: the item's command line, verbatim. The runner splits
    /// it with the OS's rules.
    pub command_line: Option<String>,
}

/// Installer progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// Downloaded bytes so far.
    Downloading {
        /// Bytes so far.
        bytes: u64,
    },
    /// The installer verified against its pin.
    Verified,
    /// Trust applied.
    GrantApplied,
    /// The installer is running; percent if known.
    Installing {
        /// Percent complete, if the installer reports it.
        percent: Option<u8>,
    },
    /// Checking the detection rule.
    Detecting,
}

/// Runs installers.
pub trait InstallerRunner {
    /// Runs `launch` to completion, returning its exit code.
    ///
    /// # Errors
    ///
    /// When it cannot be started or waited for.
    fn run(&self, launch: &Launch, progress: &mut dyn FnMut(Progress)) -> Result<i32, String>;
}

/// Raises tamper alerts.
pub trait TamperSink {
    /// An installer did not match its pin.
    fn installer_hash_mismatch(&self, item_id: &str, expected: &str, actual: &str);
}

/// Why an install did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The server needs an approval first.
    ApprovalRequired(String),
    /// No seats left.
    NoLicences(String),
    /// Not visible, not entitled, or offline without an entitlement.
    NotEntitled(String),
    /// The grant is unsafe (missing pin, non-HTTPS URL, unbounded scope).
    UnsafeGrant(String),
    /// The download failed.
    Download(String),
    /// The installer did not match its pin; it was deleted and never run.
    Tampered {
        /// The pinned digest.
        expected: String,
        /// The computed digest.
        actual: String,
    },
    /// Trust could not be applied.
    Grant(String),
    /// The installer failed or exited with an error.
    Installer(String),
    /// The installer exited but the detection rule did not match.
    NotDetected(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApprovalRequired(id) => write!(f, "approval requested ({id})"),
            Self::NoLicences(m) => f.write_str(m),
            Self::NotEntitled(m) => write!(f, "not entitled: {m}"),
            Self::UnsafeGrant(m) => write!(f, "unsafe grant: {m}"),
            Self::Download(m) => write!(f, "download failed: {m}"),
            Self::Tampered { expected, actual } => write!(
                f,
                "installer hash mismatch (expected {expected}, got {actual}): install refused"
            ),
            Self::Grant(m) => write!(f, "cannot apply trust: {m}"),
            Self::Installer(m) => write!(f, "installer failed: {m}"),
            Self::NotDetected(m) => write!(f, "installed item not detected: {m}"),
        }
    }
}

impl std::error::Error for InstallError {}

/// A completed install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Item identifier.
    pub item_id: String,
    /// Version.
    pub version: String,
    /// Whether the offline entitlement was used.
    pub offline: bool,
    /// The installer's exit code (`None` for `existing_application`).
    pub exit_code: Option<i32>,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Checks a grant before acting on it. The server checks the same things
/// on publish; the agent checks again so a compromised or buggy server
/// response cannot widen trust.
///
/// # Errors
///
/// [`InstallError::UnsafeGrant`] naming the first problem.
pub fn check_grant(grant: &InstallGrant) -> Result<(), InstallError> {
    let unsafe_grant = |m: &str| Err(InstallError::UnsafeGrant(m.to_owned()));
    if let Some(sha) = grant.install_source.sha256()
        && !is_sha256_hex(sha)
    {
        return unsafe_grant("installer is not pinned to a SHA-256 digest");
    }
    if let InstallSource::Url { url, .. } = &grant.install_source {
        let https = url
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"));
        if !https {
            return unsafe_grant("installer URL is not HTTPS");
        }
    }
    let file = grant.install_source.file_name();
    if file.contains(['/', '\\', ':']) || file.starts_with('.') {
        return unsafe_grant("installer file name is not a bare name");
    }
    if !grant.scope.process_tree_only {
        return unsafe_grant("install window is not bound to the installer's process tree");
    }
    if grant.scope.application_rule_ids.is_empty() && grant.scope.install_window_secs.is_none() {
        return unsafe_grant("grant has neither application rules nor an install window");
    }
    if let Some(secs) = grant.scope.install_window_secs
        && (secs == 0 || secs > MAX_WINDOW_SECS)
    {
        return unsafe_grant("install window is out of range");
    }
    let installs = grant.install_source.sha256().is_some();
    if installs && grant.detection_rule.is_none() {
        return unsafe_grant("installing items need a detection rule");
    }
    if !installs && grant.scope.install_window_secs.is_some() {
        return unsafe_grant("existing_application items never open an install window");
    }
    Ok(())
}

/// Creates the staging folder: readable only by the service account. On
/// Windows it lives under the agent's data folder, whose ACL (SYSTEM and
/// Administrators only, #220) it inherits.
///
/// # Errors
///
/// When it cannot be created or is not a folder.
pub fn ensure_staging_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        match fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
        {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)?;
    }
    if fs::symlink_metadata(dir)?.is_dir() {
        Ok(())
    } else {
        Err(io::Error::other("staging path is not a folder"))
    }
}

/// Streams `src` into `dest`, hashing as it goes. Returns the digest and
/// byte count. `dest` must not exist. On any error the partial file is
/// removed.
///
/// # Errors
///
/// When reading or writing fails, or the stream exceeds `max_bytes`.
pub fn stage_and_hash(
    src: &mut dyn Read,
    dest: &Path,
    max_bytes: u64,
    progress: &mut dyn FnMut(Progress),
) -> io::Result<(String, u64)> {
    // Only a file this call created is ever removed on failure.
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;
    let result = (|| {
        let mut hasher = Sha256::new();
        let mut buf = vec![0_u8; CHUNK];
        let mut total = 0_u64;
        loop {
            let n = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let chunk = buf.get(..n).unwrap_or_default();
            total = total.saturating_add(n as u64);
            if total > max_bytes {
                return Err(io::Error::other("installer exceeds the size limit"));
            }
            hasher.update(chunk);
            out.write_all(chunk)?;
            progress(Progress::Downloading { bytes: total });
        }
        out.sync_all()?;
        Ok((hex(&hasher.finalize()), total))
    })();
    // Close before removing: Windows cannot delete an open file.
    drop(out);
    if result.is_err() {
        let _ = fs::remove_file(dest);
    }
    result
}

/// The launch for a staged installer: Windows Installer packages run
/// through `msiexec`, anything else directly.
#[must_use]
pub fn launch_for(staged: &Path, args: &[String], elevation: Elevation) -> Launch {
    let is_msi = staged
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("msi"));
    let elevated = matches!(elevation, Elevation::InstallerOnly);
    if is_msi {
        let mut a = vec![
            "/i".to_owned(),
            staged.display().to_string(),
            "/qn".to_owned(),
            "/norestart".to_owned(),
        ];
        a.extend(args.iter().cloned());
        Launch {
            program: PathBuf::from("msiexec.exe"),
            args: a,
            elevated,
            command_line: None,
        }
    } else {
        Launch {
            program: staged.to_path_buf(),
            args: args.to_vec(),
            elevated,
            command_line: None,
        }
    }
}

/// The self-service installer and its seams.
pub struct SelfServiceInstaller<'a> {
    /// The management server.
    pub server: &'a dyn CatalogueServer,
    /// Fetches installers.
    pub downloader: &'a dyn Downloader,
    /// Applies trust.
    pub grants: &'a dyn GrantApplier,
    /// Runs installers.
    pub runner: &'a dyn InstallerRunner,
    /// Evaluates detection rules.
    pub detection: &'a dyn DetectionHost,
    /// Raises tamper alerts.
    pub tamper: &'a dyn TamperSink,
    /// The SYSTEM-owned staging folder.
    pub staging_dir: PathBuf,
    /// Largest installer accepted.
    pub max_bytes: u64,
}

impl fmt::Debug for SelfServiceInstaller<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfServiceInstaller")
            .field("staging_dir", &self.staging_dir)
            .finish_non_exhaustive()
    }
}

/// Removes a staged file when dropped.
struct Staged(PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl SelfServiceInstaller<'_> {
    /// Installs `item_id` for `user_id` on `device_id`.
    ///
    /// # Errors
    ///
    /// [`InstallError`] for every way the install can stop. The server is
    /// told about failures after a grant (best effort).
    pub fn install(
        &self,
        item_id: &str,
        device_id: &str,
        user_id: &str,
        cache: &EntitlementCache,
        now: i64,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Installed, InstallError> {
        let (grant, offline) = match self.server.request_install(item_id, device_id, user_id) {
            Ok(ServerDecision::Granted(g)) => (*g, false),
            Ok(ServerDecision::ApprovalRequired { request_id }) => {
                return Err(InstallError::ApprovalRequired(request_id));
            }
            Ok(ServerDecision::NoLicences { message }) => {
                return Err(InstallError::NoLicences(message));
            }
            Err(ServerError::Refused(m)) => return Err(InstallError::NotEntitled(m)),
            Err(ServerError::Unreachable) => match cache.find(item_id, device_id, now) {
                Some(g) => (g.clone(), true),
                None => {
                    return Err(InstallError::NotEntitled(
                        "server unreachable and no offline entitlement".to_owned(),
                    ));
                }
            },
        };
        if grant.item_id != item_id {
            return Err(InstallError::UnsafeGrant(
                "grant is for a different item".to_owned(),
            ));
        }
        check_grant(&grant)?;
        let result = self.install_granted(&grant, progress);
        let report = match &result {
            Ok(_) => InstallResult::Success,
            Err(InstallError::Tampered { actual, .. }) => InstallResult::HashMismatch {
                actual_sha256: actual.clone(),
            },
            Err(e) => InstallResult::Failure {
                reason: e.to_string(),
            },
        };
        self.server.report_result(&grant, &report);
        result.map(|exit_code| Installed {
            item_id: grant.item_id.clone(),
            version: grant.version.clone(),
            offline,
            exit_code,
        })
    }

    fn install_granted(
        &self,
        grant: &InstallGrant,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Option<i32>, InstallError> {
        let Some(expected) = grant.install_source.sha256() else {
            // `existing_application`: just the rule overlay.
            self.grants
                .apply_rule_overlay(&grant.item_id, &grant.scope.application_rule_ids)
                .map_err(InstallError::Grant)?;
            progress(Progress::GrantApplied);
            return Ok(None);
        };

        // Download and verify before any trust is applied.
        ensure_staging_dir(&self.staging_dir).map_err(|e| InstallError::Download(e.to_string()))?;
        let item_dir = self.staging_dir.join(sanitise_component(&grant.item_id));
        ensure_staging_dir(&item_dir).map_err(|e| InstallError::Download(e.to_string()))?;
        let dest = item_dir.join(sanitise_component(&grant.install_source.file_name()));
        let _ = fs::remove_file(&dest);
        let mut stream = self
            .downloader
            .open(&grant.install_source)
            .map_err(InstallError::Download)?;
        let (actual, _) = stage_and_hash(stream.as_mut(), &dest, self.max_bytes, progress)
            .map_err(|e| InstallError::Download(e.to_string()))?;
        let staged = Staged(dest);
        if actual != expected {
            drop(staged);
            self.tamper
                .installer_hash_mismatch(&grant.item_id, expected, &actual);
            return Err(InstallError::Tampered {
                expected: expected.to_owned(),
                actual,
            });
        }
        progress(Progress::Verified);

        // Apply the scoped grant.
        if !grant.scope.application_rule_ids.is_empty() {
            self.grants
                .apply_rule_overlay(&grant.item_id, &grant.scope.application_rule_ids)
                .map_err(InstallError::Grant)?;
        }
        let window = match grant.scope.install_window_secs {
            Some(secs) => Some(
                self.grants
                    .open_install_window(&WindowRequest {
                        item_id: grant.item_id.clone(),
                        root_path: staged.0.clone(),
                        root_sha256: actual,
                        duration_secs: secs,
                    })
                    .map_err(InstallError::Grant)?,
            ),
            None => None,
        };
        progress(Progress::GrantApplied);

        // Run, then always close the window.
        let launch = launch_for(&staged.0, &grant.install_args, grant.elevation);
        progress(Progress::Installing { percent: None });
        let run = self.runner.run(&launch, progress);
        if let Some(h) = window {
            self.grants.close_install_window(h);
        }
        drop(staged);
        let code = run.map_err(InstallError::Installer)?;
        if !SUCCESS_EXIT_CODES.contains(&code) {
            return Err(InstallError::Installer(format!("exit code {code}")));
        }

        progress(Progress::Detecting);
        let rule = grant
            .detection_rule
            .as_ref()
            .ok_or_else(|| InstallError::NotDetected("no detection rule".to_owned()))?;
        match evaluate(rule, self.detection) {
            Detection::Installed => Ok(Some(code)),
            Detection::NotInstalled(why) => Err(InstallError::NotDetected(why)),
        }
    }

    /// Uninstalls an item with its uninstall command. Succeeds only when
    /// the detection rule no longer matches; the rule overlay is then
    /// removed and the server told.
    ///
    /// # Errors
    ///
    /// When the item has no uninstall command, the command fails, or the
    /// item is still detected.
    pub fn uninstall(
        &self,
        grant: &InstallGrant,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<(), InstallError> {
        let Some(cmd) = &grant.uninstall_command else {
            return Err(InstallError::Installer(
                "this item has no uninstall command".to_owned(),
            ));
        };
        let launch = Launch {
            program: PathBuf::new(),
            args: Vec::new(),
            elevated: matches!(grant.elevation, Elevation::InstallerOnly),
            command_line: Some(cmd.clone()),
        };
        let code = self
            .runner
            .run(&launch, progress)
            .map_err(InstallError::Installer)?;
        if !SUCCESS_EXIT_CODES.contains(&code) {
            return Err(InstallError::Installer(format!("exit code {code}")));
        }
        if let Some(rule) = &grant.detection_rule {
            progress(Progress::Detecting);
            if evaluate(rule, self.detection).is_installed() {
                return Err(InstallError::Installer(
                    "the item is still detected after uninstall".to_owned(),
                ));
            }
        }
        self.grants.remove_rule_overlay(&grant.item_id);
        self.server.report_uninstall(&grant.item_id);
        Ok(())
    }
}

/// A safe single path component: anything but `[A-Za-z0-9._-]` becomes
/// `_`, and leading dots are removed.
#[must_use]
pub fn sanitise_component(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .take(128)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        "_".to_owned()
    } else {
        trimmed.to_owned()
    }
}
