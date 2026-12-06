//! Direct and chained trusted-installer session tracking over [`ProcessTree`] (#114).
//!
//! Tracks active installer sessions keyed by PID-reuse-safe [`ProcessKey`],
//! supports Windows Installer (`MsiServer`) service handoffs in chained mode,
//! enforces `scope_paths`, re-checks the never-designate list as defense in depth,
//! and automatically degrades persistence to [`OriginPersistence::IndexOnly`] when
//! the optional kernel minifilter driver (`#110`) is absent.

use std::collections::BTreeMap;
use std::fmt;

use palisade_core::platform::{ProcessKey, UtcTime};
use palisade_fileid::fsctx::origin_ea::OriginPersistence;
use palisade_policy::trust::installer::{
    InstallerMode, InstallerValidationConfig, TrustedInstaller, is_never_designate,
    validate_trusted_installer,
};
use palisade_policy::trust::{basename, has_errors, path_under_scope};
use serde::{Deserialize, Serialize};

use crate::telemetry::tree::{ProcInfo, ProcessTree};

/// Maximum concurrent active installer sessions per endpoint (#114).
pub const MAX_CONCURRENT_SESSIONS: usize = 64;

/// Maximum files tagged by a single installer session (#114).
pub const MAX_TAGGED_FILES_PER_SESSION: u64 = 1_000_000;

/// Error returned when starting an installer session is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionStartError {
    /// Installer designation failed validation (e.g. never-designate process).
    InvalidDesignation(String),
    /// Concurrent active session cap ([`MAX_CONCURRENT_SESSIONS`]) reached.
    SessionLimitReached,
    /// Process did not satisfy the designation's `library_qualifier`.
    LibraryQualifierNotMet {
        /// Required module name.
        required_module: String,
    },
    /// Process did not satisfy the designation's `parent_qualifier`.
    ParentQualifierNotMet,
    /// Process did not satisfy the designation's `user_qualifier`.
    UserQualifierNotMet,
    /// Designation has already expired at `now`.
    DesignationExpired,
}

impl fmt::Display for SessionStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDesignation(r) => write!(f, "invalid installer designation: {r}"),
            Self::SessionLimitReached => {
                write!(
                    f,
                    "maximum concurrent installer sessions ({MAX_CONCURRENT_SESSIONS}) reached"
                )
            }
            Self::LibraryQualifierNotMet { required_module } => {
                write!(f, "required module `{required_module}` is not loaded")
            }
            Self::ParentQualifierNotMet => write!(f, "parent_qualifier not satisfied"),
            Self::UserQualifierNotMet => write!(f, "user_qualifier not satisfied"),
            Self::DesignationExpired => write!(f, "installer designation has expired"),
        }
    }
}

impl std::error::Error for SessionStartError {}

/// Active or recently concluded trusted-installer session (#114).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallerSession {
    /// Unique session identifier (e.g. UUIDv7).
    pub session_id: String,
    /// Originating [`TrustedInstaller::id`].
    pub installer_id: String,
    /// PID-reuse-safe key of the root installer process.
    pub root_key: ProcessKey,
    /// Direct or chained inheritance mode.
    pub mode: InstallerMode,
    /// Maximum descendant depth (`0` for direct).
    pub max_depth: u8,
    /// Optional destination folder restrictions.
    pub scope_paths: Vec<String>,
    /// UTC start timestamp.
    pub started_at: UtcTime,
    /// Optional UTC TTL deadline.
    pub expires_at: Option<UtcTime>,
    /// Initiating user SID, if known.
    pub initiating_user_sid: Option<String>,
    /// Correlated `MsiServer` (`msiexec /V`) processes handed off in chained mode.
    pub msi_server_keys: Vec<ProcessKey>,
    /// Number of files tagged during this session.
    pub tagged_files: u64,
    /// Persistence tier (`Ea` when driver is present, `IndexOnly` fallback when absent).
    pub persistence: OriginPersistence,
}

/// Summary emitted when an installer session ends (#114 `log_level = summary`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: String,
    /// Originating installer designation ID.
    pub installer_id: String,
    /// Inheritance mode.
    pub mode: InstallerMode,
    /// Total files tagged during the session.
    pub tagged_files: u64,
    /// Reason the session ended (`root_exited`, `tree_exited`, `ttl_expired`).
    pub end_reason: String,
}

/// Result of attributing a file write against active installer sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteAttribution {
    /// Write belongs to an active trusted-installer session and should be tagged.
    Trusted {
        /// Active session identifier.
        session_id: String,
        /// Installer designation identifier.
        installer_id: String,
        /// Inheritance mode that matched.
        mode: InstallerMode,
        /// Origin persistence tier (`Ea` or `IndexOnly`).
        persistence: OriginPersistence,
    },
    /// Write is not attributed to any active trusted-installer session.
    Untrusted,
}

/// Runtime tracker for direct and chained trusted-installer sessions (#114).
#[derive(Debug)]
pub struct SessionTracker {
    kernel_driver_present: bool,
    sessions: BTreeMap<String, InstallerSession>,
    extra_never_designate: Vec<String>,
}

impl SessionTracker {
    /// Creates a new tracker. When `kernel_driver_present` is `false`, all sessions
    /// record origin metadata in [`OriginPersistence::IndexOnly`] fallback mode.
    #[must_use]
    pub fn new(kernel_driver_present: bool) -> Self {
        Self {
            kernel_driver_present,
            sessions: BTreeMap::new(),
            extra_never_designate: Vec::new(),
        }
    }

    /// Returns whether the tracker is operating in `IndexOnly` driver-absent fallback mode.
    #[must_use]
    pub const fn is_index_only_fallback(&self) -> bool {
        !self.kernel_driver_present
    }

    /// Number of currently active installer sessions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Looks up an active session by ID.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<&InstallerSession> {
        self.sessions.get(session_id)
    }

    /// Starts a trusted-installer session for `root` after validating `installer`,
    /// re-checking the never-designate list, and verifying all qualifiers.
    pub fn start_session(
        &mut self,
        installer: &TrustedInstaller,
        root: &ProcInfo,
        tree: &ProcessTree,
        now: UtcTime,
        session_id: String,
        strict_mode: bool,
    ) -> Result<&InstallerSession, SessionStartError> {
        if self.sessions.len() >= MAX_CONCURRENT_SESSIONS {
            return Err(SessionStartError::SessionLimitReached);
        }
        let now_secs = now.0 / 1_000_000;
        if installer
            .expires_at_unix_secs
            .is_some_and(|exp| now_secs >= exp)
        {
            return Err(SessionStartError::DesignationExpired);
        }

        // Defense-in-depth never-designate enforcement on the actual observed image.
        let image = root
            .image_path_normalised
            .as_deref()
            .unwrap_or(&root.image_path);
        if is_never_designate(image, &self.extra_never_designate) && !installer.allow_script_updater
        {
            return Err(SessionStartError::InvalidDesignation(format!(
                "process `{}` is on the never-designate list",
                basename(image)
            )));
        }

        let val_cfg = InstallerValidationConfig {
            strict_mode,
            extra_never_designate: self.extra_never_designate.clone(),
            now_unix_secs: Some(now_secs),
            ..InstallerValidationConfig::default()
        };
        let issues = validate_trusted_installer(installer, &val_cfg, false);
        if has_errors(&issues) {
            let reason = issues
                .iter()
                .find(|i| i.is_error())
                .map_or_else(|| "validation failed".to_owned(), |i| i.message.clone());
            return Err(SessionStartError::InvalidDesignation(reason));
        }

        // Library qualifier check (required for svchost.exe).
        if let Some(lib) = &installer.library_qualifier {
            let required = basename(&lib.module_name);
            let loaded = root
                .loaded_modules
                .iter()
                .any(|m| basename(m).eq_ignore_ascii_case(required));
            if !loaded {
                return Err(SessionStartError::LibraryQualifierNotMet {
                    required_module: lib.module_name.clone(),
                });
            }
        }

        // Parent qualifier check against the provable parent in ProcessTree.
        if let Some(req_parent) = installer.parent_qualifier.as_deref() {
            let parent_ok = root.parent.and_then(|pk| tree.get(pk)).is_some_and(|p| {
                let p_img = p.image_path_normalised.as_deref().unwrap_or(&p.image_path);
                basename(p_img).eq_ignore_ascii_case(basename(req_parent))
            });
            if !parent_ok {
                return Err(SessionStartError::ParentQualifierNotMet);
            }
        }

        // User qualifier check.
        if let Some(req_user) = installer.user_qualifier.as_deref() {
            let user_ok = root
                .token
                .user_sid
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(req_user));
            if !user_ok {
                return Err(SessionStartError::UserQualifierNotMet);
            }
        }

        let expires_at = if installer.ttl_secs > 0 {
            let ttl_micros = i64::try_from(installer.ttl_secs)
                .unwrap_or(i64::MAX)
                .saturating_mul(1_000_000);
            Some(UtcTime(now.0.saturating_add(ttl_micros)))
        } else {
            None
        };

        let persistence = if self.kernel_driver_present {
            OriginPersistence::Ea
        } else {
            OriginPersistence::IndexOnly
        };

        let session = InstallerSession {
            session_id: session_id.clone(),
            installer_id: installer.id.clone(),
            root_key: root.key,
            mode: installer.mode,
            max_depth: match installer.mode {
                InstallerMode::Direct => 0,
                InstallerMode::Chained => installer.max_depth,
            },
            scope_paths: installer.scope_paths.clone(),
            started_at: now,
            expires_at,
            initiating_user_sid: root.token.user_sid.clone(),
            msi_server_keys: Vec::new(),
            tagged_files: 0,
            persistence,
        };
        self.sessions.insert(session_id.clone(), session);
        // Key was just inserted above.
        self.sessions
            .get(&session_id)
            .ok_or(SessionStartError::SessionLimitReached)
    }

    /// Correlates a Windows Installer service-side `MsiServer` (`msiexec /V`) process
    /// launched on behalf of `client_key` during an active **Chained** session (#114).
    ///
    /// Direct-mode sessions never inherit across MsiServer handoffs.
    pub fn register_msi_handoff(
        &mut self,
        client_key: ProcessKey,
        msi_server_key: ProcessKey,
        tree: &ProcessTree,
        now: UtcTime,
    ) -> Option<String> {
        let ancestry = tree.ancestry(client_key);
        for session in self.sessions.values_mut() {
            if session.mode != InstallerMode::Chained {
                continue;
            }
            if session.expires_at.is_some_and(|exp| now >= exp) {
                continue;
            }
            let in_session = client_key == session.root_key
                || ancestry
                    .iter()
                    .take(usize::from(session.max_depth))
                    .any(|&ancestor| ancestor == session.root_key);
            if in_session {
                if !session.msi_server_keys.contains(&msi_server_key) {
                    session.msi_server_keys.push(msi_server_key);
                }
                return Some(session.session_id.clone());
            }
        }
        None
    }

    /// Evaluates whether a file write by `writer_key` to `target_path` at `now` is
    /// attributed to an active trusted-installer session (#114).
    pub fn evaluate_write(
        &mut self,
        writer_key: ProcessKey,
        target_path: &str,
        tree: &ProcessTree,
        now: UtcTime,
    ) -> WriteAttribution {
        // Ensure the writer incarnation was actually alive at `now`.
        let Some(writer_proc) = tree.get(writer_key) else {
            return WriteAttribution::Untrusted;
        };
        if !writer_proc.alive_at(now) {
            return WriteAttribution::Untrusted;
        }
        let ancestry = tree.ancestry(writer_key);

        for session in self.sessions.values_mut() {
            if session.expires_at.is_some_and(|exp| now >= exp) {
                continue;
            }
            if session.tagged_files >= MAX_TAGGED_FILES_PER_SESSION {
                continue;
            }
            if !scope_allows(&session.scope_paths, target_path) {
                continue;
            }

            let matched = match session.mode {
                InstallerMode::Direct => writer_key == session.root_key,
                InstallerMode::Chained => {
                    // Must be the root, a descendant created after the session began,
                    // or a correlated MsiServer (or its descendant).
                    let is_root = writer_key == session.root_key;
                    let is_descendant = writer_key.created >= session.started_at
                        && ancestry
                            .iter()
                            .take(usize::from(session.max_depth))
                            .any(|&ancestor| ancestor == session.root_key);
                    let is_msi = session.msi_server_keys.contains(&writer_key)
                        || ancestry
                            .iter()
                            .take(usize::from(session.max_depth))
                            .any(|ancestor| session.msi_server_keys.contains(ancestor));
                    is_root || is_descendant || is_msi
                }
            };

            if matched {
                session.tagged_files = session.tagged_files.saturating_add(1);
                return WriteAttribution::Trusted {
                    session_id: session.session_id.clone(),
                    installer_id: session.installer_id.clone(),
                    mode: session.mode,
                    persistence: session.persistence,
                };
            }
        }
        WriteAttribution::Untrusted
    }

    /// Closes sessions whose root (Direct) or entire process tree (Chained) has exited,
    /// or whose TTL has elapsed at `now`.
    pub fn sweep_ended_sessions(
        &mut self,
        tree: &ProcessTree,
        now: UtcTime,
    ) -> Vec<SessionSummary> {
        let mut to_close: Vec<(String, String)> = Vec::new();
        for (id, session) in &self.sessions {
            if session.expires_at.is_some_and(|exp| now >= exp) {
                to_close.push((id.clone(), "ttl_expired".to_owned()));
                continue;
            }
            let root_alive = tree.get(session.root_key).is_some_and(|p| p.alive_at(now));
            match session.mode {
                InstallerMode::Direct => {
                    if !root_alive {
                        to_close.push((id.clone(), "root_exited".to_owned()));
                    }
                }
                InstallerMode::Chained => {
                    if !root_alive && !any_msi_alive(session, tree, now) {
                        // In chained mode, wait until root and tracked MsiServer helpers exit.
                        // (Callers tracking live descendant sets may also close explicitly.)
                        to_close.push((id.clone(), "tree_exited".to_owned()));
                    }
                }
            }
        }

        let mut summaries = Vec::with_capacity(to_close.len());
        for (id, reason) in to_close {
            if let Some(s) = self.sessions.remove(&id) {
                summaries.push(SessionSummary {
                    session_id: s.session_id,
                    installer_id: s.installer_id,
                    mode: s.mode,
                    tagged_files: s.tagged_files,
                    end_reason: reason,
                });
            }
        }
        summaries
    }
}

fn any_msi_alive(session: &InstallerSession, tree: &ProcessTree, now: UtcTime) -> bool {
    session
        .msi_server_keys
        .iter()
        .any(|&k| tree.get(k).is_some_and(|p| p.alive_at(now)))
}

fn scope_allows(scope_paths: &[String], target_path: &str) -> bool {
    if scope_paths.is_empty() {
        return true;
    }
    scope_paths
        .iter()
        .any(|sp| path_under_scope(sp, target_path, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::tree::{DEFAULT_CAPACITY, DEFAULT_RETENTION};
    use palisade_policy::trust::installer::{
        DEFAULT_CHAINED_MAX_DEPTH, DEFAULT_SESSION_TTL_SECS, InstallerGrant, InstallerLogLevel,
    };
    use palisade_policy::trust::{ProcessIdentityAnchor, SignerAnchor};

    fn make_key(pid: u32, micros: i64) -> ProcessKey {
        ProcessKey {
            pid,
            created: UtcTime(micros),
        }
    }

    fn spawn(
        tree: &mut ProcessTree,
        pid: u32,
        micros: i64,
        parent_pid: u32,
        image: &str,
    ) -> ProcInfo {
        let mut p = ProcInfo::new(make_key(pid, micros), parent_pid, image.to_owned());
        p.parent = tree.find_parent(parent_pid, None, UtcTime(micros));
        tree.insert(p.clone());
        p
    }

    fn installer_cfg(mode: InstallerMode, scope: Vec<&str>) -> TrustedInstaller {
        TrustedInstaller {
            id: "inst-deploy".to_owned(),
            name: "Deploy Agent".to_owned(),
            comment: String::new(),
            identity: ProcessIdentityAnchor {
                path: Some(r"C:\Program Files\Deploy\agent.exe".to_owned()),
                signer: Some(SignerAnchor {
                    publisher: "Example Org".to_owned(),
                    product: None,
                    leaf_thumbprint_sha256: None,
                    min_version: None,
                }),
                sha256: None,
                original_filename: None,
            },
            mode,
            grants: vec![InstallerGrant::Update],
            max_depth: match mode {
                InstallerMode::Direct => 0,
                InstallerMode::Chained => DEFAULT_CHAINED_MAX_DEPTH,
            },
            ttl_secs: DEFAULT_SESSION_TTL_SECS,
            scope_paths: scope.into_iter().map(str::to_owned).collect(),
            parent_qualifier: None,
            library_qualifier: None,
            user_qualifier: None,
            log_level: InstallerLogLevel::Summary,
            allow_script_updater: false,
            allow_user_writable_path: false,
            allow_user_writable_reason: None,
            tag_all_files: false,
            expires_at_unix_secs: None,
            register: None,
        }
    }

    #[test]
    fn direct_vs_chained_inheritance_and_msi_handoff() {
        let mut tree = ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION);
        let root = spawn(
            &mut tree,
            1000,
            1_000_000,
            0,
            r"C:\Program Files\Deploy\agent.exe",
        );
        let child_msi = spawn(
            &mut tree,
            2000,
            2_000_000,
            1000,
            r"C:\Windows\System32\msiexec.exe",
        );
        let msi_server = spawn(
            &mut tree,
            3000,
            3_000_000,
            0,
            r"C:\Windows\System32\msiexec.exe",
        );
        let custom_action = spawn(
            &mut tree,
            3001,
            4_000_000,
            3000,
            r"C:\Windows\Installer\MSI123.tmp",
        );
        let bystander = spawn(&mut tree, 9999, 4_000_000, 0, r"C:\Users\bob\evil.exe");

        // Chained mode: root, descendant, MsiServer, and MsiServer custom action are trusted.
        let mut chained = SessionTracker::new(true);
        let inst_chained = installer_cfg(InstallerMode::Chained, vec![r"C:\Program Files\App"]);
        chained
            .start_session(
                &inst_chained,
                &root,
                &tree,
                UtcTime(1_000_000),
                "sess-chained".to_owned(),
                true,
            )
            .unwrap();
        assert_eq!(
            chained.register_msi_handoff(child_msi.key, msi_server.key, &tree, UtcTime(3_000_000)),
            Some("sess-chained".to_owned())
        );

        assert!(matches!(
            chained.evaluate_write(
                root.key,
                r"C:\Program Files\App\a.exe",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Trusted {
                persistence: OriginPersistence::Ea,
                ..
            }
        ));
        assert!(matches!(
            chained.evaluate_write(
                child_msi.key,
                r"C:\Program Files\App\b.dll",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Trusted { .. }
        ));
        assert!(matches!(
            chained.evaluate_write(
                custom_action.key,
                r"C:\Program Files\App\c.dll",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Trusted { .. }
        ));
        // Out-of-scope path rejected!
        assert_eq!(
            chained.evaluate_write(
                root.key,
                r"C:\Users\bob\Downloads\drop.exe",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Untrusted
        );
        // Unrelated bystander writing during active session is NEVER tagged!
        assert_eq!(
            chained.evaluate_write(
                bystander.key,
                r"C:\Program Files\App\hijack.dll",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Untrusted
        );

        // Direct mode (with driver-absent IndexOnly fallback): ONLY root is trusted; child & MsiServer are NOT.
        let mut direct = SessionTracker::new(false);
        assert!(direct.is_index_only_fallback());
        let inst_direct = installer_cfg(InstallerMode::Direct, vec![r"C:\Program Files\App"]);
        direct
            .start_session(
                &inst_direct,
                &root,
                &tree,
                UtcTime(1_000_000),
                "sess-direct".to_owned(),
                true,
            )
            .unwrap();
        assert_eq!(
            direct.register_msi_handoff(child_msi.key, msi_server.key, &tree, UtcTime(3_000_000)),
            None
        );
        assert!(matches!(
            direct.evaluate_write(
                root.key,
                r"C:\Program Files\App\direct.exe",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Trusted {
                persistence: OriginPersistence::IndexOnly,
                ..
            }
        ));
        assert_eq!(
            direct.evaluate_write(
                child_msi.key,
                r"C:\Program Files\App\child.dll",
                &tree,
                UtcTime(5_000_000)
            ),
            WriteAttribution::Untrusted
        );
    }

    #[test]
    fn pid_reuse_cannot_hijack_ended_installer_session() {
        let mut tree = ProcessTree::new(DEFAULT_CAPACITY, DEFAULT_RETENTION);
        let root = spawn(
            &mut tree,
            500,
            1_000_000,
            0,
            r"C:\Program Files\Deploy\agent.exe",
        );
        let mut tracker = SessionTracker::new(true);
        let inst = installer_cfg(InstallerMode::Chained, vec![r"C:\Program Files\App"]);
        tracker
            .start_session(
                &inst,
                &root,
                &tree,
                UtcTime(1_000_000),
                "sess-1".to_owned(),
                true,
            )
            .unwrap();

        // Root exits; OS reuses PID 500 for an attacker process.
        tree.exit(root.key, UtcTime(2_000_000), 0);
        let reused = spawn(&mut tree, 500, 3_000_000, 0, r"C:\Users\eve\evil.exe");
        // Even before sweep, ProcessKey mismatch rejects reused PID!
        assert_eq!(
            tracker.evaluate_write(
                reused.key,
                r"C:\Program Files\App\evil.exe",
                &tree,
                UtcTime(4_000_000)
            ),
            WriteAttribution::Untrusted
        );
        let ended = tracker.sweep_ended_sessions(&tree, UtcTime(4_000_000));
        assert_eq!(ended.len(), 1);
        assert_eq!(tracker.active_count(), 0);
    }
}
