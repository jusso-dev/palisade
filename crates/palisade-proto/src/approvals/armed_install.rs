//! Triggered install mode: arm on approval, fire on exact re-run, chained
//! process-tree trust excluding shells/script hosts/browsers/Explorer by
//! default, and blocklist-always-wins invariant (#123).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Minimum arm window duration (1 hour).
pub const MIN_ARM_WINDOW_SECS: i64 = 3_600;
/// Default arm window duration (7 days).
pub const DEFAULT_ARM_WINDOW_SECS: i64 = 7 * 86_400;
/// Maximum arm window duration (30 days).
pub const MAX_ARM_WINDOW_SECS: i64 = 30 * 86_400;
/// Default arm window for self-approved installers (60 minutes).
pub const SELF_APPROVAL_ARM_WINDOW_SECS: i64 = 60 * 60;
/// Minimum fired installer session duration (5 minutes).
pub const MIN_FIRE_DURATION_MINUTES: u16 = 5;
/// Default fired installer session duration (60 minutes).
pub const DEFAULT_FIRE_DURATION_MINUTES: u16 = 60;
/// Maximum fired installer session duration (240 minutes = 4 hours).
pub const MAX_FIRE_DURATION_MINUTES: u16 = 240;

/// Executables excluded from chained installer-tree trust by default (#123).
///
/// Shells, script hosts, browsers, and Explorer are never granted untrusted
/// execution or file-tagging rights during an armed install session unless
/// `allow_shell_descendants = true` is explicitly approved with a reason.
pub const NEVER_TRUST_DESCENDANTS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "explorer.exe",
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "iexplore.exe",
    "brave.exe",
    "opera.exe",
    "python.exe",
    "pythonw.exe",
    "node.exe",
    "bash.exe",
    "wsl.exe",
];

/// Returns `true` if `image_name_or_path` has a basename in [`NEVER_TRUST_DESCENDANTS`].
#[must_use]
pub fn is_never_trust_descendant(image_name_or_path: &str) -> bool {
    let base = image_name_or_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(image_name_or_path);
    NEVER_TRUST_DESCENDANTS
        .iter()
        .any(|blocked| base.eq_ignore_ascii_case(blocked))
}

/// Validation errors for [`ArmedInstall`] (#123).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArmedInstallError {
    /// Required identifier or reason is blank.
    MissingField(&'static str),
    /// Arm expiry window is outside `1h..=30d`.
    ArmWindowOutOfBounds {
        /// Requested arm window in seconds.
        secs: i64,
    },
    /// Fire duration is outside `5..=240` minutes.
    FireDurationOutOfBounds(u16),
    /// `allow_shell_descendants = true` requires an explicit reason.
    MissingShellDescendantReason,
}

crate::impl_display_error!(ArmedInstallError, |s, f| match s {
    Self::MissingField(field) => write!(f, "armed install missing required field '{field}'"),
    Self::ArmWindowOutOfBounds { secs } => write!(
        f,
        "armed install arm window {secs}s outside allowed 1h..=30d range"
    ),
    Self::FireDurationOutOfBounds(mins) => write!(
        f,
        "armed install fire_duration_minutes {mins} outside allowed 5..=240 range"
    ),
    Self::MissingShellDescendantReason => {
        f.write_str("allow_shell_descendants=true requires a non-empty reason")
    }
});

/// Armed install window awaiting exact installer re-run on one endpoint (#123).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmedInstall {
    /// Unique armed-install identifier.
    pub id: String,
    /// Exactly one target endpoint ID.
    pub endpoint_id: String,
    /// Required SHA-256 of the approved installer (or MSI/MSP stable package hash).
    pub file_sha256: [u8; 32],
    /// Display-only original file path.
    pub file_display_path: String,
    /// Display-only signer name.
    pub file_signer: Option<String>,
    /// Optional user SID restriction; when set, only that user's launch fires it.
    pub user_sid: Option<String>,
    /// Creation timestamp (Unix seconds UTC).
    pub armed_at_unix_secs: i64,
    /// Expiry of the arm window (default `armed_at + 7d`, bounds `1h..=30d`).
    pub arm_expires_at_unix_secs: i64,
    /// Duration of the installer session once fired (default 60, bounds `5..=240`).
    pub fire_duration_minutes: u16,
    /// Linked E11 approval request ID.
    pub request_id: String,
    /// Approving admin (or requester for self-approval).
    pub approved_by: String,
    /// Approval justification.
    pub reason: String,
    /// Optional external ticket reference.
    pub ticket_ref: Option<String>,
    /// Whether this armed install originated from E11 self-approval (#143).
    pub self_approved: bool,
    /// Allow shell/script descendants to inherit installer trust (default `false`).
    pub allow_shell_descendants: bool,
    /// Required justification when `allow_shell_descendants` is `true`.
    pub shell_descendant_reason: Option<String>,
}

impl ArmedInstall {
    /// Validates all #123 invariants on this armed install definition.
    pub fn validate(&self) -> Result<(), ArmedInstallError> {
        if self.id.trim().is_empty() {
            return Err(ArmedInstallError::MissingField("id"));
        }
        if self.endpoint_id.trim().is_empty() {
            return Err(ArmedInstallError::MissingField("endpoint_id"));
        }
        if self.request_id.trim().is_empty() {
            return Err(ArmedInstallError::MissingField("request_id"));
        }
        if self.approved_by.trim().is_empty() {
            return Err(ArmedInstallError::MissingField("approved_by"));
        }
        let arm_window = self
            .arm_expires_at_unix_secs
            .saturating_sub(self.armed_at_unix_secs);
        if !(MIN_ARM_WINDOW_SECS..=MAX_ARM_WINDOW_SECS).contains(&arm_window) {
            return Err(ArmedInstallError::ArmWindowOutOfBounds { secs: arm_window });
        }
        if !(MIN_FIRE_DURATION_MINUTES..=MAX_FIRE_DURATION_MINUTES)
            .contains(&self.fire_duration_minutes)
        {
            return Err(ArmedInstallError::FireDurationOutOfBounds(
                self.fire_duration_minutes,
            ));
        }
        if self.allow_shell_descendants
            && self
                .shell_descendant_reason
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Err(ArmedInstallError::MissingShellDescendantReason);
        }
        Ok(())
    }

    /// Emits the `Created` lifecycle event for this armed install.
    #[must_use]
    pub fn created_event(&self) -> ArmedInstallEvent {
        ArmedInstallEvent::Created {
            armed_install_id: self.id.clone(),
            request_id: self.request_id.clone(),
            endpoint_id: self.endpoint_id.clone(),
            file_sha256: self.file_sha256,
            arm_expires_at_unix_secs: self.arm_expires_at_unix_secs,
        }
    }

    /// Evaluates whether an observed process launch fires this armed install.
    ///
    /// Enforces:
    /// - Blocklists and explicit denies ALWAYS win (ADR 0004, #123).
    /// - Expired arm windows never fire.
    /// - Exact SHA-256 match against either image hash or MSI/MSP package hash.
    /// - `user_sid` match when configured.
    #[must_use]
    pub fn matches_trigger(&self, launch: &TriggerLaunch) -> TriggerMatchResult {
        if launch.is_blocklisted {
            return TriggerMatchResult::BlockedByBlocklist;
        }
        if launch.is_explicit_deny {
            return TriggerMatchResult::BlockedByExplicitDeny;
        }
        if launch.launched_at_unix_secs >= self.arm_expires_at_unix_secs {
            return TriggerMatchResult::ArmExpired;
        }
        if let Some(ref want_sid) = self.user_sid
            && !want_sid.eq_ignore_ascii_case(&launch.user_sid)
        {
            return TriggerMatchResult::NoMatch;
        }
        let image_matches = launch.image_sha256 == self.file_sha256;
        let msi_matches = launch
            .msi_package_sha256
            .is_some_and(|msi_hash| msi_hash == self.file_sha256);
        if image_matches || msi_matches {
            TriggerMatchResult::Matched
        } else {
            TriggerMatchResult::NoMatch
        }
    }

    /// Fires this armed install into a live chained [`ActiveInstallerSession`]
    /// rooted at `launch.process_id`.
    #[must_use]
    pub fn fire(self, launch: &TriggerLaunch) -> (ActiveInstallerSession, ArmedInstallEvent) {
        let session_secs = i64::from(self.fire_duration_minutes) * 60;
        let expires_at = launch.launched_at_unix_secs.saturating_add(session_secs);
        let mut tree_pids = BTreeSet::new();
        tree_pids.insert(launch.process_id);
        let event = ArmedInstallEvent::Fired {
            armed_install_id: self.id.clone(),
            request_id: self.request_id.clone(),
            root_pid: launch.process_id,
            user_sid: launch.user_sid.clone(),
            session_expires_at_unix_secs: expires_at,
        };
        let session = ActiveInstallerSession {
            armed_install_id: self.id,
            request_id: self.request_id,
            root_pid: launch.process_id,
            user_sid: launch.user_sid.clone(),
            tree_pids,
            tagged_files: BTreeSet::new(),
            started_at_unix_secs: launch.launched_at_unix_secs,
            expires_at_unix_secs: expires_at,
            allow_shell_descendants: self.allow_shell_descendants,
            active: true,
        };
        (session, event)
    }
}

/// Process creation event tested against armed install triggers (#123).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerLaunch {
    /// Spawned process ID.
    pub process_id: u32,
    /// Parent process ID.
    pub parent_pid: u32,
    /// SHA-256 of the launched image.
    pub image_sha256: [u8; 32],
    /// Optional target MSI/MSP package stable SHA-256 (for `msiexec` launches).
    pub msi_package_sha256: Option<[u8; 32]>,
    /// Image filename or path.
    pub image_name: String,
    /// Launching user SID.
    pub user_sid: String,
    /// Launch timestamp (Unix seconds UTC).
    pub launched_at_unix_secs: i64,
    /// Whether the target matched any mandatory blocklist (#125 / ADR 0004).
    pub is_blocklisted: bool,
    /// Whether the target matched an explicit deny rule.
    pub is_explicit_deny: bool,
}

/// Result of checking a [`TriggerLaunch`] against an [`ArmedInstall`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerMatchResult {
    /// Exact trigger matched; arm may fire and be consumed.
    Matched,
    /// Launch did not match hash or user SID.
    NoMatch,
    /// Arm window has expired.
    ArmExpired,
    /// Launch matched a mandatory blocklist (always wins).
    BlockedByBlocklist,
    /// Launch matched an explicit deny rule (always wins).
    BlockedByExplicitDeny,
}

/// Lifecycle audit events emitted by armed installs (#123).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmedInstallEvent {
    /// Armed install window was delivered and armed on the endpoint.
    Created {
        /// Armed install ID.
        armed_install_id: String,
        /// Linked E11 request ID.
        request_id: String,
        /// Endpoint ID.
        endpoint_id: String,
        /// Target file SHA-256.
        file_sha256: [u8; 32],
        /// Arm window expiry (Unix seconds UTC).
        arm_expires_at_unix_secs: i64,
    },
    /// User re-ran the approved installer and the chained session started.
    Fired {
        /// Armed install ID.
        armed_install_id: String,
        /// Linked E11 request ID.
        request_id: String,
        /// Root installer PID.
        root_pid: u32,
        /// Launching user SID.
        user_sid: String,
        /// Session expiry (Unix seconds UTC).
        session_expires_at_unix_secs: i64,
    },
    /// Arm window reached `arm_expires_at` without ever firing.
    ExpiredUnused {
        /// Armed install ID.
        armed_install_id: String,
        /// Linked E11 request ID.
        request_id: String,
        /// Expiry timestamp (Unix seconds UTC).
        expired_at_unix_secs: i64,
    },
    /// Fired installer session ended (either tree exited or duration elapsed).
    SessionEnded {
        /// Armed install ID.
        armed_install_id: String,
        /// Linked E11 request ID.
        request_id: String,
        /// Number of written files tagged during the session.
        tagged_files_count: usize,
        /// End timestamp (Unix seconds UTC).
        ended_at_unix_secs: i64,
    },
}

/// Trust decision for a process spawn observed during an active installer session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessTrustVerdict {
    /// Process is a trusted descendant of the fired installer (for example a `%TEMP%` self-extractor payload).
    TrustedDescendant,
    /// Blocked because the target matched a mandatory blocklist (always wins).
    BlockedByBlocklist,
    /// Blocked because the target matched an explicit deny rule.
    BlockedByExplicitDeny,
    /// Denied installer-tree trust because the child is a shell, script host, browser, or Explorer.
    DeniedShellOrBrowserDescendant,
    /// Unrelated process outside the fired installer's process tree; normal policy applies.
    NotInInstallerTree,
    /// Installer session is no longer active or has expired.
    SessionExpired,
}

/// Active chained installer process-tree session created when an [`ArmedInstall`] fires (#123).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveInstallerSession {
    /// Originating armed install ID.
    pub armed_install_id: String,
    /// Linked E11 request ID.
    pub request_id: String,
    /// Root installer PID.
    pub root_pid: u32,
    /// Launching user SID.
    pub user_sid: String,
    /// Live PIDs in the trusted installer process tree.
    pub tree_pids: BTreeSet<u32>,
    /// File paths written and tagged by trusted tree processes.
    pub tagged_files: BTreeSet<String>,
    /// Session start timestamp (Unix seconds UTC).
    pub started_at_unix_secs: i64,
    /// Session expiry timestamp (Unix seconds UTC).
    pub expires_at_unix_secs: i64,
    /// Whether shell/script/browser descendants are allowed.
    pub allow_shell_descendants: bool,
    /// Whether the session is currently active.
    pub active: bool,
}

impl ActiveInstallerSession {
    /// Remaining seconds in this session at `now_unix_secs`.
    #[must_use]
    pub fn remaining_secs(&self, now_unix_secs: i64) -> i64 {
        if !self.active {
            return 0;
        }
        self.expires_at_unix_secs
            .saturating_sub(now_unix_secs)
            .max(0)
    }

    /// Evaluates a newly spawned process against this chained installer tree.
    ///
    /// - Blocklist and explicit deny ALWAYS win.
    /// - Unrelated processes (whose `parent_pid` is not in `tree_pids`) stay under normal enforcement.
    /// - Shell/script/browser/Explorer descendants are refused tree trust unless `allow_shell_descendants` is set.
    /// - Other descendants (such as self-extractor `%TEMP%` payloads) join `tree_pids`.
    pub fn on_process_spawn(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_name_or_path: &str,
        is_blocklisted: bool,
        is_explicit_deny: bool,
        now_unix_secs: i64,
    ) -> ProcessTrustVerdict {
        if is_blocklisted {
            return ProcessTrustVerdict::BlockedByBlocklist;
        }
        if is_explicit_deny {
            return ProcessTrustVerdict::BlockedByExplicitDeny;
        }
        if !self.active || now_unix_secs >= self.expires_at_unix_secs {
            self.active = false;
            return ProcessTrustVerdict::SessionExpired;
        }
        if !self.tree_pids.contains(&parent_pid) {
            return ProcessTrustVerdict::NotInInstallerTree;
        }
        if !self.allow_shell_descendants && is_never_trust_descendant(image_name_or_path) {
            return ProcessTrustVerdict::DeniedShellOrBrowserDescendant;
        }
        self.tree_pids.insert(pid);
        ProcessTrustVerdict::TrustedDescendant
    }

    /// Records a file write; tags the file only if `writer_pid` is in the
    /// trusted installer tree and the session is still active.
    pub fn on_file_write(&mut self, writer_pid: u32, path: &str, now_unix_secs: i64) -> bool {
        if !self.active || now_unix_secs >= self.expires_at_unix_secs {
            self.active = false;
            return false;
        }
        if self.tree_pids.contains(&writer_pid) {
            self.tagged_files.insert(path.to_owned());
            true
        } else {
            false
        }
    }

    /// Records a process exit; ends the session immediately when the entire
    /// trusted tree has exited.
    pub fn on_process_exit(&mut self, pid: u32, now_unix_secs: i64) -> Option<ArmedInstallEvent> {
        if !self.active {
            return None;
        }
        self.tree_pids.remove(&pid);
        if self.tree_pids.is_empty() || now_unix_secs >= self.expires_at_unix_secs {
            self.active = false;
            Some(ArmedInstallEvent::SessionEnded {
                armed_install_id: self.armed_install_id.clone(),
                request_id: self.request_id.clone(),
                tagged_files_count: self.tagged_files.len(),
                ended_at_unix_secs: now_unix_secs,
            })
        } else {
            None
        }
    }

    /// Explicitly expires the session if `now_unix_secs >= expires_at_unix_secs`.
    pub fn check_expiry(&mut self, now_unix_secs: i64) -> Option<ArmedInstallEvent> {
        if self.active && now_unix_secs >= self.expires_at_unix_secs {
            self.active = false;
            Some(ArmedInstallEvent::SessionEnded {
                armed_install_id: self.armed_install_id.clone(),
                request_id: self.request_id.clone(),
                tagged_files_count: self.tagged_files.len(),
                ended_at_unix_secs: now_unix_secs,
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_arm() -> ArmedInstall {
        ArmedInstall {
            id: "arm-1".to_owned(),
            endpoint_id: "ep-1".to_owned(),
            file_sha256: [0xaa; 32],
            file_display_path: r"C:\Users\alice\Downloads\setup.exe".to_owned(),
            file_signer: Some("Vendor Corp".to_owned()),
            user_sid: Some("S-1-5-21-1-1001".to_owned()),
            armed_at_unix_secs: 1_700_000_000,
            arm_expires_at_unix_secs: 1_700_000_000 + DEFAULT_ARM_WINDOW_SECS,
            fire_duration_minutes: DEFAULT_FIRE_DURATION_MINUTES,
            request_id: "req-1".to_owned(),
            approved_by: "admin@example.com".to_owned(),
            reason: "Approved installer".to_owned(),
            ticket_ref: Some("CHG-100".to_owned()),
            self_approved: false,
            allow_shell_descendants: false,
            shell_descendant_reason: None,
        }
    }

    #[test]
    fn armed_install_validation_checks_bounds_and_shell_reason() {
        let mut arm = sample_arm();
        assert!(arm.validate().is_ok());

        arm.fire_duration_minutes = 241;
        assert_eq!(
            arm.validate(),
            Err(ArmedInstallError::FireDurationOutOfBounds(241))
        );
        arm.fire_duration_minutes = 60;

        arm.allow_shell_descendants = true;
        assert_eq!(
            arm.validate(),
            Err(ArmedInstallError::MissingShellDescendantReason)
        );
        arm.shell_descendant_reason = Some("Legacy MSI invokes cmd /c".to_owned());
        assert!(arm.validate().is_ok());
    }

    #[test]
    fn exact_rerun_matching_blocklist_wins_and_tree_hardening() {
        let arm = sample_arm();
        let mut launch = TriggerLaunch {
            process_id: 500,
            parent_pid: 100,
            image_sha256: [0xaa; 32],
            msi_package_sha256: None,
            image_name: "setup.exe".to_owned(),
            user_sid: "S-1-5-21-1-1001".to_owned(),
            launched_at_unix_secs: 1_700_000_100,
            is_blocklisted: false,
            is_explicit_deny: false,
        };

        // Blocklist always wins even on exact hash match.
        launch.is_blocklisted = true;
        assert_eq!(
            arm.matches_trigger(&launch),
            TriggerMatchResult::BlockedByBlocklist
        );
        launch.is_blocklisted = false;

        // Wrong user does not fire.
        launch.user_sid = "S-1-5-21-1-9999".to_owned();
        assert_eq!(arm.matches_trigger(&launch), TriggerMatchResult::NoMatch);
        launch.user_sid = "S-1-5-21-1-1001".to_owned();

        // Wrong hash does not fire.
        launch.image_sha256 = [0xbb; 32];
        assert_eq!(arm.matches_trigger(&launch), TriggerMatchResult::NoMatch);

        // MSI package hash matches via msiexec.
        launch.msi_package_sha256 = Some([0xaa; 32]);
        assert_eq!(arm.matches_trigger(&launch), TriggerMatchResult::Matched);

        let (mut session, fired) = arm.fire(&launch);
        assert!(matches!(
            fired,
            ArmedInstallEvent::Fired { root_pid: 500, .. }
        ));

        // Self-extractor temp payload spawned by root PID 500 is trusted.
        assert_eq!(
            session.on_process_spawn(
                501,
                500,
                r"C:\Temp\payload.exe",
                false,
                false,
                1_700_000_105
            ),
            ProcessTrustVerdict::TrustedDescendant
        );
        assert!(session.on_file_write(501, r"C:\Program Files\App\app.exe", 1_700_000_106));

        // Shell descendant spawned by installer is DENIED trust and writes are NOT tagged.
        assert_eq!(
            session.on_process_spawn(
                502,
                500,
                r"C:\Windows\System32\cmd.exe",
                false,
                false,
                1_700_000_110
            ),
            ProcessTrustVerdict::DeniedShellOrBrowserDescendant
        );
        assert!(!session.on_file_write(502, r"C:\Temp\evil.exe", 1_700_000_111));

        // Unrelated user process from Explorer is NOT in tree.
        assert_eq!(
            session.on_process_spawn(
                600,
                100,
                r"C:\Users\alice\tool.exe",
                false,
                false,
                1_700_000_115
            ),
            ProcessTrustVerdict::NotInInstallerTree
        );

        // Blocklisted descendant is blocked even inside tree.
        assert_eq!(
            session.on_process_spawn(503, 501, r"C:\Temp\bad.exe", true, false, 1_700_000_120),
            ProcessTrustVerdict::BlockedByBlocklist
        );

        // Exiting both PIDs ends session early and reports tagged file count.
        assert!(session.on_process_exit(501, 1_700_000_130).is_none());
        let ended = session.on_process_exit(500, 1_700_000_140).unwrap();
        assert!(matches!(
            ended,
            ArmedInstallEvent::SessionEnded {
                tagged_files_count: 1,
                ..
            }
        ));
    }
}
