//! Live install-capture session orchestration on `capture_station` devices
//! (#72), reusing `#70` learning windows (`target = NewApplication`,
//! `scope = device`).
//!
//! A designated packaging machine (`capture_station = true`) can start a
//! bounded install-capture session for one named application. Starting a
//! session produces a `#70` [`LearningWindowConfig`] (`Mode::Learning`
//! [`ModeTimeBox`] + validated [`LearningScope`] with `capture_modules = true`)
//! scoped to that device. Completing the session harvests all files written
//! (FIM create/modify) or observed running/loading (`learning.item`,
//! `exec.decision`, `library.decision`, `driver.decision`,
//! `installer.decision`, `script.decision`) during the window, builds a
//! [`CaptureFile`] (`CaptureKind::Install`), filters Windows OS noise for
//! non-written loads, and imports the resulting pinned [`Application`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use palisade_policy::learning::CompiledScope;
use palisade_policy::model::mode::limits::{TIME_BOX_MAX_SECS, TIME_BOX_MIN_SECS};
use palisade_policy::model::{
    LearningScope, LearningTrigger, Mode, ModeTimeBox, Timestamp as PolicyTimestamp,
};
use palisade_proto::events::{
    Event, EventType, FimChange, HostId, Sha256Hex, TenantId, Timestamp, Uuid7,
};
use serde::{Deserialize, Serialize};

use super::capture::{
    CAPTURE_SCHEMA, CaptureError, CaptureFile, CaptureKind, CapturedFile, MAX_CAPTURE_FILES,
    application,
};
use super::evidence::Evidence;
use super::model::{Application, check_name};
use crate::enrol::FileRepository;

/// Default capture session duration: 1 hour (within `#69` time-box bounds).
pub const DEFAULT_SESSION_SECS: i64 = 3_600;

/// What a live capture session targets (#72).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureTarget {
    /// Captures a new application definition.
    #[default]
    NewApplication,
}

/// Scope of a live capture session (#72).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CaptureScope {
    /// Scoped to a single designated capture-station device.
    Device {
        /// The packaging machine's device ID.
        device: HostId,
    },
}

/// Lifecycle state of an [`InstallCaptureSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    /// Window is open and recording writes, executions and module loads.
    Active,
    /// Session finished and produced a pinned application.
    Completed,
    /// Session was aborted without importing an application.
    Cancelled,
}

/// The `#70` learning window configuration derived for a live capture session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearningWindowConfig {
    /// Time-boxed learning mode (`Mode::Learning`) for the packaging machine.
    pub time_box: ModeTimeBox,
    /// Scoped learning filters with `capture_modules = true`.
    pub scope: LearningScope,
}

/// One live install-capture session on a `capture_station` device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallCaptureSession {
    /// Unique session ID.
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Packaging machine device ID.
    pub device: HostId,
    /// Application name to create when completed.
    pub name: String,
    /// Optional expected installation folder root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Capture target (`NewApplication`).
    pub target: CaptureTarget,
    /// Capture scope (`Device`).
    pub scope: CaptureScope,
    /// Generated `#70` learning window configuration.
    pub learning_window: LearningWindowConfig,
    /// Administrator who started the session.
    pub started_by: String,
    /// When the session started.
    pub started_at: Timestamp,
    /// When the session completed or was cancelled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<Timestamp>,
    /// Current session state.
    pub status: SessionStatus,
    /// Application imported upon completion, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_id: Option<Uuid7>,
}

/// Parameters to start a new live install-capture session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartSessionParams {
    /// Packaging machine device ID (must have `capture_station = true`).
    pub device: HostId,
    /// Name of the application being captured.
    pub name: String,
    /// Optional install folder root.
    pub root: Option<String>,
    /// Optional `#70` path wildcard filters; empty learns all eligible locations.
    pub paths: Vec<String>,
    /// Whether to arm `#70`'s `InstallDetected` trigger before recording.
    pub installer_trigger: bool,
    /// Duration in seconds (clamped/validated to `#69` time-box bounds).
    pub duration_secs: i64,
    /// Administrator starting the session.
    pub actor: String,
    /// Optional change/ticket reference recorded on the learning time box.
    pub ticket: Option<String>,
}

/// Outcome of completing a live install-capture session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CompletedSession {
    /// Updated session record (`status = Completed`).
    pub session: InstallCaptureSession,
    /// Resulting `palisade.capture.v1` capture file.
    pub capture: CaptureFile,
    /// Imported pinned application (`Source::Capture`).
    pub application: Application,
    /// Duplicate paths sharing the same SHA-256 within the capture.
    pub duplicates: Vec<(Sha256Hex, Vec<String>)>,
}

/// Why a capture-session operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// Device is not designated as a `capture_station`.
    NotCaptureStation(HostId),
    /// Another capture session is already active on this device.
    AlreadyActive(HostId),
    /// Unknown session ID.
    UnknownSession(Uuid7),
    /// Session is already completed or cancelled.
    NotActive(Uuid7),
    /// Invalid application name or scope/duration parameter.
    Invalid(String),
    /// Building or validating the capture failed (e.g. no executable files).
    Capture(CaptureError),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCaptureStation(d) => {
                write!(f, "device {} is not configured as a capture_station", d.0)
            }
            Self::AlreadyActive(d) => {
                write!(f, "device {} already has an active capture session", d.0)
            }
            Self::UnknownSession(id) => write!(f, "no capture session {id}"),
            Self::NotActive(id) => write!(f, "capture session {id} is not active"),
            Self::Invalid(msg) => f.write_str(msg),
            Self::Capture(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<CaptureError> for SessionError {
    fn from(e: CaptureError) -> Self {
        Self::Capture(e)
    }
}

#[derive(Debug, Default)]
struct Inner {
    stations: BTreeMap<TenantId, BTreeSet<HostId>>,
    sessions: BTreeMap<TenantId, BTreeMap<Uuid7, InstallCaptureSession>>,
}

/// In-memory registry of designated `capture_station` devices and their live
/// install-capture sessions.
#[derive(Debug, Default)]
pub struct MemoryCaptureSessions(Mutex<Inner>);

impl MemoryCaptureSessions {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Enables or disables the `capture_station` designation for `device`.
    pub fn set_capture_station(&self, tenant: TenantId, device: HostId, enabled: bool) {
        let mut inner = self.lock();
        let set = inner.stations.entry(tenant).or_default();
        if enabled {
            set.insert(device);
        } else {
            set.remove(&device);
        }
    }

    /// Whether `device` is designated as a `capture_station` for `tenant`.
    #[must_use]
    pub fn is_capture_station(&self, tenant: TenantId, device: HostId) -> bool {
        self.lock()
            .stations
            .get(&tenant)
            .is_some_and(|s| s.contains(&device))
    }

    /// Lists every `capture_station` device for `tenant`.
    #[must_use]
    pub fn list_capture_stations(&self, tenant: TenantId) -> Vec<HostId> {
        self.lock()
            .stations
            .get(&tenant)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Starts a live install-capture session on a `capture_station` device,
    /// generating a validated `#70` learning window (`target = NewApplication`,
    /// `scope = device`).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the device is not a `capture_station`,
    /// already has an active session, or the parameters are invalid.
    pub fn start(
        &self,
        tenant: TenantId,
        id: Uuid7,
        params: StartSessionParams,
        now: Timestamp,
    ) -> Result<InstallCaptureSession, SessionError> {
        let name = check_name(&params.name).map_err(SessionError::Invalid)?;
        if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&params.duration_secs) {
            return Err(SessionError::Invalid(format!(
                "capture session duration must be between {TIME_BOX_MIN_SECS} and {TIME_BOX_MAX_SECS} seconds"
            )));
        }
        let triggers = if params.installer_trigger {
            vec![LearningTrigger::InstallDetected]
        } else {
            Vec::new()
        };
        let scope = LearningScope {
            paths: params.paths,
            triggers,
            capture_modules: true,
            ..LearningScope::default()
        };
        CompiledScope::compile(&scope).map_err(|errs| {
            SessionError::Invalid(
                errs.into_iter()
                    .map(|e| format!("{}: {}", e.path, e.message))
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        })?;
        let from_secs = now.unix_micros().div_euclid(1_000_000);
        let until_secs = from_secs.saturating_add(params.duration_secs);
        let time_box = ModeTimeBox {
            mode: Mode::Learning,
            from: PolicyTimestamp(from_secs),
            until: PolicyTimestamp(until_secs),
            reason: format!("Application install capture for {name}"),
            ticket: params.ticket,
        };

        let mut inner = self.lock();
        if !inner
            .stations
            .get(&tenant)
            .is_some_and(|s| s.contains(&params.device))
        {
            return Err(SessionError::NotCaptureStation(params.device));
        }
        let sessions = inner.sessions.entry(tenant).or_default();
        if sessions
            .values()
            .any(|s| s.device == params.device && s.status == SessionStatus::Active)
        {
            return Err(SessionError::AlreadyActive(params.device));
        }

        let session = InstallCaptureSession {
            id,
            tenant,
            device: params.device,
            name,
            root: params.root,
            target: CaptureTarget::NewApplication,
            scope: CaptureScope::Device {
                device: params.device,
            },
            learning_window: LearningWindowConfig { time_box, scope },
            started_by: params.actor,
            started_at: now,
            completed_at: None,
            status: SessionStatus::Active,
            application_id: None,
        };
        sessions.insert(id, session.clone());
        Ok(session)
    }

    /// Lists all sessions for `tenant`, newest first.
    #[must_use]
    pub fn list(&self, tenant: TenantId) -> Vec<InstallCaptureSession> {
        let mut out: Vec<InstallCaptureSession> = self
            .lock()
            .sessions
            .get(&tenant)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at).then(b.id.cmp(&a.id)));
        out
    }

    /// Gets one session by ID.
    #[must_use]
    pub fn get(&self, tenant: TenantId, id: Uuid7) -> Option<InstallCaptureSession> {
        self.lock()
            .sessions
            .get(&tenant)
            .and_then(|m| m.get(&id))
            .cloned()
    }

    /// Cancels an active session without importing an application.
    ///
    /// # Errors
    ///
    /// [`SessionError::UnknownSession`] or [`SessionError::NotActive`].
    pub fn cancel(
        &self,
        tenant: TenantId,
        id: Uuid7,
        at: Timestamp,
    ) -> Result<InstallCaptureSession, SessionError> {
        let mut inner = self.lock();
        let session = inner
            .sessions
            .get_mut(&tenant)
            .and_then(|m| m.get_mut(&id))
            .ok_or(SessionError::UnknownSession(id))?;
        if session.status != SessionStatus::Active {
            return Err(SessionError::NotActive(id));
        }
        session.status = SessionStatus::Cancelled;
        session.completed_at = Some(at);
        Ok(session.clone())
    }

    /// Completes an active session: harvests all observed writes, learning
    /// items, executions and module loads recorded by the capture-station
    /// device between `started_at` and `completed_at`, resolves identities from
    /// `repo`, builds a `palisade.capture.v1` [`CaptureFile`]
    /// (`CaptureKind::Install`), and constructs the pinned [`Application`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if the session is missing, not active, or no
    /// executable files with stored identities were captured during the window.
    pub fn complete(
        &self,
        tenant: TenantId,
        id: Uuid7,
        application_id: Uuid7,
        completed_at: Timestamp,
        events: &[Event],
        repo: &impl FileRepository,
    ) -> Result<CompletedSession, SessionError> {
        let session = {
            let inner = self.lock();
            let s = inner
                .sessions
                .get(&tenant)
                .and_then(|m| m.get(&id))
                .ok_or(SessionError::UnknownSession(id))?;
            if s.status != SessionStatus::Active {
                return Err(SessionError::NotActive(id));
            }
            s.clone()
        };

        // Collect (lowercase_path -> (original_path, sha256, written)) across
        // the session window for this packaging device.
        let mut observed: BTreeMap<String, (String, Sha256Hex, bool)> = BTreeMap::new();
        for ev in events {
            if ev.tenant_id != tenant
                || ev.host.id != session.device
                || ev.ts < session.started_at
                || ev.ts > completed_at
            {
                continue;
            }
            let written = match ev.event_type {
                EventType::IntegrityFimChanged
                    if matches!(
                        ev.fim.as_ref().and_then(|f| f.change),
                        Some(FimChange::Created | FimChange::Modified)
                    ) =>
                {
                    true
                }
                EventType::LearningItem
                | EventType::ExecDecision
                | EventType::LibraryDecision
                | EventType::DriverDecision
                | EventType::InstallerDecision
                | EventType::ScriptDecision => false,
                _ => continue,
            };
            let Some(file) = ev.file.as_ref() else {
                continue;
            };
            let Some(sha256) = file.hashes.sha256 else {
                continue;
            };
            let path = file
                .path_normalised
                .as_ref()
                .or(file.path.as_ref())
                .map_or_else(|| sha256.to_string(), |p| p.as_str().to_owned());
            let key = path.to_lowercase();
            observed
                .entry(key)
                .and_modify(|e| {
                    e.1 = sha256;
                    e.2 |= written;
                })
                .or_insert((path, sha256, written));
        }

        let mut files = Vec::new();
        for (path, sha256, written) in observed.into_values() {
            let Some(stored) = repo.identity(tenant, &sha256) else {
                continue;
            };
            if files.len() >= MAX_CAPTURE_FILES {
                break;
            }
            files.push(CapturedFile {
                sha256,
                path,
                identity: stored.content,
                written,
            });
        }

        let capture = CaptureFile {
            schema: CAPTURE_SCHEMA.to_owned(),
            kind: CaptureKind::Install,
            name: session.name.clone(),
            captured_at: completed_at,
            root: session.root.clone(),
            files,
        };
        capture.check()?;
        let mut evidence = Evidence::default();
        capture.add_to(&mut evidence, session.device);
        let mut app = application(&capture, application_id, &evidence)?;
        if let Some(root) = &session.root
            && !app
                .install_locations
                .iter()
                .any(|l| l.eq_ignore_ascii_case(root))
        {
            app.install_locations.insert(0, root.to_lowercase());
        }
        let duplicates = capture.duplicates();

        let updated = {
            let mut inner = self.lock();
            let s = inner
                .sessions
                .get_mut(&tenant)
                .and_then(|m| m.get_mut(&id))
                .ok_or(SessionError::UnknownSession(id))?;
            if s.status != SessionStatus::Active {
                return Err(SessionError::NotActive(id));
            }
            s.status = SessionStatus::Completed;
            s.completed_at = Some(completed_at);
            s.application_id = Some(application_id);
            s.clone()
        };

        Ok(CompletedSession {
            session: updated,
            capture,
            application: app,
            duplicates,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use palisade_proto::comms::repo::{IdentityUpload, LibVersion, Trigger};

    use super::*;
    use crate::apps::fixture::{Rec, at, device, event, sha, uuid};
    use crate::apps::model::Source;
    use crate::enrol::repo::{FileRepository as _, MemoryRepository};

    #[test]
    fn live_capture_station_session_uses_learning_window_and_imports_pinned_app() {
        let tenant = TenantId(uuid(0x0f00_0000));
        let station = device(1);
        let other = device(2);
        let sessions = MemoryCaptureSessions::default();

        // Non-capture-station device is rejected.
        let params = StartSessionParams {
            device: station,
            name: "Billing App".into(),
            root: Some(r"C:\Program Files\Billing".into()),
            paths: vec![r"%PROGRAMFILES%\Billing\*".into()],
            installer_trigger: true,
            duration_secs: DEFAULT_SESSION_SECS,
            actor: "admin".into(),
            ticket: Some("CHG-101".into()),
        };
        assert_eq!(
            sessions.start(tenant, uuid(10), params.clone(), at(0)),
            Err(SessionError::NotCaptureStation(station))
        );

        // Designate device as a capture station and start a session.
        sessions.set_capture_station(tenant, station, true);
        assert!(sessions.is_capture_station(tenant, station));
        let started = sessions
            .start(tenant, uuid(10), params.clone(), at(0))
            .unwrap();
        assert_eq!(started.target, CaptureTarget::NewApplication);
        assert_eq!(started.scope, CaptureScope::Device { device: station });
        assert_eq!(started.learning_window.time_box.mode, Mode::Learning);
        assert!(started.learning_window.scope.capture_modules);
        assert_eq!(
            started.learning_window.scope.triggers,
            [LearningTrigger::InstallDetected]
        );

        // A second concurrent session on the same device is refused.
        assert_eq!(
            sessions.start(tenant, uuid(11), params, at(5)),
            Err(SessionError::AlreadyActive(station))
        );

        // Populate repository identities for app exe, app dll, and Windows noise dll.
        let repo = MemoryRepository::default();
        for (h, rec) in [
            (
                sha(1),
                Rec::pe(sha(1), "exe")
                    .product("Internal", "Billing", "1.0.0.0")
                    .name("billing.exe"),
            ),
            (sha(2), Rec::pe(sha(2), "dll").name("billing.dll")),
            (sha(3), Rec::pe(sha(3), "dll").name("osnoise.dll")),
        ] {
            let content = rec.content();
            let lib = content
                .lib_version()
                .unwrap_or_else(|| LibVersion::new("0.1.0").unwrap());
            repo.put_identity(
                tenant,
                station,
                &IdentityUpload {
                    sha256: h,
                    trigger: Trigger::Inventory,
                    content,
                    observation: None,
                    refresh: false,
                },
                lib,
                at(0),
            );
        }

        // Events during the session: FIM write of billing.exe, learning.item of
        // billing.dll, library load of Windows OS noise (dropped), and an event
        // from another device (ignored).
        let mut ev_write = event(
            "integrity.fim.changed",
            1,
            json!({
                "category": "integrity",
                "outcome": "info",
                "ts": at(10).to_string(),
                "file": {
                    "path_normalised": r"C:\Program Files\Billing\billing.exe",
                    "hashes": {"sha256": sha(1).to_string()},
                },
                "fim": {"change": "created"},
            }),
        );
        ev_write.tenant_id = tenant;

        let mut ev_learn = event(
            "learning.item",
            1,
            json!({
                "category": "execution",
                "outcome": "info",
                "ts": at(20).to_string(),
                "file": {
                    "path_normalised": r"C:\Program Files\Billing\billing.dll",
                    "hashes": {"sha256": sha(2).to_string()},
                },
            }),
        );
        ev_learn.tenant_id = tenant;

        let mut ev_noise = event(
            "library.decision",
            1,
            json!({
                "ts": at(25).to_string(),
                "file": {
                    "path_normalised": r"C:\Windows\System32\osnoise.dll",
                    "hashes": {"sha256": sha(3).to_string()},
                },
            }),
        );
        ev_noise.tenant_id = tenant;

        let mut ev_other = event(
            "exec.decision",
            2,
            json!({
                "ts": at(30).to_string(),
                "host": {"id": other.0.to_string()},
                "file": {
                    "path_normalised": r"C:\Program Files\Other\other.exe",
                    "hashes": {"sha256": sha(1).to_string()},
                },
            }),
        );
        ev_other.tenant_id = tenant;

        let completed = sessions
            .complete(
                tenant,
                uuid(10),
                uuid(500),
                at(60),
                &[ev_write, ev_learn, ev_noise, ev_other],
                &repo,
            )
            .unwrap();
        assert_eq!(completed.session.status, SessionStatus::Completed);
        assert_eq!(completed.session.application_id, Some(uuid(500)));
        assert_eq!(completed.capture.kind, CaptureKind::Install);
        assert_eq!(completed.application.source, Source::Capture);
        assert_eq!(completed.application.members.len(), 2, "OS noise dropped");
        assert!(completed.application.member(&sha(1)).is_some());
        assert!(completed.application.member(&sha(2)).is_some());
        assert!(completed.application.member(&sha(3)).is_none());
        assert!(
            completed
                .application
                .members
                .iter()
                .all(|m| m.pinned && m.confidence == 100)
        );
    }
}
