//! Read-only policy diagnostics for a single running process.
use super::{ExplainSubject, explain};
use crate::{
    policy_cache::Active,
    telemetry::{eval::user_context, tree::TokenFacts},
};
use palisade_core::platform::{ErrorKind, IdentityProvider, ProcessInfo, SessionKind};
use palisade_policy::{
    context::{ProcessContext, SessionType},
    mode::DeviceState,
};
use palisade_proto::events::{Sid, Timestamp};
use std::path::Path;

/// A local administrator's request to explain one Windows PID.
#[cfg(windows)]
pub struct PidExplanation {
    pid: u32,
    identities: crate::platform::windows::WindowsIdentity,
}

#[cfg(windows)]
impl PidExplanation {
    /// Authorizes the current caller before opening agent state or the target.
    ///
    /// # Errors
    /// Returns an error when effective local administrator access cannot be established.
    pub fn authorize(pid: u32) -> Result<Self, String> {
        require_admin(crate::ffi::has_admin_access())?;
        let identities = crate::platform::windows::WindowsIdentity::new();
        Ok(Self { pid, identities })
    }

    /// Evaluates the process's current image and observable context.
    ///
    /// # Errors
    /// Returns an error when the process exits or is replaced, its image
    /// cannot be identified, or the trace cannot be produced.
    pub fn explain(
        &self,
        active: &Active,
        user: Option<&Sid>,
        now: Timestamp,
        json: bool,
    ) -> Result<String, String> {
        use crate::platform::windows::DiagnosticProcesses;
        let snapshot = active.policy();
        let command_line = snapshot
            .policy()
            .document()
            .policy
            .settings
            .capture_command_line;
        explain_running(
            self.pid,
            &DiagnosticProcesses { command_line },
            &self.identities,
            active,
            user,
            now,
            json,
        )
    }
}

pub(crate) fn require_admin(effective_access: std::io::Result<bool>) -> Result<(), String> {
    if !effective_access.map_err(|_| "cannot verify the caller's effective access")? {
        return Err(
            "process explanations require an active local Administrators membership".into(),
        );
    }
    Ok(())
}

pub(crate) fn explain_running(
    pid: u32,
    processes: &dyn ProcessInfo,
    identities: &dyn IdentityProvider,
    active: &Active,
    user: Option<&Sid>,
    now: Timestamp,
    json: bool,
) -> Result<String, String> {
    let process = processes
        .by_pid(pid)
        .map_err(|e| format!("cannot read running process {pid} ({:?})", e.kind()))?;
    let path = Path::new(&process.image_path);
    if process.key.pid != pid || !path.is_absolute() {
        return Err(format!(
            "process {pid} did not supply an absolute image path"
        ));
    }
    let snapshot = active.policy();
    let policy = &snapshot.policy().document().policy;
    let facts = if let Some(user) = user {
        // A substituted principal supplies no token or session memberships.
        TokenFacts {
            user_sid: Some(user.to_string()),
            ..TokenFacts::default()
        }
    } else {
        match TokenFacts::read(identities, process.key) {
            Ok(facts) => facts,
            Err(e) if e.kind() == ErrorKind::AccessDenied => TokenFacts::default(),
            Err(e) => {
                return Err(format!(
                    "cannot read the token of process {pid} ({:?})",
                    e.kind()
                ));
            }
        }
    };
    let mut context = user_context(&facts, active, DeviceState::of(policy), None);
    context.user.is_elevated = facts.elevated;
    context.user.is_admin = facts
        .groups
        .as_ref()
        .map(|groups| groups.iter().any(|g| g.sid == "S-1-5-32-544"));
    context.session.id = facts.session_id;
    context.session.session_type = match facts.session_kind {
        Some(SessionKind::Console) => Some(SessionType::Console),
        Some(SessionKind::RemoteDesktop) => Some(SessionType::Rdp),
        Some(SessionKind::Services) => Some(SessionType::Service),
        Some(SessionKind::Unknown) | None => None,
    };
    if policy.settings.capture_command_line
        && let Some(line) = process.command_line
    {
        context.process = ProcessContext::with_command_line(line);
    }
    let subject = ExplainSubject {
        context,
        process: Some(process.key),
    };
    let trace = explain(path, active, None, None, now, json, &subject)?;
    // File identification can take time. Never present an exited or reused
    // PID, or a changed image path, as the process that owns this trace.
    if !processes
        .get(process.key)
        .is_ok_and(|current| current.key == process.key && current.image_path == process.image_path)
    {
        return Err(format!(
            "process {pid} exited, changed, or became unreadable during explanation"
        ));
    }
    Ok(trace)
}
