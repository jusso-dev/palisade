//! The agent health model (#67): the supervisor's [`HealthReport`] and the
//! policy status, as the `HealthDetail` the check-in carries
//! (`palisade_proto::comms::health`).
//!
//! - Each subsystem's row is `ok` when it runs healthy, `warn` when it runs
//!   degraded, is starting or waiting, or is restarting, and `fail` when it
//!   is unhealthy or stopped for good by the circuit breaker.
//! - [`protection`] is the coarse status. It fails closed: anything the
//!   agent cannot vouch for is `unknown` or worse, never `protected`.
//!
//! The rest of #67's model (inventory, event spool, comms counters,
//! performance, clock skew, platform flags and tamper) joins as the
//! subsystems that know them expose it.

#![forbid(unsafe_code)]

use palisade_core::Mode;
use palisade_proto::comms::health::{
    AgentStatus, CheckStatus, HealthDetail, MAX_HEALTH_ITEMS, MAX_HEALTH_TEXT, ProtectionStatus,
    SubsystemHealth, clip,
};
use palisade_proto::events::BoundedVec;
use palisade_proto::policy_bundle::select::Load;

use crate::lifecycle::AgentState;
use crate::subsystem::Health;
use crate::supervisor::{HealthReport, SubsystemReport, SubsystemStatus};

/// What the agent knows about the policy that decides, for [`protection`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyFacts {
    /// What runs.
    pub load: Load,
    /// Whether the running bundle is stale.
    pub stale: bool,
    /// The policy's base mode.
    pub mode: Mode,
}

/// A subsystem row's status.
#[must_use]
pub fn check_status(row: &SubsystemReport) -> (CheckStatus, Option<String>) {
    match &row.status {
        SubsystemStatus::Running => match &row.health {
            None | Some(Health::Healthy) => (CheckStatus::Ok, None),
            Some(Health::Degraded(why)) => (CheckStatus::Warn, Some(why.clone())),
            Some(Health::Unhealthy(why)) => (CheckStatus::Fail, Some(why.clone())),
        },
        SubsystemStatus::WaitingForDependencies => {
            (CheckStatus::Warn, Some("waiting for dependencies".into()))
        }
        SubsystemStatus::Starting => (CheckStatus::Warn, Some("starting".into())),
        SubsystemStatus::Restarting { reason, .. } => {
            (CheckStatus::Warn, Some(format!("restarting: {reason}")))
        }
        SubsystemStatus::Failed { reason } => (CheckStatus::Fail, Some(reason.clone())),
        SubsystemStatus::Stopping => (CheckStatus::Warn, Some("stopping".into())),
        SubsystemStatus::Stopped => (CheckStatus::Fail, Some("stopped".into())),
    }
}

/// The coarse protection status.
///
/// - `unprotected` when the agent is fail-safe, stopping or stopped, or
///   the policy mode is `disabled`;
/// - `unknown` when there is no policy information, or the agent is still
///   starting;
/// - `audit_only` on the first-install defaults, or a policy in `monitor`,
///   `audit` or `learning`;
/// - `out_of_date` on the emergency policy, a `previous` bundle or a stale
///   one;
/// - `protected` otherwise: an enforcing, current bundle.
#[must_use]
pub fn protection(state: &AgentState, policy: Option<&PolicyFacts>) -> ProtectionStatus {
    match state {
        AgentState::FailSafe(_) | AgentState::Stopping | AgentState::Stopped => {
            return ProtectionStatus::Unprotected;
        }
        AgentState::Starting => return ProtectionStatus::Unknown,
        _ => {}
    }
    let Some(policy) = policy else {
        return ProtectionStatus::Unknown;
    };
    match (policy.load, policy.mode) {
        (_, Mode::Disabled) => ProtectionStatus::Unprotected,
        (Load::FirstInstall, _) | (_, Mode::Monitor | Mode::Audit | Mode::Learning) => {
            ProtectionStatus::AuditOnly
        }
        (Load::Emergency | Load::Previous(_), Mode::Enforce) => ProtectionStatus::OutOfDate,
        (Load::Active { .. }, Mode::Enforce) if policy.stale => ProtectionStatus::OutOfDate,
        (Load::Active { .. }, Mode::Enforce) => ProtectionStatus::Protected,
    }
}

/// The wire form of an agent state.
#[must_use]
pub fn agent_status(state: &AgentState) -> AgentStatus {
    match state {
        AgentState::Starting => AgentStatus::Starting,
        AgentState::Running => AgentStatus::Running,
        AgentState::Degraded(_) => AgentStatus::Degraded,
        AgentState::SafeMode => AgentStatus::SafeMode,
        AgentState::Updating => AgentStatus::Updating,
        AgentState::Stopping => AgentStatus::Stopping,
        AgentState::Stopped => AgentStatus::Stopped,
        AgentState::FailSafe(_) => AgentStatus::FailSafe,
    }
}

/// The row name of a subsystem without one.
const UNNAMED: &str = "<unnamed>";

/// The health detail for `report`, with `policy` if the agent has one.
/// Text is cut to its bound and lists to [`MAX_HEALTH_ITEMS`], so building
/// it never fails. When there are more subsystems than rows, the last row
/// stands for the ones left out, with the worst of their statuses, so the
/// summary still counts every subsystem.
#[must_use]
pub fn detail(report: &HealthReport, policy: Option<&PolicyFacts>) -> HealthDetail {
    let mut reasons: Vec<_> = match &report.state {
        AgentState::Degraded(r) => r.iter().filter_map(|t| clip(t)).collect(),
        AgentState::FailSafe(r) => clip(r).into_iter().collect(),
        _ => Vec::new(),
    };
    let mut etw_lost = false;
    let mut rows: Vec<SubsystemHealth> = report
        .subsystems
        .iter()
        .filter_map(|row| {
            let (status, message) = check_status(row);
            if message
                .as_deref()
                .is_some_and(|m| m.contains(palisade_proto::comms::health::ETW_SESSION_LOST))
            {
                etw_lost = true;
            }
            Some(SubsystemHealth {
                // The supervisor refuses empty names; should one get here,
                // its row still counts towards the summary.
                name: clip(row.name).or_else(|| clip(UNNAMED))?,
                status,
                message: message.as_deref().and_then(clip::<MAX_HEALTH_TEXT>),
                restarts: row.restarts,
            })
        })
        .collect();
    if rows.len() > MAX_HEALTH_ITEMS {
        let rest = rows.split_off(MAX_HEALTH_ITEMS - 1);
        rows.extend(omitted(&rest));
    }
    let mut state = agent_status(&report.state);
    if etw_lost {
        if state == AgentStatus::Running {
            state = AgentStatus::Degraded;
        }
        if !reasons
            .iter()
            .any(|r| r.as_str() == palisade_proto::comms::health::ETW_SESSION_LOST)
            && let Some(tag) =
                clip::<MAX_HEALTH_TEXT>(palisade_proto::comms::health::ETW_SESSION_LOST)
        {
            reasons.push(tag);
        }
    }
    HealthDetail {
        native_policies: None,
        state,
        protection: protection(&report.state, policy),
        degraded_reasons: bounded(reasons),
        subsystems: bounded(rows),
        selftest: None,
    }
}

/// The row standing for `rest`, the subsystems past the row bound: the
/// worst of their statuses and the sum of their restarts.
fn omitted(rest: &[SubsystemHealth]) -> Option<SubsystemHealth> {
    let rank = |s: CheckStatus| match s {
        CheckStatus::Ok => 0,
        CheckStatus::Warn => 1,
        CheckStatus::Fail => 2,
    };
    let status = rest
        .iter()
        .map(|r| r.status)
        .max_by_key(|s| rank(*s))
        .unwrap_or(CheckStatus::Ok);
    let worst = rest.iter().filter(|r| r.status == status).count();
    let message = match status {
        CheckStatus::Ok => None,
        CheckStatus::Warn => Some(format!("{worst} of them warn")),
        CheckStatus::Fail => Some(format!("{worst} of them fail")),
    };
    Some(SubsystemHealth {
        name: clip(&format!("+{} more", rest.len()))?,
        status,
        message: message.as_deref().and_then(clip::<MAX_HEALTH_TEXT>),
        restarts: rest
            .iter()
            .fold(0u32, |sum, r| sum.saturating_add(r.restarts)),
    })
}

fn bounded<T>(mut items: Vec<T>) -> BoundedVec<T, MAX_HEALTH_ITEMS> {
    items.truncate(MAX_HEALTH_ITEMS);
    BoundedVec::new(items).unwrap_or_default()
}

/// The policy facts of `cache` at trusted time `now`.
#[must_use]
pub fn policy_facts(
    cache: &crate::policy_cache::PolicyCache,
    now: palisade_proto::events::Timestamp,
) -> PolicyFacts {
    // One status, so every fact describes the same policy.
    let status = cache.status(now);
    PolicyFacts {
        load: status.load,
        stale: status.staleness.is_some_and(|s| s.is_stale()),
        mode: status.mode,
    }
}

/// Builds the health detail sent with each check-in.
pub type HealthSource = std::sync::Arc<dyn Fn() -> Option<HealthDetail> + Send + Sync>;

pub mod selftest;
pub mod subsystem;

/// Where the health snapshot lives: `PALISADE_DATA_DIR` if set, the same
/// directory the device identity uses; otherwise `%ProgramData%\Palisade\data`
/// on Windows, and nowhere elsewhere (development builds keep no state).
pub fn data_dir(var: impl Fn(&str) -> Option<String>) -> Option<std::path::PathBuf> {
    if let Some(dir) = var("PALISADE_DATA_DIR").filter(|d| !d.is_empty()) {
        return Some(std::path::PathBuf::from(dir));
    }
    if !cfg!(windows) {
        return None;
    }
    crate::config::install_path(var("ProgramData").as_deref().map(std::ffi::OsStr::new))
        .ok()?
        .parent()
        .map(|p| p.join("data"))
}

/// The health snapshot file in the agent's data directory, rewritten on
/// every check, for `palisade-agent --status` and the support bundle.
pub const SNAPSHOT_FILE: &str = "health.json";

/// The largest snapshot file read, in bytes.
const MAX_SNAPSHOT: u64 = 256 * 1024;

/// What the health subsystem writes on every check.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    /// When it was written, by the agent's clock.
    pub written_at: palisade_proto::events::Timestamp,
    /// The agent that wrote it.
    pub agent_version: String,
    /// The health.
    pub detail: HealthDetail,
}

/// Writes `snapshot` to `dir/health.json`, replacing it whole.
///
/// # Errors
///
/// The I/O error.
pub fn write_snapshot(dir: &std::path::Path, snapshot: &Snapshot) -> std::io::Result<()> {
    let safe = crate::admin::redact_snapshot(crate::admin::health_redactor()?, snapshot);
    let json = serde_json::to_vec_pretty(&safe).map_err(std::io::Error::other)?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(SNAPSHOT_FILE);
    let tmp = dir.join(format!("{SNAPSHOT_FILE}.tmp"));
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)
}

/// Reads `dir/health.json`. `Ok(None)` if there is none.
///
/// # Errors
///
/// The I/O error, or `InvalidData` for a file that is too large or not a
/// snapshot.
pub fn read_snapshot(dir: &std::path::Path) -> std::io::Result<Option<Snapshot>> {
    use std::io::Read as _;
    let path = dir.join(SNAPSHOT_FILE);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is over {MAX_SNAPSHOT} bytes", path.display()),
        ));
    }
    let snapshot = serde_json::from_slice(&bytes).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid health snapshot")
    })?;
    // Older agents wrote raw supervisor messages. Apply the current rules
    // on reads as well, before the admin CLI or collector sees this data.
    Ok(Some(crate::admin::redact_snapshot(
        crate::admin::health_redactor()?,
        &snapshot,
    )))
}

#[cfg(test)]
mod tests;
