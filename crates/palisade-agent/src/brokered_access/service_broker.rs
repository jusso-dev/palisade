//! Brokered Windows Service Control Manager (SCM) execution, temporary DACL
//! grant mode with durable rollback journal, and native command interception (#153).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};

use palisade_core::platform::Clock;
use palisade_fileid::fsctx::Sid;
use palisade_policy::brokered_access::{
    DEFAULT_DACL_TTL_SECONDS, PromptConfig, ServiceBinaryInfo, ServiceConfigField,
    ServiceControlAction, ServiceControlDecision, ServiceControlPolicy, ServiceControlRequest,
    ServiceControlVerdict, ServiceDecisionReason, ServiceDeliveryMode, SupportToken,
    evaluate_service_control, events, is_builtin_protected_service,
};
use palisade_policy::sysctl::ServiceOperation;
use palisade_proto::events::Outcome;
use serde::{Deserialize, Serialize};

use super::{BrokeredEvent, BrokeredEventSink, PromptDecision, PromptHandler, now_utc_secs};
use crate::sysctl::service::parse_service_command;

/// SDDL access rights representing `SERVICE_START | SERVICE_STOP` (RP = start, WP = stop).
pub const TEMP_DACL_START_STOP_RIGHTS: &str = "RPWP";

/// Start type values accepted by brokered service configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    /// Starts automatically at boot.
    Automatic,
    /// Starts on demand.
    Manual,
    /// Service cannot be started.
    Disabled,
}

/// One permitted configuration mutation passed to [`ScmBackend::perform_action`].
///
/// Notice `binPath` is intentionally absent from this enum as a compile-time
/// defence-in-depth counterpart to the hard-coded policy ban.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceConfigChange {
    /// Change the service startup mode (`start_type`).
    StartType(ServiceStartType),
    /// Change the human-readable display name.
    DisplayName(String),
    /// Change the service description.
    Description(String),
    /// Change failure / recovery actions.
    FailureActions(String),
    /// Toggle delayed auto-start.
    DelayedAutoStart(bool),
    /// Update service dependencies.
    Dependencies(Vec<String>),
}

impl ServiceConfigChange {
    /// Maps this mutation to its corresponding policy [`ServiceConfigField`].
    #[must_use]
    pub const fn field(&self) -> ServiceConfigField {
        match self {
            Self::StartType(_) => ServiceConfigField::StartType,
            Self::DisplayName(_) => ServiceConfigField::DisplayName,
            Self::Description(_) => ServiceConfigField::Description,
            Self::FailureActions(_) => ServiceConfigField::FailureActions,
            Self::DelayedAutoStart(_) => ServiceConfigField::DelayedAutoStart,
            Self::Dependencies(_) => ServiceConfigField::Dependencies,
        }
    }
}

/// Service metadata queried from the SCM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScmServiceInfo {
    /// Service key name.
    pub service_name: String,
    /// Service display name.
    pub display_name: String,
    /// Optional binary identity facts.
    pub binary: Option<ServiceBinaryInfo>,
    /// Current SDDL security descriptor string.
    pub dacl: String,
}

/// Failure returned by an [`ScmBackend`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScmError {
    /// The named service does not exist.
    NotFound(String),
    /// The SCM refused the operation.
    AccessDenied(String),
    /// Another SCM error occurred.
    Failed(String),
}

impl fmt::Display for ScmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(s) => write!(f, "service not found: {s}"),
            Self::AccessDenied(s) => write!(f, "service access denied: {s}"),
            Self::Failed(s) => write!(f, "service operation failed: {s}"),
        }
    }
}

impl std::error::Error for ScmError {}

/// Narrow OS seam for Service Control Manager operations.
pub trait ScmBackend: Send + Sync {
    /// Queries metadata and current DACL for `service_name`.
    fn query_service(&self, service_name: &str) -> Result<ScmServiceInfo, ScmError>;

    /// Executes `action` as SYSTEM against `service_name`.
    fn perform_action(
        &self,
        service_name: &str,
        action: ServiceControlAction,
        config_changes: &[ServiceConfigChange],
    ) -> Result<(), ScmError>;

    /// Reads the current SDDL security descriptor for `service_name`.
    fn get_service_dacl(&self, service_name: &str) -> Result<String, ScmError>;

    /// Sets the SDDL security descriptor (`SetServiceObjectSecurity`) for `service_name`.
    fn set_service_dacl(&self, service_name: &str, dacl: &str) -> Result<(), ScmError>;
}

/// In-memory [`ScmBackend`] for cross-platform unit tests and the simulator.
#[derive(Debug, Default)]
pub struct MockScmBackend {
    state: Mutex<MockScmState>,
}

#[derive(Debug, Default)]
struct MockScmState {
    services: BTreeMap<String, ScmServiceInfo>,
    actions: Vec<(String, ServiceControlAction, Vec<ServiceConfigChange>)>,
    dacl_history: Vec<(String, String)>,
    fail_next_action: Option<String>,
    fail_next_dacl_set: Option<String>,
}

impl MockScmBackend {
    /// Registers a service in the mock SCM.
    pub fn register_service(&self, info: ScmServiceInfo) {
        let key = info.service_name.to_ascii_lowercase();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .services
            .insert(key, info);
    }

    /// Injects a one-shot failure for the next [`ScmBackend::perform_action`] call.
    pub fn fail_next_action(&self, msg: impl Into<String>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fail_next_action = Some(msg.into());
    }

    /// Injects a one-shot failure for the next [`ScmBackend::set_service_dacl`] call.
    pub fn fail_next_dacl_set(&self, msg: impl Into<String>) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .fail_next_dacl_set = Some(msg.into());
    }

    /// Returns all executed SCM actions.
    #[must_use]
    pub fn performed_actions(
        &self,
    ) -> Vec<(String, ServiceControlAction, Vec<ServiceConfigChange>)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .actions
            .clone()
    }

    /// Returns all `(service_name, dacl)` writes applied.
    #[must_use]
    pub fn dacl_history(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dacl_history
            .clone()
    }
}

impl ScmBackend for MockScmBackend {
    fn query_service(&self, service_name: &str) -> Result<ScmServiceInfo, ScmError> {
        let key = service_name.to_ascii_lowercase();
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .services
            .get(&key)
            .cloned()
            .ok_or_else(|| ScmError::NotFound(service_name.to_owned()))
    }

    fn perform_action(
        &self,
        service_name: &str,
        action: ServiceControlAction,
        config_changes: &[ServiceConfigChange],
    ) -> Result<(), ScmError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(msg) = guard.fail_next_action.take() {
            return Err(ScmError::Failed(msg));
        }
        let key = service_name.to_ascii_lowercase();
        if !guard.services.contains_key(&key) {
            return Err(ScmError::NotFound(service_name.to_owned()));
        }
        guard
            .actions
            .push((service_name.to_owned(), action, config_changes.to_vec()));
        Ok(())
    }

    fn get_service_dacl(&self, service_name: &str) -> Result<String, ScmError> {
        self.query_service(service_name).map(|s| s.dacl)
    }

    fn set_service_dacl(&self, service_name: &str, dacl: &str) -> Result<(), ScmError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(msg) = guard.fail_next_dacl_set.take() {
            return Err(ScmError::Failed(msg));
        }
        let key = service_name.to_ascii_lowercase();
        let Some(svc) = guard.services.get_mut(&key) else {
            return Err(ScmError::NotFound(service_name.to_owned()));
        };
        svc.dacl = dacl.to_owned();
        guard
            .dacl_history
            .push((service_name.to_owned(), dacl.to_owned()));
        Ok(())
    }
}

/// One recorded temporary DACL grant tracked for rollback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaclGrantRecord {
    /// Unique grant identifier.
    pub grant_id: String,
    /// Target service key name.
    pub service_name: String,
    /// User SID temporarily granted `SERVICE_START | SERVICE_STOP`.
    pub user_sid: String,
    /// Original SDDL captured prior to modification.
    pub previous_dacl: String,
    /// Temporary SDDL applied to the service.
    pub temporary_dacl: String,
    /// Policy rule ID that authorised the grant.
    pub rule_id: String,
    /// UTC seconds when granted.
    pub granted_at: i64,
    /// UTC seconds when the grant expires.
    pub expires_at: i64,
    /// Whether the original DACL has been restored.
    pub reverted: bool,
}

/// Failure reading or persisting the DACL rollback journal.
#[derive(Debug)]
pub enum JournalError {
    /// Filesystem I/O failure.
    Io(io::Error),
    /// Corrupted JSON line in the persisted journal.
    Parse(String),
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "journal I/O error: {err}"),
            Self::Parse(msg) => write!(f, "journal parse error: {msg}"),
        }
    }
}

impl std::error::Error for JournalError {}

impl From<io::Error> for JournalError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Result of attempting to roll back one temporary DACL grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackOutcome {
    /// Grant identifier.
    pub grant_id: String,
    /// Service name.
    pub service_name: String,
    /// `Ok(())` when the original DACL was restored; `Err(msg)` otherwise.
    pub result: Result<(), String>,
}

/// Parameters for recording a new temporary DACL grant in [`DaclRollbackJournal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDaclGrant {
    /// Target service key name.
    pub service_name: String,
    /// User SID receiving temporary `SERVICE_START | SERVICE_STOP` rights.
    pub user_sid: String,
    /// Original SDDL captured prior to modification.
    pub previous_dacl: String,
    /// Temporary SDDL applied to the service.
    pub temporary_dacl: String,
    /// Authorising policy rule ID.
    pub rule_id: String,
    /// UTC seconds when granted.
    pub granted_at: i64,
    /// UTC seconds when the grant expires.
    pub expires_at: i64,
}

/// Durable rollback journal recording temporary service DACL grants.
///
/// Entries are persisted as JSON lines whenever a backing file path is
/// configured so that an agent restart or crash recovers and reverts any
/// outstanding temporary grants.
#[derive(Debug, Default)]
pub struct DaclRollbackJournal {
    path: Option<PathBuf>,
    grants: Vec<DaclGrantRecord>,
    /// Canonical original SDDL captured before any active temporary grants were
    /// applied to a service (keyed by lowercased service name).
    baselines: BTreeMap<String, String>,
    next_seq: u64,
}

impl DaclRollbackJournal {
    /// Creates an in-memory journal (no disk persistence).
    #[must_use]
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// Opens or creates a file-backed rollback journal at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if the existing journal cannot be read or parsed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref().to_path_buf();
        let mut grants = Vec::new();
        if path.exists() {
            let content = fs::read_to_string(&path)?;
            for (idx, line) in content.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let rec: DaclGrantRecord = serde_json::from_str(line).map_err(|e| {
                    JournalError::Parse(format!("line {}: {e}", idx.saturating_add(1)))
                })?;
                if let Some(existing) = grants
                    .iter_mut()
                    .find(|g: &&mut DaclGrantRecord| g.grant_id == rec.grant_id)
                {
                    *existing = rec;
                } else {
                    grants.push(rec);
                }
            }
        }
        let mut baselines = BTreeMap::new();
        for g in &grants {
            if !g.reverted {
                baselines
                    .entry(g.service_name.to_ascii_lowercase())
                    .or_insert_with(|| g.previous_dacl.clone());
            }
        }
        let next_seq = u64::try_from(grants.len()).unwrap_or(0);
        Ok(Self {
            path: Some(path),
            grants,
            baselines,
            next_seq,
        })
    }

    /// Returns the canonical baseline DACL recorded for `service_name` while at
    /// least one temporary grant is active on that service.
    #[must_use]
    pub fn baseline_dacl(&self, service_name: &str) -> Option<&str> {
        let key = service_name.to_ascii_lowercase();
        self.baselines.get(&key).map(String::as_str).or_else(|| {
            self.grants
                .iter()
                .find(|g| !g.reverted && g.service_name.eq_ignore_ascii_case(service_name))
                .map(|g| g.previous_dacl.as_str())
        })
    }

    /// Returns the distinct user SIDs holding currently active grants for
    /// `service_name`.
    #[must_use]
    pub fn active_sids_for_service(&self, service_name: &str) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut sids = Vec::new();
        for g in &self.grants {
            if !g.reverted
                && g.service_name.eq_ignore_ascii_case(service_name)
                && seen.insert(g.user_sid.clone())
            {
                sids.push(g.user_sid.clone());
            }
        }
        sids
    }

    /// Records a new temporary DACL grant prior to modifying the service DACL.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if appending to the persisted journal fails.
    pub fn record_grant(&mut self, grant: NewDaclGrant) -> Result<DaclGrantRecord, JournalError> {
        let key = grant.service_name.to_ascii_lowercase();
        let canonical_baseline = self
            .baselines
            .get(&key)
            .cloned()
            .unwrap_or_else(|| grant.previous_dacl.clone());
        self.next_seq = self.next_seq.saturating_add(1);
        let rec = DaclGrantRecord {
            grant_id: format!("dacl-{}-{}", grant.granted_at, self.next_seq),
            service_name: grant.service_name,
            user_sid: grant.user_sid,
            previous_dacl: canonical_baseline.clone(),
            temporary_dacl: grant.temporary_dacl,
            rule_id: grant.rule_id,
            granted_at: grant.granted_at,
            expires_at: grant.expires_at,
            reverted: false,
        };
        self.append_line(&rec)?;
        self.baselines.entry(key).or_insert(canonical_baseline);
        self.grants.push(rec.clone());
        Ok(rec)
    }

    /// Marks `grant_id` as reverted and persists the updated record.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if persisting the update fails.
    pub fn mark_reverted(&mut self, grant_id: &str) -> Result<bool, JournalError> {
        let Some(pos) = self.grants.iter().position(|g| g.grant_id == grant_id) else {
            return Ok(false);
        };
        self.grants[pos].reverted = true;
        let snapshot = self.grants[pos].clone();
        self.append_line(&snapshot)?;
        let svc_key = snapshot.service_name.to_ascii_lowercase();
        if !self
            .grants
            .iter()
            .any(|g| !g.reverted && g.service_name.eq_ignore_ascii_case(&snapshot.service_name))
        {
            self.baselines.remove(&svc_key);
        }
        Ok(true)
    }

    /// Returns all currently active (un-reverted) temporary DACL grants.
    #[must_use]
    pub fn active_grants(&self) -> Vec<&DaclGrantRecord> {
        self.grants.iter().filter(|g| !g.reverted).collect()
    }

    /// Reverts every active grant whose `expires_at <= now`, recomputing each
    /// affected service's DACL from its canonical baseline plus any remaining
    /// unexpired grants so overlapping grants never leak permissions.
    pub fn revert_expired(&mut self, scm: &dyn ScmBackend, now: i64) -> Vec<RollbackOutcome> {
        let due_ids: BTreeSet<String> = self
            .grants
            .iter()
            .filter(|g| !g.reverted && now >= g.expires_at)
            .map(|g| g.grant_id.clone())
            .collect();
        self.revert_selected(scm, &due_ids)
    }

    /// Reverts every active grant unconditionally (used on agent shutdown and
    /// startup recovery), restoring each service's canonical baseline DACL.
    pub fn revert_all(&mut self, scm: &dyn ScmBackend) -> Vec<RollbackOutcome> {
        let all_ids: BTreeSet<String> = self
            .grants
            .iter()
            .filter(|g| !g.reverted)
            .map(|g| g.grant_id.clone())
            .collect();
        self.revert_selected(scm, &all_ids)
    }

    fn revert_selected(
        &mut self,
        scm: &dyn ScmBackend,
        reverting_ids: &BTreeSet<String>,
    ) -> Vec<RollbackOutcome> {
        if reverting_ids.is_empty() {
            return Vec::new();
        }
        // Group due grants by lowercased service name while preserving order.
        let mut by_service: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
        for g in &self.grants {
            if !g.reverted && reverting_ids.contains(&g.grant_id) {
                let key = g.service_name.to_ascii_lowercase();
                let entry = by_service
                    .entry(key)
                    .or_insert_with(|| (g.service_name.clone(), Vec::new()));
                entry.1.push(g.grant_id.clone());
            }
        }

        let mut outcomes = Vec::with_capacity(reverting_ids.len());
        for (svc_key, (service_name, grant_ids)) in by_service {
            let baseline = self
                .baselines
                .get(&svc_key)
                .cloned()
                .or_else(|| {
                    self.grants
                        .iter()
                        .find(|g| !g.reverted && g.service_name.eq_ignore_ascii_case(&service_name))
                        .map(|g| g.previous_dacl.clone())
                })
                .unwrap_or_default();

            let mut remaining_sids = Vec::new();
            let mut seen_sids = BTreeSet::new();
            for g in &self.grants {
                if !g.reverted
                    && !reverting_ids.contains(&g.grant_id)
                    && g.service_name.eq_ignore_ascii_case(&service_name)
                    && seen_sids.insert(g.user_sid.clone())
                {
                    remaining_sids.push(g.user_sid.clone());
                }
            }

            let target_dacl = match compose_temp_dacl(&baseline, &remaining_sids) {
                Ok(dacl) => dacl,
                Err(err) => {
                    for grant_id in grant_ids {
                        outcomes.push(RollbackOutcome {
                            grant_id,
                            service_name: service_name.clone(),
                            result: Err(err.clone()),
                        });
                    }
                    continue;
                }
            };

            let set_res = scm
                .set_service_dacl(&service_name, &target_dacl)
                .map_err(|e| e.to_string());
            for grant_id in grant_ids {
                let res = match &set_res {
                    Ok(()) => match self.mark_reverted(&grant_id) {
                        Ok(_) => Ok(()),
                        Err(e) => Err(e.to_string()),
                    },
                    Err(msg) => Err(msg.clone()),
                };
                outcomes.push(RollbackOutcome {
                    grant_id,
                    service_name: service_name.clone(),
                    result: res,
                });
            }
        }
        outcomes
    }

    fn append_line(&self, rec: &DaclGrantRecord) -> Result<(), JournalError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        let line = serde_json::to_string(rec).map_err(|e| JournalError::Parse(e.to_string()))?;
        writeln!(file, "{line}")?;
        file.flush()?;
        Ok(())
    }
}

/// Validates that `user_sid` is a canonical numeric Windows SID
/// (`S-1-<authority>-<sub1>...`), preventing SDDL injection.
///
/// # Errors
///
/// Returns an error description if `user_sid` is empty, malformed, contains
/// whitespace or SDDL control characters, or is non-canonical.
pub fn validate_windows_sid(user_sid: &str) -> Result<(), String> {
    if user_sid.is_empty()
        || user_sid.trim() != user_sid
        || user_sid.chars().any(|c| {
            c.is_control() || matches!(c, '(' | ')' | ';' | ':' | ' ' | '\t' | '\r' | '\n')
        })
    {
        return Err(format!("invalid Windows SID: `{user_sid}`"));
    }
    let parsed =
        Sid::from_str(user_sid).map_err(|e| format!("invalid Windows SID `{user_sid}`: {e}"))?;
    if parsed.to_string() != user_sid {
        return Err(format!("non-canonical Windows SID: `{user_sid}`"));
    }
    Ok(())
}

fn find_dacl_splice_offset(base_dacl: &str) -> Result<(usize, bool), String> {
    if base_dacl.chars().any(char::is_control) {
        return Err("service SDDL contains control characters".to_owned());
    }
    let bytes = base_dacl.as_bytes();
    let mut depth: usize = 0;
    let mut dacl_start: Option<usize> = None;
    let mut first_sacl: Option<usize> = None;
    let mut dacl_end: Option<usize> = None;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                if depth == 0 {
                    return Err("unbalanced closing parenthesis in SDDL".to_owned());
                }
                depth -= 1;
            }
            _ => {}
        }
        if depth == 0 && i + 1 < bytes.len() && bytes[i + 1] == b':' {
            match b {
                b'D' if dacl_start.is_none() => dacl_start = Some(i),
                b'S' => {
                    if first_sacl.is_none() {
                        first_sacl = Some(i);
                    }
                    if dacl_start.is_some() && dacl_end.is_none() {
                        dacl_end = Some(i);
                    }
                }
                b'O' | b'G' if dacl_start.is_some() && dacl_end.is_none() => {
                    dacl_end = Some(i);
                }
                _ => {}
            }
        }
    }
    if depth != 0 {
        return Err("unbalanced opening parenthesis in SDDL".to_owned());
    }
    if dacl_start.is_some() {
        Ok((dacl_end.unwrap_or(base_dacl.len()), true))
    } else {
        Ok((first_sacl.unwrap_or(base_dacl.len()), false))
    }
}

/// Validates `user_sid` and `base_dacl`, splicing `(A;;RPWP;;;<user_sid>)`
/// into the SDDL `D:` DACL section strictly before any `S:` SACL section.
///
/// # Errors
///
/// Returns an error if `user_sid` is not a canonical Windows SID or `base_dacl`
/// has malformed SDDL structure.
pub fn try_append_temp_start_stop_ace(base_dacl: &str, user_sid: &str) -> Result<String, String> {
    validate_windows_sid(user_sid)?;
    let (splice_at, has_dacl) = find_dacl_splice_offset(base_dacl)?;
    let ace = format!("(A;;{TEMP_DACL_START_STOP_RIGHTS};;;{user_sid})");
    let mut out = String::with_capacity(base_dacl.len() + ace.len() + 2);
    out.push_str(&base_dacl[..splice_at]);
    if !has_dacl {
        out.push_str("D:");
    }
    out.push_str(&ace);
    out.push_str(&base_dacl[splice_at..]);
    Ok(out)
}

fn compose_temp_dacl(baseline: &str, active_sids: &[String]) -> Result<String, String> {
    let mut current = baseline.to_owned();
    for sid in active_sids {
        current = try_append_temp_start_stop_ace(&current, sid)?;
    }
    Ok(current)
}

/// Constructs a temporary SDDL splicing `(A;;RPWP;;;<user_sid>)` into the
/// `D:` section of `base_dacl` (before any `S:` SACL). Returns `base_dacl`
/// unchanged if `user_sid` is not a canonical Windows SID or `base_dacl` is
/// malformed; prefer [`try_append_temp_start_stop_ace`] when handling errors.
#[must_use]
pub fn append_temp_start_stop_ace(base_dacl: &str, user_sid: &str) -> String {
    try_append_temp_start_stop_ace(base_dacl, user_sid).unwrap_or_else(|_| base_dacl.to_owned())
}

/// Request submitted to [`ServiceBroker::execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredServiceRequest {
    /// Target service key name.
    pub service_name: String,
    /// Requested action.
    pub action: ServiceControlAction,
    /// Configuration changes for `configure_*` actions (cannot include `binPath`).
    pub config_changes: Vec<ServiceConfigChange>,
    /// Extra raw requested fields (for example, to pass through a `BinPath` attempt for explicit refusal).
    pub raw_config_fields: Vec<ServiceConfigField>,
    /// Whether the requesting user is a local administrator.
    pub caller_is_admin: bool,
    /// Requesting user name (`DOMAIN\user`).
    pub user_name: Option<String>,
    /// Requesting user SID (`S-1-5-21-...`).
    pub user_sid: Option<String>,
}

/// Result of executing a brokered service control request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServiceBrokerResult {
    /// Executed directly via the SYSTEM broker (or as authoriser).
    Executed {
        /// Policy decision.
        decision: ServiceControlDecision,
        /// Authoriser identity when completed via `run_as_authoriser`.
        authoriser: Option<String>,
    },
    /// Temporary `SERVICE_START | SERVICE_STOP` DACL grant applied and journaled.
    DaclGranted {
        /// Policy decision.
        decision: ServiceControlDecision,
        /// Recorded rollback entry.
        grant: DaclGrantRecord,
    },
    /// Operation refused by policy, self-protection, or `binPath` ban.
    Blocked {
        /// Policy decision.
        decision: ServiceControlDecision,
    },
    /// Prompted operation cancelled by the user.
    Cancelled {
        /// Policy decision.
        decision: ServiceControlDecision,
    },
    /// Audited under a `passive` rule without execution.
    Passive {
        /// Policy decision.
        decision: ServiceControlDecision,
    },
    /// Execution or journal operation failed.
    Failed {
        /// Human-readable error message.
        error: String,
    },
}

/// Endpoint broker for `service_action` rules (#153).
pub struct ServiceBroker<C> {
    policy: ServiceControlPolicy,
    scm: Arc<dyn ScmBackend>,
    sink: Arc<dyn BrokeredEventSink>,
    prompt: Option<Arc<dyn PromptHandler>>,
    clock: C,
    journal: DaclRollbackJournal,
}

impl<C: Clock> ServiceBroker<C> {
    /// Constructs a new [`ServiceBroker`].
    #[must_use]
    pub fn new(
        policy: ServiceControlPolicy,
        scm: Arc<dyn ScmBackend>,
        sink: Arc<dyn BrokeredEventSink>,
        prompt: Option<Arc<dyn PromptHandler>>,
        clock: C,
        journal: DaclRollbackJournal,
    ) -> Self {
        Self {
            policy,
            scm,
            sink,
            prompt,
            clock,
            journal,
        }
    }

    /// Returns a reference to the rollback journal.
    #[must_use]
    pub fn journal(&self) -> &DaclRollbackJournal {
        &self.journal
    }

    /// Evaluates and executes a service control request, emitting the structured event.
    pub fn execute(
        &mut self,
        req: &BrokeredServiceRequest,
        support_tokens: &[SupportToken],
    ) -> ServiceBrokerResult {
        let now = now_utc_secs(&self.clock);
        let svc_info = self.scm.query_service(&req.service_name).ok();
        let display_name = svc_info
            .as_ref()
            .map_or_else(|| req.service_name.clone(), |s| s.display_name.clone());
        let binary = svc_info.as_ref().and_then(|s| s.binary.clone());

        let mut requested_fields: Vec<ServiceConfigField> = req
            .config_changes
            .iter()
            .map(ServiceConfigChange::field)
            .collect();
        requested_fields.extend(req.raw_config_fields.iter().copied());

        let policy_req = ServiceControlRequest {
            service_name: req.service_name.clone(),
            display_name,
            binary,
            action: req.action,
            requested_config_fields: requested_fields,
            caller_is_admin: req.caller_is_admin,
            user_name: req.user_name.clone(),
            user_sid: req.user_sid.clone(),
            now,
        };

        let decision = evaluate_service_control(&self.policy, &policy_req, support_tokens);

        match decision.verdict {
            ServiceControlVerdict::Block => {
                self.emit_service_event(
                    events::SERVICE_CONTROL_BLOCKED,
                    Outcome::Blocked,
                    now,
                    req,
                    &decision,
                    None,
                    None,
                );
                ServiceBrokerResult::Blocked { decision }
            }
            ServiceControlVerdict::Passive => {
                self.emit_service_event(
                    events::SERVICE_CONTROL_ALLOWED,
                    Outcome::Audited,
                    now,
                    req,
                    &decision,
                    None,
                    Some("passive"),
                );
                ServiceBrokerResult::Passive { decision }
            }
            ServiceControlVerdict::Prompt => self.handle_prompt(req, decision, now),
            ServiceControlVerdict::AllowBrokered => {
                self.execute_brokered(req, decision, now, None, None)
            }
            ServiceControlVerdict::AllowDacl => self.execute_dacl(req, decision, now, None),
        }
    }

    fn handle_prompt(
        &mut self,
        req: &BrokeredServiceRequest,
        decision: ServiceControlDecision,
        now: i64,
    ) -> ServiceBrokerResult {
        let cfg = decision.prompt.clone().unwrap_or_else(|| PromptConfig {
            message: format!("Confirm {} on {}", req.action.as_str(), req.service_name),
            require_reason: false,
            allow_run_as_authoriser: false,
        });
        let response = self.prompt.as_ref().map_or(PromptDecision::Cancelled, |h| {
            h.prompt(&req.service_name, &cfg)
        });

        match response {
            PromptDecision::Cancelled => {
                self.emit_service_event(
                    events::SERVICE_CONTROL_CANCELLED,
                    Outcome::Cancelled,
                    now,
                    req,
                    &decision,
                    None,
                    None,
                );
                ServiceBrokerResult::Cancelled { decision }
            }
            PromptDecision::Approved { reason } => {
                if decision.delivery_mode == Some(ServiceDeliveryMode::Dacl) {
                    self.execute_dacl(req, decision, now, reason.as_deref())
                } else {
                    self.execute_brokered(req, decision, now, None, reason.as_deref())
                }
            }
            PromptDecision::RunAsAuthoriser { authoriser, reason } => {
                self.execute_brokered(req, decision, now, Some(authoriser), reason.as_deref())
            }
        }
    }

    fn execute_brokered(
        &self,
        req: &BrokeredServiceRequest,
        decision: ServiceControlDecision,
        now: i64,
        authoriser: Option<String>,
        reason: Option<&str>,
    ) -> ServiceBrokerResult {
        if let Err(err) =
            self.scm
                .perform_action(&req.service_name, req.action, &req.config_changes)
        {
            return ServiceBrokerResult::Failed {
                error: err.to_string(),
            };
        }
        let event_type = if authoriser.is_some() {
            events::SERVICE_CONTROL_RUN_AS_AUTHORISER
        } else {
            events::SERVICE_CONTROL_ALLOWED
        };
        self.emit_service_event(
            event_type,
            Outcome::Allowed,
            now,
            req,
            &decision,
            authoriser.as_deref(),
            reason,
        );
        ServiceBrokerResult::Executed {
            decision,
            authoriser,
        }
    }

    fn execute_dacl(
        &mut self,
        req: &BrokeredServiceRequest,
        decision: ServiceControlDecision,
        now: i64,
        reason: Option<&str>,
    ) -> ServiceBrokerResult {
        let Some(user_sid) = req.user_sid.clone() else {
            return ServiceBrokerResult::Failed {
                error: "user_sid is required for temporary DACL delivery mode".to_owned(),
            };
        };
        if let Err(err) = validate_windows_sid(&user_sid) {
            return ServiceBrokerResult::Failed { error: err };
        }
        let baseline_dacl = if let Some(existing) = self.journal.baseline_dacl(&req.service_name) {
            existing.to_owned()
        } else {
            match self.scm.get_service_dacl(&req.service_name) {
                Ok(d) => d,
                Err(e) => {
                    return ServiceBrokerResult::Failed {
                        error: e.to_string(),
                    };
                }
            }
        };
        let mut active_sids = self.journal.active_sids_for_service(&req.service_name);
        if !active_sids.contains(&user_sid) {
            active_sids.push(user_sid.clone());
        }
        let temporary_dacl = match compose_temp_dacl(&baseline_dacl, &active_sids) {
            Ok(d) => d,
            Err(err) => return ServiceBrokerResult::Failed { error: err },
        };
        let ttl = i64::from(
            decision
                .dacl_ttl_seconds
                .unwrap_or(DEFAULT_DACL_TTL_SECONDS),
        );
        let expires_at = now.saturating_add(ttl);
        let rule_id = decision
            .matched_rule_id
            .clone()
            .unwrap_or_else(|| "support-token".to_owned());

        let grant = match self.journal.record_grant(NewDaclGrant {
            service_name: req.service_name.clone(),
            user_sid,
            previous_dacl: baseline_dacl,
            temporary_dacl: temporary_dacl.clone(),
            rule_id,
            granted_at: now,
            expires_at,
        }) {
            Ok(g) => g,
            Err(e) => {
                return ServiceBrokerResult::Failed {
                    error: e.to_string(),
                };
            }
        };

        if let Err(e) = self
            .scm
            .set_service_dacl(&req.service_name, &temporary_dacl)
        {
            let _ = self.journal.mark_reverted(&grant.grant_id);
            return ServiceBrokerResult::Failed {
                error: e.to_string(),
            };
        }

        let mut evt = BrokeredEvent::new(events::SERVICE_CONTROL_ALLOWED, Outcome::Allowed, now)
            .with("service_name", req.service_name.clone())
            .with("action", req.action.as_str())
            .with("delivery_mode", ServiceDeliveryMode::Dacl.as_str())
            .with("grant_id", grant.grant_id.clone())
            .with("expires_at", grant.expires_at.to_string())
            .with_opt("rule_id", decision.matched_rule_id.clone())
            .with_opt("user_sid", req.user_sid.clone())
            .with_opt("reason", reason.map(str::to_owned));
        if let Some(tok) = &decision.support_token_id {
            evt = evt.with("support_token_id", tok.clone());
        }
        self.sink.emit(evt);

        ServiceBrokerResult::DaclGranted { decision, grant }
    }

    /// Reverts all expired temporary DACL grants against the SCM.
    pub fn reconcile_expired(&mut self) -> Vec<RollbackOutcome> {
        let now = now_utc_secs(&self.clock);
        self.journal.revert_expired(self.scm.as_ref(), now)
    }

    /// Reverts all active temporary DACL grants on agent stop.
    pub fn shutdown_revert(&mut self) -> Vec<RollbackOutcome> {
        self.journal.revert_all(self.scm.as_ref())
    }

    /// Reverts any un-reverted temporary DACL grants left in the journal after
    /// an unexpected agent restart.
    pub fn recover_on_startup(&mut self) -> Vec<RollbackOutcome> {
        self.journal.revert_all(self.scm.as_ref())
    }

    /// Evaluates every native SCM command (`sc.exe`, `net`, PowerShell service
    /// cmdlets) found on `command_line`, emitting `service.control.blocked` for
    /// any refused command and failing closed to the most restrictive decision
    /// across all parsed commands (including `sc sdset` and `sc delete` /
    /// `Remove-Service`).
    pub fn intercept_native_command(
        &self,
        command_line: &str,
        caller_is_admin: bool,
        user_name: Option<&str>,
        user_sid: Option<&str>,
        support_tokens: &[SupportToken],
    ) -> Option<ServiceControlDecision> {
        let commands = parse_service_command(command_line);
        if commands.is_empty() {
            return None;
        }
        let now = now_utc_secs(&self.clock);
        let lower_cmd = command_line.to_ascii_lowercase();
        let has_binpath = lower_cmd.contains("binpath=")
            || lower_cmd.contains("binpath =")
            || lower_cmd.contains("-binarypathname");

        let mut winning: Option<ServiceControlDecision> = None;

        for cmd in commands {
            let (action_label, decision) = match map_sysctl_op(cmd.operation) {
                Some(action) => {
                    let svc_info = self.scm.query_service(&cmd.service).ok();
                    let display_name = svc_info
                        .as_ref()
                        .map_or_else(|| cmd.service.clone(), |s| s.display_name.clone());
                    let binary = svc_info.as_ref().and_then(|s| s.binary.clone());

                    let mut requested_config_fields = Vec::new();
                    if action.is_configure() && has_binpath {
                        requested_config_fields.push(ServiceConfigField::BinPath);
                    }

                    let policy_req = ServiceControlRequest {
                        service_name: cmd.service.clone(),
                        display_name,
                        binary,
                        action,
                        requested_config_fields,
                        caller_is_admin,
                        user_name: user_name.map(str::to_owned),
                        user_sid: user_sid.map(str::to_owned),
                        now,
                    };
                    (
                        action.as_str(),
                        evaluate_service_control(&self.policy, &policy_req, support_tokens),
                    )
                }
                None => {
                    // `sc sdset` (ChangeDacl) and `sc delete` / `Remove-Service`
                    // (Delete) are never permitted through brokered service
                    // control; fail closed and preserve self-/tenant-protection
                    // semantics.
                    let label = match cmd.operation {
                        ServiceOperation::ChangeDacl => "change_dacl",
                        ServiceOperation::Delete => "delete",
                        _ => "unknown",
                    };
                    let builtin_protected = is_builtin_protected_service(&cmd.service);
                    let tenant_protected = !builtin_protected
                        && self
                            .policy
                            .protected_services
                            .iter()
                            .any(|pat| wildcard_match_ci(pat, &cmd.service));
                    let (reason, enforced_for_admins) = if builtin_protected {
                        (ServiceDecisionReason::SelfProtected, true)
                    } else if tenant_protected {
                        (ServiceDecisionReason::TenantProtected, true)
                    } else {
                        (ServiceDecisionReason::NoRuleMatched, false)
                    };
                    (
                        label,
                        ServiceControlDecision {
                            verdict: ServiceControlVerdict::Block,
                            reason,
                            delivery_mode: None,
                            matched_rule_id: None,
                            event_kind: events::SERVICE_CONTROL_BLOCKED,
                            support_token_id: None,
                            dacl_ttl_seconds: None,
                            prompt: None,
                            enforced_for_admins,
                        },
                    )
                }
            };

            if decision.verdict == ServiceControlVerdict::Block {
                let evt =
                    BrokeredEvent::new(events::SERVICE_CONTROL_BLOCKED, Outcome::Blocked, now)
                        .with("service_name", cmd.service)
                        .with("action", action_label)
                        .with("source", "native_scm_command")
                        .with("reason", reason_str(decision.reason))
                        .with(
                            "enforced_for_admins",
                            decision.enforced_for_admins.to_string(),
                        )
                        .with_opt("rule_id", decision.matched_rule_id.clone())
                        .with_opt("user_name", user_name.map(str::to_owned))
                        .with_opt("user_sid", user_sid.map(str::to_owned));
                self.sink.emit(evt);
            }

            let replace = match &winning {
                None => true,
                Some(prev) => decision_severity(&decision) > decision_severity(prev),
            };
            if replace {
                winning = Some(decision);
            }
        }
        winning
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_service_event(
        &self,
        event_type: &'static str,
        outcome: Outcome,
        at: i64,
        req: &BrokeredServiceRequest,
        decision: &ServiceControlDecision,
        authoriser: Option<&str>,
        reason_text: Option<&str>,
    ) {
        let evt = BrokeredEvent::new(event_type, outcome, at)
            .with("service_name", req.service_name.clone())
            .with("action", req.action.as_str())
            .with("reason", reason_str(decision.reason))
            .with(
                "enforced_for_admins",
                decision.enforced_for_admins.to_string(),
            )
            .with_opt(
                "delivery_mode",
                decision.delivery_mode.map(ServiceDeliveryMode::as_str),
            )
            .with_opt("rule_id", decision.matched_rule_id.clone())
            .with_opt("support_token_id", decision.support_token_id.clone())
            .with_opt("user_name", req.user_name.clone())
            .with_opt("user_sid", req.user_sid.clone())
            .with_opt("authoriser", authoriser.map(str::to_owned))
            .with_opt("user_reason", reason_text.map(str::to_owned));
        self.sink.emit(evt);
    }
}

/// Iterative ASCII case-insensitive `*`/`?` wildcard match (O(N*M), zero recursion).
fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern
        .trim()
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let t: Vec<char> = text
        .trim()
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

const fn decision_severity(decision: &ServiceControlDecision) -> (u8, u8) {
    let verdict_rank = match decision.verdict {
        ServiceControlVerdict::Block => 4,
        ServiceControlVerdict::Prompt => 3,
        ServiceControlVerdict::AllowBrokered | ServiceControlVerdict::AllowDacl => 2,
        ServiceControlVerdict::Passive => 1,
    };
    let reason_rank = match decision.reason {
        ServiceDecisionReason::SelfProtected => 5,
        ServiceDecisionReason::TenantProtected => 4,
        ServiceDecisionReason::BinPathForbidden => 3,
        ServiceDecisionReason::ConfigFieldForbidden => 2,
        ServiceDecisionReason::RuleMatched => 1,
        ServiceDecisionReason::SupportTokenOverride | ServiceDecisionReason::NoRuleMatched => 0,
    };
    (verdict_rank, reason_rank)
}

fn map_sysctl_op(op: ServiceOperation) -> Option<ServiceControlAction> {
    match op {
        ServiceOperation::Start => Some(ServiceControlAction::Start),
        ServiceOperation::Stop => Some(ServiceControlAction::Stop),
        ServiceOperation::Pause => Some(ServiceControlAction::Pause),
        ServiceOperation::Continue => Some(ServiceControlAction::Resume),
        ServiceOperation::ChangeConfig => Some(ServiceControlAction::ConfigureAll),
        ServiceOperation::ChangeDacl | ServiceOperation::Delete => None,
    }
}

const fn reason_str(reason: ServiceDecisionReason) -> &'static str {
    match reason {
        ServiceDecisionReason::BinPathForbidden => "bin_path_forbidden",
        ServiceDecisionReason::SelfProtected => "self_protected",
        ServiceDecisionReason::TenantProtected => "tenant_protected",
        ServiceDecisionReason::SupportTokenOverride => "support_token_override",
        ServiceDecisionReason::ConfigFieldForbidden => "config_field_forbidden",
        ServiceDecisionReason::RuleMatched => "rule_matched",
        ServiceDecisionReason::NoRuleMatched => "no_rule_matched",
    }
}
