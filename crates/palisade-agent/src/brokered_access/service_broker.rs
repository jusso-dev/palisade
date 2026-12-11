//! Brokered Windows Service Control Manager (SCM) execution, temporary DACL
//! grant mode with durable rollback journal, and native command interception (#153).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use palisade_core::platform::Clock;
use palisade_policy::brokered_access::{
    DEFAULT_DACL_TTL_SECONDS, PromptConfig, ServiceBinaryInfo, ServiceConfigField,
    ServiceControlAction, ServiceControlDecision, ServiceControlPolicy, ServiceControlRequest,
    ServiceControlVerdict, ServiceDecisionReason, ServiceDeliveryMode, SupportToken,
    evaluate_service_control, events,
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
        let next_seq = u64::try_from(grants.len()).unwrap_or(0);
        Ok(Self {
            path: Some(path),
            grants,
            next_seq,
        })
    }

    /// Records a new temporary DACL grant prior to modifying the service DACL.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if appending to the persisted journal fails.
    pub fn record_grant(&mut self, grant: NewDaclGrant) -> Result<DaclGrantRecord, JournalError> {
        self.next_seq = self.next_seq.saturating_add(1);
        let rec = DaclGrantRecord {
            grant_id: format!("dacl-{}-{}", grant.granted_at, self.next_seq),
            service_name: grant.service_name,
            user_sid: grant.user_sid,
            previous_dacl: grant.previous_dacl,
            temporary_dacl: grant.temporary_dacl,
            rule_id: grant.rule_id,
            granted_at: grant.granted_at,
            expires_at: grant.expires_at,
            reverted: false,
        };
        self.append_line(&rec)?;
        self.grants.push(rec.clone());
        Ok(rec)
    }

    /// Marks `grant_id` as reverted and persists the updated record.
    ///
    /// # Errors
    ///
    /// Returns [`JournalError`] if persisting the update fails.
    pub fn mark_reverted(&mut self, grant_id: &str) -> Result<bool, JournalError> {
        let Some(rec) = self.grants.iter_mut().find(|g| g.grant_id == grant_id) else {
            return Ok(false);
        };
        rec.reverted = true;
        let snapshot = rec.clone();
        self.append_line(&snapshot)?;
        Ok(true)
    }

    /// Returns all currently active (un-reverted) temporary DACL grants.
    #[must_use]
    pub fn active_grants(&self) -> Vec<&DaclGrantRecord> {
        self.grants.iter().filter(|g| !g.reverted).collect()
    }

    /// Reverts every active grant whose `expires_at <= now`.
    pub fn revert_expired(&mut self, scm: &dyn ScmBackend, now: i64) -> Vec<RollbackOutcome> {
        let due: Vec<(String, String, String)> = self
            .grants
            .iter()
            .filter(|g| !g.reverted && now >= g.expires_at)
            .map(|g| {
                (
                    g.grant_id.clone(),
                    g.service_name.clone(),
                    g.previous_dacl.clone(),
                )
            })
            .collect();
        self.revert_list(scm, due)
    }

    /// Reverts every active grant unconditionally (used on agent shutdown and startup recovery).
    pub fn revert_all(&mut self, scm: &dyn ScmBackend) -> Vec<RollbackOutcome> {
        let pending: Vec<(String, String, String)> = self
            .grants
            .iter()
            .filter(|g| !g.reverted)
            .map(|g| {
                (
                    g.grant_id.clone(),
                    g.service_name.clone(),
                    g.previous_dacl.clone(),
                )
            })
            .collect();
        self.revert_list(scm, pending)
    }

    fn revert_list(
        &mut self,
        scm: &dyn ScmBackend,
        items: Vec<(String, String, String)>,
    ) -> Vec<RollbackOutcome> {
        let mut outcomes = Vec::with_capacity(items.len());
        for (grant_id, service_name, previous_dacl) in items {
            let res = match scm.set_service_dacl(&service_name, &previous_dacl) {
                Ok(()) => match self.mark_reverted(&grant_id) {
                    Ok(_) => Ok(()),
                    Err(e) => Err(e.to_string()),
                },
                Err(e) => Err(e.to_string()),
            };
            outcomes.push(RollbackOutcome {
                grant_id,
                service_name,
                result: res,
            });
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

/// Constructs a temporary SDDL appending `(A;;RPWP;;;<user_sid>)` to `base_dacl`.
#[must_use]
pub fn append_temp_start_stop_ace(base_dacl: &str, user_sid: &str) -> String {
    format!("{base_dacl}(A;;{TEMP_DACL_START_STOP_RIGHTS};;;{user_sid})")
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
        let previous_dacl = match self.scm.get_service_dacl(&req.service_name) {
            Ok(d) => d,
            Err(e) => {
                return ServiceBrokerResult::Failed {
                    error: e.to_string(),
                };
            }
        };
        let temporary_dacl = append_temp_start_stop_ace(&previous_dacl, &user_sid);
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
            previous_dacl,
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

    /// Evaluates a native SCM command line (`sc.exe`, `net`, PowerShell service
    /// cmdlets) and emits `service.control.blocked` if the command is refused.
    pub fn intercept_native_command(
        &self,
        command_line: &str,
        caller_is_admin: bool,
        user_name: Option<&str>,
        user_sid: Option<&str>,
        support_tokens: &[SupportToken],
    ) -> Option<ServiceControlDecision> {
        let commands = parse_service_command(command_line);
        let cmd = commands.into_iter().next()?;
        let action = map_sysctl_op(cmd.operation)?;
        let now = now_utc_secs(&self.clock);

        let svc_info = self.scm.query_service(&cmd.service).ok();
        let display_name = svc_info
            .as_ref()
            .map_or_else(|| cmd.service.clone(), |s| s.display_name.clone());
        let binary = svc_info.as_ref().and_then(|s| s.binary.clone());

        let mut requested_config_fields = Vec::new();
        if action.is_configure() && command_line.to_ascii_lowercase().contains("binpath=") {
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
        let decision = evaluate_service_control(&self.policy, &policy_req, support_tokens);
        if decision.verdict == ServiceControlVerdict::Block {
            let evt = BrokeredEvent::new(events::SERVICE_CONTROL_BLOCKED, Outcome::Blocked, now)
                .with("service_name", cmd.service)
                .with("action", action.as_str())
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
        Some(decision)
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
