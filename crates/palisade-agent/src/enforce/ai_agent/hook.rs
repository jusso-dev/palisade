//! The AI-agent pre-execution hook and process-level check (#102).
//!
//! Harnesses that support command hooks pass the proposed command to the
//! `pal agent-hook` helper as JSON on stdin; the helper forwards it here and
//! prints the [`HookResponse`] *before* the harness runs anything. Every
//! other harness is covered by the process-level check at process creation,
//! [`HookService::process_verdict`], which is authoritative: both use the
//! same policy, and a hook answer is never an input to the process-level
//! check, so bypassing the hook grants nothing.
//!
//! On `require_human_approval` the service raises an approval request
//! tagged `actor = ai_agent`. Only a human can approve it
//! ([`HookService::answer_approval`]); until then the command stays held,
//! however often the agent asks. Repeated denies of the same command in
//! one session escalate to `stop`.

use std::collections::BTreeMap;

use palisade_policy::ai_agent::steering::SteeringVars;
use palisade_policy::ai_agent::{
    AgentAction, AgentDecision, AgentPolicy, ApprovalError, ApprovalRequest, Approver,
    CommandRequest, DenyRateLimiter, NextStep, SteeringResponse, effective_allow,
};
use serde::{Deserialize, Serialize};

use super::session::TokenUsage;

/// Largest hook request accepted, in bytes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;

/// The note added when a command is held for approval.
pub const APPROVAL_NOTE: &str = "Approval requested; do not retry until approved.";

/// A hook request from a harness.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct HookRequest {
    /// The harness's catalogue agent ID.
    pub agent_id: String,
    /// The session, if the harness knows it.
    pub session_id: Option<String>,
    /// The proposed command line.
    pub command: String,
    /// The working folder.
    pub cwd: String,
    /// Optional model, token and cost metadata. Stored, never trusted.
    pub usage: Option<TokenUsage>,
}

/// A hook response. `decision` is `allow`, `audit`, `allow_contained`,
/// `require_human_approval` or `deny`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct HookResponse {
    /// The decision.
    pub decision: &'static str,
    /// Why, for blocking decisions.
    pub reason_code: Option<&'static str>,
    /// The explanation, for blocking decisions.
    pub explanation: Option<String>,
    /// Approved alternatives.
    pub alternatives: Vec<String>,
    /// What to do next, for blocking decisions.
    pub next_step: Option<&'static str>,
    /// The deciding rule.
    pub policy_rule_id: String,
    /// An extra note.
    pub guidance_note: Option<String>,
}

impl HookResponse {
    fn from_steering(decision: &'static str, rule_id: &str, s: Option<&SteeringResponse>) -> Self {
        Self {
            decision,
            reason_code: s.map(|s| s.reason_code.as_str()),
            explanation: s.map(|s| s.explanation.clone()),
            alternatives: s.map(|s| s.alternatives.clone()).unwrap_or_default(),
            next_step: s.map(|s| s.next_step.as_str()),
            policy_rule_id: rule_id.to_owned(),
            guidance_note: s.and_then(|s| s.guidance_note.clone()),
        }
    }

    /// The fail-closed response for a request that could not be read.
    #[must_use]
    pub fn malformed(error: &HookError) -> Self {
        Self {
            decision: "deny",
            reason_code: Some("malformed_request"),
            explanation: Some(format!(
                "Palisade could not read the hook request: {error}."
            )),
            alternatives: Vec::new(),
            next_step: Some(NextStep::Stop.as_str()),
            policy_rule_id: "hook.malformed".to_owned(),
            guidance_note: None,
        }
    }
}

/// A problem with a hook request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookError {
    /// Longer than [`MAX_REQUEST_BYTES`].
    TooLarge,
    /// Not valid JSON for a [`HookRequest`].
    Json(String),
    /// No command.
    EmptyCommand,
}

impl std::fmt::Display for HookError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => write!(f, "request larger than {MAX_REQUEST_BYTES} bytes"),
            Self::Json(e) => write!(f, "invalid JSON: {e}"),
            Self::EmptyCommand => write!(f, "no command"),
        }
    }
}

impl std::error::Error for HookError {}

/// The process-level verdict for a launch in an agent session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessVerdict {
    /// Whether the launch goes ahead.
    pub allow: bool,
    /// For a refused launch with `stub_on_deny`, the stderr line the stub
    /// process writes in place of the command.
    pub stub_message: Option<String>,
    /// The exit code the stub (or the failed launch) reports.
    pub exit_code: Option<i32>,
    /// The agent policy's decision.
    pub decision: AgentDecision,
}

/// Decides hook requests and process launches for agent sessions.
#[derive(Debug)]
pub struct HookService {
    policy: AgentPolicy,
    limiter: DenyRateLimiter,
    approvals: BTreeMap<(String, String), ApprovalRequest>,
}

impl HookService {
    /// A service over a compiled policy.
    #[must_use]
    pub fn new(policy: AgentPolicy) -> Self {
        let rl = policy.section().rate_limit;
        Self {
            policy,
            limiter: DenyRateLimiter::new(rl.max_denies, rl.window_secs),
            approvals: BTreeMap::new(),
        }
    }

    /// Reads a hook request from raw stdin bytes.
    ///
    /// # Errors
    ///
    /// Too large, not JSON, or no command.
    pub fn parse(raw: &[u8]) -> Result<HookRequest, HookError> {
        if raw.len() > MAX_REQUEST_BYTES {
            return Err(HookError::TooLarge);
        }
        let req: HookRequest =
            serde_json::from_slice(raw).map_err(|e| HookError::Json(e.to_string()))?;
        if req.command.trim().is_empty() {
            return Err(HookError::EmptyCommand);
        }
        Ok(req)
    }

    /// Handles raw hook bytes and returns the JSON response. Unreadable
    /// requests fail closed with a deny.
    pub fn handle_raw(&mut self, raw: &[u8], now: i64) -> String {
        let resp = match Self::parse(raw) {
            Ok(req) => self.handle(&req, now),
            Err(e) => HookResponse::malformed(&e),
        };
        serde_json::to_string(&resp).unwrap_or_else(|_| {
            r#"{"decision":"deny","policy_rule_id":"hook.serialise"}"#.to_owned()
        })
    }

    fn session_key(req: &HookRequest) -> String {
        req.session_id
            .clone()
            .unwrap_or_else(|| req.agent_id.clone())
    }

    /// Decides a hook request. Nothing in the request can widen the policy.
    pub fn handle(&mut self, req: &HookRequest, now: i64) -> HookResponse {
        let mut creq = CommandRequest::new(&req.agent_id, &req.command, &req.cwd);
        creq.now = now;
        let d = self.policy.evaluate(&creq);
        let session = Self::session_key(req);
        let key = (session.clone(), req.command.clone());
        if d.action == AgentAction::RequireHumanApproval
            && self
                .approvals
                .get(&key)
                .is_some_and(ApprovalRequest::is_approved)
        {
            return HookResponse::from_steering("allow", "approval.human", None);
        }
        if !d.blocks {
            // Monitor-only: what would be blocked is reported as `audit`.
            let decision = if d.would_block {
                "audit"
            } else {
                d.action.as_str()
            };
            return HookResponse::from_steering(decision, &d.rule_id, d.steering.as_ref());
        }
        // Every blocking decision carries steering; fail closed regardless.
        let Some(steering) = d.steering.clone() else {
            return HookResponse::from_steering("deny", &d.rule_id, None);
        };
        if self.limiter.record(&session, &req.command, now) {
            let vars = SteeringVars {
                command: &req.command,
                agent: &req.agent_id,
                ..SteeringVars::default()
            };
            let s = DenyRateLimiter::escalate(steering, &vars);
            return HookResponse::from_steering("deny", "rate_limit", Some(&s));
        }
        let mut resp = HookResponse::from_steering(d.action.as_str(), &d.rule_id, Some(&steering));
        if d.action == AgentAction::RequireHumanApproval {
            self.approvals.entry(key).or_insert_with(|| {
                ApprovalRequest::from_agent(&session, &req.agent_id, &req.command, &d.rule_id)
            });
            resp.guidance_note = Some(APPROVAL_NOTE.to_owned());
        }
        resp
    }

    /// Pending approval requests.
    pub fn pending_approvals(&self) -> impl Iterator<Item = &ApprovalRequest> {
        self.approvals
            .values()
            .filter(|a| !a.is_approved() && a.decided_by.is_none())
    }

    /// Answers an approval request. Only a human, other than the
    /// requester, can.
    ///
    /// # Errors
    ///
    /// No such request (reported as already decided), or the approver may
    /// not answer it.
    pub fn answer_approval(
        &mut self,
        session: &str,
        command: &str,
        approver: &Approver,
        approve: bool,
    ) -> Result<(), ApprovalError> {
        self.approvals
            .get_mut(&(session.to_owned(), command.to_owned()))
            .ok_or(ApprovalError::AlreadyDecided)?
            .decide(approver, approve)
    }

    /// The authoritative process-level verdict for a launch in an agent
    /// session. `human_allows` is the human policy's verdict: both must
    /// allow. A human-approved held command is allowed once, and the
    /// approval is consumed.
    pub fn process_verdict(
        &mut self,
        session: &str,
        req: &CommandRequest,
        human_allows: bool,
    ) -> ProcessVerdict {
        let decision = self.policy.evaluate(req);
        let key = (session.to_owned(), req.command_line.clone());
        let approved = decision.action == AgentAction::RequireHumanApproval
            && self
                .approvals
                .get(&key)
                .is_some_and(ApprovalRequest::is_approved);
        if approved {
            self.approvals.remove(&key);
        }
        let allow = human_allows && (approved || effective_allow(true, &decision));
        let section = self.policy.section();
        let stub_message = (!allow && section.stub_on_deny).then(|| {
            decision.steering.as_ref().map_or_else(
                || "Palisade: blocked".to_owned(),
                SteeringResponse::stub_message,
            )
        });
        ProcessVerdict {
            allow,
            exit_code: (!allow).then_some(section.deny_exit_code),
            stub_message,
            decision,
        }
    }

    /// Forgets a session's rate-limit history.
    pub fn end_session(&mut self, session: &str) {
        self.limiter.end_session(session);
        self.approvals.retain(|(s, _), _| s != session);
    }
}
