//! Child-process and application-interaction enforcement (#175).
//!
//! The rules and their evaluation are `palisade_policy::child_process`;
//! this module is the agent's side:
//!
//! - [`ChildProcessEnforcer`] decides a launch from the process-creation
//!   callback: it asks the [`RequesterAttribution`] hook who asked a broker
//!   for the launch (#173), caches the decision per
//!   `(parent image id, child image id, command-line hash)` ([`cache`]),
//!   combines it with any `app_interaction` `spawn` decision, and turns
//!   it into a driver verdict. With no driver the verdict is always allow,
//!   and decisions are reported as audited.
//! - [`event`] builds the `containment.decision` event for each match.
//! - [`block_notification`] builds the tray notification for a block,
//!   with the "request exception" button when the policy allows it.
//!
//! Live wiring (the driver's `PsSetCreateProcessNotifyRoutineEx2` callback,
//! `ObRegisterCallbacks` for open-process rights, the ETW consumer and the
//! tray) is follow-up work.

#![forbid(unsafe_code)]

pub mod cache;
pub mod event;

use palisade_core::Mode;
use palisade_core::driver_abi::VerdictAction;
use palisade_policy::child_process::{
    AppInteractionPolicy, BrokerKind, BrokeredRequester, ChildProcessPolicy, Decision, Effect,
    ImageFacts, InteractionOp, InteractionRequest, LaunchRequest, OpenProcessDecision,
    OpenProcessRequest, RuleSource,
};
use palisade_policy::context::UserContext;
use palisade_proto::events::{Event, Timestamp};
use palisade_proto::tray::{BlockNotificationPayload, NotificationStyle};

use self::cache::{CacheKey, CacheStats, DecisionCache};
use self::event::{DecisionInput, Section, containment_decision_event};

/// A process created by a broker, as the process-creation callback sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokeredLaunch<'a> {
    /// The broker image (the parent of the new process).
    pub broker_image: &'a ImageFacts,
    /// The new process's image.
    pub child: &'a ImageFacts,
    /// The new process's ID.
    pub child_pid: u32,
}

/// Names the process that asked a broker for a launch (#173). The default
/// implementation knows nothing, so launches are decided on their parent.
pub trait RequesterAttribution: Send + Sync {
    /// The requester, if this launch was brokered and attribution knows it.
    fn requester(&self, launch: &BrokeredLaunch<'_>) -> Option<BrokeredRequester>;
}

/// Attribution that never attributes.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAttribution;

impl RequesterAttribution for NoAttribution {
    fn requester(&self, _: &BrokeredLaunch<'_>) -> Option<BrokeredRequester> {
        None
    }
}

/// The broker a parent image is, by file name.
#[must_use]
pub fn broker_kind(parent: &ImageFacts) -> Option<BrokerKind> {
    match parent.name()?.as_str() {
        "wmiprvse.exe" => Some(BrokerKind::Wmi),
        "taskeng.exe" | "taskhostw.exe" => Some(BrokerKind::TaskScheduler),
        "dllhost.exe" => Some(BrokerKind::Com),
        "explorer.exe" => Some(BrokerKind::ShellExecute),
        // Task scheduler and many COM servers run in a service host.
        "svchost.exe" => Some(BrokerKind::TaskScheduler),
        _ => None,
    }
}

/// A launch, as the process-creation callback reports it.
#[derive(Clone, Debug, Default)]
pub struct ProcessCreation {
    /// The new process's ID.
    pub pid: u32,
    /// The new process's image.
    pub child: ImageFacts,
    /// `PS_CREATE_NOTIFY_INFO.CommandLine`.
    pub command_line: Option<String>,
    /// The creating process (the creator, not the declared parent).
    pub creator: ImageFacts,
    /// The creating process's command line.
    pub creator_command_line: Option<String>,
    /// The creator's ancestors, nearest first.
    pub ancestors: Vec<ImageFacts>,
    /// The user the new process runs as.
    pub user: UserContext,
}

/// What the agent does about one launch.
#[derive(Clone, Debug)]
pub struct LaunchVerdict {
    /// The driver verdict: `Deny` fails process creation
    /// (`STATUS_ACCESS_DENIED`).
    pub verdict: VerdictAction,
    /// Terminate the requesting process (`deny_and_kill_parent`, enforced).
    /// The event records the termination as requested; the executor reports
    /// whether it happened.
    pub kill_requester: bool,
    /// The decision.
    pub decision: Decision,
    /// The event to emit, if any.
    pub event: Option<Event>,
}

/// Decides launches and interactions for one containment profile.
pub struct ChildProcessEnforcer {
    child_process: ChildProcessPolicy,
    app_interaction: Option<AppInteractionPolicy>,
    attribution: Box<dyn RequesterAttribution>,
    cache: DecisionCache,
    mode: Mode,
    enforceable: bool,
}

impl core::fmt::Debug for ChildProcessEnforcer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ChildProcessEnforcer")
            .field("mode", &self.mode)
            .field("enforceable", &self.enforceable)
            .field("cache", &self.cache.stats())
            .finish_non_exhaustive()
    }
}

impl ChildProcessEnforcer {
    /// An enforcer. `enforceable` is whether a connected driver can fail
    /// process creation; without it every verdict is allow and decisions
    /// are reported as audited.
    #[must_use]
    pub fn new(child_process: ChildProcessPolicy, mode: Mode, enforceable: bool) -> Self {
        Self {
            child_process,
            app_interaction: None,
            attribution: Box::new(NoAttribution),
            cache: DecisionCache::default(),
            mode,
            enforceable,
        }
    }

    /// Adds an `app_interaction` section.
    #[must_use]
    pub fn with_app_interaction(mut self, policy: AppInteractionPolicy) -> Self {
        self.app_interaction = Some(policy);
        self
    }

    /// Sets the requester attribution hook (#173).
    #[must_use]
    pub fn with_attribution(mut self, attribution: Box<dyn RequesterAttribution>) -> Self {
        self.attribution = attribution;
        self
    }

    /// Replaces the policy, dropping cached decisions, whatever the
    /// generation: a replaced policy never answers from the old one's cache.
    pub fn set_policy(&mut self, child_process: ChildProcessPolicy, generation: u64) {
        self.child_process = child_process;
        self.cache.set_generation(generation);
        self.cache.clear();
    }

    /// Sets the mode and whether decisions can be enforced. Cached
    /// decisions stay: they do not depend on either.
    pub const fn set_mode(&mut self, mode: Mode, enforceable: bool) {
        self.mode = mode;
        self.enforceable = enforceable;
    }

    /// The decision cache counters.
    #[must_use]
    pub const fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    fn effect(&self, d: &Decision) -> Effect {
        match d.effect(self.mode) {
            Effect::Blocked { .. } if !self.enforceable => Effect::Audited,
            e => e,
        }
    }

    /// Decides a launch.
    pub fn on_process_create(&mut self, c: &ProcessCreation, at: Timestamp) -> LaunchVerdict {
        let requester = broker_kind(&c.creator).and_then(|_| {
            self.attribution.requester(&BrokeredLaunch {
                broker_image: &c.creator,
                child: &c.child,
                child_pid: c.pid,
            })
        });
        let req = LaunchRequest {
            child: c.child.clone(),
            command_line: c.command_line.clone(),
            parent: c.creator.clone(),
            parent_command_line: c.creator_command_line.clone(),
            ancestors: c.ancestors.clone(),
            requester,
            user: c.user.clone(),
        };
        let policy = &self.child_process;
        let child_decision = self
            .cache
            .get_or_insert_with(CacheKey::of(&req), || policy.evaluate(&req));
        let (decision, operation) = match self.spawn_decision(&req) {
            // The interaction decides only when strictly more restrictive,
            // so its `allow` never weakens a child-process decision.
            Some(spawn) if spawn.action.severity() > child_decision.action.severity() => {
                (spawn, Some(InteractionOp::Spawn))
            }
            _ => (child_decision, None),
        };
        let section = if operation.is_some() {
            Section::AppInteraction
        } else {
            Section::ChildProcess
        };
        let effect = self.effect(&decision);
        let (verdict, kill_requester) = match effect {
            Effect::Allowed => (VerdictAction::Allow, false),
            Effect::Audited => (VerdictAction::AuditAllow, false),
            Effect::Blocked { kill_parent } => (VerdictAction::Deny, kill_parent),
        };
        let event = containment_decision_event(&DecisionInput {
            section,
            decision: &decision,
            mode: self.mode,
            enforceable: self.enforceable,
            subject: &req.child,
            subject_command_line: req.command_line.as_deref(),
            actor: &req.parent,
            actor_command_line: req.parent_command_line.as_deref(),
            broker: req
                .requester
                .as_ref()
                .map(|r| (r.broker.as_str(), &r.requester)),
            operation,
            at,
        });
        LaunchVerdict {
            verdict,
            kill_requester,
            decision,
            event,
        }
    }

    /// The `app_interaction` decision for starting the child: `spawn` has
    /// no access right, so it is decided here, before the launch.
    fn spawn_decision(&self, req: &LaunchRequest) -> Option<Decision> {
        let policy = self.app_interaction.as_ref()?;
        // The requester's lineage stands in for the broker's, when known.
        let (source, source_ancestors) = req.requester.as_ref().map_or_else(
            || (req.parent.clone(), req.ancestors.clone()),
            |r| (r.requester.clone(), r.ancestors.clone()),
        );
        let d = policy.evaluate(&InteractionRequest {
            op: InteractionOp::Spawn,
            source,
            source_ancestors,
            target: req.child.clone(),
            target_command_line: req.command_line.clone(),
            user: req.user.clone(),
        });
        Some(Decision {
            attributed_to_requester: req.requester.is_some() && d.source != RuleSource::Default,
            ..d
        })
    }

    /// Decides an open-process request, returning the rights to grant and
    /// an event per controlled right asked for. Rights are removed only
    /// when enforced. `req.target_command_line`, when captured, is what
    /// `cmdline_match` tests.
    pub fn on_open_process(
        &self,
        req: &OpenProcessRequest<'_>,
        at: Timestamp,
    ) -> Option<(OpenProcessDecision, Vec<Event>)> {
        let policy = self.app_interaction.as_ref()?;
        let enforce = self.enforceable && self.mode == Mode::Enforce;
        let r = policy.evaluate_open_process(req, enforce);
        let events = r
            .decisions
            .iter()
            .filter_map(|(op, d)| {
                containment_decision_event(&DecisionInput {
                    section: Section::AppInteraction,
                    decision: d,
                    mode: self.mode,
                    enforceable: self.enforceable,
                    subject: req.target,
                    subject_command_line: req.target_command_line,
                    actor: req.source,
                    actor_command_line: None,
                    broker: None,
                    operation: Some(*op),
                    at,
                })
            })
            .collect();
        Some((r, events))
    }
}

/// Tray settings for child-process blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotifySettings {
    /// How to show it.
    pub style: NotificationStyle,
    /// Offer the "request exception" button.
    pub allow_request_exception: bool,
    /// Show the rule name.
    pub show_rule_names: bool,
}

/// The tray notification for a blocked launch (E11). `None` unless the
/// verdict blocked.
#[must_use]
pub fn block_notification(
    verdict: &LaunchVerdict,
    child: &ImageFacts,
    event_id: &str,
    settings: NotifySettings,
    occurred_at_unix_secs: i64,
) -> Option<BlockNotificationPayload> {
    if verdict.verdict != VerdictAction::Deny || settings.style == NotificationStyle::None {
        return None;
    }
    let path = child.path.clone().unwrap_or_default();
    Some(BlockNotificationPayload {
        block_event_id: event_id.to_owned(),
        file_name: child.name().unwrap_or_default(),
        file_path: path,
        file_sha256: child.sha256.clone().unwrap_or_default(),
        rule_id: verdict.decision.rule_id.clone().unwrap_or_default(),
        rule_name: settings
            .show_rule_names
            .then(|| {
                verdict
                    .decision
                    .message
                    .clone()
                    .or_else(|| verdict.decision.rule_id.clone())
            })
            .flatten(),
        request_type: palisade_proto::approvals::RequestType::ContainmentException,
        style: settings.style,
        allow_request_access: settings.allow_request_exception,
        allow_self_approve: false,
        allow_dont_show_again: false,
        challenge: None,
        repeat_count: 1,
        occurred_at_unix_secs,
    })
}

#[cfg(test)]
mod tests;
