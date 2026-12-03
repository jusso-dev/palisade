//! The review workflow and auto-apply for recommendations (#75).
//!
//! A recommendation enters review as an [`Item`] ([`intake`]), with its
//! chosen rules, its guardrail results ([`super::guard`]) and the replay
//! of the change. Every action on an item ([`act`]) is attributed, needs a
//! reason where the issue asks for one, and returns an [`AuditEntry`] for
//! the change history:
//!
//! ```text
//! proposed ──approve──▶ approved ──apply──▶ applied ──revert──▶ reverted
//!    │  ▲                  │
//!    │  └──restore── dismissed / rejected
//!    └──hold──▶ held ──approve (a second, different approver)──▶ approved
//! ```
//!
//! - An item with a `block` guardrail result can never be approved.
//! - An item with a `hold` result needs two approvals by different people.
//! - Dismissing takes a [`DismissScope`]: this recommendation, its whole
//!   cluster, or its files forever. Dismissed items stay hidden from later
//!   runs ([`intake`]) until restored.
//! - Editing an item's rules ([`edit`]) clears its approvals, and the
//!   caller re-runs the guardrails.
//!
//! [`apply`] turns approved items into one policy draft
//! ([`super::change::with_rules`]) that goes through the normal publish
//! path, and records it as a [`ChangeRecord`]. [`revert`] undoes a
//! recorded change with a forward draft and marks its items reverted.
//!
//! # Auto-apply
//!
//! Off unless a tenant turns it on for a group ([`Mode::AutoApply`]).
//! [`auto_select`] then picks only items that have no `block` or `hold`
//! result (and no `warn` unless allowed), use the strongest identities,
//! go to a destination the settings name (never the global group unless
//! allowed), and fit the per-run and per-day limits. Turning the mode off
//! stops the next run at once; applied rules stay until reverted. The
//! opt-in setting is the human decision: auto-applied rules are tagged
//! `created_by: auto` and carry the item's guardrail and replay summary.

use std::collections::BTreeSet;

use palisade_policy::model::{
    Date, Field, Match, Metadata, Operator, PolicyDocument, Rule, RuleMetadata,
};
use palisade_policy::scope::ScopeLibrary;
use palisade_policy::validate::ValidatedPolicy;
use palisade_proto::events::{Event, Sha256Hex, Timestamp, Uuid7};
use serde::{Deserialize, Serialize};

use super::change::{self, ChangeError, PolicyChange};
use super::guard::{self, Destination, GuardrailResult, Settings, Severity, Simulation};
use super::profile::PrevalenceHint;
use super::{Identity, Recommendation, Subject};
use crate::apps::Evidence;

pub mod store;

/// The actor auto-apply acts as.
pub const AUTO_ACTOR: &str = "auto";

/// The longest actor name.
pub const MAX_ACTOR_CHARS: usize = 128;

/// The longest reason.
pub const MAX_REASON_CHARS: usize = 1000;

/// Where an item is in review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Waiting for review.
    Proposed,
    /// Held: a guardrail or a reviewer asked for a second approver.
    Held,
    /// Approved, not yet in a policy draft.
    Approved,
    /// Rejected by a reviewer.
    Rejected,
    /// Dismissed: hidden from later runs until restored.
    Dismissed,
    /// In a policy draft ([`ChangeRecord`]).
    Applied,
    /// Its rules were removed again by a forward change.
    Reverted,
}

impl Status {
    /// The `snake_case` name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Held => "held",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Dismissed => "dismissed",
            Self::Applied => "applied",
            Self::Reverted => "reverted",
        }
    }

    /// The status named `s`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Proposed,
            Self::Held,
            Self::Approved,
            Self::Rejected,
            Self::Dismissed,
            Self::Applied,
            Self::Reverted,
        ]
        .into_iter()
        .find(|x| x.as_str() == s)
    }
}

/// How far a dismissal reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DismissScope {
    /// This recommendation (its key).
    Recommendation,
    /// Every recommendation for the same application or file.
    Cluster,
    /// Every recommendation that covers any of its files, forever.
    Files,
}

/// One approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Who.
    pub actor: String,
    /// When.
    pub at: Timestamp,
}

/// A recommendation in review.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    /// The item's ID.
    pub id: Uuid7,
    /// The recommendation's stable key.
    pub key: String,
    /// The application or file it is for: `app:<id>` or `file:<sha256>`.
    pub cluster: String,
    /// The files it covers.
    pub files: Vec<Sha256Hex>,
    /// The identity of its rules.
    pub identity: Identity,
    /// The rules, as they will be added.
    pub rules: Vec<Rule>,
    /// The templated explanation.
    pub explanation: String,
    /// Optional labelled provider text, kept separate from the rule justification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_explanation: Option<super::GeneratedExplanation>,
    /// The guardrail results for these rules.
    pub guardrails: Vec<GuardrailResult>,
    /// The replay of the change, if one ran.
    pub simulation: Option<Simulation>,
    /// Advisory tenant-local prevalence summary (#76), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prevalence: Option<PrevalenceHint>,
    /// Matched catalogue category (#78), when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<crate::catalogue::Category>,
    /// Where the rules go.
    pub destination: Destination,
    /// Where it is in review.
    pub status: Status,
    /// A reviewer requested two human approvals, independent of guardrail severity.
    /// Absent on records written before reviewer holds were tracked separately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_hold: Option<bool>,
    /// Approvals so far.
    pub approvals: Vec<Approval>,
    /// The reach of a dismissal.
    pub dismiss_scope: Option<DismissScope>,
    /// The change that applied it, then the one that reverted it.
    pub change: Option<Uuid7>,
    /// The run it was proposed by.
    pub run: Option<Uuid7>,
    /// When it entered review.
    pub created_at: Timestamp,
    /// Revision used for a pending operator-authored match. Generated intake must
    /// not replace that match or reuse checks computed for a different proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_from_revision: Option<u64>,
    /// The stored revision: 0 until first saved, then the database's.
    #[serde(default)]
    pub revision: u64,
}

impl Item {
    /// The most severe guardrail result.
    #[must_use]
    pub fn worst(&self) -> Option<Severity> {
        guard::worst(&self.guardrails)
    }

    /// Deterministic numeric risk score (`0..=100`) derived from guardrail
    /// severities and replay completeness, compared against
    /// [`AutoApply::max_risk`] (#75).
    #[must_use]
    pub fn risk_score(&self) -> u8 {
        if self.worst() == Some(Severity::Block) {
            return 100;
        }
        let mut score = 0u16;
        for g in &self.guardrails {
            match g.severity {
                Severity::Block => return 100,
                Severity::Hold => score = score.saturating_add(40),
                Severity::Warn => score = score.saturating_add(10),
            }
        }
        match &self.simulation {
            None => score = score.saturating_add(15),
            Some(sim) if sim.error.is_some() || sim.events == 0 || sim.unreplayable > 0 => {
                score = score.saturating_add(15);
            }
            Some(sim) if !sim.outside.is_empty() || sim.newly_blocked > 0 => {
                score = score.saturating_add(30);
            }
            Some(_) => {}
        }
        u8::try_from(score.min(100)).unwrap_or(100)
    }

    /// The application UUID if `cluster` names an application (`app:<uuid>`).
    #[must_use]
    pub fn application_id(&self) -> Option<Uuid7> {
        self.cluster.strip_prefix("app:")?.parse().ok()
    }

    fn has_reviewer_hold(&self) -> bool {
        // Without provenance, a guardrail cannot rule out a coincident manual hold.
        self.reviewer_hold.unwrap_or(self.status == Status::Held)
    }

    fn needs_dual_approval(&self, settings: &Settings) -> bool {
        self.has_reviewer_hold()
            || self
                .guardrails
                .iter()
                .any(|r| settings.requires_dual_approval(r.id))
    }
}

/// What a reviewer or auto-apply did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Action {
    /// Entered review.
    Proposed,
    /// Approved (one approval of two for a held item).
    Approve,
    /// Rejected.
    Reject,
    /// Held for a second approver.
    Hold,
    /// Dismissed.
    Dismiss {
        /// How far.
        scope: DismissScope,
    },
    /// Back to review from dismissed or rejected.
    Restore,
    /// The rules were edited; approvals were cleared.
    Edit,
    /// Put in a policy draft.
    Apply {
        /// The change.
        change: Uuid7,
    },
    /// Removed again by a forward change.
    Revert {
        /// The forward change.
        change: Uuid7,
    },
}

/// The exact match change proposed against one inspected revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchEdit {
    /// Revision the operator inspected.
    pub base_revision: u64,
    /// Destination at the time of the proposal.
    pub group: Uuid7,
    /// Stable rule ID.
    pub rule: palisade_policy::model::RuleId,
    /// Match previously reviewed.
    pub previous: Match,
    /// Replacement submitted.
    pub proposed: Match,
}

/// Evidence receipt for a human approval of a particular authored revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthoredApproval {
    /// Destination and edited rule.
    pub group: Uuid7,
    /// Rule within the recommendation.
    pub rule: palisade_policy::model::RuleId,
    /// Revision from which the author proposed this edit.
    pub authored_from_revision: u64,
    /// Stored item revision displayed to the reviewer.
    pub reviewed_revision: u64,
    /// Digest of the displayed replay and review state.
    pub evaluation_hash: Sha256Hex,
    /// Digest of proposal, settings, membership, evidence, policy and findings.
    pub context_hash: Sha256Hex,
    /// Signed policy against which the proposal was replayed.
    pub policy_hash: Sha256Hex,
    /// Durable evidence used by the evaluation.
    pub evidence_hash: Sha256Hex,
}

/// One entry of an item's history, for the policy change history (E10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// The item.
    pub item: Uuid7,
    /// The recommendation's key.
    pub key: String,
    /// When.
    pub at: Timestamp,
    /// Who: a person, or [`AUTO_ACTOR`].
    pub actor: String,
    /// What.
    pub action: Action,
    /// Body change for an authored match proposal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_edit: Option<Box<MatchEdit>>,
    /// Replay receipt for a scoped human approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authored_approval: Option<Box<AuthoredApproval>>,
    /// Why, when given.
    pub reason: Option<String>,
    /// The status before.
    pub from: Option<Status>,
    /// The status after.
    pub to: Status,
    /// The guardrail results at the time, as `G001:block` and so on.
    pub guardrails: Vec<String>,
    /// The replay at the time: events, newly allowed, outside the scope.
    pub simulation: Option<(u64, u64, usize)>,
}

/// Why an action was refused. Nothing changes then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewError {
    /// The action does not apply in this status.
    Transition {
        /// The status.
        from: Status,
        /// The action's name.
        action: &'static str,
    },
    /// A `block` guardrail result: never approved.
    Blocked(Vec<String>),
    /// The same person cannot give both approvals of a held item.
    SecondApprover,
    /// The actor is empty or too long, or reserved.
    Actor,
    /// A reason is required, or it is too long.
    Reason,
    /// Building the policy draft failed.
    Change(ChangeError),
    /// The items of one apply do not belong together, or none were given.
    Items(String),
}

impl std::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transition { from, action } => {
                write!(f, "cannot {action} an item that is {}", from.as_str())
            }
            Self::Blocked(g) => write!(f, "blocked by guardrails: {}", g.join(", ")),
            Self::SecondApprover => {
                f.write_str("a held item needs a second approval by someone else")
            }
            Self::Actor => write!(f, "an actor is 1 to {MAX_ACTOR_CHARS} characters"),
            Self::Reason => write!(
                f,
                "a reason is required here, at most {MAX_REASON_CHARS} characters"
            ),
            Self::Change(e) => e.fmt(f),
            Self::Items(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ReviewError {}

fn cluster_of(subject: &Subject) -> String {
    match subject {
        Subject::Application { id, .. } => format!("app:{id}"),
        Subject::File { sha256 } => format!("file:{sha256}"),
    }
}

fn summary(item: &Item) -> (Vec<String>, Option<(u64, u64, usize)>) {
    let g = item
        .guardrails
        .iter()
        .map(|r| {
            let s = match r.severity {
                Severity::Block => "block",
                Severity::Hold => "hold",
                Severity::Warn => "warn",
            };
            format!("{}:{s}", r.id.code())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let s = item
        .simulation
        .as_ref()
        .map(|s| (s.events, s.newly_allowed, s.outside.len()));
    (g, s)
}

fn entry(
    item: &Item,
    at: Timestamp,
    actor: &str,
    action: Action,
    reason: Option<&str>,
    from: Option<Status>,
) -> AuditEntry {
    let (guardrails, simulation) = summary(item);
    AuditEntry {
        item: item.id,
        key: item.key.clone(),
        at,
        actor: actor.to_owned(),
        action,
        match_edit: None,
        authored_approval: None,
        reason: reason.map(str::to_owned),
        from,
        to: item.status,
        guardrails,
        simulation,
    }
}

/// Whether a dismissed item hides `rec`.
fn hides(item: &Item, rec: &Recommendation) -> bool {
    if item.status != Status::Dismissed {
        return false;
    }
    match item.dismiss_scope {
        Some(DismissScope::Recommendation) | None => item.key == rec.key,
        Some(DismissScope::Cluster) => item.cluster == cluster_of(&rec.subject),
        Some(DismissScope::Files) => rec.evidence.files.iter().any(|f| item.files.contains(f)),
    }
}

/// A recommendation ready for review: what the caller worked out for it.
#[derive(Clone, Debug)]
pub struct Checked<'a> {
    /// The recommendation.
    pub recommendation: &'a Recommendation,
    /// Its guardrail results ([`guard::check`]).
    pub guardrails: Vec<GuardrailResult>,
    /// The replay ([`guard::simulate`]), if one ran.
    pub simulation: Option<Simulation>,
    /// Where its rules would go.
    pub destination: Destination,
}

/// What [`intake`] did with a run's recommendations.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Intake {
    /// New items, and items still in review whose recommendation was
    /// refreshed, to save.
    pub items: Vec<Item>,
    /// Their history entries.
    pub entries: Vec<AuditEntry>,
    /// Keys hidden by a dismissal.
    pub hidden: Vec<String>,
    /// Matching keys already owned by another review group.
    pub destination_conflicts: Vec<String>,
    /// Keys already decided (approved, applied, rejected or reverted).
    pub decided: Vec<String>,
}

/// Takes a run's checked recommendations into review against the
/// `existing` items using default guardrail dual-approval settings.
#[must_use]
pub fn intake(
    existing: &[Item],
    checked: &[Checked<'_>],
    run: Uuid7,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Intake {
    intake_with_settings(existing, checked, run, now, &Settings::default(), new_id)
}

/// Takes a run's checked recommendations into review against `existing` using
/// `settings` (honouring [`Settings::require_dual_approval_for`]): new keys
/// become `proposed` (or `held` when a guardrail holds or requires dual
/// approval), items still in review are refreshed with the new rules and
/// results, and recommendations a dismissal hides or a decision covers are
/// left out.
#[must_use]
pub fn intake_with_settings(
    existing: &[Item],
    checked: &[Checked<'_>],
    run: Uuid7,
    now: Timestamp,
    settings: &Settings,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Intake {
    let mut out = Intake::default();
    for c in checked {
        let rec = c.recommendation;
        let prior = existing.iter().find(|i| i.key == rec.key);
        if prior.is_some_and(|i| {
            i.destination.group != c.destination.group
                || i.destination.global != c.destination.global
        }) {
            out.destination_conflicts.push(rec.key.clone());
            continue;
        }
        if existing.iter().any(|i| hides(i, rec)) {
            out.hidden.push(rec.key.clone());
            continue;
        }
        let needs_hold = guard::worst(&c.guardrails) == Some(Severity::Hold)
            || (guard::worst(&c.guardrails) != Some(Severity::Block)
                && c.guardrails
                    .iter()
                    .any(|r| settings.requires_dual_approval(r.id)));
        let status = if needs_hold {
            Status::Held
        } else {
            Status::Proposed
        };
        if prior.is_some_and(|i| i.authored_from_revision.is_some()) {
            continue;
        }
        match prior {
            Some(i) if matches!(i.status, Status::Proposed | Status::Held) => {
                let mut item = i.clone();
                let changed = item.rules != rec.chosen.rules
                    || item.destination != c.destination
                    || item.guardrails != c.guardrails
                    || item.simulation != c.simulation;
                item.identity = rec.chosen.identity;
                item.rules.clone_from(&rec.chosen.rules);
                item.files.clone_from(&rec.evidence.files);
                item.explanation.clone_from(&rec.explanation);
                item.generated_explanation
                    .clone_from(&rec.generated_explanation);
                item.guardrails.clone_from(&c.guardrails);
                item.simulation.clone_from(&c.simulation);
                item.prevalence.clone_from(&rec.prevalence);
                item.destination = c.destination.clone();
                if changed {
                    item.approvals.clear();
                    // A reviewer can hold a proposal even when no guardrail did.
                    item.reviewer_hold = Some(i.has_reviewer_hold());
                    item.status = if item.has_reviewer_hold() {
                        Status::Held
                    } else {
                        status
                    };
                }
                // Only a change in content rewrites the item: a new run on
                // its own is not one.
                if &item != i {
                    item.run = Some(run);
                    let from = i.status;
                    out.entries.push(entry(
                        &item,
                        now,
                        "engine",
                        Action::Edit,
                        Some("refreshed by a new run"),
                        Some(from),
                    ));
                    out.items.push(item);
                }
            }
            Some(i) if i.status == Status::Dismissed => {
                // A dismissal of another reach that does not hide it any
                // more: leave it dismissed until restored.
                out.hidden.push(rec.key.clone());
            }
            Some(_) => out.decided.push(rec.key.clone()),
            None => {
                let item = Item {
                    id: new_id(),
                    key: rec.key.clone(),
                    cluster: cluster_of(&rec.subject),
                    files: rec.evidence.files.clone(),
                    identity: rec.chosen.identity,
                    rules: rec.chosen.rules.clone(),
                    explanation: rec.explanation.clone(),
                    generated_explanation: rec.generated_explanation.clone(),
                    guardrails: c.guardrails.clone(),
                    simulation: c.simulation.clone(),
                    prevalence: rec.prevalence.clone(),
                    category: None,
                    destination: c.destination.clone(),
                    status,
                    reviewer_hold: Some(false),
                    approvals: Vec::new(),
                    dismiss_scope: None,
                    change: None,
                    run: Some(run),
                    created_at: now,
                    authored_from_revision: None,
                    revision: 0,
                };
                out.entries
                    .push(entry(&item, now, "engine", Action::Proposed, None, None));
                out.items.push(item);
            }
        }
    }
    out
}

pub(super) fn check_actor(actor: &str) -> Result<(), ReviewError> {
    let n = actor.trim().chars().count();
    if n == 0 || n > MAX_ACTOR_CHARS || actor.chars().any(char::is_control) {
        return Err(ReviewError::Actor);
    }
    if actor.trim().eq_ignore_ascii_case(AUTO_ACTOR) || actor.trim().eq_ignore_ascii_case("engine")
    {
        return Err(ReviewError::Actor);
    }
    Ok(())
}

fn check_reason(reason: Option<&str>, required: bool) -> Result<(), ReviewError> {
    match reason.map(str::trim) {
        Some(r) if r.chars().count() > MAX_REASON_CHARS => Err(ReviewError::Reason),
        Some(r) if !r.is_empty() => Ok(()),
        _ if required => Err(ReviewError::Reason),
        _ => Ok(()),
    }
}

fn blocked(item: &Item) -> Option<ReviewError> {
    let b: Vec<String> = item
        .guardrails
        .iter()
        .filter(|r| r.severity == Severity::Block)
        .map(|r| r.id.code().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (!b.is_empty()).then_some(ReviewError::Blocked(b))
}

/// Applies a reviewer's `action` to `item` using default guardrail settings.
///
/// # Errors
///
/// [`ReviewError`]; `item` is unchanged then.
pub fn act(
    item: &mut Item,
    action: Action,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
) -> Result<AuditEntry, ReviewError> {
    act_with_settings(item, action, actor, reason, now, &Settings::default())
}

/// Applies a reviewer's `action` to `item` (approve, reject, hold, dismiss
/// or restore), honouring `settings.require_dual_approval_for` (#75).
///
/// # Errors
///
/// [`ReviewError`]; `item` is unchanged then.
pub fn act_with_settings(
    item: &mut Item,
    action: Action,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    settings: &Settings,
) -> Result<AuditEntry, ReviewError> {
    if action == Action::Approve && item.authored_from_revision.is_some() {
        return Err(ReviewError::Items(
            "authored approval requires current scoped replay".into(),
        ));
    }
    transition(item, action, actor, reason, now, settings)
}

/// Record the replay receipt on the same transition used by ordinary review.
pub(super) fn approve_authored(
    item: &mut Item,
    receipt: AuthoredApproval,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    settings: &Settings,
) -> Result<AuditEntry, ReviewError> {
    if item.authored_from_revision != Some(receipt.authored_from_revision)
        || item.revision != receipt.reviewed_revision
    {
        return Err(ReviewError::Items("authored revision changed".into()));
    }
    let mut audit = transition(item, Action::Approve, actor, reason, now, settings)?;
    audit.authored_approval = Some(Box::new(receipt));
    Ok(audit)
}

fn transition(
    item: &mut Item,
    action: Action,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    settings: &Settings,
) -> Result<AuditEntry, ReviewError> {
    check_actor(actor)?;

    let from = item.status;
    let refuse = |name: &'static str| ReviewError::Transition { from, action: name };
    let mut next = item.clone();
    next.reviewer_hold = Some(item.has_reviewer_hold());
    match &action {
        Action::Approve => {
            if !matches!(from, Status::Proposed | Status::Held) {
                return Err(refuse("approve"));
            }
            if let Some(e) = blocked(item) {
                return Err(e);
            }
            if item
                .rules
                .iter()
                .any(|rule| !guard::check_ancestor_rule(rule, settings).is_empty())
            {
                return Err(ReviewError::Blocked(vec![
                    guard::GuardId::ShellOrInterpreterParent.code().to_owned(),
                ]));
            }
            check_reason(reason, false)?;
            let needs_two = next.needs_dual_approval(settings);
            if item
                .approvals
                .iter()
                .any(|a| a.actor.eq_ignore_ascii_case(actor.trim()))
            {
                return Err(ReviewError::SecondApprover);
            }
            next.approvals.push(Approval {
                actor: actor.trim().to_owned(),
                at: now,
            });
            next.status = if needs_two && next.approvals.len() < 2 {
                Status::Held
            } else {
                Status::Approved
            };
        }
        Action::Reject => {
            if !matches!(from, Status::Proposed | Status::Held | Status::Approved) {
                return Err(refuse("reject"));
            }
            check_reason(reason, true)?;
            next.status = Status::Rejected;
            next.approvals.clear();
        }
        Action::Hold => {
            if !matches!(from, Status::Proposed | Status::Approved)
                && (from != Status::Held || next.has_reviewer_hold())
            {
                return Err(refuse("hold"));
            }
            check_reason(reason, true)?;
            next.reviewer_hold = Some(true);
            next.status = Status::Held;
            next.approvals.clear();
        }
        Action::Dismiss { scope } => {
            if !matches!(from, Status::Proposed | Status::Held) {
                return Err(refuse("dismiss"));
            }
            check_reason(reason, true)?;
            next.status = Status::Dismissed;
            next.dismiss_scope = Some(*scope);
            next.approvals.clear();
        }
        Action::Restore => {
            if !matches!(from, Status::Dismissed | Status::Rejected) {
                return Err(refuse("restore"));
            }
            check_reason(reason, false)?;
            next.status =
                if next.needs_dual_approval(settings) || next.worst() == Some(Severity::Hold) {
                    Status::Held
                } else {
                    Status::Proposed
                };
            next.dismiss_scope = None;
        }
        Action::Proposed | Action::Edit | Action::Apply { .. } | Action::Revert { .. } => {
            return Err(refuse("do that to"));
        }
    }
    *item = next;
    Ok(entry(item, now, actor.trim(), action, reason, Some(from)))
}

/// Edits review-time rule display name, `review_by` date (ISM-1582), and/or
/// destination on `item` without changing its matching criteria (#75).
///
/// # Errors
///
/// [`ReviewError`] if the item is not in review, the actor is invalid, or the
/// rule name is empty / too long / contains control characters.
pub fn edit_metadata(
    item: &mut Item,
    rule_name: Option<&str>,
    review_by: Option<Date>,
    destination: Option<Destination>,
    actor: &str,
    now: Timestamp,
) -> Result<AuditEntry, ReviewError> {
    check_actor(actor)?;
    let from = item.status;
    if !matches!(from, Status::Proposed | Status::Held | Status::Approved) {
        return Err(ReviewError::Transition {
            from,
            action: "edit",
        });
    }
    if let Some(raw_name) = rule_name {
        let trimmed = raw_name.trim();
        let len = trimmed.chars().count();
        if len == 0
            || len > palisade_policy::model::limits::MAX_NAME_CHARS
            || trimmed.chars().any(char::is_control)
        {
            return Err(ReviewError::Items(format!(
                "rule name must be 1 to {} printable characters",
                palisade_policy::model::limits::MAX_NAME_CHARS
            )));
        }
        let multi = item.rules.len() > 1;
        for (idx, rule) in item.rules.iter_mut().enumerate() {
            let name = if multi && idx > 0 {
                let suffix = format!(" ({})", idx + 1);
                let max_prefix =
                    palisade_policy::model::limits::MAX_NAME_CHARS.saturating_sub(suffix.len());
                let prefix: String = trimmed.chars().take(max_prefix).collect();
                format!("{prefix}{suffix}")
            } else {
                trimmed.to_owned()
            };
            rule.name = name;
        }
    }
    if let Some(date) = review_by {
        for rule in &mut item.rules {
            let mut m: Metadata = (*rule.metadata).clone();
            m.review_by = Some(date);
            rule.metadata = RuleMetadata::from(m);
        }
    }
    if let Some(dest) = destination {
        if dest != item.destination {
            item.approvals.clear();
            item.simulation = None;
            if item.status == Status::Approved {
                item.status = if item.has_reviewer_hold() || item.worst() == Some(Severity::Hold) {
                    Status::Held
                } else {
                    Status::Proposed
                };
            }
        }
        item.destination = dest;
    }
    Ok(entry(
        item,
        now,
        actor.trim(),
        Action::Edit,
        Some("updated rule metadata"),
        Some(from),
    ))
}

/// Replaces an item's rules after an administrator edited them ("accept
/// with edits"), with the guardrail results the caller re-ran for the new
/// rules. Approvals are cleared and the item goes back to review.
///
/// # Errors
///
/// [`ReviewError::Transition`] unless the item is in review, or a bad
/// actor.
pub fn edit(
    item: &mut Item,
    rules: Vec<Rule>,
    guardrails: Vec<GuardrailResult>,
    simulation: Option<Simulation>,
    actor: &str,
    now: Timestamp,
) -> Result<AuditEntry, ReviewError> {
    edit_with_settings(
        item,
        rules,
        guardrails,
        simulation,
        actor,
        now,
        &Settings::default(),
    )
}

/// Replaces authored proposal rules using the destination's guardrail settings.
/// The caller supplies evidence and replay findings for the edit. The review
/// operation also checks the rule text itself for G003 before recording it.
///
/// # Errors
///
/// Returns the same transition and actor errors as [`edit`].
pub fn edit_with_settings(
    item: &mut Item,
    rules: Vec<Rule>,
    mut guardrails: Vec<GuardrailResult>,
    simulation: Option<Simulation>,
    actor: &str,
    now: Timestamp,
    settings: &Settings,
) -> Result<AuditEntry, ReviewError> {
    check_actor(actor)?;
    let from = item.status;
    if !matches!(from, Status::Proposed | Status::Held | Status::Approved) {
        return Err(ReviewError::Transition {
            from,
            action: "edit",
        });
    }
    item.reviewer_hold = Some(item.has_reviewer_hold());
    item.generated_explanation = None;
    guardrails.extend(
        rules
            .iter()
            .flat_map(|rule| guard::check_ancestor_rule(rule, settings)),
    );
    item.rules = rules;
    item.guardrails = guard::dedup(guardrails);
    item.simulation = simulation;
    item.approvals.clear();
    item.status = if item.needs_dual_approval(settings) || item.worst() == Some(Severity::Hold) {
        Status::Held
    } else {
        Status::Proposed
    };
    Ok(entry(
        item,
        now,
        actor.trim(),
        Action::Edit,
        None,
        Some(from),
    ))
}

/// A recorded policy change made from approved items.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    /// The change's ID.
    pub id: Uuid7,
    /// Who applied it: a person, or [`AUTO_ACTOR`].
    pub actor: String,
    /// When.
    pub at: Timestamp,
    /// The items it applied.
    pub items: Vec<Uuid7>,
    /// The draft.
    pub change: PolicyChange,
    /// The change that reverted it, if one did.
    pub reverted_by: Option<Uuid7>,
}

fn policy_time(t: Timestamp) -> palisade_policy::model::Timestamp {
    palisade_policy::model::Timestamp(t.unix_micros().div_euclid(1_000_000))
}

fn stamped(item: &Item, actor: &str, now: Timestamp) -> Vec<Rule> {
    let approvers: Vec<&str> = if actor == AUTO_ACTOR {
        vec![AUTO_ACTOR]
    } else {
        item.approvals.iter().map(|a| a.actor.as_str()).collect()
    };
    let approved_by: String = approvers.join(", ").chars().take(MAX_ACTOR_CHARS).collect();
    let (guardrails, _) = summary(item);
    let mut justification = format!("Recommendation {}: {}", item.key, item.explanation);
    if !guardrails.is_empty() {
        justification.push_str(" Guardrails: ");
        justification.push_str(&guardrails.join(", "));
        justification.push('.');
    }
    let justification: String = justification
        .chars()
        .take(palisade_policy::model::limits::MAX_TEXT_CHARS)
        .collect();
    item.rules
        .iter()
        .map(|r| {
            let mut m: Metadata = (*r.metadata).clone();
            m.approved_by = Some(approved_by.clone());
            m.approved_at = Some(policy_time(now));
            if actor == AUTO_ACTOR {
                m.created_by = Some(AUTO_ACTOR.to_owned());
                if !m.tags.iter().any(|t| t == "auto-applied") {
                    m.tags.push("auto-applied".to_owned());
                }
            }
            m.justification.get_or_insert(justification.clone());
            let mut r = r.clone();
            r.metadata = RuleMetadata::from(m);
            r
        })
        .collect()
}

/// Puts `items`, all approved, into one policy draft of `doc` (the
/// published policy) and marks them applied. Returns the record of the
/// change and the history entries.
///
/// # Errors
///
/// [`ReviewError`] if an item is not approved, is blocked, or the draft
/// does not validate; nothing changes then.
pub fn apply(
    doc: &PolicyDocument,
    items: &mut [Item],
    actor: &str,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(ChangeRecord, Vec<AuditEntry>), ReviewError> {
    check_actor(actor)?;
    apply_approved(doc, items, actor.trim(), now, new_id)
}

fn apply_approved(
    doc: &PolicyDocument,
    items: &mut [Item],
    actor: &str,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(ChangeRecord, Vec<AuditEntry>), ReviewError> {
    if items.is_empty() {
        return Err(ReviewError::Items("nothing to apply".to_owned()));
    }
    let mut rules = Vec::new();
    let mut allowlists = std::collections::BTreeMap::new();
    for i in items.iter() {
        if i.status != Status::Approved {
            return Err(ReviewError::Transition {
                from: i.status,
                action: "apply",
            });
        }
        if let Some(e) = blocked(i) {
            return Err(e);
        }
        // Older destination edits could leave an approved status after clearing approvals.
        if trusts_ancestor(i) && !i.approvals.iter().any(|a| check_actor(&a.actor).is_ok()) {
            return Err(ReviewError::Items(
                "parent or grandparent trust requires manual review".to_owned(),
            ));
        }
        if let Some(id) = i.destination.allowlist {
            allowlists.extend(i.rules.iter().map(|rule| (rule.id, id)));
        }
        rules.extend(stamped(i, actor.trim(), now));
    }
    let change = change::with_placement(
        doc,
        &rules,
        &[],
        |rule| allowlists.get(&rule).copied(),
        new_id,
    )
    .map_err(ReviewError::Change)?;
    let id = new_id();
    let mut entries = Vec::new();
    for i in items.iter_mut() {
        let from = i.status;
        i.status = Status::Applied;
        i.change = Some(id);
        entries.push(entry(
            i,
            now,
            actor.trim(),
            Action::Apply { change: id },
            None,
            Some(from),
        ));
    }
    Ok((
        ChangeRecord {
            id,
            actor: actor.trim().to_owned(),
            at: now,
            items: items.iter().map(|i| i.id).collect(),
            change,
            reverted_by: None,
        },
        entries,
    ))
}

/// Reverts a recorded change on `doc` (the policy in force) with a forward
/// draft, and marks `items` (the change's items) reverted. Returns the
/// record of the forward change, the updated original record and the
/// history entries.
///
/// # Errors
///
/// [`ReviewError`] if the change was already reverted, `items` are not
/// the change's applied items, the reason is missing, or the draft does
/// not validate; nothing changes then.
pub fn revert(
    doc: &PolicyDocument,
    record: &ChangeRecord,
    items: &mut [Item],
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(ChangeRecord, ChangeRecord, Vec<AuditEntry>), ReviewError> {
    check_actor(actor)?;
    check_reason(reason, true)?;
    if record.reverted_by.is_some() {
        return Err(ReviewError::Items(
            "the change was already reverted".to_owned(),
        ));
    }
    let ids: BTreeSet<Uuid7> = items.iter().map(|i| i.id).collect();
    let want: BTreeSet<Uuid7> = record.items.iter().copied().collect();
    if ids != want
        || items
            .iter()
            .any(|i| i.status != Status::Applied || i.change != Some(record.id))
    {
        return Err(ReviewError::Items(
            "the items are not the change's applied items".to_owned(),
        ));
    }
    let back = change::revert(doc, &record.change, new_id).map_err(ReviewError::Change)?;
    let id = new_id();
    let mut entries = Vec::new();
    for i in items.iter_mut() {
        let from = i.status;
        i.status = Status::Reverted;
        i.change = Some(id);
        entries.push(entry(
            i,
            now,
            actor.trim(),
            Action::Revert { change: id },
            reason,
            Some(from),
        ));
    }
    let mut original = record.clone();
    original.reverted_by = Some(id);
    Ok((
        ChangeRecord {
            id,
            actor: actor.trim().to_owned(),
            at: now,
            items: record.items.clone(),
            change: back,
            reverted_by: None,
        },
        original,
        entries,
    ))
}

/// Undoes a single applied `item` from a multi-item [`ChangeRecord`] without
/// touching the other items applied in the same batch (#75). Produces a
/// forward policy draft removing only `item`'s rules.
///
/// # Errors
///
/// [`ReviewError`] if the actor or reason is invalid, `item` is not applied
/// under `record`, or building the forward draft fails.
pub fn revert_item(
    doc: &PolicyDocument,
    record: &ChangeRecord,
    item: &mut Item,
    actor: &str,
    reason: Option<&str>,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<(ChangeRecord, AuditEntry), ReviewError> {
    check_actor(actor)?;
    check_reason(reason, true)?;
    if item.status != Status::Applied
        || item.change != Some(record.id)
        || !record.items.contains(&item.id)
    {
        return Err(ReviewError::Items(
            "the item is not currently applied under this change record".to_owned(),
        ));
    }
    let remove_ids: Vec<palisade_policy::model::RuleId> = item.rules.iter().map(|r| r.id).collect();
    let mut back =
        change::with_rules(doc, &[], &remove_ids, new_id).map_err(ReviewError::Change)?;
    if let Some(set) = record.change.created_set {
        let empty = back
            .document
            .rule_sets
            .iter()
            .any(|s| s.id == set && s.rules.is_empty());
        if empty {
            back.document.rule_sets.retain(|s| s.id != set);
            back.document.policy.rule_sets.retain(|s| *s != set);
            back.document = back
                .document
                .validate()
                .map_err(|errs| {
                    ReviewError::Change(ChangeError::Invalid(
                        errs.into_iter().map(|e| e.to_string()).collect(),
                    ))
                })?
                .into_document();
        }
    }
    let id = new_id();
    let from = item.status;
    item.status = Status::Reverted;
    item.change = Some(id);
    let audit = entry(
        item,
        now,
        actor.trim(),
        Action::Revert { change: id },
        reason,
        Some(from),
    );
    Ok((
        ChangeRecord {
            id,
            actor: actor.trim().to_owned(),
            at: now,
            items: vec![item.id],
            change: back,
            reverted_by: None,
        },
        audit,
    ))
}

/// Combined `#71` replay preview across a bulk selection of review items (#75).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkPreview {
    /// Item IDs included in the combined preview.
    pub items: Vec<Uuid7>,
    /// Total rules across the selected items.
    pub rule_count: usize,
    /// Items that have a `block` guardrail and cannot be approved.
    pub blocked_items: Vec<Uuid7>,
    /// Items that require two-person approval (`hold`).
    pub held_items: Vec<Uuid7>,
    /// Combined replay simulation over all selected items together.
    pub simulation: Simulation,
}

/// Simulates all selected `items` together in a single combined candidate
/// policy against `events` (#71, #75).
///
/// # Errors
///
/// Returns a message if no items were given or replay failed.
pub fn preview_bulk(
    current: &ValidatedPolicy,
    library: &dyn ScopeLibrary,
    items: &[&Item],
    events: &[Event],
    evidence: Option<&Evidence>,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<BulkPreview, String> {
    if items.is_empty() {
        return Err("at least one item is required for a bulk preview".to_owned());
    }
    let mut rules = Vec::new();
    let mut own = BTreeSet::new();
    let mut blocked_items = Vec::new();
    let mut held_items = Vec::new();
    for item in items {
        rules.extend(item.rules.iter().cloned());
        own.extend(item.files.iter().copied());
        match item.worst() {
            Some(Severity::Block) => blocked_items.push(item.id),
            Some(Severity::Hold) => held_items.push(item.id),
            _ if item.status == Status::Held || item.has_reviewer_hold() => {
                held_items.push(item.id);
            }
            _ => {}
        }
    }
    let allowlist = items
        .first()
        .and_then(|i| i.destination.allowlist)
        .filter(|id| items.iter().all(|i| i.destination.allowlist == Some(*id)));
    let simulation = guard::simulate_with_library(
        current,
        library,
        allowlist,
        &rules,
        &own,
        guard::Replay { events, evidence },
        new_id,
    )?;
    Ok(BulkPreview {
        items: items.iter().map(|i| i.id).collect(),
        rule_count: rules.len(),
        blocked_items,
        held_items,
        simulation,
    })
}

/// A group's recommendation mode (`recommend.mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// No recommendations (the default).
    #[default]
    Disabled,
    /// Recommendations go to review only.
    RecommendOnly,
    /// Eligible recommendations are applied without review.
    AutoApply,
}

const fn default_auto_apply_max_risk() -> u8 {
    25
}

/// Auto-apply settings for a group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AutoApply {
    /// The mode. Anything but [`Mode::AutoApply`] applies nothing.
    pub mode: Mode,
    /// The groups rules may be applied to.
    pub destinations: BTreeSet<Uuid7>,
    /// Explicit application IDs rules may be applied to, in addition to group
    /// [`Self::destinations`] (#75).
    #[serde(default)]
    pub application_destinations: BTreeSet<Uuid7>,
    /// Maximum numeric [`Item::risk_score`] (`0..=100`) eligible for
    /// auto-apply (`auto_apply_max_risk`, #75).
    #[serde(default = "default_auto_apply_max_risk")]
    pub max_risk: u8,
    /// Whether the global group may be a destination.
    pub allow_global: bool,
    /// Whether items with only `warn` results are eligible.
    pub allow_warnings: bool,
    /// The identities that are eligible: a subset of
    /// [`guard::auto_eligible_identity`].
    pub identities: BTreeSet<Identity>,
    /// The most items one run applies.
    pub max_per_run: usize,
    /// The most items applied in any 24 hours.
    pub max_per_day: usize,
}

impl Default for AutoApply {
    fn default() -> Self {
        Self {
            mode: Mode::Disabled,
            destinations: BTreeSet::new(),
            application_destinations: BTreeSet::new(),
            max_risk: default_auto_apply_max_risk(),
            allow_global: false,
            allow_warnings: false,
            identities: [Identity::Hash, Identity::PublisherProductVersion].into(),
            max_per_run: 25,
            max_per_day: 100,
        }
    }
}

impl AutoApply {
    /// Checks settings before they are stored or used.
    ///
    /// # Errors
    ///
    /// A message naming the problem.
    pub fn check(&self) -> Result<(), String> {
        if let Some(i) = self
            .identities
            .iter()
            .find(|i| !guard::auto_eligible_identity(**i))
        {
            return Err(format!("{i:?} rules are never auto-applied"));
        }
        if self.max_risk > 100 {
            return Err("auto_apply_max_risk must be 0..=100".to_owned());
        }
        if self.max_per_run > 1000 || self.max_per_day > 10_000 {
            return Err("auto-apply limits are at most 1000 per run and 10000 per day".to_owned());
        }
        Ok(())
    }
}

/// What [`auto_select`] picked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// Items to approve and apply, in order.
    pub chosen: Vec<Uuid7>,
    /// Items in review that were not picked, with why.
    pub skipped: Vec<(Uuid7, String)>,
}

// Stored identity labels can predate a rule edit.
fn trusts_ancestor(item: &Item) -> bool {
    matches!(
        item.identity,
        Identity::ParentContext | Identity::GrandparentContext
    ) || item
        .rules
        .iter()
        .any(|r| guard::ancestor_trust(&r.match_).next().is_some())
}

// An edit can replace a rule without changing the item's original identity label.
// Accept only the constrained rule shapes generated for automatic recommendations.
fn matches_auto_identity(item: &Item) -> bool {
    !item.rules.is_empty()
        && item
            .rules
            .iter()
            .all(|r| match (&item.identity, &r.match_) {
                (Identity::Hash, Match::Criterion(c)) => {
                    c.field == Field::HashSha256
                        && c.operator == Operator::Equals
                        && !c.values.is_empty()
                        && c.values.iter().all(|value| {
                            value
                                .parse::<Sha256Hex>()
                                .is_ok_and(|hash| item.files.contains(&hash))
                        })
                }
                (Identity::PublisherProductVersion, Match::All(all)) => [
                    (Field::SignerPublisher, Operator::Equals),
                    (Field::MetaProductName, Operator::Equals),
                    (Field::MetaFileVersion, Operator::VersionGe),
                ]
                .iter()
                .all(|(field, op)| {
                    all.iter().any(|m| {
                        matches!(m, Match::Criterion(c) if c.field == *field && c.operator == *op
                    && c.values.len() == 1 && c.signer.is_none())
                    })
                }),
                (Identity::CatalogSigner, Match::All(all)) => {
                    let has_catalog_pub = all.iter().any(|m| {
                        matches!(
                            m,
                            Match::Criterion(c)
                                if c.field == Field::SignerPublisher
                                    && c.operator == Operator::Equals
                                    && c.values.len() == 1
                                    && c.signer.as_deref().and_then(|s| s.source)
                                        == Some(palisade_policy::model::SignerSource::Catalog)
                        )
                    });
                    let has_scope = all.iter().any(|m| {
                        matches!(
                            m,
                            Match::Criterion(c)
                                if matches!(c.field, Field::MetaProductName | Field::SignerTbsHash)
                                    && c.operator == Operator::Equals
                                    && c.values.len() == 1
                        )
                    });
                    has_catalog_pub && has_scope
                }
                (Identity::PackageFamily, Match::All(all)) => [
                    (Field::SignerPublisher, Operator::Equals),
                    (Field::PackageFamilyName, Operator::Equals),
                ]
                .iter()
                .all(|(field, op)| {
                    all.iter().any(|m| {
                        matches!(m, Match::Criterion(c) if c.field == *field && c.operator == *op
                    && c.values.len() == 1 && c.signer.is_none())
                    })
                }),
                _ => false,
            })
}

/// Picks the items auto-apply may apply now. `applied_last_day` is how
/// many items auto-apply applied in the last 24 hours. Settings that do
/// not [`AutoApply::check`] pick nothing.
#[must_use]
pub fn auto_select(items: &[Item], settings: &AutoApply, applied_last_day: usize) -> Selection {
    let mut out = Selection::default();
    let ok = settings.mode == Mode::AutoApply && settings.check().is_ok();
    let budget = settings
        .max_per_run
        .min(settings.max_per_day.saturating_sub(applied_last_day));
    for i in items
        .iter()
        .filter(|i| matches!(i.status, Status::Proposed | Status::Held))
    {
        let dest_ok = i
            .destination
            .group
            .is_some_and(|g| settings.destinations.contains(&g))
            || i.application_id()
                .is_some_and(|a| settings.application_destinations.contains(&a));
        let why = if !ok {
            Some("auto-apply is off".to_owned())
        } else if let Some(s) = i
            .worst()
            .filter(|s| *s >= Severity::Hold || (*s == Severity::Warn && !settings.allow_warnings))
        {
            Some(format!("a guardrail result of {s:?}"))
        } else if i.authored_from_revision.is_some() {
            Some("authored rules require scoped human approval".to_owned())
        } else if i.status == Status::Held || i.has_reviewer_hold() {
            Some("a reviewer requested two approvals".to_owned())
        } else if trusts_ancestor(i) {
            Some("parent or grandparent trust requires manual review".to_owned())
        } else if i.risk_score() > settings.max_risk {
            Some(format!(
                "risk score {} exceeds auto_apply_max_risk ({})",
                i.risk_score(),
                settings.max_risk
            ))
        } else if !settings.identities.contains(&i.identity) || !matches_auto_identity(i) {
            Some(format!("{:?} rules are not auto-applied", i.identity))
        } else if i.destination.global && !settings.allow_global {
            Some("the global group is not an auto-apply destination".to_owned())
        } else if !dest_ok {
            Some("the destination is not an auto-apply destination".to_owned())
        } else if i.simulation.as_ref().is_none_or(|s| {
            s.error.is_some()
                || s.events == 0
                || s.unreplayable > 0
                || !s.outside.is_empty()
                || s.newly_blocked > 0
                || s.overrides_deny > 0
        }) {
            Some("a complete, in-scope replay is required".to_owned())
        } else if out.chosen.len() >= budget {
            Some("over the auto-apply limit".to_owned())
        } else {
            None
        };
        match why {
            Some(w) => out.skipped.push((i.id, w)),
            None => out.chosen.push(i.id),
        }
    }
    out
}

/// Approves an item [`auto_select`] picked, as [`AUTO_ACTOR`].
///
/// # Errors
///
/// [`ReviewError`] if the item is not in review or has a `block` or
/// `hold` result, or its rules require manual ancestor review.
pub fn auto_approve(item: &mut Item, now: Timestamp) -> Result<AuditEntry, ReviewError> {
    if item.authored_from_revision.is_some() {
        return Err(ReviewError::Items(
            "authored rules require scoped human approval".into(),
        ));
    }
    let from = item.status;
    if !matches!(from, Status::Proposed | Status::Held) {
        return Err(ReviewError::Transition {
            from,
            action: "auto-approve",
        });
    }
    if let Some(e) = blocked(item) {
        return Err(e);
    }
    if from == Status::Held || item.has_reviewer_hold() || item.worst() == Some(Severity::Hold) {
        return Err(ReviewError::SecondApprover);
    }
    if trusts_ancestor(item) {
        return Err(ReviewError::Items(
            "parent or grandparent trust requires manual review".to_owned(),
        ));
    }
    item.approvals.push(Approval {
        actor: AUTO_ACTOR.to_owned(),
        at: now,
    });
    item.status = Status::Approved;
    Ok(entry(
        item,
        now,
        AUTO_ACTOR,
        Action::Approve,
        Some("auto-apply"),
        Some(from),
    ))
}

/// One auto-apply run: picks eligible items ([`auto_select`]), approves
/// them as [`AUTO_ACTOR`] and puts them in one policy draft of `doc`.
/// Returns `None` when nothing is eligible. `items` is updated in place;
/// the returned [`store::Step`] holds what to commit.
///
/// # Errors
///
/// [`ReviewError`] if the draft cannot be made; `items` is unchanged then.
pub fn auto_apply(
    doc: &PolicyDocument,
    items: &mut [Item],
    settings: &AutoApply,
    applied_last_day: usize,
    now: Timestamp,
    new_id: &mut dyn FnMut() -> Uuid7,
) -> Result<Option<(Selection, store::Step)>, ReviewError> {
    let selection = auto_select(items, settings, applied_last_day);
    if selection.chosen.is_empty() {
        return Ok(None);
    }
    let mut picked: Vec<Item> = items
        .iter()
        .filter(|i| selection.chosen.contains(&i.id))
        .cloned()
        .collect();
    let mut entries = Vec::new();
    for i in &mut picked {
        entries.push(auto_approve(i, now)?);
    }
    let (record, applied) = apply_approved(doc, &mut picked, AUTO_ACTOR, now, new_id)?;
    entries.extend(applied);
    for p in &picked {
        if let Some(i) = items.iter_mut().find(|i| i.id == p.id) {
            *i = p.clone();
        }
    }
    Ok(Some((
        selection,
        store::Step {
            max_per_day: Some(settings.max_per_day),
            changes: vec![record],
            items: picked,
            entries,
        },
    )))
}

#[cfg(test)]
mod tests;
