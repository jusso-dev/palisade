//! Rule lifecycle (#40): activity windows, clock handling, exceptions, reviews, and retirement.
//!
//! Pure functions taking [`RuleClock`] (anchored `now` + monotonic `floor`): permissive
//! time-bounded rules fail closed unless both readings are in-window and anchored;
//! denies stay active while either reading is in-window.

pub mod counters;

use serde::Serialize;

use crate::decision::RuleRef;
use crate::model::lifecycle::limits::{MAX_EXCEPTION_DAYS, REVIEW_PERIOD_DAYS};
use crate::model::{
    Action, ActionKind, Date, Metadata, OnExpire, Policy, PolicyDocument, Rule, RuleId, RuleSet,
    RuleSetId, Timestamp,
};

pub use counters::{Counters, HitReport, RuleHits};

/// The agent's view of time for rule activity (ADR 0012, ADR 0018).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RuleClock {
    /// Current time (anchored when anchored, else wall clock).
    pub now: Timestamp,
    /// Protected monotonic lower bound on real time (`now` when none exists).
    pub floor: Timestamp,
    /// Whether `now` is trusted time (`false` while offline-started).
    pub anchored: bool,
}

impl RuleClock {
    /// An anchored clock whose floor is `now`, for server, assistant, and tests.
    #[must_use]
    pub const fn at(now: Timestamp) -> Self {
        Self {
            now,
            floor: now,
            anchored: true,
        }
    }

    /// Clock of an offline-started agent: wall clock `now` and stored `floor`.
    #[must_use]
    pub const fn offline_started(now: Timestamp, floor: Timestamp) -> Self {
        Self {
            now,
            floor,
            anchored: false,
        }
    }

    /// The earlier of the two readings.
    #[must_use]
    pub const fn earliest(&self) -> Timestamp {
        if self.now.0 < self.floor.0 {
            self.now
        } else {
            self.floor
        }
    }

    /// The later of the two readings.
    #[must_use]
    pub const fn latest(&self) -> Timestamp {
        if self.now.0 > self.floor.0 {
            self.now
        } else {
            self.floor
        }
    }
}

/// Whether a rule is active, and why not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    /// Active.
    Active,
    /// `enabled: false`.
    Disabled,
    /// `activates_at` is in the future.
    NotYetActive,
    /// `expires_at` has passed.
    Expired,
}

impl Activity {
    /// Whether the rule takes part in evaluation as written.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Whether `rule` is active at `clock`.
#[must_use]
pub fn activity(rule: &Rule, clock: &RuleClock) -> Activity {
    if !rule.enabled {
        return Activity::Disabled;
    }
    let permissive = rule.action.kind().needs_identity();
    let timed = rule.activates_at.is_some() || rule.expires_at.is_some();
    if permissive && timed && !clock.anchored {
        return if rule.expires_at.is_some_and(|e| e <= clock.floor) {
            Activity::Expired
        } else {
            Activity::NotYetActive
        };
    }
    let (start, end) = if permissive {
        (clock.earliest(), clock.latest())
    } else {
        (clock.latest(), clock.earliest())
    };
    if rule.expires_at.is_some_and(|e| e <= end) {
        return Activity::Expired;
    }
    if rule.activates_at.is_some_and(|a| a > start) {
        return Activity::NotYetActive;
    }
    Activity::Active
}

/// Activity at `clock`, or fail-closed without a clock for time-bounded permissive rules.
#[must_use]
pub fn activity_at(rule: &Rule, clock: Option<&RuleClock>) -> Activity {
    if !rule.enabled {
        return Activity::Disabled;
    }
    if rule.activates_at.is_none() && rule.expires_at.is_none() {
        return Activity::Active;
    }
    match clock {
        Some(clock) => activity(rule, clock),
        None if rule.action.kind().needs_identity() => Activity::NotYetActive,
        None => Activity::Active,
    }
}

/// Effective action at `clock`: its own action, `audit` on `convert_to_audit` expiry, or `None`.
#[must_use]
pub fn effective_action(rule: &Rule, clock: &RuleClock) -> Option<Action> {
    match activity(rule, clock) {
        Activity::Active => Some(rule.action.clone()),
        Activity::Expired if rule.on_expire == OnExpire::ConvertToAudit => Some(Action::Audit {}),
        Activity::Expired | Activity::Disabled | Activity::NotYetActive => None,
    }
}

/// Whether `rule` is an exception by metadata, `ignore` action, or weak/path allow identity.
#[must_use]
pub fn is_exception(rule: &Rule) -> bool {
    if rule.metadata.exception || matches!(rule.action, Action::Ignore {}) {
        return true;
    }
    if !rule.action.kind().permits() {
        return false;
    }
    crate::analysis::identity::weakest_identity(&rule.match_).is_weak()
        || crate::analysis::identity::has_path_identity(&rule.match_)
}

/// Whether a rule of this action needs a review date: allow and trust rules.
#[must_use]
pub const fn needs_review(kind: ActionKind) -> bool {
    kind.permits() || matches!(kind, ActionKind::TrustSource)
}

/// Review due date: `review_by`, or a year after `created_at` for allow/trust rules.
#[must_use]
pub fn review_by(metadata: &Metadata, kind: Option<ActionKind>) -> Option<Date> {
    metadata.review_by.or_else(|| {
        kind.filter(|k| needs_review(*k))
            .and(metadata.created_at)
            .and_then(|c| c.plus_days(REVIEW_PERIOD_DAYS))
            .map(Timestamp::date)
    })
}

/// When an exception's 365-day year starts: its `approved_at` timestamp.
#[must_use]
pub const fn exception_start(m: &Metadata) -> Option<Timestamp> {
    m.approved_at
}

/// Latest expiry an exception may have: 365 days after `min(approved_at, now)`.
#[must_use]
pub fn exception_limit(m: &Metadata, now: Option<Timestamp>) -> Option<Timestamp> {
    let start = exception_start(m)?;
    now.map_or(start, |n| start.min(n))
        .plus_days(MAX_EXCEPTION_DAYS)
}

/// A reference to one rule in a document, for review queues and reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RuleLocation {
    /// The rule set.
    pub rule_set_id: RuleSetId,
    /// The rule.
    pub rule_id: RuleId,
}

const fn loc(set: &RuleSet, rule: &Rule) -> RuleLocation {
    RuleLocation {
        rule_set_id: set.id,
        rule_id: rule.id,
    }
}

/// One rule due for review.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReviewItem {
    /// The rule.
    pub rule: RuleLocation,
    /// Due date, or `null` when undetermined (immediately due).
    pub review_by: Option<Date>,
    /// Its owner, if set.
    pub owner: Option<String>,
    /// Whether it is an exception.
    pub exception: bool,
}

fn reviewable(doc: &PolicyDocument) -> impl Iterator<Item = (&RuleSet, &Rule)> {
    let exempt = managed_baseline(doc);
    referenced(doc)
        .filter(move |set| Some(set.id) != exempt)
        .flat_map(|set| set.rules.iter().map(move |r| (set, r)))
        .filter(|(_, r)| r.enabled && needs_review(r.action.kind()))
}

/// Rules due for review on or before `as_of`, sorted deterministically (undated first).
#[must_use]
pub fn review_due(doc: &PolicyDocument, as_of: Date) -> Vec<ReviewItem> {
    let mut out: Vec<ReviewItem> = reviewable(doc)
        .filter_map(|(set, r)| {
            let due = review_by(&r.metadata, Some(r.action.kind()));
            due.is_none_or(|d| d <= as_of).then(|| ReviewItem {
                rule: loc(set, r),
                review_by: due,
                owner: r.metadata.owner.clone(),
                exception: is_exception(r),
            })
        })
        .collect();
    out.sort_by_key(|a| (a.review_by, a.rule));
    out
}

/// A deterministic summary of the review state, for evidence packs (#17).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ReviewSummary {
    /// Rules that need a review date.
    pub reviewable: usize,
    /// Of those, due on or before the date.
    pub due: usize,
    /// Of those, exceptions.
    pub exceptions_due: usize,
    /// Rules reviewed in the last 365 days.
    pub reviewed_last_year: usize,
    /// Of those, with no date that can be determined.
    pub undated: usize,
    /// The earliest due date among the dated ones, if any.
    pub earliest_due: Option<Date>,
}

/// The review summary of a policy on `as_of`.
#[must_use]
pub fn review_summary(doc: &PolicyDocument, as_of: Date) -> ReviewSummary {
    let due = review_due(doc, as_of);
    let since = as_of.start().plus_days(-REVIEW_PERIOD_DAYS);
    let rules: Vec<&Rule> = reviewable(doc).map(|(_, r)| r).collect();
    ReviewSummary {
        reviewable: rules.len(),
        due: due.len(),
        exceptions_due: due.iter().filter(|d| d.exception).count(),
        reviewed_last_year: rules
            .iter()
            .filter(|r| {
                r.metadata
                    .last_reviewed_at
                    .is_some_and(|t| since.is_none_or(|s| t >= s))
            })
            .count(),
        undated: due.iter().filter(|d| d.review_by.is_none()).count(),
        earliest_due: due.iter().find_map(|d| d.review_by),
    }
}

/// A review action on one rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewAction {
    /// Still needed as-is: next review moves a year out without changing `approved_at`.
    Attest,
    /// Renewed to `expires_at` (re-approves exceptions, capped at 365 days).
    Renew {
        /// The new expiry.
        expires_at: Timestamp,
    },
    /// No longer needed: disables the rule.
    Retire,
}

/// Why a review or bulk change was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeError {
    /// The actor or reviewer is empty, untrimmed, or too long.
    InvalidActor,
    /// The new expiry is not after `now`, or not after `activates_at`.
    InvalidExpiry,
    /// The time is past the representable range.
    TimeOverflow,
    /// Renewing an exception for more than 365 days.
    ExceptionTooLong,
}

impl core::fmt::Display for ChangeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidActor => "the actor must be 1 to 128 trimmed characters",
            Self::InvalidExpiry => "the new expiry must be in the future and after `activates_at`",
            Self::TimeOverflow => "the time is out of range",
            Self::ExceptionTooLong => {
                "an exception is renewed for at most 365 days from the review"
            }
        })
    }
}

impl std::error::Error for ChangeError {}

fn valid_actor(actor: &str) -> bool {
    !actor.is_empty()
        && actor.trim() == actor
        && actor.chars().count() <= crate::model::limits::MAX_NAME_CHARS
        && !actor.chars().any(char::is_control)
}

/// Applies a review action to `rule` by `reviewer` at `now`, updating review metadata.
///
/// # Errors
/// Returns [`ChangeError`] for an invalid reviewer or expiry, leaving `rule` unchanged.
pub fn review(
    rule: &mut Rule,
    action: &ReviewAction,
    reviewer: &str,
    now: Timestamp,
) -> Result<(), ChangeError> {
    if !valid_actor(reviewer) {
        return Err(ChangeError::InvalidActor);
    }
    let next = now
        .plus_days(REVIEW_PERIOD_DAYS)
        .map(Timestamp::date)
        .ok_or(ChangeError::TimeOverflow)?;
    if let ReviewAction::Renew { expires_at } = action {
        if *expires_at <= now || rule.activates_at.is_some_and(|a| *expires_at <= a) {
            return Err(ChangeError::InvalidExpiry);
        }
        if is_exception(rule)
            && now
                .plus_days(MAX_EXCEPTION_DAYS)
                .is_none_or(|l| *expires_at > l)
        {
            return Err(ChangeError::ExceptionTooLong);
        }
    }
    rule.metadata.last_reviewed_at = Some(now);
    rule.metadata.last_reviewed_by = Some(reviewer.to_owned());
    rule.metadata.updated_at = Some(now);
    rule.metadata.updated_by = Some(reviewer.to_owned());
    match action {
        ReviewAction::Attest => {}
        ReviewAction::Renew { expires_at } => {
            rule.expires_at = Some(*expires_at);
            if is_exception(rule) {
                rule.metadata.approved_by = Some(reviewer.to_owned());
                rule.metadata.approved_at = Some(now);
            }
        }
        ReviewAction::Retire => rule.enabled = false,
    }
    rule.metadata.review_by = Some(next);
    Ok(())
}

/// One expiry notice sent to a rule's owner (#16): `rule.expiring`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ExpiryNotice {
    /// The rule.
    pub rule: RuleLocation,
    /// Its owner, if set.
    pub owner: Option<String>,
    /// When it expires.
    pub expires_at: Timestamp,
    /// Days before expiry (`0` at expiry).
    pub days_before: u16,
    /// When the notice is due.
    pub due_at: Timestamp,
}

/// Expiry notices due in `(since, until]` for enabled referenced rules, sorted by due time.
#[must_use]
pub fn expiry_notices(
    doc: &PolicyDocument,
    since: Timestamp,
    until: Timestamp,
) -> Vec<ExpiryNotice> {
    let days = &doc.policy.governance.expiry_notice_days;
    let mut out = Vec::new();
    for set in referenced(doc) {
        for r in set.rules.iter().filter(|r| r.enabled) {
            let Some(expires_at) = r.expires_at else {
                continue;
            };
            for &days_before in days {
                if let Some(due_at) = expires_at.plus_days(-i64::from(days_before))
                    && since < due_at
                    && due_at <= until
                {
                    out.push(ExpiryNotice {
                        rule: loc(set, r),
                        owner: r.metadata.owner.clone(),
                        expires_at,
                        days_before,
                        due_at,
                    });
                }
            }
        }
    }
    out.sort_by_key(|a| (a.due_at, a.rule, a.days_before));
    out.dedup_by(|a, b| a.rule == b.rule && a.due_at == b.due_at);
    out
}

/// Expired rules whose `on_expire: delete_after_days` has passed at `now`, sorted.
#[must_use]
pub fn retire_due(doc: &PolicyDocument, now: Timestamp) -> Vec<RuleLocation> {
    let mut out: Vec<RuleLocation> = doc
        .rule_sets
        .iter()
        .flat_map(|set| set.rules.iter().map(move |r| (set, r)))
        .filter_map(|(set, r)| match (r.on_expire, r.expires_at) {
            (OnExpire::DeleteAfterDays(d), Some(e))
                if e.plus_days(i64::from(d)).is_some_and(|t| t <= now) =>
            {
                Some(loc(set, r))
            }
            _ => None,
        })
        .collect();
    out.sort();
    out
}

/// A bulk operation on several rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BulkOp {
    /// Enable the rules.
    Enable,
    /// Disable the rules.
    Disable,
    /// Move each rule's expiry to this instant.
    Extend(Timestamp),
    /// Disable the rules and mark them retired with a comment.
    Retire,
}

/// One change of a [`ChangeSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleChange {
    /// The rule.
    pub rule: RuleLocation,
    /// `enabled` before and after.
    pub enabled: (bool, bool),
    /// `expires_at` before and after.
    pub expires_at: (Option<Timestamp>, Option<Timestamp>),
    /// `metadata.comment` before and after.
    pub comment: (Option<String>, Option<String>),
}

/// A bulk operation recorded as one change for the immutable change history (#10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ChangeSet {
    /// Who made it.
    pub actor: String,
    /// When.
    pub at: Timestamp,
    /// Why.
    pub reason: String,
    /// Each rule changed, sorted.
    pub changes: Vec<RuleChange>,
}

/// Why a bulk operation was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BulkError {
    /// No reason was given.
    ReasonRequired,
    /// A rule is not in the document.
    UnknownRule(RuleLocation),
    /// A read-only rule set cannot be edited.
    ReadOnly(RuleLocation),
    /// Invalid actor or expiry timestamp.
    Invalid(ChangeError),
    /// Extending an exception past 365 days from its approval.
    ExceptionTooLong(RuleLocation),
    /// Enabling the rule would fail governance-mode metadata checks.
    Governance(RuleLocation, Vec<crate::validate::ErrorCode>),
}

impl core::fmt::Display for BulkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ReasonRequired => f.write_str("a bulk change needs a reason"),
            Self::UnknownRule(r) => {
                write!(f, "rule {} is not in rule set {}", r.rule_id, r.rule_set_id)
            }
            Self::ReadOnly(r) => write!(f, "rule set {} is read-only", r.rule_set_id),
            Self::Invalid(e) => e.fmt(f),
            Self::ExceptionTooLong(r) => write!(
                f,
                "rule {} is an exception, and the new expiry is more than 365 days after its approval; renew it in a review",
                r.rule_id
            ),
            Self::Governance(r, codes) => {
                let names: Vec<&str> = codes.iter().map(|c| c.as_str()).collect();
                write!(
                    f,
                    "rule {} cannot be enabled in governance mode until its metadata is complete: {}",
                    r.rule_id,
                    names.join(", ")
                )
            }
        }
    }
}

impl std::error::Error for BulkError {}

/// Atomically applies `op` to every rule in `rules` as one [`ChangeSet`].
///
/// # Errors
/// Returns [`BulkError`] if any check fails; `doc` is then unchanged.
pub fn bulk(
    doc: &mut PolicyDocument,
    rules: &[RuleLocation],
    op: &BulkOp,
    actor: &str,
    reason: &str,
    at: Timestamp,
) -> Result<ChangeSet, BulkError> {
    if reason.trim().is_empty() {
        return Err(BulkError::ReasonRequired);
    }
    if !valid_actor(actor) {
        return Err(BulkError::Invalid(ChangeError::InvalidActor));
    }
    for &loc in rules {
        let set = doc
            .rule_sets
            .iter()
            .find(|s| s.id == loc.rule_set_id)
            .ok_or(BulkError::UnknownRule(loc))?;
        let rule = set
            .rules
            .iter()
            .find(|r| r.id == loc.rule_id)
            .ok_or(BulkError::UnknownRule(loc))?;
        if set.read_only {
            return Err(BulkError::ReadOnly(loc));
        }
        if let BulkOp::Extend(t) = op {
            if *t <= at || rule.activates_at.is_some_and(|a| *t <= a) {
                return Err(BulkError::Invalid(ChangeError::InvalidExpiry));
            }
            if is_exception(rule)
                && exception_limit(&rule.metadata, Some(at)).is_none_or(|l| *t > l)
            {
                return Err(BulkError::ExceptionTooLong(loc));
            }
        }
        if *op == BulkOp::Enable && !rule.enabled {
            let mut enabled = rule.clone();
            enabled.enabled = true;
            let codes: Vec<_> = crate::validate::governance_problems(doc, set, &enabled)
                .into_iter()
                .map(|(code, _, _)| code)
                .collect();
            if !codes.is_empty() {
                return Err(BulkError::Governance(loc, codes));
            }
        }
    }
    let mut wanted = rules.to_vec();
    wanted.sort();
    wanted.dedup();
    let mut changes = Vec::new();
    for loc in wanted {
        let Some(rule) = doc
            .rule_sets
            .iter_mut()
            .filter(|s| s.id == loc.rule_set_id)
            .flat_map(|s| s.rules.iter_mut())
            .find(|r| r.id == loc.rule_id)
        else {
            continue;
        };
        let before = (rule.enabled, rule.expires_at, rule.metadata.comment.clone());
        match op {
            BulkOp::Enable => rule.enabled = true,
            BulkOp::Disable => rule.enabled = false,
            BulkOp::Extend(t) => rule.expires_at = Some(*t),
            BulkOp::Retire => {
                rule.enabled = false;
                rule.metadata.last_reviewed_at = Some(at);
                rule.metadata.last_reviewed_by = Some(actor.to_owned());
                let note = format!("retired: {}", reason.trim());
                let text = match &rule.metadata.comment {
                    Some(c) => format!("{c}\n{note}"),
                    None => note,
                };
                rule.metadata.comment = Some(
                    text.chars()
                        .take(crate::model::limits::MAX_TEXT_CHARS)
                        .collect(),
                );
            }
        }
        rule.metadata.updated_by = Some(actor.to_owned());
        rule.metadata.updated_at = Some(at);
        changes.push(RuleChange {
            rule: loc,
            enabled: (before.0, rule.enabled),
            expires_at: (before.1, rule.expires_at),
            comment: (before.2, rule.metadata.comment.clone()),
        });
    }
    Ok(ChangeSet {
        actor: actor.to_owned(),
        at,
        reason: reason.trim().to_owned(),
        changes,
    })
}

/// Inactive rules that would have matched `subject` at `clock`, sorted by rule ID (#41).
#[must_use]
pub fn inactive_matches(
    validated: &crate::validate::ValidatedPolicy,
    subject: &crate::evaluate::Subject<'_>,
    clock: &RuleClock,
) -> Vec<(RuleRef, Activity)> {
    use crate::condition::Unparseable;
    use crate::model::UnknownAs;
    let doc = validated.document();
    let mut out: Vec<(RuleRef, Activity)> = referenced(doc)
        .flat_map(|set| set.rules.iter().map(move |r| (set, r)))
        .filter_map(|(set, rule)| {
            let why = activity(rule, clock);
            if why.is_active()
                || matches!(rule.action, Action::Defer {})
                || (!rule.object_types.is_empty()
                    && !rule.object_types.contains(&subject.object_type))
            {
                return None;
            }
            let tree = crate::condition::CompiledMatch::compile(&rule.match_).ok()?;
            let ctx = crate::ops::EvalContext {
                action: rule.action.kind(),
                variables: subject.variables,
                context: subject.context,
            };
            let (unknown_as, unparseable) = match &rule.action {
                Action::Deny(o) => (
                    o.unknown_as,
                    if o.on_unparseable == UnknownAs::Match {
                        Unparseable::FavourMatch
                    } else {
                        Unparseable::Unknown
                    },
                ),
                _ => (UnknownAs::NoMatch, Unparseable::Unknown),
            };
            let matched = match tree.eval_with(subject.facts, &ctx, unparseable).result {
                crate::ops::Tri::Match => true,
                crate::ops::Tri::Unknown => unknown_as == UnknownAs::Match,
                crate::ops::Tri::NoMatch => false,
            };
            matched.then(|| (RuleRef::new(&doc.policy, set, rule), why))
        })
        .collect();
    out.sort_by_key(|(r, _)| r.rule_id);
    out
}

impl PolicyDocument {
    /// Returns a clone stripped of governance metadata for decision-relevant hashing (#40, #43).
    #[must_use]
    pub fn decision_relevant(&self) -> Self {
        let mut doc = self.clone();
        doc.policy.metadata = Metadata::default();
        doc.policy.governance = crate::model::GovernanceSettings::default();
        for set in &mut doc.rule_sets {
            set.metadata = Metadata::default();
            for rule in &mut set.rules {
                rule.metadata = crate::model::RuleMetadata::default();
            }
        }
        doc
    }
}

/// The managed `system_baseline` rule set ID, if present in `doc`.
pub(crate) fn managed_baseline(doc: &PolicyDocument) -> Option<RuleSetId> {
    doc.rule_sets
        .iter()
        .find(|s| crate::unknown::baseline::is_system_baseline(s))
        .map(|s| s.id)
}

/// The rule sets the policy references, in its order.
pub(crate) fn referenced(doc: &PolicyDocument) -> impl Iterator<Item = &RuleSet> {
    doc.policy
        .rule_sets
        .iter()
        .filter_map(|id| doc.rule_sets.iter().find(|s| s.id == *id))
}

/// The reference a decision uses for `rule`.
#[must_use]
pub fn rule_ref(policy: &Policy, set: &RuleSet, rule: &Rule) -> RuleRef {
    RuleRef::new(policy, set, rule)
}

#[cfg(test)]
mod tests;
