//! Evaluators and the outcome rules (#208).
//!
//! An [`Evaluator`] observes the fleet and returns an [`Observation`]: a
//! result per host (or one for the organisation), or a statement that the
//! feature is absent or cannot be observed. [`evaluate`] then applies the
//! outcome rules to the subjects of one asset class and produces an
//! [`Evaluation`]: the assessor's outcome label, an evidence-quality grade,
//! scope counts, evidence references and an explanation.
//!
//! # Outcome rules
//!
//! For the subjects of one asset class:
//!
//! 1. The feature is absent: **not implemented**. The evaluator cannot
//!    observe the control: **no visibility**.
//! 2. No subjects: **not applicable** (no in-scope assets). The subjects are
//!    the inventory of the class; assets without a result count as unknown.
//! 3. A subject that fails, a host in audit mode for an `enforce` control,
//!    or a host offline for longer than the grace period (24 hours by
//!    default): **ineffective** if there is any.
//! 4. More than [`OutcomeRules::no_visibility_pct`] (5 % by default) of
//!    subjects unknown, including hosts offline within the grace period:
//!    **no visibility**.
//! 5. Every subject passes, apart from hosts offline within the grace period
//!    up to [`OutcomeRules::offline_tolerance_pct`] (0 % by default):
//!    **effective**.
//! 6. Otherwise (a few subjects still unknown): **not assessed**, until they
//!    report.
//!
//! **Alternate control** is decided by the engine, from evaluators declared
//! with `alternate_for`.
//!
//! # Evidence quality
//!
//! From the assessment process guide: simulated activity (harness tests) is
//! excellent; configuration, probes, coverage, governance state and policy
//! inspection are good; logs and reports are fair; attestation is poor,
//! unless a harness run is attached to it.
//!
//! Area-specific evaluators live in submodules, such as [`logging`].

pub mod logging;
pub mod rap;

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use palisade_proto::events::{HostId, Sha256Hex, Timestamp};
use serde::{Deserialize, Serialize};

use super::AssetClass;
use super::catalogue::{EvaluatorKind, ProductRole};

/// The assessor's outcome for a control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Nothing has been observed yet.
    NotAssessed,
    /// Every in-scope asset passes.
    Effective,
    /// The control is not met as written, but an alternate control is.
    AlternateControl,
    /// At least one in-scope asset fails.
    Ineffective,
    /// Too much of the scope cannot be observed.
    NoVisibility,
    /// The feature is absent.
    NotImplemented,
    /// There are no in-scope assets.
    NotApplicable,
}

impl Outcome {
    /// Whether the outcome meets a maturity level: effective, alternate
    /// control or not applicable.
    #[must_use]
    pub const fn meets_level(self) -> bool {
        matches!(
            self,
            Self::Effective | Self::AlternateControl | Self::NotApplicable
        )
    }

    /// How bad the outcome is when several evaluators disagree; the worst
    /// wins. Not applicable and not assessed rank lowest because they say
    /// nothing about the assets that were observed.
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::NotApplicable => 0,
            Self::NotAssessed => 1,
            Self::Effective => 2,
            Self::AlternateControl => 3,
            Self::NoVisibility => 4,
            Self::NotImplemented => 5,
            Self::Ineffective => 6,
        }
    }
}

/// The evidence-quality grade of the assessment process guide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceQuality {
    /// Policy documents or interviews.
    Poor,
    /// Reports or screenshots.
    Fair,
    /// Configuration reviewed in the system interface.
    Good,
    /// Simulated activity.
    Excellent,
}

impl EvidenceQuality {
    /// The grade an evaluator kind produces before any upgrade.
    #[must_use]
    pub const fn of(kind: EvaluatorKind) -> Self {
        match kind {
            EvaluatorKind::HarnessTest => Self::Excellent,
            EvaluatorKind::CoverageQuery
            | EvaluatorKind::Probe
            | EvaluatorKind::Governance
            | EvaluatorKind::PolicyInspection => Self::Good,
            EvaluatorKind::LogEvidence => Self::Fair,
            EvaluatorKind::ManualAttestation => Self::Poor,
        }
    }
}

/// What a piece of evidence is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A host's coverage or posture record.
    Host,
    /// An event in the central store.
    Event,
    /// A signed harness run (#213).
    HarnessRun,
    /// A compiled policy revision.
    PolicyRevision,
    /// A probe result (#210).
    Probe,
    /// A governance record (#211).
    Governance,
    /// An attestation with its uploaded evidence.
    Attestation,
    /// A generated report.
    Report,
}

/// A traceable reference to evidence: what it is, its stable ID and,
/// where the evidence is content, its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// The kind of evidence.
    pub kind: EvidenceKind,
    /// Its stable ID, such as an event ID or a policy ID and revision.
    pub id: String,
    /// The digest of its content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<Sha256Hex>,
}

impl EvidenceRef {
    /// A reference without a digest.
    #[must_use]
    pub fn new(kind: EvidenceKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
            sha256: None,
        }
    }
}

/// Who a result is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Subject {
    /// One host.
    Host {
        /// The host.
        id: HostId,
        /// Its asset class (#209).
        class: AssetClass,
    },
    /// The tenant as a whole.
    Organisation,
}

impl Subject {
    /// The asset class the subject is counted under.
    #[must_use]
    pub const fn class(&self) -> AssetClass {
        match self {
            Self::Host { class, .. } => *class,
            Self::Organisation => AssetClass::Organisation,
        }
    }
}

/// One subject's result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Status {
    /// The check passes.
    Pass,
    /// The check fails.
    Fail,
    /// The evaluator could not tell.
    Unknown,
    /// The host has not reported since `last_seen`.
    Offline {
        /// When it last reported.
        last_seen: Timestamp,
    },
}

/// One subject's observed result. (`deny_unknown_fields` does not combine
/// with the flattened status.)
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectResult {
    /// Who.
    pub subject: Subject,
    /// The result.
    #[serde(flatten)]
    pub status: Status,
    /// The host is in audit (or monitor or learning) mode rather than
    /// enforcing. It never passes an `enforce` control.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub audit_mode: bool,
    /// The evidence for this result.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<EvidenceRef>,
}

impl SubjectResult {
    /// A result with no evidence, for a host that enforces.
    #[must_use]
    pub const fn new(subject: Subject, status: Status) -> Self {
        Self {
            subject,
            status,
            audit_mode: false,
            evidence_refs: Vec::new(),
        }
    }
}

/// What an evaluator observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Observation {
    /// Per-subject results. Subjects of other asset classes are ignored
    /// when one class is evaluated.
    Results {
        /// The results, in any order.
        results: Vec<SubjectResult>,
        /// Tenant-level evidence, such as the inspected policy revision.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        evidence_refs: Vec<EvidenceRef>,
    },
    /// The feature the control needs is absent.
    NotImplemented {
        /// Why.
        reason: String,
    },
    /// The evaluator cannot observe the control.
    Unobservable {
        /// Why.
        reason: String,
    },
}

/// Thresholds of the outcome rules, configurable per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRules {
    /// Hosts offline for less than this many seconds count as unknown;
    /// longer, as failing. 24 hours by default.
    pub offline_grace_secs: i64,
    /// The share of in-scope hosts, offline within the grace period, that
    /// an effective outcome tolerates, in percent. 0 by default.
    pub offline_tolerance_pct: u8,
    /// Above this share of unknown subjects, in percent, the outcome is no
    /// visibility. 5 by default.
    pub no_visibility_pct: u8,
}

impl Default for OutcomeRules {
    fn default() -> Self {
        Self {
            offline_grace_secs: 86_400,
            offline_tolerance_pct: 0,
            no_visibility_pct: 5,
        }
    }
}

impl OutcomeRules {
    /// Checks the thresholds.
    ///
    /// # Errors
    ///
    /// A message if a percentage is above 100, the tolerance is above the
    /// visibility threshold, or the grace period is not positive.
    pub fn validate(&self) -> Result<(), String> {
        if self.no_visibility_pct > 100 || self.offline_tolerance_pct > self.no_visibility_pct {
            return Err(
                "offline_tolerance_pct must not exceed no_visibility_pct, which is at most 100"
                    .to_owned(),
            );
        }
        if self.offline_grace_secs <= 0 {
            return Err("offline_grace_secs must be positive".to_owned());
        }
        Ok(())
    }
}

/// Subjects in scope, by result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeCounts {
    /// Every in-scope subject.
    pub total: u32,
    /// Subjects that pass.
    pub passing: u32,
    /// Subjects that fail.
    pub failing: u32,
    /// Subjects whose result is unknown.
    pub unknown: u32,
}

/// One evaluator's result for one asset class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    /// The evaluator.
    pub evaluator: String,
    /// The asset class evaluated.
    pub scope: AssetClass,
    /// The outcome label.
    pub outcome: Outcome,
    /// The evidence-quality grade.
    pub evidence_quality: EvidenceQuality,
    /// Subjects by result.
    pub scope_counts: ScopeCounts,
    /// Evidence, sorted and without duplicates.
    pub evidence_refs: Vec<EvidenceRef>,
    /// When the outcome was computed.
    pub computed_at: Timestamp,
    /// Why, in one sentence.
    pub explanation: String,
}

/// Everything [`evaluate`] needs besides the observation.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    /// The evaluator's ID.
    pub evaluator: &'a str,
    /// How it observes.
    pub kind: EvaluatorKind,
    /// What Palisade does for the control.
    pub role: ProductRole,
    /// The asset class.
    pub scope: AssetClass,
    /// How many assets of the class the tenant has (#209). Assets without a
    /// result count as unknown; with none and no results, the control is
    /// not applicable.
    pub inventory: u32,
    /// Thresholds.
    pub rules: &'a OutcomeRules,
    /// The evaluation time.
    pub now: Timestamp,
}

/// Applies the outcome rules to `observation` for one asset class.
/// `None` means the evaluator has not produced an observation yet.
#[must_use]
pub fn evaluate(cx: &Context<'_>, observation: Option<&Observation>) -> Evaluation {
    let mut refs = BTreeSet::new();
    let mut counts = ScopeCounts::default();
    let (outcome, explanation) = match observation {
        None => (
            Outcome::NotAssessed,
            "The evaluator has not reported yet.".to_owned(),
        ),
        Some(Observation::NotImplemented { reason }) => (Outcome::NotImplemented, sentence(reason)),
        Some(Observation::Unobservable { reason }) => (Outcome::NoVisibility, sentence(reason)),
        Some(Observation::Results {
            results,
            evidence_refs,
        }) => {
            let in_scope: Vec<_> = results
                .iter()
                .filter(|r| r.subject.class() == cx.scope)
                .collect();
            if !in_scope.is_empty() {
                refs.extend(evidence_refs.iter().cloned());
            }
            rule(cx, &in_scope, &mut counts, &mut refs)
        }
    };
    let mut quality = EvidenceQuality::of(cx.kind);
    if cx.kind == EvaluatorKind::ManualAttestation
        && refs.iter().any(|r| r.kind == EvidenceKind::HarnessRun)
    {
        quality = EvidenceQuality::Excellent;
    }
    Evaluation {
        evaluator: cx.evaluator.to_owned(),
        scope: cx.scope,
        outcome,
        evidence_quality: quality,
        scope_counts: counts,
        evidence_refs: refs.into_iter().collect(),
        computed_at: cx.now,
        explanation,
    }
}

fn rule(
    cx: &Context<'_>,
    in_scope: &[&SubjectResult],
    counts: &mut ScopeCounts,
    refs: &mut BTreeSet<EvidenceRef>,
) -> (Outcome, String) {
    let reported = u32::try_from(in_scope.len()).unwrap_or(u32::MAX);
    if reported == 0 && cx.inventory == 0 {
        return (
            Outcome::NotApplicable,
            "There are no in-scope assets.".to_owned(),
        );
    }
    let missing = cx.inventory.saturating_sub(reported);
    counts.total = missing;
    counts.unknown = missing;
    let (mut audit, mut stale, mut recent_offline) = (0u32, 0u32, 0u32);
    for result in in_scope {
        refs.extend(result.evidence_refs.iter().cloned());
        counts.total = counts.total.saturating_add(1);
        let bucket = match result.status {
            Status::Pass if result.audit_mode && cx.role == ProductRole::Enforce => {
                audit += 1;
                &mut counts.failing
            }
            Status::Pass => &mut counts.passing,
            Status::Fail => &mut counts.failing,
            Status::Unknown => &mut counts.unknown,
            Status::Offline { last_seen } => {
                let away = cx.now.unix_micros().saturating_sub(last_seen.unix_micros());
                if away >= cx.rules.offline_grace_secs.saturating_mul(1_000_000) {
                    stale += 1;
                    &mut counts.failing
                } else {
                    recent_offline += 1;
                    &mut counts.unknown
                }
            }
        };
        *bucket = bucket.saturating_add(1);
    }
    let ScopeCounts {
        total,
        passing,
        failing,
        unknown,
    } = *counts;
    let share = |n: u32, pct: u8| u64::from(n) * 100 > u64::from(pct) * u64::from(total);
    if failing > 0 {
        let mut why = format!("{failing} of {total} in-scope assets fail");
        if audit > 0 {
            why.push_str(&format!(
                "; {audit} in audit mode, which never passes an enforcement control"
            ));
        }
        if stale > 0 {
            why.push_str(&format!("; {stale} offline beyond the grace period"));
        }
        return (Outcome::Ineffective, format!("{why}."));
    }
    if share(unknown, cx.rules.no_visibility_pct) {
        return (
            Outcome::NoVisibility,
            format!(
                "{unknown} of {total} in-scope assets are unknown, above the {}% threshold.",
                cx.rules.no_visibility_pct
            ),
        );
    }
    let other_unknown = unknown - recent_offline;
    if other_unknown == 0 && !share(recent_offline, cx.rules.offline_tolerance_pct) {
        let mut why = format!("{passing} of {total} in-scope assets pass");
        if recent_offline > 0 {
            why.push_str(&format!(
                "; {recent_offline} offline within the grace period, within tolerance"
            ));
        }
        return (Outcome::Effective, format!("{why}."));
    }
    (
        Outcome::NotAssessed,
        format!("{passing} of {total} in-scope assets pass; {unknown} have not reported yet."),
    )
}

fn sentence(reason: &str) -> String {
    let reason = reason.trim();
    if reason.ends_with('.') {
        reason.to_owned()
    } else {
        format!("{reason}.")
    }
}

/// What an evaluator is asked to observe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The asset classes in scope.
    pub classes: Vec<AssetClass>,
    /// The evaluation time.
    pub now: Timestamp,
}

/// A boxed observation future, so evaluators can be held as trait objects.
pub type Observing<'a> = Pin<Box<dyn Future<Output = Observation> + Send + 'a>>;

/// An evaluator implementation. Its ID must be declared in the catalogue.
pub trait Evaluator: Send + Sync {
    /// The catalogue ID.
    fn id(&self) -> &str;
    /// Observes the fleet.
    fn observe<'a>(&'a self, request: &'a Request) -> Observing<'a>;
}
