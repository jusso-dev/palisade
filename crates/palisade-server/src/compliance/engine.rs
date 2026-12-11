//! The mapping engine (#208): from evaluator observations to per-control
//! outcomes and per-strategy maturity levels.
//!
//! [`assess`] is pure. For every control and every asset class in its
//! scope it runs the outcome rules over each of the control's evaluators,
//! combines them (the worst assessed outcome wins; evaluators that have not
//! reported are skipped), substitutes an alternate control where one is
//! effective, and badges accepted risk without changing the outcome. It then
//! rolls the results up per strategy: a level is met when every control the
//! level requires is effective, an alternate control or not applicable on
//! every asset class the level assesses, and the achieved level is the
//! highest level met with every level below it also met.
//!
//! [`run`] asks a set of [`Evaluator`]s for observations first. [`due`]
//! says whether an evaluator's cadence has elapsed.
//!
//! The [`Report`] serialises deterministically: controls in catalogue
//! order, asset classes in declaration order, evaluations in the control's
//! evaluator order, and evidence sorted.

use std::collections::{BTreeMap, BTreeSet};

use palisade_proto::events::Timestamp;
use serde::{Deserialize, Serialize};

use super::catalogue::{Catalogue, Control, EvaluatorSpec};
use super::evaluators::{
    self, Context, Evaluation, Evaluator, EvidenceQuality, EvidenceRef, Observation, Outcome,
    OutcomeRules, Request, ScopeCounts,
};
use super::risk::RiskAcceptance;
use super::{AssetClass, IsmId, MaturityLevel, Strategy};

/// How many assets of each host class the tenant has. The organisation is
/// always one; missing classes are zero.
pub type Inventory = BTreeMap<AssetClass, u32>;

/// The engine's inputs besides the catalogue.
#[derive(Clone, Debug, Default)]
pub struct Inputs {
    /// Observations by evaluator ID. Missing evaluators are not assessed.
    pub observations: BTreeMap<String, Observation>,
    /// Assets per class.
    pub inventory: Inventory,
    /// Risk acceptances, in any order. Invalid or lapsed ones are ignored.
    pub acceptances: Vec<RiskAcceptance>,
    /// The tenant's target level per strategy.
    pub targets: BTreeMap<Strategy, MaturityLevel>,
    /// Thresholds.
    pub rules: OutcomeRules,
}

/// One control's combined result for one asset class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlEvaluation {
    /// The control.
    pub ism_id: IsmId,
    /// The asset class.
    pub scope: AssetClass,
    /// The combined outcome, shown truthfully even when risk is accepted.
    pub outcome: Outcome,
    /// The grade of the best evidence that was assessed.
    pub evidence_quality: EvidenceQuality,
    /// The counts of the evaluation that decided the outcome.
    pub scope_counts: ScopeCounts,
    /// Every evaluation's evidence, sorted and without duplicates.
    pub evidence_refs: Vec<EvidenceRef>,
    /// When it was computed.
    pub computed_at: Timestamp,
    /// Why.
    pub explanation: String,
    /// An active risk acceptance covers this control and class. It never
    /// counts as met.
    pub accepted_risk: bool,
    /// The control's own evaluators, in catalogue order.
    pub evaluations: Vec<Evaluation>,
    /// Alternate-control evaluators, in catalogue order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternates: Vec<Evaluation>,
}

/// A control and class that keeps a level from being met.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    /// The control.
    pub ism_id: IsmId,
    /// The asset class.
    pub scope: AssetClass,
    /// Its outcome.
    pub outcome: Outcome,
    /// Whether risk is accepted for it.
    pub accepted_risk: bool,
}

/// One maturity level of one strategy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LevelResult {
    /// The level.
    pub level: MaturityLevel,
    /// How many control and class pairs it requires.
    pub required: u32,
    /// Whether every one of them meets the level.
    pub met: bool,
    /// Those that do not, in catalogue order.
    pub gaps: Vec<Gap>,
}

/// One strategy's rollup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyRollup {
    /// The strategy.
    pub strategy: Strategy,
    /// The highest level met with every lower level met, or ML0.
    pub achieved: MaturityLevel,
    /// The tenant's target, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<MaturityLevel>,
    /// Whether the achieved level reaches the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meets_target: Option<bool>,
    /// False when the catalogue does not list every requirement of the
    /// strategy, so the achieved level is an upper bound.
    pub complete: bool,
    /// An active strategy-wide acceptance without compensating controls
    /// forces ML0.
    pub uncompensated_acceptance: bool,
    /// ML1 to ML3.
    pub levels: Vec<LevelResult>,
}

/// The engine's result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// The catalogue's framework.
    pub framework: String,
    /// The catalogue's version.
    pub catalogue_version: String,
    /// When it was computed.
    pub computed_at: Timestamp,
    /// Per control and class, in catalogue order.
    pub controls: Vec<ControlEvaluation>,
    /// Per Essential Eight strategy with requirements in the catalogue.
    pub strategies: Vec<StrategyRollup>,
}

impl Report {
    /// The result for one control and class.
    #[must_use]
    pub fn control(&self, ism_id: &str, scope: AssetClass) -> Option<&ControlEvaluation> {
        self.controls
            .iter()
            .find(|c| c.ism_id.as_str() == ism_id && c.scope == scope)
    }

    /// One strategy's rollup.
    #[must_use]
    pub fn strategy(&self, strategy: Strategy) -> Option<&StrategyRollup> {
        self.strategies.iter().find(|s| s.strategy == strategy)
    }

    /// The control and class results `level` requires, in catalogue order
    /// (the `?level=` filter of the evaluations API).
    #[must_use]
    pub fn at_level(&self, catalogue: &Catalogue, level: MaturityLevel) -> Vec<&ControlEvaluation> {
        catalogue
            .controls
            .iter()
            .filter(|c| c.required_at(level))
            .flat_map(|c| {
                catalogue
                    .scope_at(c, level)
                    .into_iter()
                    .filter_map(|class| self.control(c.ism_id.as_str(), class))
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// Why [`run`] could not evaluate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunError {
    /// An evaluator's ID is not declared in the catalogue.
    UnknownEvaluator(String),
    /// Two evaluators share an ID.
    DuplicateEvaluator(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownEvaluator(id) => write!(f, "evaluator `{id}` is not in the catalogue"),
            Self::DuplicateEvaluator(id) => write!(f, "evaluator `{id}` is registered twice"),
        }
    }
}

impl std::error::Error for RunError {}

/// Observes with every evaluator, then [`assess`]es. Observations already
/// in `inputs` are replaced by fresh ones from the same evaluator.
///
/// # Errors
///
/// An evaluator that the catalogue does not declare, or a duplicate.
pub async fn run(
    catalogue: &Catalogue,
    evaluators: &[&dyn Evaluator],
    mut inputs: Inputs,
    now: Timestamp,
) -> Result<Report, RunError> {
    let mut seen = BTreeSet::new();
    for evaluator in evaluators {
        let id = evaluator.id();
        if catalogue.evaluator(id).is_none() {
            return Err(RunError::UnknownEvaluator(id.to_owned()));
        }
        if !seen.insert(id) {
            return Err(RunError::DuplicateEvaluator(id.to_owned()));
        }
    }
    let request = Request {
        classes: AssetClass::ALL.to_vec(),
        now,
    };
    for evaluator in evaluators {
        let observation = evaluator.observe(&request).await;
        inputs
            .observations
            .insert(evaluator.id().to_owned(), observation);
    }
    Ok(assess(catalogue, &inputs, now))
}

/// Whether an evaluator last run at `last_run` is due again at `now`.
#[must_use]
pub fn due(spec: &EvaluatorSpec, last_run: Option<Timestamp>, now: Timestamp) -> bool {
    last_run.is_none_or(|last| {
        now.unix_micros().saturating_sub(last.unix_micros())
            >= spec.cadence.seconds().saturating_mul(1_000_000)
    })
}

/// Evaluates every control and rolls up every strategy.
#[must_use]
pub fn assess(catalogue: &Catalogue, inputs: &Inputs, now: Timestamp) -> Report {
    let acceptances: Vec<&RiskAcceptance> = inputs
        .acceptances
        .iter()
        .filter(|a| a.validate().is_ok() && a.active(now))
        .collect();
    let mut controls = Vec::new();
    for control in &catalogue.controls {
        let strategies: Vec<Strategy> = control.strategies().collect();
        for class in AssetClass::ALL {
            if !control.scope.contains(&class) {
                continue;
            }
            let mut result = evaluate_control(catalogue, control, class, inputs, now);
            result.accepted_risk = acceptances
                .iter()
                .any(|a| a.covers(&control.ism_id, class, &strategies));
            controls.push(result);
        }
    }
    let uncompensated: BTreeSet<Strategy> = acceptances
        .iter()
        .filter_map(|a| a.uncompensated_strategy())
        .collect();
    let mut report = Report {
        framework: catalogue.framework.clone(),
        catalogue_version: catalogue.version.clone(),
        computed_at: now,
        controls,
        strategies: Vec::new(),
    };
    for strategy in Strategy::ALL {
        if catalogue
            .required(strategy, MaturityLevel::Ml3)
            .next()
            .is_none()
        {
            continue;
        }
        let rollup = rollup(catalogue, &report, inputs, strategy, &uncompensated);
        report.strategies.push(rollup);
    }
    report
}

fn evaluate_control(
    catalogue: &Catalogue,
    control: &Control,
    class: AssetClass,
    inputs: &Inputs,
    now: Timestamp,
) -> ControlEvaluation {
    let run = |spec: &EvaluatorSpec| {
        let cx = Context {
            evaluator: &spec.id,
            kind: spec.kind,
            role: control.product_role,
            scope: class,
            inventory: inventory(&inputs.inventory, class),
            rules: &inputs.rules,
            now,
        };
        evaluators::evaluate(&cx, inputs.observations.get(&spec.id))
    };
    let evaluations: Vec<Evaluation> = control
        .evaluators
        .iter()
        .filter_map(|id| catalogue.evaluator(id))
        .map(run)
        .collect();
    let alternates: Vec<Evaluation> = catalogue
        .alternates_for(&control.ism_id)
        .into_iter()
        .map(run)
        .collect();

    let assessed: Vec<&Evaluation> = evaluations
        .iter()
        .filter(|e| e.outcome != Outcome::NotAssessed)
        .collect();
    let decisive = assessed
        .iter()
        .copied()
        .max_by_key(|e| e.outcome.severity())
        .or_else(|| evaluations.first());
    let (mut outcome, scope_counts, mut explanation) = match decisive {
        Some(e) if !assessed.is_empty() => (
            e.outcome,
            e.scope_counts,
            format!("{}: {}", e.evaluator, e.explanation),
        ),
        Some(e) => (
            Outcome::NotAssessed,
            e.scope_counts,
            "No evaluator has reported yet.".to_owned(),
        ),
        None => (
            Outcome::NotAssessed,
            ScopeCounts::default(),
            "No evaluator is available.".to_owned(),
        ),
    };
    if matches!(
        outcome,
        Outcome::Ineffective | Outcome::NotImplemented | Outcome::NoVisibility
    ) && let Some(alt) = alternates.iter().find(|a| a.outcome == Outcome::Effective)
    {
        explanation = format!(
            "Alternate control {}: {} (own evaluators: {explanation})",
            alt.evaluator, alt.explanation
        );
        outcome = Outcome::AlternateControl;
    }
    let evidence_quality = assessed
        .iter()
        .map(|e| e.evidence_quality)
        .max()
        .or_else(|| evaluations.iter().map(|e| e.evidence_quality).max())
        .unwrap_or(EvidenceQuality::Poor);
    let evidence_refs: Vec<EvidenceRef> = evaluations
        .iter()
        .chain(&alternates)
        .flat_map(|e| e.evidence_refs.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ControlEvaluation {
        ism_id: control.ism_id.clone(),
        scope: class,
        outcome,
        evidence_quality,
        scope_counts,
        evidence_refs,
        computed_at: now,
        explanation,
        accepted_risk: false,
        evaluations,
        alternates,
    }
}

fn inventory(inventory: &Inventory, class: AssetClass) -> u32 {
    match class {
        AssetClass::Organisation => 1,
        _ => inventory.get(&class).copied().unwrap_or(0),
    }
}

fn rollup(
    catalogue: &Catalogue,
    report: &Report,
    inputs: &Inputs,
    strategy: Strategy,
    uncompensated: &BTreeSet<Strategy>,
) -> StrategyRollup {
    let mut levels = Vec::new();
    let mut achieved = MaturityLevel::Ml0;
    let mut climbing = true;
    for level in MaturityLevel::ASSESSED {
        let mut required = 0u32;
        let mut gaps = Vec::new();
        for control in catalogue.required(strategy, level) {
            for class in catalogue.scope_at(control, level) {
                required = required.saturating_add(1);
                let found = report.control(control.ism_id.as_str(), class);
                let (outcome, accepted_risk) = found.map_or((Outcome::NotAssessed, false), |c| {
                    (c.outcome, c.accepted_risk)
                });
                if !outcome.meets_level() {
                    gaps.push(Gap {
                        ism_id: control.ism_id.clone(),
                        scope: class,
                        outcome,
                        accepted_risk,
                    });
                }
            }
        }
        let met = gaps.is_empty();
        climbing &= met;
        if climbing {
            achieved = level;
        }
        levels.push(LevelResult {
            level,
            required,
            met,
            gaps,
        });
    }
    let uncompensated_acceptance = uncompensated.contains(&strategy);
    if uncompensated_acceptance {
        achieved = MaturityLevel::Ml0;
    }
    let target = inputs.targets.get(&strategy).copied();
    StrategyRollup {
        strategy,
        achieved,
        target,
        meets_target: target.map(|t| achieved >= t),
        complete: catalogue.strategy(strategy).is_some_and(|s| s.complete),
        uncompensated_acceptance,
        levels,
    }
}
