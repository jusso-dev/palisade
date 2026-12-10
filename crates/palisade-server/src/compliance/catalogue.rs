//! The machine-readable control catalogue (#208).
//!
//! The source is `compliance/catalogue/e8-ism.yaml` at the repository root,
//! embedded at build time ([`Catalogue::builtin`]). It is read with the
//! strict YAML reader the policy language uses
//! ([`palisade_policy::dsl::to_json_value`]), so duplicate keys, anchors and
//! tags are refused; unknown fields are refused too. [`Catalogue::from_yaml`]
//! then validates the whole file and reports every problem at once:
//!
//! - every `evaluators[]` reference names a declared evaluator, and every
//!   declared evaluator is used (no dangling or orphaned evaluators);
//! - every `alternate_for` names a control in the catalogue;
//! - control IDs are unique, `e8_levels` are cumulative (a control required
//!   at ML1 is also required at ML2 and ML3), and `baseline` agrees with
//!   `e8_levels`;
//! - scopes are non-empty and do not mix `organisation` with host classes.
//!
//! A test loads the shipped file, so a dangling reference fails CI.

use std::collections::{BTreeMap, BTreeSet};

use palisade_policy::dsl::{Limits, to_json_value};
use serde::{Deserialize, Serialize};

use super::{AssetClass, IsmId, MaturityLevel, Strategy};

/// The `format` the loader accepts.
pub const FORMAT: &str = "palisade.compliance.catalogue.v1";

/// The shipped Essential Eight and ISM catalogue.
pub const BUILTIN_E8_ISM: &str = include_str!("../../../../compliance/catalogue/e8-ism.yaml");

/// The largest catalogue source accepted, in bytes.
pub const MAX_SOURCE_BYTES: usize = 4 << 20;

/// How an evaluator observes a control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluatorKind {
    /// Agent coverage and enforcement posture (#209).
    CoverageQuery,
    /// Read-only endpoint configuration probes (#210).
    Probe,
    /// Assessor-style simulated activity (#213).
    HarnessTest,
    /// Ruleset governance state (#211).
    Governance,
    /// Central logging and retention evidence (#217).
    LogEvidence,
    /// Static analysis of the compiled policy.
    PolicyInspection,
    /// A person's attestation with uploaded evidence.
    ManualAttestation,
}

/// How often the engine re-runs an evaluator on schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cadence {
    /// Cheap evaluators: every hour.
    Hourly,
    /// Heavy evaluators: every day.
    Daily,
}

impl Cadence {
    /// The interval in seconds.
    #[must_use]
    pub const fn seconds(self) -> i64 {
        match self {
            Self::Hourly => 3_600,
            Self::Daily => 86_400,
        }
    }
}

/// Whether the control is in the Essential Eight maturity model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    /// Required at one or more Essential Eight maturity levels.
    E8,
    /// An ISM control assessors use to judge effectiveness, not in the E8.
    IsmNonE8,
}

/// What Palisade does for a control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductRole {
    /// Palisade enforces it; hosts in audit mode never pass.
    Enforce,
    /// Palisade observes configuration it does not enforce.
    Verify,
    /// An organisational process Palisade records evidence for.
    Process,
}

/// One evaluator declared by the catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatorSpec {
    /// Stable ID, `<family>.<name>`.
    pub id: String,
    /// How it observes.
    pub kind: EvaluatorKind,
    /// How often it runs on schedule.
    pub cadence: Cadence,
    /// What it checks.
    pub description: String,
    /// Controls this evaluator is an alternate control for: when it passes
    /// and a control's own evaluators do not, the outcome is
    /// `alternate_control`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternate_for: Vec<IsmId>,
}

/// A strategy's catalogue settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategySpec {
    /// The strategy.
    pub id: Strategy,
    /// Display title.
    pub title: String,
    /// Whether every ML1–ML3 requirement of the strategy is in the catalogue.
    /// Rollups of an incomplete strategy are flagged.
    pub complete: bool,
    /// The host classes each level assesses. A control's scope is narrowed
    /// to these at each level (`organisation` is always kept). Absent means
    /// the control's whole scope at every level.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub level_scope: BTreeMap<MaturityLevel, Vec<AssetClass>>,
}

/// One ISM control.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    /// `ISM-NNNN`.
    pub ism_id: IsmId,
    /// Short title.
    pub title: String,
    /// The control's wording, quoted from the ISM (bracketed text replaces
    /// product names; see `compliance/ATTRIBUTION.md`).
    pub wording: String,
    /// The strategy the control is listed under.
    pub strategy: Strategy,
    /// Other strategies the maturity model also requires it for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_with: Vec<Strategy>,
    /// The maturity levels that require it; empty for non-E8 controls.
    pub e8_levels: Vec<MaturityLevel>,
    /// E8 or supporting ISM control.
    pub baseline: Baseline,
    /// The asset classes it applies to.
    pub scope: Vec<AssetClass>,
    /// What an assessor does to test it (summary of the assessment guide).
    pub assessor_test: String,
    /// Whether Palisade enforces, verifies or records it.
    pub product_role: ProductRole,
    /// The evaluators that observe it.
    pub evaluators: Vec<String>,
    /// Free-text notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl Control {
    /// Whether `level` requires this control.
    #[must_use]
    pub fn required_at(&self, level: MaturityLevel) -> bool {
        self.e8_levels.contains(&level)
    }

    /// Every strategy this control counts towards.
    pub fn strategies(&self) -> impl Iterator<Item = Strategy> + '_ {
        std::iter::once(self.strategy).chain(self.shared_with.iter().copied())
    }
}

/// A loaded and validated catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    /// [`FORMAT`].
    pub format: String,
    /// The framework key (`e8-ism`).
    pub framework: String,
    /// The catalogue's own version.
    pub version: String,
    /// Where the wording comes from, `ISM OSCAL release <version>`.
    pub source: String,
    /// Strategy settings.
    pub strategies: Vec<StrategySpec>,
    /// Declared evaluators.
    pub evaluators: Vec<EvaluatorSpec>,
    /// The controls, in catalogue order.
    pub controls: Vec<Control>,
}

impl Catalogue {
    /// Loads the shipped catalogue.
    ///
    /// # Errors
    ///
    /// Every validation problem, if the shipped file is broken (a test
    /// guards against that).
    pub fn builtin() -> Result<Self, Vec<String>> {
        Self::from_yaml(BUILTIN_E8_ISM)
    }

    /// Reads and validates a catalogue.
    ///
    /// # Errors
    ///
    /// The parse error, or every validation problem found.
    pub fn from_yaml(source: &str) -> Result<Self, Vec<String>> {
        if source.len() > MAX_SOURCE_BYTES {
            return Err(vec![format!("catalogue exceeds {MAX_SOURCE_BYTES} bytes")]);
        }
        let value = to_json_value(source, &Limits::DEFAULT).map_err(|e| vec![e.to_string()])?;
        let catalogue: Self = serde_json::from_value(value).map_err(|e| vec![e.to_string()])?;
        catalogue.validate()?;
        Ok(catalogue)
    }

    /// Checks references and invariants, reporting every problem.
    ///
    /// # Errors
    ///
    /// The problems, in catalogue order.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        if self.format != FORMAT {
            errors.push(format!("format `{}` is not `{FORMAT}`", self.format));
        }
        if !self.source.starts_with("ISM OSCAL release ") {
            errors.push("source must be `ISM OSCAL release <version>`".to_owned());
        }
        let mut strategies = BTreeSet::new();
        for spec in &self.strategies {
            if !strategies.insert(spec.id) {
                errors.push(format!("strategy {:?} is declared twice", spec.id));
            }
            for (level, classes) in &spec.level_scope {
                if *level == MaturityLevel::Ml0 || classes.is_empty() {
                    errors.push(format!(
                        "strategy {:?}: level_scope {level} must be ML1–ML3 with host classes",
                        spec.id
                    ));
                }
            }
        }
        for strategy in Strategy::ALL {
            if !strategies.contains(&strategy) {
                errors.push(format!("strategy {strategy:?} is not declared"));
            }
        }
        let control_ids: BTreeSet<&IsmId> = self.controls.iter().map(|c| &c.ism_id).collect();
        let mut evaluators = BTreeSet::new();
        for spec in &self.evaluators {
            let at = format!("evaluator `{}`", spec.id);
            if !valid_evaluator_id(&spec.id) {
                errors.push(format!("{at}: expected `<family>.<name>` in lowercase"));
            }
            if !evaluators.insert(spec.id.as_str()) {
                errors.push(format!("{at}: declared twice"));
            }
            for target in &spec.alternate_for {
                if !control_ids.contains(target) {
                    errors.push(format!(
                        "{at}: alternate_for {target} is not in the catalogue"
                    ));
                }
            }
        }
        let mut used = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for control in &self.controls {
            let at = control.ism_id.as_str();
            if !seen.insert(&control.ism_id) {
                errors.push(format!("{at}: listed twice"));
            }
            for (field, text) in [
                ("title", &control.title),
                ("wording", &control.wording),
                ("assessor_test", &control.assessor_test),
            ] {
                if text.trim().is_empty() {
                    errors.push(format!("{at}: {field} is empty"));
                }
            }
            if control.evaluators.is_empty() {
                errors.push(format!("{at}: no evaluators"));
            }
            let mut own = BTreeSet::new();
            for evaluator in &control.evaluators {
                if !own.insert(evaluator.as_str()) {
                    errors.push(format!("{at}: evaluator `{evaluator}` listed twice"));
                } else if !evaluators.contains(evaluator.as_str()) {
                    errors.push(format!("{at}: evaluator `{evaluator}` is not declared"));
                }
                used.insert(evaluator.as_str());
            }
            check_levels(control, &mut errors);
            check_scope(control, &mut errors);
            if control.shared_with.contains(&control.strategy) {
                errors.push(format!("{at}: shared_with repeats its own strategy"));
            }
        }
        for spec in &self.evaluators {
            if !spec.alternate_for.is_empty() {
                used.insert(spec.id.as_str());
            }
        }
        for spec in &self.evaluators {
            if !used.contains(spec.id.as_str()) {
                errors.push(format!(
                    "evaluator `{}` is not used by any control",
                    spec.id
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// The control with this ID.
    #[must_use]
    pub fn control(&self, id: &IsmId) -> Option<&Control> {
        self.controls.iter().find(|c| &c.ism_id == id)
    }

    /// The evaluator with this ID.
    #[must_use]
    pub fn evaluator(&self, id: &str) -> Option<&EvaluatorSpec> {
        self.evaluators.iter().find(|e| e.id == id)
    }

    /// The strategy's settings. Validation guarantees every strategy has one.
    #[must_use]
    pub fn strategy(&self, strategy: Strategy) -> Option<&StrategySpec> {
        self.strategies.iter().find(|s| s.id == strategy)
    }

    /// Evaluators declared as alternate controls for `id`, in catalogue order.
    pub fn alternates_for(&self, id: &IsmId) -> Vec<&EvaluatorSpec> {
        self.evaluators
            .iter()
            .filter(|e| e.alternate_for.contains(id))
            .collect()
    }

    /// The asset classes `control` is assessed on at `level`: its scope,
    /// narrowed to the strategy's `level_scope` when one is set.
    #[must_use]
    pub fn scope_at(&self, control: &Control, level: MaturityLevel) -> Vec<AssetClass> {
        let allowed = self
            .strategy(control.strategy)
            .and_then(|s| s.level_scope.get(&level));
        control
            .scope
            .iter()
            .copied()
            .filter(|class| {
                *class == AssetClass::Organisation || allowed.is_none_or(|a| a.contains(class))
            })
            .collect()
    }

    /// The controls `level` requires for `strategy` (listed under it or
    /// shared with it), in catalogue order.
    pub fn required<'a>(
        &'a self,
        strategy: Strategy,
        level: MaturityLevel,
    ) -> impl Iterator<Item = &'a Control> + 'a {
        self.controls
            .iter()
            .filter(move |c| c.required_at(level) && c.strategies().any(|s| s == strategy))
    }
}

fn valid_evaluator_id(id: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    matches!(id.split_once('.'), Some((family, name)) if part(family) && part(name))
}

fn check_levels(control: &Control, errors: &mut Vec<String>) {
    let at = control.ism_id.as_str();
    let levels: BTreeSet<_> = control.e8_levels.iter().copied().collect();
    if levels.len() != control.e8_levels.len() {
        errors.push(format!("{at}: e8_levels has duplicates"));
    }
    if levels.contains(&MaturityLevel::Ml0) {
        errors.push(format!("{at}: ML0 is not a requirement level"));
    }
    if let Some(lowest) = levels.iter().next() {
        let expected: BTreeSet<_> = MaturityLevel::ASSESSED
            .into_iter()
            .filter(|l| l >= lowest)
            .collect();
        if levels != expected {
            errors.push(format!(
                "{at}: e8_levels must run from its lowest level to ML3"
            ));
        }
    }
    let e8 = !levels.is_empty();
    if e8 != (control.baseline == Baseline::E8) {
        errors.push(format!("{at}: baseline disagrees with e8_levels"));
    }
    if !e8 && !control.shared_with.is_empty() {
        errors.push(format!("{at}: shared_with needs e8_levels"));
    }
}

fn check_scope(control: &Control, errors: &mut Vec<String>) {
    let at = control.ism_id.as_str();
    let scope: BTreeSet<_> = control.scope.iter().copied().collect();
    if scope.is_empty() {
        errors.push(format!("{at}: scope is empty"));
    }
    if scope.len() != control.scope.len() {
        errors.push(format!("{at}: scope has duplicates"));
    }
    if scope.contains(&AssetClass::Organisation) && scope.len() > 1 {
        errors.push(format!(
            "{at}: `organisation` scope cannot be mixed with host classes"
        ));
    }
}
