//! Compliance evidence: the Essential Eight / ISM application control
//! catalogue, assessor evidence packs (#208, #216), and evaluators that
//! measure whether Palisade meets the controls it claims (#17).
//!
//! Each evaluator reads a snapshot of collected metrics and returns a
//! [`ControlResult`]: an [`Outcome`] with the reasons an assessor needs. The
//! evaluators are pure functions, so they are tested with synthetic metrics
//! and the collection layer stays separate.
//!
//! The full control catalogue and outcome model belong to #208; this module
//! carries the minimal outcome model the evaluators need until then.

#![forbid(unsafe_code)]

pub mod catalogue;
pub mod evaluators;
pub mod evidence;
pub(crate) mod routes;

use serde::{Deserialize, Serialize};

/// The outcome of one control evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The control is implemented and the evidence shows it working.
    Effective,
    /// The control is configured correctly but cannot be fully proven yet,
    /// for example retention on a tenant younger than the retention period.
    OnTrack,
    /// The evidence shows the control is not met.
    Ineffective,
    /// Palisade cannot observe whether the control is met.
    NoVisibility,
}

impl Outcome {
    /// The display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Effective => "Effective",
            Self::OnTrack => "On track",
            Self::Ineffective => "Ineffective",
            Self::NoVisibility => "No visibility",
        }
    }
}

/// The result of evaluating one control or group of related controls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlResult {
    /// The ISM control identifiers, for example `["ISM-1660"]`.
    pub controls: Vec<String>,
    /// A short title.
    pub title: String,
    /// The outcome.
    pub outcome: Outcome,
    /// Why the outcome is not [`Outcome::Effective`]; each names the host,
    /// destination or setting at fault.
    pub reasons: Vec<String>,
    /// Supporting notes that do not change the outcome.
    pub notes: Vec<String>,
}

impl ControlResult {
    /// A result for `controls` that starts [`Outcome::Effective`].
    #[must_use]
    pub fn new(controls: &[&str], title: &str) -> Self {
        Self {
            controls: controls.iter().map(|c| (*c).to_owned()).collect(),
            title: title.to_owned(),
            outcome: Outcome::Effective,
            reasons: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Records a failure: the outcome becomes [`Outcome::Ineffective`].
    pub fn fail(&mut self, reason: impl Into<String>) {
        self.outcome = Outcome::Ineffective;
        self.reasons.push(reason.into());
    }

    /// Lowers the outcome to `outcome` with `reason`, unless it is already
    /// [`Outcome::Ineffective`].
    pub fn degrade(&mut self, outcome: Outcome, reason: impl Into<String>) {
        if self.outcome != Outcome::Ineffective {
            self.outcome = outcome;
        }
        self.reasons.push(reason.into());
    }

    /// Adds a note.
    pub fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }
}
