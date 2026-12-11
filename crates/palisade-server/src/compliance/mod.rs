//! Essential Eight and ISM compliance evaluation (#208) and assessor
//! evidence packs (#216).
//!
//! The backbone of Essential Eight reporting (epic #17):
//!
//! - [`coverage`] (#209): where application control is actually in force
//!   across the fleet: asset classes, unregulated hosts, enforce or audit
//!   per file type and location class, blocklist posture, rule methods and
//!   degradation flags, with per-control outcomes for the control
//!   catalogue evaluators (#208).
//! - [`catalogue`]: the machine-readable control catalogue,
//!   `compliance/catalogue/e8-ism.yaml`. Each ISM control has its wording,
//!   strategy, maturity levels, assessor test, asset-class scope and the
//!   evaluators that observe it. Loading validates every reference.
//! - [`evaluators`]: the evaluator contract and the deterministic outcome
//!   rules that turn per-host observations into an assessor outcome label
//!   and an evidence-quality grade.
//! - [`risk`]: risk acceptances, which badge an outcome but never improve it.
//! - [`engine`]: combines evaluations per control and per asset class, and
//!   rolls them up into the achieved maturity level per strategy.
//! - [`policy_inspection`]: the `policy_inspection` evaluators, such as the
//!   recommended blocklist check for ISM-1544.
//! - [`framework`]: other frameworks that inherit evaluations through
//!   `maps_to: [ISM ids]`.
//!
//! Everything here is pure: it takes snapshots and a time, and returns
//! values whose JSON form is deterministic (ordered maps and sorted lists),
//! so the same inputs always produce byte-identical output. Scheduling,
//! storage and the HTTP API build on these types.
//!
//! **Evidence, not certification.** These outcomes describe what Palisade
//! can observe. Maturity is assessed for a whole environment by a qualified
//! assessor using ASD's Essential Eight Assessment Process Guide.
//!
//! The [`evaluators::logging`] evaluators (#17) predate the catalogue and
//! return a [`ControlResult`] with the minimal logging [`Outcome`] defined
//! here, which adds **on track** for configuration that cannot be fully
//! proven yet.

#![forbid(unsafe_code)]

pub mod catalogue;
pub mod coverage;
pub mod engine;
pub mod evaluators;
pub mod evidence;
pub mod evidence_catalogue;
pub mod framework;
pub mod policy_inspection;
pub mod risk;
pub(crate) mod routes;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize};

/// An Essential Eight maturity level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MaturityLevel {
    /// Maturity Level Zero: the strategy's ML1 requirements are not all met.
    #[serde(rename = "ML0")]
    Ml0,
    /// Maturity Level One.
    #[serde(rename = "ML1")]
    Ml1,
    /// Maturity Level Two.
    #[serde(rename = "ML2")]
    Ml2,
    /// Maturity Level Three.
    #[serde(rename = "ML3")]
    Ml3,
}

impl MaturityLevel {
    /// The levels a control can be required at, lowest first.
    pub const ASSESSED: [Self; 3] = [Self::Ml1, Self::Ml2, Self::Ml3];

    /// `ML0` to `ML3`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ml0 => "ML0",
            Self::Ml1 => "ML1",
            Self::Ml2 => "ML2",
            Self::Ml3 => "ML3",
        }
    }
}

impl fmt::Display for MaturityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A mitigation strategy, or a supporting ISM area, that a control belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Application control.
    ApplicationControl,
    /// User application hardening.
    Uah,
    /// Configure macro settings.
    Macros,
    /// Restrict administrative privileges.
    Rap,
    /// Patch applications and operating systems (the hooks Palisade sees).
    Patching,
    /// Event logging controls that support every strategy (not E8).
    Logging,
    /// Operating system hardening that supports application control (not E8).
    OsHardening,
}

impl Strategy {
    /// Every strategy, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::ApplicationControl,
        Self::Uah,
        Self::Macros,
        Self::Rap,
        Self::Patching,
        Self::Logging,
        Self::OsHardening,
    ];
}

/// What an asset is, for scoping controls (#209).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetClass {
    /// A workstation.
    Workstation,
    /// A server reachable from the internet.
    InternetFacingServer,
    /// A server not reachable from the internet.
    NonInternetFacingServer,
    /// The tenant as a whole, for process and facility controls that are
    /// assessed once rather than per host.
    Organisation,
}

impl AssetClass {
    /// Every class, in declaration order.
    pub const ALL: [Self; 4] = [
        Self::Workstation,
        Self::InternetFacingServer,
        Self::NonInternetFacingServer,
        Self::Organisation,
    ];
}

/// An ISM control ID in its canonical `ISM-NNNN` spelling.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct IsmId(String);

impl IsmId {
    /// Parses `ISM-` followed by exactly four digits.
    ///
    /// # Errors
    ///
    /// Returns a message for any other spelling.
    pub fn parse(text: &str) -> Result<Self, String> {
        match text.strip_prefix("ISM-") {
            Some(digits) if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) => {
                Ok(Self(text.to_owned()))
            }
            _ => Err(format!("`{text}` is not an ISM control ID (`ISM-NNNN`)")),
        }
    }

    /// The `ISM-NNNN` text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IsmId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for IsmId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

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
