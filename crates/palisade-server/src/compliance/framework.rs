//! Other frameworks that inherit ISM evaluations (#208).
//!
//! A framework file, `compliance/catalogue/<framework>.yaml`, lists its own
//! requirements with `maps_to: [ISM ids]`. A requirement inherits the
//! evaluations of the ISM controls it maps to: it is met only when every
//! mapped control meets a maturity level on every asset class evaluated, and
//! otherwise takes the worst mapped outcome. Only the E8/ISM catalogue ships
//! today; this is the format and the loader.

use std::collections::BTreeSet;

use palisade_policy::dsl::{Limits, to_json_value};
use serde::{Deserialize, Serialize};

use super::IsmId;
use super::catalogue::{Catalogue, MAX_SOURCE_BYTES};
use super::engine::Report;
use super::evaluators::Outcome;

/// The `format` the loader accepts.
pub const FORMAT: &str = "palisade.compliance.framework.v1";

/// One requirement of another framework.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requirement {
    /// The framework's own ID for it.
    pub id: String,
    /// Short title.
    pub title: String,
    /// The ISM controls whose evaluations it inherits.
    pub maps_to: Vec<IsmId>,
}

/// A framework mapped onto the ISM catalogue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Framework {
    /// [`FORMAT`].
    pub format: String,
    /// The framework key, matching the file name.
    pub framework: String,
    /// The mapping's version.
    pub version: String,
    /// Where the framework text comes from.
    pub source: String,
    /// The requirements, in framework order.
    pub requirements: Vec<Requirement>,
}

/// A requirement's inherited result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementResult {
    /// The requirement.
    pub id: String,
    /// The worst outcome among the mapped controls' evaluations, or
    /// effective when all of them meet a level.
    pub outcome: Outcome,
    /// Whether every mapped evaluation meets a maturity level.
    pub met: bool,
    /// The mapped controls that do not, sorted.
    pub gaps: Vec<IsmId>,
}

impl Framework {
    /// Reads a framework and checks every `maps_to` against `catalogue`.
    ///
    /// # Errors
    ///
    /// The parse error, or every validation problem.
    pub fn from_yaml(source: &str, catalogue: &Catalogue) -> Result<Self, Vec<String>> {
        if source.len() > MAX_SOURCE_BYTES {
            return Err(vec![format!("framework exceeds {MAX_SOURCE_BYTES} bytes")]);
        }
        let value = to_json_value(source, &Limits::DEFAULT).map_err(|e| vec![e.to_string()])?;
        let framework: Self = serde_json::from_value(value).map_err(|e| vec![e.to_string()])?;
        let mut errors = Vec::new();
        if framework.format != FORMAT {
            errors.push(format!("format `{}` is not `{FORMAT}`", framework.format));
        }
        let mut ids = BTreeSet::new();
        for requirement in &framework.requirements {
            let at = &requirement.id;
            if !ids.insert(at.as_str()) {
                errors.push(format!("requirement `{at}` is listed twice"));
            }
            if requirement.maps_to.is_empty() {
                errors.push(format!("requirement `{at}`: maps_to is empty"));
            }
            for target in &requirement.maps_to {
                if catalogue.control(target).is_none() {
                    errors.push(format!(
                        "requirement `{at}`: {target} is not in the catalogue"
                    ));
                }
            }
        }
        if errors.is_empty() {
            Ok(framework)
        } else {
            Err(errors)
        }
    }

    /// Inherits `report`'s evaluations, in framework order.
    #[must_use]
    pub fn inherit(&self, report: &Report) -> Vec<RequirementResult> {
        self.requirements
            .iter()
            .map(|requirement| {
                let mut gaps = BTreeSet::new();
                let mut worst: Option<Outcome> = None;
                for target in &requirement.maps_to {
                    let found: Vec<_> = report
                        .controls
                        .iter()
                        .filter(|c| &c.ism_id == target)
                        .collect();
                    if found.is_empty() {
                        gaps.insert(target.clone());
                        worst = Some(pick(worst, Outcome::NotAssessed));
                    }
                    for c in found {
                        if !c.outcome.meets_level() {
                            gaps.insert(target.clone());
                            worst = Some(pick(worst, c.outcome));
                        }
                    }
                }
                RequirementResult {
                    id: requirement.id.clone(),
                    outcome: worst.unwrap_or(Outcome::Effective),
                    met: gaps.is_empty(),
                    gaps: gaps.into_iter().collect(),
                }
            })
            .collect()
    }
}

fn pick(current: Option<Outcome>, next: Outcome) -> Outcome {
    match current {
        Some(c) if c.severity() >= next.severity() => c,
        _ => next,
    }
}
