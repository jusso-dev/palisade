//! The application control part of the Essential Eight / ISM control
//! catalogue that evidence packs are organised by (#208, #216).
//!
//! Wording is summarised; the ISM itself is authoritative. Outcome labels and
//! evidence-quality grades use the assessment process guide's vocabulary
//! exactly.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Version of this catalogue, recorded in every evidence pack manifest.
pub const CATALOGUE_VERSION: &str = "e8-ism-application-control/2026.12";
/// Name of this catalogue, recorded in every evidence pack manifest.
pub const CATALOGUE_NAME: &str = "palisade-e8-ism";

/// An Essential Eight maturity level.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub enum MaturityLevel {
    /// Maturity Level Zero: the ML1 requirements are not met.
    ML0,
    /// Maturity Level One.
    ML1,
    /// Maturity Level Two.
    ML2,
    /// Maturity Level Three.
    ML3,
}

impl fmt::Display for MaturityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ML0 => "ML0",
            Self::ML1 => "ML1",
            Self::ML2 => "ML2",
            Self::ML3 => "ML3",
        })
    }
}

/// An Essential Eight mitigation strategy.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Application control.
    ApplicationControl,
}

/// Whether a control is tagged Essential Eight or supports it from the wider ISM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Baseline {
    /// Tagged with an Essential Eight maturity level.
    E8,
    /// An ISM control assessors use to judge effectiveness, not tagged E8.
    IsmNonE8,
}

/// What Palisade does for a control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProductRole {
    /// Palisade enforces it.
    Enforce,
    /// Palisade verifies it from configuration, logs or tests.
    Verify,
    /// An organisational process Palisade cannot see; manual attestation.
    Process,
}

/// An asset class from the coverage model (#209).
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AssetClass {
    /// A workstation.
    Workstation,
    /// A server reachable from the internet.
    InternetFacingServer,
    /// A server not reachable from the internet.
    NonInternetFacingServer,
}

impl AssetClass {
    /// Every class, in a stable order.
    pub const ALL: [Self; 3] = [
        Self::Workstation,
        Self::InternetFacingServer,
        Self::NonInternetFacingServer,
    ];

    /// The stable identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workstation => "workstation",
            Self::InternetFacingServer => "internet_facing_server",
            Self::NonInternetFacingServer => "non_internet_facing_server",
        }
    }
}

/// How a control is evaluated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evaluator {
    /// Every in-scope host is managed and in enforce mode (audit never passes).
    EnforcementCoverage,
    /// The recommended application blocklist content pack is in force.
    RecommendedBlocklist,
    /// A published policy blocks drivers from the vulnerable driver blocklist.
    DriverBlocklist,
    /// Rules and exceptions have been reviewed within 12 months.
    AnnualReview,
    /// Both allowed and blocked events reach the server.
    CentralLogging,
    /// The audit log hash chain verifies.
    LogIntegrity,
    /// Sampled events carry every ISM-0585 field.
    EventFields,
    /// Allow rules use hash, publisher or path methods.
    RuleMethods,
    /// A process control: manual attestation with uploaded evidence.
    ManualAttestation,
}

/// The assessment guide outcome for a control.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub enum Outcome {
    /// The control was not assessed.
    #[serde(rename = "Not assessed")]
    NotAssessed,
    /// The control is implemented and effective.
    #[serde(rename = "Effective")]
    Effective,
    /// An alternate control meets the intent.
    #[serde(rename = "Alternate control")]
    AlternateControl,
    /// The control is implemented but not effective.
    #[serde(rename = "Ineffective")]
    Ineffective,
    /// Palisade cannot see the control.
    #[serde(rename = "No visibility")]
    NoVisibility,
    /// The control is not implemented.
    #[serde(rename = "Not implemented")]
    NotImplemented,
    /// No assets are in scope.
    #[serde(rename = "Not applicable")]
    NotApplicable,
}

impl Outcome {
    /// The label, exactly as the assessment guide writes it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::NotAssessed => "Not assessed",
            Self::Effective => "Effective",
            Self::AlternateControl => "Alternate control",
            Self::Ineffective => "Ineffective",
            Self::NoVisibility => "No visibility",
            Self::NotImplemented => "Not implemented",
            Self::NotApplicable => "Not applicable",
        }
    }

    /// Whether the outcome counts towards meeting a maturity level.
    #[must_use]
    pub const fn meets(self) -> bool {
        matches!(
            self,
            Self::Effective | Self::AlternateControl | Self::NotApplicable
        )
    }
}

/// The assessment guide's evidence-quality grade.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    schemars::JsonSchema,
)]
pub enum EvidenceQuality {
    /// Simulated activity.
    Excellent,
    /// Reviewing configuration in the system interface.
    Good,
    /// Reports or screenshots.
    Fair,
    /// Policy documents or interviews.
    Poor,
}

/// One catalogue control.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Control {
    /// ISM identifier, for example `ISM-0843`.
    pub ism_id: &'static str,
    /// Short title.
    pub title: &'static str,
    /// Summarised wording.
    pub wording: &'static str,
    /// Mitigation strategy.
    pub strategy: Strategy,
    /// The lowest maturity level that requires the control (`None` for non-E8).
    pub level: Option<MaturityLevel>,
    /// E8 or supporting ISM.
    pub baseline: Baseline,
    /// What Palisade does for it.
    pub product_role: ProductRole,
    /// Asset classes in scope (empty: every class).
    pub asset_classes: &'static [AssetClass],
    /// How it is evaluated.
    pub evaluator: Evaluator,
    /// What an assessor tests, from the assessment guide.
    pub assessor_test: &'static str,
}

impl Control {
    /// Whether `class` is in scope for this control.
    #[must_use]
    pub fn applies_to(&self, class: AssetClass) -> bool {
        self.asset_classes.is_empty() || self.asset_classes.contains(&class)
    }

    /// Whether the control belongs in a pack for `target`.
    #[must_use]
    pub fn in_target(&self, target: MaturityLevel) -> bool {
        self.level.is_none_or(|level| level <= target)
    }
}

const WS: &[AssetClass] = &[AssetClass::Workstation];
const IFS: &[AssetClass] = &[AssetClass::InternetFacingServer];
const NIFS: &[AssetClass] = &[AssetClass::NonInternetFacingServer];
const ALL: &[AssetClass] = &[];

#[allow(clippy::too_many_arguments, reason = "a const table constructor")]
const fn control(
    ism_id: &'static str,
    title: &'static str,
    wording: &'static str,
    level: Option<MaturityLevel>,
    product_role: ProductRole,
    asset_classes: &'static [AssetClass],
    evaluator: Evaluator,
    assessor_test: &'static str,
) -> Control {
    Control {
        ism_id,
        title,
        wording,
        strategy: Strategy::ApplicationControl,
        level,
        baseline: if level.is_some() {
            Baseline::E8
        } else {
            Baseline::IsmNonE8
        },
        product_role,
        asset_classes,
        evaluator,
        assessor_test,
    }
}

use Evaluator as E;
use MaturityLevel::{ML1, ML2, ML3};
use ProductRole::{Enforce, Process, Verify};

/// The application control catalogue, ordered by level then ISM ID.
pub const CONTROLS: &[Control] = &[
    control(
        "ISM-0843",
        "Application control on workstations",
        "Application control is implemented on workstations.",
        Some(ML1),
        Enforce,
        WS,
        E::EnforcementCoverage,
        "Attempt to run a test application on a sample of workstations.",
    ),
    control(
        "ISM-1657",
        "Restricted object types",
        "Application control restricts the execution of executables, software libraries, scripts, installers, compiled HTML, HTML applications and control panel applets to an organisation-approved set.",
        Some(ML1),
        Enforce,
        ALL,
        E::EnforcementCoverage,
        "Attempt to run each restricted file type from a user-writable location.",
    ),
    control(
        "ISM-1870",
        "User profiles and temporary folders",
        "Application control is applied to user profiles and temporary folders used by operating systems, web browsers and email clients.",
        Some(ML1),
        Enforce,
        ALL,
        E::EnforcementCoverage,
        "Attempt to run a test application from user profile and temporary folders.",
    ),
    control(
        "ISM-0123",
        "Incidents reported to the CISO",
        "Cybersecurity incidents are reported to the chief information security officer, or one of their delegates, as soon as possible after they occur or are discovered.",
        Some(ML2),
        Process,
        ALL,
        E::ManualAttestation,
        "Review the incident register and reporting records.",
    ),
    control(
        "ISM-0140",
        "Incidents reported to ASD",
        "Cybersecurity incidents are reported to ASD as soon as possible after they occur or are discovered.",
        Some(ML2),
        Process,
        ALL,
        E::ManualAttestation,
        "Review reporting records and interview staff.",
    ),
    control(
        "ISM-1228",
        "Events analysed for incidents",
        "Cybersecurity events are analysed in a timely manner to identify cybersecurity incidents.",
        Some(ML2),
        Process,
        ALL,
        E::ManualAttestation,
        "Review the event analysis process and examples of triaged events.",
    ),
    control(
        "ISM-1490",
        "Application control on internet-facing servers",
        "Application control is implemented on internet-facing servers.",
        Some(ML2),
        Enforce,
        IFS,
        E::EnforcementCoverage,
        "Attempt to run a test application on a sample of internet-facing servers.",
    ),
    control(
        "ISM-1544",
        "Recommended application blocklist",
        "The OS vendor's recommended application blocklist is implemented.",
        Some(ML2),
        Enforce,
        ALL,
        E::RecommendedBlocklist,
        "Review the ruleset for the recommended block rules and attempt to run a blocked application.",
    ),
    control(
        "ISM-1582",
        "Rulesets validated annually",
        "Application control rulesets are validated on an annual or more frequent basis.",
        Some(ML2),
        Verify,
        ALL,
        E::AnnualReview,
        "Review evidence of ruleset validation within the last 12 months.",
    ),
    control(
        "ISM-1660",
        "Allowed and blocked events centrally logged",
        "Allowed and blocked application control events are centrally logged.",
        Some(ML2),
        Verify,
        ALL,
        E::CentralLogging,
        "Review logging output showing allowed and blocked records and confirm central storage.",
    ),
    control(
        "ISM-1815",
        "Event logs protected",
        "Event logs are protected from unauthorised modification and deletion.",
        Some(ML2),
        Verify,
        ALL,
        E::LogIntegrity,
        "Review log protection and discuss SIEM protection of logs.",
    ),
    control(
        "ISM-1819",
        "Incident response plan enacted",
        "Following the identification of a cybersecurity incident, the cybersecurity incident response plan is enacted.",
        Some(ML2),
        Process,
        ALL,
        E::ManualAttestation,
        "Review the incident response plan and records of its use.",
    ),
    control(
        "ISM-1871",
        "All other locations",
        "Application control is applied to all locations other than user profiles and temporary folders used by operating systems, web browsers and email clients.",
        Some(ML2),
        Enforce,
        ALL,
        E::EnforcementCoverage,
        "Attempt to run a test application from locations other than user profiles and temporary folders.",
    ),
    control(
        "ISM-1906",
        "Internet-facing server logs analysed",
        "Event logs from internet-facing servers are analysed in a timely manner to detect cybersecurity events.",
        Some(ML2),
        Process,
        IFS,
        E::ManualAttestation,
        "Review the SOC analysis practice for internet-facing server logs.",
    ),
    control(
        "ISM-0109",
        "Workstation logs analysed",
        "Event logs from workstations are analysed in a timely manner to detect cybersecurity events.",
        Some(ML3),
        Process,
        WS,
        E::ManualAttestation,
        "Review the SOC analysis practice for workstation logs.",
    ),
    control(
        "ISM-1656",
        "Application control on non-internet-facing servers",
        "Application control is implemented on non-internet-facing servers.",
        Some(ML3),
        Enforce,
        NIFS,
        E::EnforcementCoverage,
        "Attempt to run a test application on a sample of non-internet-facing servers.",
    ),
    control(
        "ISM-1658",
        "Drivers restricted",
        "Application control restricts the execution of drivers to an organisation-approved set.",
        Some(ML3),
        Enforce,
        ALL,
        E::EnforcementCoverage,
        "Attempt to load an unapproved driver.",
    ),
    control(
        "ISM-1659",
        "Vulnerable driver blocklist",
        "The OS vendor's vulnerable driver blocklist is implemented.",
        Some(ML3),
        Enforce,
        ALL,
        E::DriverBlocklist,
        "Review the ruleset for the vulnerable driver blocklist.",
    ),
    control(
        "ISM-1907",
        "Non-internet-facing server logs analysed",
        "Event logs from non-internet-facing servers are analysed in a timely manner to detect cybersecurity events.",
        Some(ML3),
        Process,
        NIFS,
        E::ManualAttestation,
        "Review the SOC analysis practice for non-internet-facing server logs.",
    ),
    control(
        "ISM-0585",
        "Event log fields",
        "For each event logged, the date and time of the event, the relevant user or process, the relevant filename, the event description and the ICT equipment involved are recorded.",
        None,
        Verify,
        ALL,
        E::EventFields,
        "Review sample events for the required fields.",
    ),
    control(
        "ISM-0955",
        "Rule methods",
        "Application control is implemented using cryptographic hash rules, publisher certificate rules or path rules.",
        None,
        Verify,
        ALL,
        E::RuleMethods,
        "Review the ruleset's rule methods.",
    ),
];

/// The control with ISM identifier `ism_id`.
#[must_use]
pub fn control_by_id(ism_id: &str) -> Option<&'static Control> {
    CONTROLS.iter().find(|c| c.ism_id == ism_id)
}

/// Process controls an assessor-facing manual attestation checklist covers.
pub fn attestation_controls() -> impl Iterator<Item = &'static Control> {
    CONTROLS
        .iter()
        .filter(|c| c.evaluator == Evaluator::ManualAttestation)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn ids_are_unique_and_well_formed() {
        let mut seen = BTreeSet::new();
        for c in CONTROLS {
            assert!(seen.insert(c.ism_id), "duplicate {}", c.ism_id);
            let digits = c.ism_id.strip_prefix("ISM-").unwrap();
            assert_eq!(digits.len(), 4);
            assert!(digits.bytes().all(|b| b.is_ascii_digit()));
        }
    }

    #[test]
    fn application_control_levels_match_the_essential_eight() {
        let at = |level| -> BTreeSet<&str> {
            CONTROLS
                .iter()
                .filter(|c| c.level == Some(level))
                .map(|c| c.ism_id)
                .collect()
        };
        assert_eq!(at(ML1), ["ISM-0843", "ISM-1657", "ISM-1870"].into());
        assert_eq!(
            at(ML2),
            [
                "ISM-0123", "ISM-0140", "ISM-1228", "ISM-1490", "ISM-1544", "ISM-1582", "ISM-1660",
                "ISM-1815", "ISM-1819", "ISM-1871", "ISM-1906",
            ]
            .into()
        );
        assert_eq!(
            at(ML3),
            ["ISM-0109", "ISM-1656", "ISM-1658", "ISM-1659", "ISM-1907"].into()
        );
    }

    #[test]
    fn outcome_labels_use_the_assessment_guide_vocabulary() {
        for (o, label) in [
            (Outcome::NotAssessed, "Not assessed"),
            (Outcome::Effective, "Effective"),
            (Outcome::AlternateControl, "Alternate control"),
            (Outcome::Ineffective, "Ineffective"),
            (Outcome::NoVisibility, "No visibility"),
            (Outcome::NotImplemented, "Not implemented"),
            (Outcome::NotApplicable, "Not applicable"),
        ] {
            assert_eq!(o.label(), label);
            assert_eq!(serde_json::to_value(o).unwrap(), label);
        }
    }

    #[test]
    fn attestation_checklist_covers_the_process_controls() {
        let ids: BTreeSet<_> = attestation_controls().map(|c| c.ism_id).collect();
        assert_eq!(
            ids,
            [
                "ISM-0109", "ISM-0123", "ISM-0140", "ISM-1228", "ISM-1819", "ISM-1906", "ISM-1907",
            ]
            .into()
        );
    }
}
