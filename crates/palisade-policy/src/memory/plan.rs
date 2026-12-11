//! The memory-protection planner and compliance checks (#108).
//!
//! [`plan_process`] resolves each feature for one process: the fleet-wide
//! mode, then the first matching override, then compatibility exclusions,
//! active bypasses, mitigations the OS already applies, and finally what the
//! endpoint can do (#113). [`plan_registry_images`] does the same per image
//! file name for the driver-absent fallback, where the OS reads per-image
//! registry values at the next launch. [`check_compliance`] compares a
//! running process's mitigations with what its plan enforces.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::bypass::MemoryBypass;
use super::flags::{self, Mechanism, MitigationMask};
use super::{FeatureMode, MemoryFeature, MemoryProtectionSettings, file_name};
use crate::model::Timestamp;

/// An image as the agent identified it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageRef {
    /// Full path.
    pub path: String,
    /// Whole-file SHA-256 as hex, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Verified leaf publisher, if signed and trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    /// Version-resource product name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

impl ImageRef {
    /// An image known only by path.
    #[must_use]
    pub fn path(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            ..Self::default()
        }
    }

    /// The file-name part of the path.
    #[must_use]
    pub fn file_name(&self) -> &str {
        file_name(&self.path)
    }
}

/// A process the planner decides for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessTarget {
    /// The main image.
    pub image: ImageRef,
    /// Ancestors, nearest first, for `include_children` bypasses.
    pub ancestors: Vec<ImageRef>,
    /// Mitigations the OS already applies to it (from its own image
    /// headers, the OS defaults, or another configuration). Features whose
    /// field is already on are skipped.
    pub existing: MitigationMask,
    /// Whether Palisade creates the process, so it can set mitigations
    /// with the creation attribute instead of the per-image registry.
    pub launched_by_palisade: bool,
}

/// What the endpoint can do (#113).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryCapabilities {
    /// Palisade's driver is loaded and connected.
    pub driver: bool,
    /// ETW process and image monitoring runs.
    pub etw: bool,
    /// The OS supports per-process mitigation policies.
    pub os_mitigations: bool,
}

impl MemoryCapabilities {
    /// Everything available.
    pub const FULL: Self = Self {
        driver: true,
        etw: true,
        os_mitigations: true,
    };

    /// No driver: OS mitigations and ETW only.
    pub const NO_DRIVER: Self = Self {
        driver: false,
        etw: true,
        os_mitigations: true,
    };
}

/// The mode a feature actually runs in.
pub type EffectiveMode = FeatureMode;

/// Why a feature runs in its effective mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum DecisionReason {
    /// The fleet-wide mode.
    Policy,
    /// A per-process override, by ID.
    Override(String),
    /// A compatibility exclusion, by ID.
    Compatibility(String),
    /// An active bypass, by ID.
    Bypass(String),
    /// A library-scoped relocation bypass, by ID: the process-wide OS
    /// mitigation is withheld, and the driver checks other libraries.
    LibraryBypass(String),
    /// The OS already applies the equivalent mitigation.
    AlreadyEnabled,
    /// The OS cannot audit this mitigation, so audit applies no OS bits and
    /// the agent reports violations it observes through ETW or the driver.
    NoOsAudit,
    /// Enforcing needs the driver; without it the feature audits via ETW.
    DegradedNoDriver,
    /// The endpoint cannot run the feature at all.
    Unavailable,
}

/// The decision for one feature on one process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureDecision {
    /// The feature.
    pub feature: MemoryFeature,
    /// The mode the policy asks for after overrides.
    pub requested: FeatureMode,
    /// The mode it runs in.
    pub effective: EffectiveMode,
    /// Why.
    pub reason: DecisionReason,
}

/// Everything to apply to one process.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMitigationPlan {
    /// One decision per feature, in [`MemoryFeature::ALL`] order.
    pub decisions: Vec<FeatureDecision>,
    /// OS mitigations to enforce.
    pub enforce: MitigationMask,
    /// OS mitigations to audit.
    pub audit: MitigationMask,
    /// Whether to set the no-child-process creation attribute.
    pub child_process_attribute: bool,
}

impl ProcessMitigationPlan {
    /// The decision for `feature`.
    #[must_use]
    pub fn decision(&self, feature: MemoryFeature) -> Option<&FeatureDecision> {
        self.decisions.iter().find(|d| d.feature == feature)
    }

    /// The effective mode of `feature`.
    #[must_use]
    pub fn effective(&self, feature: MemoryFeature) -> EffectiveMode {
        self.decision(feature)
            .map_or(FeatureMode::Off, |d| d.effective)
    }

    /// The features the driver or ETW handles, with their effective modes.
    #[must_use]
    pub fn runtime_features(&self) -> BTreeMap<MemoryFeature, EffectiveMode> {
        self.decisions
            .iter()
            .filter(|d| d.effective != FeatureMode::Off)
            .filter(|d| {
                !matches!(flags::mechanism(d.feature), Mechanism::OsMitigation { .. })
                    || matches!(
                        d.reason,
                        DecisionReason::LibraryBypass(_) | DecisionReason::NoOsAudit
                    )
            })
            .map(|d| (d.feature, d.effective))
            .collect()
    }
}

/// Resolves every feature for `target` at `now`.
#[must_use]
pub fn plan_process(
    settings: &MemoryProtectionSettings,
    bypasses: &[MemoryBypass],
    caps: MemoryCapabilities,
    target: &ProcessTarget,
    now: Timestamp,
) -> ProcessMitigationPlan {
    let mut plan = ProcessMitigationPlan::default();
    for feature in MemoryFeature::ALL {
        let decision = decide(settings, bypasses, caps, target, feature, now);
        if decision.effective != FeatureMode::Off {
            apply_bits(&mut plan, &decision, target);
        }
        plan.decisions.push(decision);
    }
    plan
}

fn apply_bits(plan: &mut ProcessMitigationPlan, d: &FeatureDecision, target: &ProcessTarget) {
    match flags::mechanism(d.feature) {
        Mechanism::OsMitigation { enforce, audit } => match (d.effective, &d.reason) {
            (_, DecisionReason::LibraryBypass(_) | DecisionReason::AlreadyEnabled) => {}
            (FeatureMode::Enforce, _) => plan.enforce = plan.enforce.union(enforce),
            (FeatureMode::Audit, _) => {
                if let Some(a) = audit {
                    plan.audit = plan.audit.union(a);
                }
            }
            (FeatureMode::Off, _) => {}
        },
        Mechanism::ChildProcessAttribute => {
            plan.child_process_attribute =
                d.effective == FeatureMode::Enforce && target.launched_by_palisade;
        }
        Mechanism::Driver => {}
    }
}

fn decide(
    settings: &MemoryProtectionSettings,
    bypasses: &[MemoryBypass],
    caps: MemoryCapabilities,
    target: &ProcessTarget,
    feature: MemoryFeature,
    now: Timestamp,
) -> FeatureDecision {
    let (requested, mut reason) = requested_mode(settings, target, feature);
    let off = |requested, reason| FeatureDecision {
        feature,
        requested,
        effective: FeatureMode::Off,
        reason,
    };
    if requested == FeatureMode::Off {
        return off(requested, reason);
    }
    if let Some(c) = settings
        .compatibility
        .iter()
        .find(|c| c.covers(feature) && c.matcher.matches(&target.image))
    {
        return off(requested, DecisionReason::Compatibility(c.id.clone()));
    }
    if feature != MemoryFeature::KillOnBan
        && let Some(b) = bypasses
            .iter()
            .find(|b| b.covers_process(feature, &target.image, &target.ancestors, now))
    {
        return off(requested, DecisionReason::Bypass(b.id.clone()));
    }
    let mut effective = requested;
    match flags::mechanism(feature) {
        Mechanism::OsMitigation { enforce, audit } => {
            if !caps.os_mitigations {
                return off(requested, DecisionReason::Unavailable);
            }
            if let Some(b) = bypasses.iter().find(|b| {
                b.is_library_scoped()
                    && b.features.contains(&feature)
                    && b.is_active_at(now)
                    && (b.process.matches(&target.image)
                        || (b.include_children
                            && target.ancestors.iter().any(|a| b.process.matches(a))))
            }) {
                // The OS mitigation is process-wide, so it cannot exempt
                // one library. The driver's image-load check reports the
                // libraries the bypass does not cover.
                let id = DecisionReason::LibraryBypass(b.id.clone());
                return if caps.driver {
                    FeatureDecision {
                        feature,
                        requested,
                        effective: FeatureMode::Audit,
                        reason: id,
                    }
                } else {
                    off(requested, id)
                };
            }
            if flags::field_on(target.existing, enforce) {
                reason = DecisionReason::AlreadyEnabled;
            } else if requested == FeatureMode::Audit && audit.is_none() {
                // The OS cannot audit it, so nothing is applied; the agent
                // reports violations from ETW or the driver instead.
                if !caps.driver && !caps.etw {
                    return off(requested, DecisionReason::Unavailable);
                }
                reason = DecisionReason::NoOsAudit;
            }
        }
        Mechanism::ChildProcessAttribute => {
            if requested == FeatureMode::Enforce && !target.launched_by_palisade && !caps.driver {
                if !caps.etw {
                    return off(requested, DecisionReason::Unavailable);
                }
                effective = FeatureMode::Audit;
                reason = DecisionReason::DegradedNoDriver;
            } else if requested == FeatureMode::Audit && !caps.driver && !caps.etw {
                return off(requested, DecisionReason::Unavailable);
            }
        }
        Mechanism::Driver => {
            if !caps.driver {
                if !caps.etw {
                    return off(requested, DecisionReason::Unavailable);
                }
                if requested == FeatureMode::Enforce {
                    effective = FeatureMode::Audit;
                    reason = DecisionReason::DegradedNoDriver;
                }
            }
        }
    }
    FeatureDecision {
        feature,
        requested,
        effective,
        reason,
    }
}

fn requested_mode(
    settings: &MemoryProtectionSettings,
    target: &ProcessTarget,
    feature: MemoryFeature,
) -> (FeatureMode, DecisionReason) {
    if feature != MemoryFeature::KillOnBan
        && let Some((o, mode)) = settings.overrides.iter().find_map(|o| {
            o.features
                .get(&feature)
                .filter(|_| o.matcher.matches(&target.image))
                .map(|m| (o, *m))
        })
    {
        return (mode, DecisionReason::Override(o.id.clone()));
    }
    let mode = settings.mode(feature);
    // Opt-in features never apply fleet-wide: they break JITs, plug-ins and
    // shells. Validation warns about the setting; the planner ignores it.
    if feature.opt_in_per_process() {
        return (FeatureMode::Off, DecisionReason::Policy);
    }
    (mode, DecisionReason::Policy)
}

/// Whether forced relocation exempts `library` in `target` at `now`, and
/// by which bypass. The driver's image-load check calls this.
#[must_use]
pub fn relocation_exemption<'a>(
    bypasses: &'a [MemoryBypass],
    target: &ProcessTarget,
    library: &ImageRef,
    now: Timestamp,
) -> Option<&'a str> {
    bypasses
        .iter()
        .find(|b| b.covers_library(&target.image, &target.ancestors, library, now))
        .map(|b| b.id.as_str())
}

/// The per-image registry values for one image file name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryImagePlan {
    /// The image file name the OS keys the values by, lowercase.
    pub image_name: String,
    /// The `MitigationOptions` value.
    pub enforce: MitigationMask,
    /// The `MitigationAuditOptions` value.
    pub audit: MitigationMask,
    /// Whether images sharing this name planned differently, so only the
    /// mitigations every one of them takes were kept.
    pub narrowed: bool,
}

/// Plans the per-image registry values for the driver-absent fallback.
///
/// The OS keys this configuration by file name only, so every image in
/// `images` with the same name must take the same values. When they
/// differ (one is excluded for compatibility, say), only the mitigations
/// all of them take are kept, so no excluded application is broken.
/// Images with nothing to apply are left out.
#[must_use]
pub fn plan_registry_images(
    settings: &MemoryProtectionSettings,
    bypasses: &[MemoryBypass],
    images: &[ImageRef],
    now: Timestamp,
) -> Vec<RegistryImagePlan> {
    let caps = MemoryCapabilities {
        driver: false,
        etw: false,
        os_mitigations: true,
    };
    let mut by_name: BTreeMap<String, Vec<(MitigationMask, MitigationMask)>> = BTreeMap::new();
    for image in images {
        let target = ProcessTarget {
            image: image.clone(),
            ..ProcessTarget::default()
        };
        let plan = plan_process(settings, bypasses, caps, &target, now);
        by_name
            .entry(image.file_name().to_lowercase())
            .or_default()
            .push((plan.enforce, plan.audit));
    }
    by_name
        .into_iter()
        .filter_map(|(name, masks)| {
            let first = *masks.first()?;
            let narrowed = masks.iter().any(|m| *m != first);
            let (enforce, audit) = masks.iter().fold(first, |(e, a), (e2, a2)| {
                (intersect(e, *e2), intersect(a, *a2))
            });
            (!enforce.is_empty() || !audit.is_empty()).then_some(RegistryImagePlan {
                image_name: name,
                enforce,
                audit,
                narrowed,
            })
        })
        .collect()
}

const fn intersect(a: MitigationMask, b: MitigationMask) -> MitigationMask {
    MitigationMask {
        policy1: a.policy1 & b.policy1,
        policy2: a.policy2 & b.policy2,
    }
}

/// Whether a running process has the mitigations its plan enforces.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceReport {
    /// Features the plan enforces through the OS that the process lacks.
    pub missing: Vec<MemoryFeature>,
    /// Features enforced that the plan does not ask for (informational).
    pub extra: Vec<MemoryFeature>,
}

impl ComplianceReport {
    /// Whether nothing is missing.
    #[must_use]
    pub fn compliant(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Compares the mitigations a running process reports with `plan`.
/// Features already applied before Palisade (`AlreadyEnabled`) count as
/// expected too.
#[must_use]
pub fn check_compliance(
    plan: &ProcessMitigationPlan,
    observed: MitigationMask,
) -> ComplianceReport {
    let expected: BTreeSet<MemoryFeature> = plan
        .decisions
        .iter()
        .filter(|d| d.effective == FeatureMode::Enforce)
        .filter(|d| matches!(flags::mechanism(d.feature), Mechanism::OsMitigation { .. }))
        .map(|d| d.feature)
        .collect();
    let have: BTreeSet<MemoryFeature> = flags::features_in(observed).into_iter().collect();
    ComplianceReport {
        missing: expected.difference(&have).copied().collect(),
        extra: have.difference(&expected).copied().collect(),
    }
}
