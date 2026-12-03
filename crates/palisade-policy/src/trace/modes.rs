//! Step-by-step mode resolution trace (#36), mirroring [`crate::mode::resolve`].

use serde::Serialize;

use crate::context::BootPhase;
use crate::decision::{Decision, Outcome, ReasonCode};
use crate::evaluate::Subject;
use crate::mode::{self, Connectivity, DeviceState, SessionKind};
use crate::model::{
    Action, ControlLevel, DriverBootPolicy, EnforcementOverride, Mode, ObjectType, Policy,
    PolicyDocument, Rule, RuleSet,
};

/// Source evaluated at one mode-resolution step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeStepKind {
    /// Emergency lockdown forces `enforce`.
    Lockdown,
    /// Device base mode.
    DeviceMode,
    /// Mandatory deny always enforces.
    MandatoryDeny,
    /// `mode_disconnected` while disconnected.
    Disconnected,
    /// `mode_by_type` override for the object type.
    ObjectType,
    /// Control-level cap for the object class.
    ControlLevel,
    /// Deciding rule set's `mode_override`.
    RuleSetOverride,
    /// Deciding rule's `enforcement_override`.
    RuleOverride,
    /// Active override session.
    Session,
    /// Early-boot driver `driver_boot_policy` (#39).
    BootPhase,
    /// Final resolved effective mode.
    Effective,
    /// Effect of the mode on the enforce-mode outcome.
    Applied,
}

/// One step recorded during mode resolution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ModeStep {
    /// Step category.
    pub kind: ModeStepKind,
    /// Whether this step changed or fixed the mode.
    pub applied: bool,
    /// Mode after this step.
    pub mode: Mode,
    /// Human-readable description of what the step evaluated.
    pub detail: String,
}

fn step(kind: ModeStepKind, applied: bool, mode: Mode, detail: impl Into<String>) -> ModeStep {
    ModeStep {
        kind,
        applied,
        mode,
        detail: detail.into(),
    }
}

const fn name(m: Mode) -> &'static str {
    match m {
        Mode::Disabled => "disabled",
        Mode::Monitor => "monitor",
        Mode::Audit => "audit",
        Mode::Learning => "learning",
        Mode::Enforce => "enforce",
    }
}

pub(crate) fn disabled_steps(state: &DeviceState) -> Vec<ModeStep> {
    vec![
        step(
            ModeStepKind::DeviceMode,
            true,
            Mode::Disabled,
            format!("device mode {}", name(state.mode)),
        ),
        step(
            ModeStepKind::Effective,
            true,
            Mode::Disabled,
            "the engine is not consulted",
        ),
    ]
}

pub(crate) fn steps(
    policy: &Policy,
    subject: &Subject<'_>,
    rule: Option<(&RuleSet, &Rule)>,
    state: &DeviceState,
    decision: &Decision,
) -> Vec<ModeStep> {
    let t = subject.object_type;
    let mut out = Vec::new();
    let mut effective = mode::resolve(policy, t, rule, state);
    let boot_audit = decision.unhandled()
        && t == ObjectType::Driver
        && subject.context.device.boot_phase == Some(BootPhase::Early)
        && policy.unknown.driver_boot_policy == DriverBootPolicy::Audit
        && !state.lockdown;
    if state.lockdown {
        out.push(step(
            ModeStepKind::Lockdown,
            true,
            Mode::Enforce,
            "emergency lockdown",
        ));
    } else if rule.is_some_and(|(set, _)| set.mandatory) {
        out.push(step(
            ModeStepKind::DeviceMode,
            false,
            state.mode,
            format!("device mode {}", name(state.mode)),
        ));
        out.push(step(
            ModeStepKind::MandatoryDeny,
            true,
            Mode::Enforce,
            "a mandatory deny enforces in every mode",
        ));
    } else {
        out.push(step(
            ModeStepKind::DeviceMode,
            false,
            state.mode,
            format!("device mode {}", name(state.mode)),
        ));
        let device = mode::device_mode(policy, state);
        if state.connectivity == Connectivity::Disconnected {
            let detail = match policy.mode_options.mode_disconnected {
                Some(m) => format!("disconnected; mode_disconnected {}", name(m)),
                None => "disconnected; no mode_disconnected".to_owned(),
            };
            out.push(step(
                ModeStepKind::Disconnected,
                device != state.mode,
                device,
                detail,
            ));
        }
        let object = mode::object_mode(policy, state, t);
        let by_type = policy.mode_options.mode_by_type.get(&t).copied();
        let level = mode::control_level(policy, t);
        if by_type.is_some() || level != ControlLevel::Enforce {
            let mut detail = Vec::new();
            if let Some(m) = by_type {
                detail.push(format!("mode_by_type {t}: {}", name(m)));
            }
            match level {
                ControlLevel::Enforce => {}
                ControlLevel::Audit => detail.push("control level audit".to_owned()),
                ControlLevel::Off => detail.push("control level off".to_owned()),
            }
            let kind = if by_type.is_some() {
                ModeStepKind::ObjectType
            } else {
                ModeStepKind::ControlLevel
            };
            out.push(step(kind, object != device, object, detail.join("; ")));
        }
        let (mut current, mut always) = (object, false);
        if let Some((set, r)) = rule {
            if let Some(o) = set.mode_override {
                let m = if o == Mode::Disabled {
                    Mode::Monitor
                } else {
                    o
                };
                out.push(step(
                    ModeStepKind::RuleSetOverride,
                    m != current,
                    m,
                    format!("rule set mode_override {}", name(o)),
                ));
                current = m;
            }
            if matches!(r.action, Action::Deny(_)) {
                match r.enforcement_override {
                    EnforcementOverride::Inherit => {}
                    EnforcementOverride::AlwaysEnforce => {
                        always = true;
                        out.push(step(
                            ModeStepKind::RuleOverride,
                            current != Mode::Enforce,
                            Mode::Enforce,
                            "enforcement_override always_enforce",
                        ));
                        current = Mode::Enforce;
                    }
                    EnforcementOverride::NeverEnforce => {
                        let m = mode::capped(current, Mode::Audit);
                        out.push(step(
                            ModeStepKind::RuleOverride,
                            m != current,
                            m,
                            "enforcement_override never_enforce",
                        ));
                        current = m;
                    }
                }
            }
        }
        if let Some(s) = state.session {
            let full = s == SessionKind::FullBypass;
            let kind = if full { "full_bypass" } else { "audit" };
            if always && !full {
                out.push(step(
                    ModeStepKind::Session,
                    false,
                    current,
                    format!("override session {kind}; always_enforce is not relaxed"),
                ));
            } else {
                let m = mode::capped(current, Mode::Audit);
                out.push(step(
                    ModeStepKind::Session,
                    m != current,
                    m,
                    format!("override session {kind}"),
                ));
            }
        }
    }
    if boot_audit {
        let m = mode::capped(effective.mode, Mode::Audit);
        out.push(step(
            ModeStepKind::BootPhase,
            m != effective.mode,
            m,
            "early boot; driver_boot_policy audit",
        ));
        effective.mode = m;
        effective.by_session = false;
    }
    let eff_detail = if effective.by_session {
        "lowered by the override session"
    } else {
        ""
    };
    out.push(step(
        ModeStepKind::Effective,
        true,
        effective.mode,
        eff_detail,
    ));
    out.push(step(
        ModeStepKind::Applied,
        decision.outcome() != decision.would_have_been(),
        decision.mode(),
        applied_detail(decision),
    ));
    out
}

fn applied_detail(d: &Decision) -> &'static str {
    match (d.would_have_been(), d.outcome(), d.reason_code()) {
        (Outcome::PendingUser, Outcome::AllowedAudit, _) => {
            "would have asked the user; runs because the mode does not enforce"
        }
        (Outcome::Blocked, Outcome::AllowedAudit, _) => {
            "would have blocked; runs because the mode does not enforce"
        }
        (Outcome::PendingUser, Outcome::AllowedOverride, _) => {
            "would have asked the user; runs because of the override session"
        }
        (Outcome::Blocked, Outcome::AllowedOverride, _) => {
            "would have blocked; runs because of the override session"
        }
        (Outcome::Blocked, Outcome::Blocked, ReasonCode::MandatoryDeny) => {
            "blocked; a mandatory deny is never relaxed"
        }
        (Outcome::Blocked, Outcome::Blocked, ReasonCode::ImplicitDenyUnknown) => {
            "blocked; no rule allows it, and the mode enforces"
        }
        (Outcome::Blocked, Outcome::Blocked, ReasonCode::RestrictUnavailable) => {
            "blocked; it could not be contained, and the mode enforces"
        }
        (Outcome::PendingUser, Outcome::PendingUser, _) => {
            "waits for the user; no rule decides it, and the mode enforces"
        }
        (Outcome::Blocked, Outcome::Blocked, _) => "blocked; the deciding rule enforces",
        _ => "the outcome is the enforce-mode outcome",
    }
}

/// Returns the `snake_case` source that determined the effective mode for `decision`.
#[must_use]
pub fn mode_source(
    doc: &PolicyDocument,
    object_type: ObjectType,
    decision: Option<&Decision>,
    state: &DeviceState,
    device_mode_explicit: bool,
) -> &'static str {
    let base_source = if device_mode_explicit {
        "device_mode"
    } else {
        "policy_mode"
    };
    let Some(decision) = decision else {
        return base_source;
    };
    if state.lockdown {
        return "lockdown";
    }
    let deciding = decision.matched_rule().and_then(|r| {
        doc.rule_sets
            .iter()
            .find(|set| set.id == r.rule_set_id)
            .and_then(|set| {
                set.rules
                    .iter()
                    .find(|rule| rule.id == r.rule_id)
                    .map(|rule| (set, rule))
            })
    });
    if deciding.is_some_and(|(set, _)| set.mandatory) {
        return "mandatory_deny";
    }
    let policy = &doc.policy;
    if mode::resolve(policy, object_type, deciding, state).by_session {
        return "override_session";
    }
    let device = mode::device_mode(policy, state);
    let object = mode::object_mode(policy, state, object_type);
    let (mut current, mut source) = (object, base_source);
    if state.connectivity == Connectivity::Disconnected && device != state.mode {
        source = "disconnected";
    }
    if object != device {
        if policy.mode_options.mode_by_type.contains_key(&object_type) {
            source = "object_type";
        } else if mode::control_level(policy, object_type) != ControlLevel::Enforce {
            source = "control_level";
        }
    }
    if let Some((set, r)) = deciding {
        if let Some(o) = set.mode_override {
            let m = if o == Mode::Disabled {
                Mode::Monitor
            } else {
                o
            };
            if m != current {
                source = "rule_set_override";
            }
            current = m;
        }
        if matches!(r.action, Action::Deny(_)) {
            match r.enforcement_override {
                EnforcementOverride::AlwaysEnforce if current != Mode::Enforce => {
                    source = "rule_override"
                }
                EnforcementOverride::NeverEnforce
                    if mode::capped(current, Mode::Audit) != current =>
                {
                    source = "rule_override"
                }
                EnforcementOverride::Inherit
                | EnforcementOverride::AlwaysEnforce
                | EnforcementOverride::NeverEnforce => {}
            }
        }
    }
    source
}
