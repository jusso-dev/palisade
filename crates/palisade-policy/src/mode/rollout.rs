//! Ring-based rollout playbook and staged transition schedule generator (#69).
//!
//! Moving a fleet to [`Mode::Enforce`] happens in staged rings with explicit
//! readiness gates ([`ReadinessReport`]):
//!
//! 1. **Ring 0 (Pilot):** at most [`PILOT_MAX_DEVICES`] (200) devices for at
//!    least [`PILOT_MIN_AUDIT_DAYS`] (14 days / 2 weeks) in [`Mode::Audit`],
//!    gated on readiness before entering `enforce`.
//! 2. **Staged rings (e.g. Early Adopters 10%, Broad 50%, Full Fleet 100%):**
//!    each ring runs its own audit window and readiness gate sequentially after
//!    the prior ring reaches `enforce`.
//!
//! Everything here is pure and deterministic: callers supply the start
//! [`Timestamp`]; nothing reads a wall clock.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::model::mode::limits::{TIME_BOX_MAX_SECS, TIME_BOX_MIN_SECS};
use crate::model::{Mode, ModeTimeBox, Timestamp};
use crate::trace::readiness::ReadinessReport;

/// Maximum devices allowed in the initial pilot ring (#69: ≤ 200 devices).
pub const PILOT_MAX_DEVICES: u32 = 200;

/// Minimum days the initial pilot ring must spend in `audit` (#69: 2 weeks).
pub const PILOT_MIN_AUDIT_DAYS: u32 = 14;

/// Default audit duration for subsequent staged rings, in days (2 weeks).
pub const DEFAULT_RING_AUDIT_DAYS: u32 = 14;

/// Default readiness lookback window, in days.
pub const DEFAULT_READINESS_WINDOW_DAYS: u32 = 7;

/// Seconds per day.
const SECS_PER_DAY: i64 = 86_400;

/// Stage of a ring in a fleet rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingStage {
    /// Initial canary ring (≤ 200 devices, ≥ 14 days in Audit).
    Pilot,
    /// Early-adopter ring (e.g. 10% of the fleet).
    EarlyAdopters,
    /// Broad rollout ring (e.g. 50% of the fleet).
    Broad,
    /// Full fleet ring (100% of the fleet).
    Fleet,
    /// Operator-defined custom ring.
    Custom,
}

/// Readiness gate thresholds that must pass before a ring advances to
/// [`Mode::Enforce`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessGateCriteria {
    /// Days of recent audit events checked by the readiness report.
    pub window_days: u32,
    /// Maximum would-block events allowed per device for the device to count
    /// as ready.
    pub max_would_block_per_device: u64,
    /// Maximum total would-block events across the ring before an explicit
    /// `readiness_ack` is required.
    pub max_total_would_block: u64,
    /// Minimum percentage of reported devices that must be ready (`0..=100`).
    pub min_ready_device_pct: u8,
    /// Whether overriding a failed gate requires a `readiness_ack` and reason.
    pub require_ack_on_override: bool,
}

impl Default for ReadinessGateCriteria {
    fn default() -> Self {
        Self {
            window_days: DEFAULT_READINESS_WINDOW_DAYS,
            max_would_block_per_device: 0,
            max_total_would_block: 0,
            min_ready_device_pct: 99,
            require_ack_on_override: true,
        }
    }
}

/// One ring in a [`RolloutTemplate`] / [`RolloutPlan`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutRing {
    /// Zero-based ring order.
    pub index: usize,
    /// Human-readable ring name.
    pub name: String,
    /// Stage classification.
    pub stage: RingStage,
    /// Fixed device cap (required for [`RingStage::Pilot`], at most 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_devices: Option<u32>,
    /// Target fleet percentage (`1..=100`), when sized by percentage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pct: Option<u8>,
    /// Optional initial learning days before entering `audit` (`0` = skip).
    #[serde(default)]
    pub learning_days: u32,
    /// Days spent in `audit` before the readiness gate to `enforce`.
    pub audit_days: u32,
    /// Readiness criteria checked before moving this ring to `enforce`.
    pub gate: ReadinessGateCriteria,
    /// Whether devices wait for their initial baseline scan (#60) before
    /// leaving learning.
    pub wait_for_baseline: bool,
}

/// Input specification for generating a [`RolloutPlan`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutTemplate {
    /// Name of the rollout plan.
    pub name: String,
    /// When Ring 0 begins (trusted unix seconds).
    pub start_at: Timestamp,
    /// Optional change or ticket reference carried into generated time boxes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Ordered rollout rings, starting with a [`RingStage::Pilot`] ring.
    pub rings: Vec<RolloutRing>,
}

impl RolloutTemplate {
    /// The canonical M1 ring-based rollout playbook (#69):
    /// - Ring 0: Pilot (≤ 200 devices, 14 days in Audit, 100% ready gate)
    /// - Ring 1: Early Adopters (10% of fleet, 14 days in Audit, 98% ready gate)
    /// - Ring 2: Broad (50% of fleet, 14 days in Audit, 99% ready gate)
    /// - Ring 3: Full Fleet (100% of fleet, 14 days in Audit, 99% ready gate)
    #[must_use]
    pub fn standard(name: impl Into<String>, start_at: Timestamp) -> Self {
        Self::with_initial_learning(name, start_at, 0)
    }

    /// Same four-ring playbook as [`Self::standard`], with `learning_days` of
    /// initial learning ahead of each ring's audit phase.
    #[must_use]
    pub fn with_initial_learning(
        name: impl Into<String>,
        start_at: Timestamp,
        learning_days: u32,
    ) -> Self {
        Self {
            name: name.into(),
            start_at,
            ticket: None,
            rings: vec![
                RolloutRing {
                    index: 0,
                    name: "Ring 0: Pilot".to_owned(),
                    stage: RingStage::Pilot,
                    max_devices: Some(PILOT_MAX_DEVICES),
                    target_pct: None,
                    learning_days,
                    audit_days: PILOT_MIN_AUDIT_DAYS,
                    gate: ReadinessGateCriteria {
                        min_ready_device_pct: 100,
                        ..ReadinessGateCriteria::default()
                    },
                    wait_for_baseline: true,
                },
                RolloutRing {
                    index: 1,
                    name: "Ring 1: Early Adopters".to_owned(),
                    stage: RingStage::EarlyAdopters,
                    max_devices: None,
                    target_pct: Some(10),
                    learning_days,
                    audit_days: DEFAULT_RING_AUDIT_DAYS,
                    gate: ReadinessGateCriteria {
                        min_ready_device_pct: 98,
                        ..ReadinessGateCriteria::default()
                    },
                    wait_for_baseline: true,
                },
                RolloutRing {
                    index: 2,
                    name: "Ring 2: Broad".to_owned(),
                    stage: RingStage::Broad,
                    max_devices: None,
                    target_pct: Some(50),
                    learning_days,
                    audit_days: DEFAULT_RING_AUDIT_DAYS,
                    gate: ReadinessGateCriteria {
                        min_ready_device_pct: 99,
                        ..ReadinessGateCriteria::default()
                    },
                    wait_for_baseline: true,
                },
                RolloutRing {
                    index: 3,
                    name: "Ring 3: Full Fleet".to_owned(),
                    stage: RingStage::Fleet,
                    max_devices: None,
                    target_pct: Some(100),
                    learning_days,
                    audit_days: DEFAULT_RING_AUDIT_DAYS,
                    gate: ReadinessGateCriteria {
                        min_ready_device_pct: 99,
                        ..ReadinessGateCriteria::default()
                    },
                    wait_for_baseline: true,
                },
            ],
        }
    }

    /// Attaches a change or ticket reference to the template.
    #[must_use]
    pub fn with_ticket(mut self, ticket: impl Into<String>) -> Self {
        self.ticket = Some(ticket.into());
        self
    }
}

/// Why a [`RolloutTemplate`] could not be turned into a [`RolloutPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RolloutError {
    /// The template name is blank.
    EmptyName,
    /// The template defines no rings.
    NoRings,
    /// The first ring must be a [`RingStage::Pilot`] ring.
    FirstRingMustBePilot,
    /// The pilot ring's `max_devices` is missing, `0`, or exceeds
    /// [`PILOT_MAX_DEVICES`] (200).
    InvalidPilotSize {
        /// The configured device cap, if any.
        max_devices: Option<u32>,
    },
    /// The pilot ring's `audit_days` is shorter than
    /// [`PILOT_MIN_AUDIT_DAYS`] (14 days / 2 weeks).
    PilotAuditTooShort {
        /// The configured audit days.
        audit_days: u32,
    },
    /// A ring has an invalid phase duration, percentage, or gate setting.
    InvalidRing {
        /// The ring's index.
        index: usize,
        /// What is wrong.
        message: String,
    },
    /// The optional ticket reference is empty or longer than 128 characters.
    InvalidTicket,
}

impl fmt::Display for RolloutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("rollout plan name must not be empty"),
            Self::NoRings => f.write_str("rollout plan must define at least one ring"),
            Self::FirstRingMustBePilot => {
                f.write_str("the first ring of a rollout plan must be a pilot ring")
            }
            Self::InvalidPilotSize { max_devices } => write!(
                f,
                "pilot ring max_devices ({max_devices:?}) must be between 1 and {PILOT_MAX_DEVICES}"
            ),
            Self::PilotAuditTooShort { audit_days } => write!(
                f,
                "pilot ring audit_days ({audit_days}) must be at least {PILOT_MIN_AUDIT_DAYS} days (2 weeks)"
            ),
            Self::InvalidRing { index, message } => write!(f, "ring {index}: {message}"),
            Self::InvalidTicket => {
                f.write_str("ticket reference must be 1 to 128 non-blank characters")
            }
        }
    }
}

impl std::error::Error for RolloutError {}

/// One scheduled mode phase or transition for a rollout ring.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScheduledTransition {
    /// Ring index.
    pub ring_index: usize,
    /// Ring display name.
    pub ring_name: String,
    /// Mode before this transition.
    pub from_mode: Mode,
    /// Target mode of this transition.
    pub to_mode: Mode,
    /// When this transition takes effect (trusted unix seconds).
    pub starts_at: Timestamp,
    /// When this bounded phase ends, or `None` for terminal `enforce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<Timestamp>,
    /// Whether advancing into `to_mode` requires passing the readiness gate.
    pub requires_readiness_gate: bool,
    /// The readiness gate criteria for this transition, when gated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<ReadinessGateCriteria>,
    /// Concrete [`ModeTimeBox`] carrying this bounded weaker phase under an
    /// `enforce` base policy, when `to_mode` is `learning` or `audit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_box: Option<ModeTimeBox>,
}

/// Generated schedule for one ring.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RingSchedule {
    /// Ring specification.
    pub ring: RolloutRing,
    /// When this ring starts its first phase.
    pub starts_at: Timestamp,
    /// When this ring is scheduled to enter `enforce` (subject to its
    /// readiness gate).
    pub enforce_at: Timestamp,
    /// Ordered mode transitions for this ring.
    pub transitions: Vec<ScheduledTransition>,
}

/// Result of checking a [`ReadinessReport`] against a ring's
/// [`ReadinessGateCriteria`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateEvaluation {
    /// Whether the ring passed every criterion and may advance to `enforce`
    /// without an override.
    pub passed: bool,
    /// Whether advancing anyway requires a `readiness_ack` and nonblank reason.
    pub ack_required: bool,
    /// Percentage of reported devices that met `max_would_block_per_device`
    /// (`0..=100`).
    pub ready_pct: u8,
    /// Human-readable reasons why the gate did not pass; empty when `passed`.
    pub reasons: Vec<String>,
}

/// A validated, staged ring-based rollout plan with generated schedules (#69).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RolloutPlan {
    /// Plan name.
    pub name: String,
    /// When Ring 0 begins.
    pub start_at: Timestamp,
    /// Optional change or ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Generated per-ring schedules, in rollout order.
    pub rings: Vec<RingSchedule>,
}

impl RolloutPlan {
    /// Validates `template` and generates staggered transition schedules for
    /// every ring.
    ///
    /// # Errors
    ///
    /// Returns [`RolloutError`] if the template violates pilot size (≤ 200),
    /// pilot audit duration (≥ 14 days), monotonic ring percentages, or time
    /// box duration bounds.
    pub fn generate(template: &RolloutTemplate) -> Result<Self, RolloutError> {
        if template.name.trim().is_empty() {
            return Err(RolloutError::EmptyName);
        }
        if let Some(t) = &template.ticket
            && (t.trim().is_empty() || t.chars().count() > 128)
        {
            return Err(RolloutError::InvalidTicket);
        }
        if template.rings.is_empty() {
            return Err(RolloutError::NoRings);
        }
        let first = &template.rings[0];
        if first.stage != RingStage::Pilot {
            return Err(RolloutError::FirstRingMustBePilot);
        }
        if !first
            .max_devices
            .is_some_and(|n| (1..=PILOT_MAX_DEVICES).contains(&n))
        {
            return Err(RolloutError::InvalidPilotSize {
                max_devices: first.max_devices,
            });
        }
        if first.audit_days < PILOT_MIN_AUDIT_DAYS {
            return Err(RolloutError::PilotAuditTooShort {
                audit_days: first.audit_days,
            });
        }

        let mut schedules = Vec::with_capacity(template.rings.len());
        let mut cursor = template.start_at.0;
        let mut prev_pct: Option<u8> = None;

        for (i, ring) in template.rings.iter().enumerate() {
            validate_ring(i, ring, &mut prev_pct)?;
            let ring_start = cursor;
            let mut transitions = Vec::new();
            let mut phase_start = ring_start;
            let mut current_mode = Mode::Monitor;

            if ring.learning_days > 0 {
                let learning_secs = i64::from(ring.learning_days).saturating_mul(SECS_PER_DAY);
                let learning_end = phase_start.saturating_add(learning_secs);
                let reason = format!("{}: {} initial learning phase", template.name, ring.name);
                transitions.push(ScheduledTransition {
                    ring_index: i,
                    ring_name: ring.name.clone(),
                    from_mode: current_mode,
                    to_mode: Mode::Learning,
                    starts_at: Timestamp(phase_start),
                    ends_at: Some(Timestamp(learning_end)),
                    requires_readiness_gate: false,
                    gate: None,
                    time_box: Some(ModeTimeBox {
                        mode: Mode::Learning,
                        from: Timestamp(phase_start),
                        until: Timestamp(learning_end),
                        reason: truncate_reason(&reason),
                        ticket: template.ticket.clone(),
                    }),
                });
                phase_start = learning_end;
                current_mode = Mode::Learning;
            }

            let audit_secs = i64::from(ring.audit_days).saturating_mul(SECS_PER_DAY);
            let audit_end = phase_start.saturating_add(audit_secs);
            let audit_reason = format!("{}: {} audit validation phase", template.name, ring.name);
            transitions.push(ScheduledTransition {
                ring_index: i,
                ring_name: ring.name.clone(),
                from_mode: current_mode,
                to_mode: Mode::Audit,
                starts_at: Timestamp(phase_start),
                ends_at: Some(Timestamp(audit_end)),
                requires_readiness_gate: false,
                gate: None,
                time_box: Some(ModeTimeBox {
                    mode: Mode::Audit,
                    from: Timestamp(phase_start),
                    until: Timestamp(audit_end),
                    reason: truncate_reason(&audit_reason),
                    ticket: template.ticket.clone(),
                }),
            });

            transitions.push(ScheduledTransition {
                ring_index: i,
                ring_name: ring.name.clone(),
                from_mode: Mode::Audit,
                to_mode: Mode::Enforce,
                starts_at: Timestamp(audit_end),
                ends_at: None,
                requires_readiness_gate: true,
                gate: Some(ring.gate),
                time_box: None,
            });

            let mut normalized = ring.clone();
            normalized.index = i;
            schedules.push(RingSchedule {
                ring: normalized,
                starts_at: Timestamp(ring_start),
                enforce_at: Timestamp(audit_end),
                transitions,
            });
            // Next ring starts after this ring reaches its enforce gate.
            cursor = audit_end;
        }

        Ok(Self {
            name: template.name.clone(),
            start_at: template.start_at,
            ticket: template.ticket.clone(),
            rings: schedules,
        })
    }

    /// Evaluates whether a ring's readiness gate passes given `report`.
    ///
    /// Fails closed when no devices have reported yet, when total would-block
    /// events exceed [`ReadinessGateCriteria::max_total_would_block`], or when
    /// fewer than [`ReadinessGateCriteria::min_ready_device_pct`] percent of
    /// devices are ready.
    #[must_use]
    pub fn evaluate_gate(ring: &RolloutRing, report: &ReadinessReport) -> GateEvaluation {
        let mut reasons = Vec::new();
        let total_devices = (report.devices.len() as u64).saturating_add(report.devices_omitted);
        if total_devices == 0 {
            reasons.push("no devices reported audit telemetry in the readiness window".to_owned());
            return GateEvaluation {
                passed: false,
                ack_required: ring.gate.require_ack_on_override,
                ready_pct: 0,
                reasons,
            };
        }

        let ready_count = report
            .devices
            .iter()
            .filter(|d| d.would_block <= ring.gate.max_would_block_per_device)
            .count() as u64;
        // Integer floor percentage so 98.9% never rounds up to 99%.
        let ready_pct_u64 = ready_count
            .saturating_mul(100)
            .checked_div(total_devices)
            .unwrap_or(0);
        let ready_pct = u8::try_from(ready_pct_u64.min(100)).unwrap_or(100);

        if report.gate.would_block_events > ring.gate.max_total_would_block {
            reasons.push(format!(
                "{} would-block events exceeds threshold {}",
                report.gate.would_block_events, ring.gate.max_total_would_block
            ));
        }
        if ready_pct < ring.gate.min_ready_device_pct {
            reasons.push(format!(
                "{ready_pct}% of devices ready is below required {}%",
                ring.gate.min_ready_device_pct
            ));
        }
        if report.gate.ack_required && reasons.is_empty() {
            reasons.push(report.gate.message.clone());
        }

        let passed = reasons.is_empty();
        GateEvaluation {
            passed,
            ack_required: !passed && ring.gate.require_ack_on_override,
            ready_pct,
            reasons,
        }
    }

    /// All scheduled transitions across every ring, in chronological order.
    #[must_use]
    pub fn all_transitions(&self) -> Vec<&ScheduledTransition> {
        let mut out: Vec<&ScheduledTransition> = self
            .rings
            .iter()
            .flat_map(|r| r.transitions.iter())
            .collect();
        out.sort_by_key(|t| (t.starts_at.0, t.ring_index));
        out
    }

    /// Total planned duration from Ring 0 start until the final ring's
    /// scheduled `enforce_at`, in days.
    #[must_use]
    pub fn total_duration_days(&self) -> u32 {
        self.rings.iter().fold(0u32, |acc, r| {
            acc.saturating_add(r.ring.learning_days)
                .saturating_add(r.ring.audit_days)
        })
    }
}

fn validate_ring(
    index: usize,
    ring: &RolloutRing,
    prev_pct: &mut Option<u8>,
) -> Result<(), RolloutError> {
    if ring.name.trim().is_empty() {
        return Err(RolloutError::InvalidRing {
            index,
            message: "ring name must not be empty".to_owned(),
        });
    }
    if ring.audit_days == 0 {
        return Err(RolloutError::InvalidRing {
            index,
            message: "audit_days must be at least 1".to_owned(),
        });
    }
    let audit_secs = i64::from(ring.audit_days).saturating_mul(SECS_PER_DAY);
    if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&audit_secs) {
        return Err(RolloutError::InvalidRing {
            index,
            message: format!(
                "audit_days ({}) exceeds the 90-day time-box limit",
                ring.audit_days
            ),
        });
    }
    if ring.learning_days > 0 {
        let learning_secs = i64::from(ring.learning_days).saturating_mul(SECS_PER_DAY);
        if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&learning_secs) {
            return Err(RolloutError::InvalidRing {
                index,
                message: format!(
                    "learning_days ({}) exceeds the 90-day time-box limit",
                    ring.learning_days
                ),
            });
        }
    }
    if let Some(pct) = ring.target_pct {
        if !(1..=100).contains(&pct) {
            return Err(RolloutError::InvalidRing {
                index,
                message: format!("target_pct ({pct}) must be in 1..=100"),
            });
        }
        if let Some(prev) = *prev_pct
            && pct < prev
        {
            return Err(RolloutError::InvalidRing {
                index,
                message: format!("target_pct ({pct}) must not be smaller than prior ring ({prev})"),
            });
        }
        *prev_pct = Some(pct);
    }
    if ring.gate.window_days == 0 {
        return Err(RolloutError::InvalidRing {
            index,
            message: "gate.window_days must be at least 1".to_owned(),
        });
    }
    if ring.gate.min_ready_device_pct > 100 {
        return Err(RolloutError::InvalidRing {
            index,
            message: format!(
                "gate.min_ready_device_pct ({}) must be at most 100",
                ring.gate.min_ready_device_pct
            ),
        });
    }
    Ok(())
}

fn truncate_reason(s: &str) -> String {
    s.chars().take(1024).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::readiness::{DeviceReadiness, ReadinessGate};

    fn report(devices: Vec<DeviceReadiness>, would_block_events: u64) -> ReadinessReport {
        let ready_devices = devices.iter().filter(|d| d.ready).count() as u64;
        let affected = devices.iter().filter(|d| d.would_block > 0).count() as u64;
        ReadinessReport {
            window: (0, 7 * SECS_PER_DAY),
            events: 100,
            events_outside_window: 0,
            devices,
            devices_omitted: 0,
            ready_devices,
            top_objects: Vec::new(),
            gate: ReadinessGate {
                would_block_events,
                devices_affected: affected,
                days: 7,
                ack_required: would_block_events > 0,
                message: format!("{would_block_events} would-block events"),
            },
        }
    }

    #[test]
    fn standard_template_generates_four_staged_rings_with_pilot_and_readiness_gates() {
        let start = Timestamp(1_700_000_000);
        let template =
            RolloutTemplate::standard("Q4 Workstation Enforcement", start).with_ticket("CHG-6900");
        let plan = RolloutPlan::generate(&template).unwrap();

        assert_eq!(plan.rings.len(), 4);
        assert_eq!(plan.total_duration_days(), 56);

        // Ring 0: Pilot <= 200 devices, 14 days in Audit.
        let r0 = &plan.rings[0];
        assert_eq!(r0.ring.stage, RingStage::Pilot);
        assert_eq!(r0.ring.max_devices, Some(200));
        assert_eq!(r0.ring.audit_days, 14);
        assert_eq!(r0.starts_at, start);
        assert_eq!(r0.enforce_at, Timestamp(start.0 + 14 * SECS_PER_DAY));
        assert_eq!(r0.transitions.len(), 2);
        assert_eq!(r0.transitions[0].to_mode, Mode::Audit);
        assert!(!r0.transitions[0].requires_readiness_gate);
        assert_eq!(
            r0.transitions[0]
                .time_box
                .as_ref()
                .unwrap()
                .ticket
                .as_deref(),
            Some("CHG-6900")
        );
        assert_eq!(r0.transitions[1].to_mode, Mode::Enforce);
        assert!(r0.transitions[1].requires_readiness_gate);

        // Rings are strictly sequential: each starts when the prior reaches enforce.
        for pair in plan.rings.windows(2) {
            assert_eq!(pair[1].starts_at, pair[0].enforce_at);
        }
        assert_eq!(plan.all_transitions().len(), 8);
    }

    #[test]
    fn template_with_initial_learning_generates_learning_then_audit_then_enforce() {
        let start = Timestamp(1_700_000_000);
        let template = RolloutTemplate::with_initial_learning("Learn First", start, 7);
        let plan = RolloutPlan::generate(&template).unwrap();

        assert_eq!(plan.total_duration_days(), 4 * (7 + 14));
        let r0 = &plan.rings[0];
        assert_eq!(r0.transitions.len(), 3);
        assert_eq!(r0.transitions[0].to_mode, Mode::Learning);
        assert_eq!(r0.transitions[1].to_mode, Mode::Audit);
        assert_eq!(r0.transitions[2].to_mode, Mode::Enforce);
        assert_eq!(r0.enforce_at, Timestamp(start.0 + 21 * SECS_PER_DAY));
    }

    #[test]
    fn rejects_pilot_over_200_devices_or_under_14_days_audit() {
        let start = Timestamp(1_700_000_000);
        let mut over = RolloutTemplate::standard("Too big", start);
        over.rings[0].max_devices = Some(201);
        assert_eq!(
            RolloutPlan::generate(&over),
            Err(RolloutError::InvalidPilotSize {
                max_devices: Some(201)
            })
        );

        let mut short = RolloutTemplate::standard("Too short", start);
        short.rings[0].audit_days = 13;
        assert_eq!(
            RolloutPlan::generate(&short),
            Err(RolloutError::PilotAuditTooShort { audit_days: 13 })
        );

        let mut no_pilot = RolloutTemplate::standard("No pilot", start);
        no_pilot.rings[0].stage = RingStage::EarlyAdopters;
        assert_eq!(
            RolloutPlan::generate(&no_pilot),
            Err(RolloutError::FirstRingMustBePilot)
        );
    }

    #[test]
    fn gate_evaluation_passes_clean_ring_and_holds_on_would_blocks_or_empty_telemetry() {
        let template = RolloutTemplate::standard("Pilot", Timestamp(1_700_000_000));
        let ring = &template.rings[0];

        // No devices reported -> fail closed.
        let empty = RolloutPlan::evaluate_gate(ring, &report(vec![], 0));
        assert!(!empty.passed);
        assert!(empty.ack_required);

        // All ready, zero would-blocks -> pass.
        let clean = RolloutPlan::evaluate_gate(
            ring,
            &report(
                vec![
                    DeviceReadiness {
                        device_id: "d1".to_owned(),
                        events: 50,
                        would_block: 0,
                        ready: true,
                    },
                    DeviceReadiness {
                        device_id: "d2".to_owned(),
                        events: 50,
                        would_block: 0,
                        ready: true,
                    },
                ],
                0,
            ),
        );
        assert!(clean.passed);
        assert!(!clean.ack_required);
        assert_eq!(clean.ready_pct, 100);

        // One device with a would-block -> fails pilot gate and requires ack.
        let blocked = RolloutPlan::evaluate_gate(
            ring,
            &report(
                vec![
                    DeviceReadiness {
                        device_id: "d1".to_owned(),
                        events: 50,
                        would_block: 0,
                        ready: true,
                    },
                    DeviceReadiness {
                        device_id: "d2".to_owned(),
                        events: 50,
                        would_block: 2,
                        ready: false,
                    },
                ],
                2,
            ),
        );
        assert!(!blocked.passed);
        assert!(blocked.ack_required);
        assert_eq!(blocked.ready_pct, 50);
        assert_eq!(blocked.reasons.len(), 2);
    }

    #[test]
    fn invalid_broad_ring_identifies_the_ring_and_offending_setting() {
        fn check(edit: impl FnOnce(&mut RolloutRing), expected: &str) {
            let mut template = RolloutTemplate::standard("Workstations", Timestamp(0));
            edit(&mut template.rings[2]);
            let error = RolloutPlan::generate(&template).unwrap_err();
            assert_eq!(
                error,
                RolloutError::InvalidRing {
                    index: 2,
                    message: expected.to_owned(),
                }
            );
            assert_eq!(error.to_string(), format!("ring 2: {expected}"));
        }

        check(|r| r.name.clear(), "ring name must not be empty");
        check(|r| r.audit_days = 0, "audit_days must be at least 1");
        check(
            |r| r.audit_days = 91,
            "audit_days (91) exceeds the 90-day time-box limit",
        );
        check(
            |r| r.learning_days = 91,
            "learning_days (91) exceeds the 90-day time-box limit",
        );
        check(
            |r| r.target_pct = Some(101),
            "target_pct (101) must be in 1..=100",
        );
        check(
            |r| r.target_pct = Some(9),
            "target_pct (9) must not be smaller than prior ring (10)",
        );
        check(
            |r| r.gate.window_days = 0,
            "gate.window_days must be at least 1",
        );
        check(
            |r| r.gate.min_ready_device_pct = 101,
            "gate.min_ready_device_pct (101) must be at most 100",
        );
    }

    #[test]
    fn plan_identifies_invalid_ticket_and_missing_name_or_rings() {
        let mut template = RolloutTemplate::standard("Workstations", Timestamp(0));
        for ticket in ["  ".to_owned(), "é".repeat(129)] {
            template.ticket = Some(ticket);
            assert_eq!(
                RolloutPlan::generate(&template),
                Err(RolloutError::InvalidTicket)
            );
        }
        template.ticket = Some("é".repeat(128));
        assert!(RolloutPlan::generate(&template).is_ok());

        template.name = "   ".to_owned();
        assert_eq!(
            RolloutPlan::generate(&template),
            Err(RolloutError::EmptyName)
        );
        template.name = "Workstations".to_owned();
        template.rings.clear();
        assert_eq!(RolloutPlan::generate(&template), Err(RolloutError::NoRings));
    }

    #[test]
    fn readiness_holds_for_omitted_devices_and_recovers_after_the_next_complete_report() {
        let template = RolloutTemplate::standard("Workstations", Timestamp(0));
        let ring = &template.rings[0];
        let mut observation = report(
            vec![DeviceReadiness {
                device_id: "pilot-1".to_owned(),
                events: 20,
                would_block: 0,
                ready: true,
            }],
            0,
        );

        observation.devices_omitted = 1;
        let incomplete = RolloutPlan::evaluate_gate(ring, &observation);
        assert!(!incomplete.passed);
        assert!(incomplete.ack_required);
        assert_eq!(incomplete.ready_pct, 50);

        observation.devices.push(DeviceReadiness {
            device_id: "pilot-2".to_owned(),
            events: 12,
            would_block: 0,
            ready: true,
        });
        observation.devices_omitted = 0;
        observation.ready_devices = 2;
        observation.gate.ack_required = true;
        observation.gate.message = "insufficient observation days".to_owned();
        let needs_ack = RolloutPlan::evaluate_gate(ring, &observation);
        assert!(!needs_ack.passed);
        assert!(needs_ack.ack_required);
        assert_eq!(needs_ack.reasons, [observation.gate.message.clone()]);

        observation.gate.ack_required = false;
        let ready = RolloutPlan::evaluate_gate(ring, &observation);
        assert!(ready.passed);
        assert!(!ready.ack_required);
        assert_eq!(ready.ready_pct, 100);
        assert!(ready.reasons.is_empty());
    }
}
