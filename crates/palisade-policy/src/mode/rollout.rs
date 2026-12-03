//! Ring-based rollout playbook and staged transition schedule generator (#69).

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::model::mode::limits::{TIME_BOX_MAX_SECS, TIME_BOX_MIN_SECS};
use crate::model::{Mode, ModeTimeBox, Timestamp};
use crate::trace::readiness::ReadinessReport;

/// Maximum devices allowed in the initial pilot ring (#69: <= 200 devices).
pub const PILOT_MAX_DEVICES: u32 = 200;
/// Minimum days the initial pilot ring must spend in `audit` (#69: 2 weeks).
pub const PILOT_MIN_AUDIT_DAYS: u32 = 14;
/// Default audit duration for subsequent staged rings, in days (2 weeks).
pub const DEFAULT_RING_AUDIT_DAYS: u32 = 14;
/// Default readiness lookback window, in days.
pub const DEFAULT_READINESS_WINDOW_DAYS: u32 = 7;

const SECS_PER_DAY: i64 = 86_400;

/// Stage of a ring in a fleet rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RingStage {
    /// Initial canary ring (<= 200 devices, >= 14 days in Audit).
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

/// Readiness gate thresholds that must pass before a ring advances to [`Mode::Enforce`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessGateCriteria {
    /// Days of recent audit events checked by the readiness report.
    pub window_days: u32,
    /// Maximum would-block events allowed per device for the device to count as ready.
    pub max_would_block_per_device: u64,
    /// Maximum total would-block events across the ring before an explicit `readiness_ack` is required.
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
    /// Whether devices wait for their initial baseline scan (#60) before leaving learning.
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
    /// The canonical four-ring rollout playbook (#69): Pilot, Early Adopters, Broad, Full Fleet.
    #[must_use]
    pub fn standard(name: impl Into<String>, start_at: Timestamp) -> Self {
        Self::with_initial_learning(name, start_at, 0)
    }

    /// Same four-ring playbook as [`Self::standard`], with `learning_days` ahead of each ring's audit phase.
    #[must_use]
    pub fn with_initial_learning(
        name: impl Into<String>,
        start_at: Timestamp,
        learning_days: u32,
    ) -> Self {
        let specs = [
            (
                "Ring 0: Pilot",
                RingStage::Pilot,
                Some(PILOT_MAX_DEVICES),
                None,
                PILOT_MIN_AUDIT_DAYS,
                100,
            ),
            (
                "Ring 1: Early Adopters",
                RingStage::EarlyAdopters,
                None,
                Some(10),
                DEFAULT_RING_AUDIT_DAYS,
                98,
            ),
            (
                "Ring 2: Broad",
                RingStage::Broad,
                None,
                Some(50),
                DEFAULT_RING_AUDIT_DAYS,
                99,
            ),
            (
                "Ring 3: Full Fleet",
                RingStage::Fleet,
                None,
                Some(100),
                DEFAULT_RING_AUDIT_DAYS,
                99,
            ),
        ];
        Self {
            name: name.into(),
            start_at,
            ticket: None,
            rings: specs
                .into_iter()
                .enumerate()
                .map(
                    |(
                        index,
                        (ring_name, stage, max_devices, target_pct, audit_days, min_ready),
                    )| {
                        RolloutRing {
                            index,
                            name: ring_name.to_owned(),
                            stage,
                            max_devices,
                            target_pct,
                            learning_days,
                            audit_days,
                            gate: ReadinessGateCriteria {
                                min_ready_device_pct: min_ready,
                                ..ReadinessGateCriteria::default()
                            },
                            wait_for_baseline: true,
                        }
                    },
                )
                .collect(),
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
    /// The pilot ring's `max_devices` is missing, `0`, or exceeds [`PILOT_MAX_DEVICES`].
    InvalidPilotSize {
        /// The configured device cap, if any.
        max_devices: Option<u32>,
    },
    /// The pilot ring's `audit_days` is shorter than [`PILOT_MIN_AUDIT_DAYS`].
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
    /// Concrete [`ModeTimeBox`] carrying this bounded weaker phase under an `enforce` base policy.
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
    /// When this ring is scheduled to enter `enforce` (subject to its readiness gate).
    pub enforce_at: Timestamp,
    /// Ordered mode transitions for this ring.
    pub transitions: Vec<ScheduledTransition>,
}

/// Result of checking a [`ReadinessReport`] against a ring's [`ReadinessGateCriteria`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateEvaluation {
    /// Whether the ring passed every criterion and may advance to `enforce` without an override.
    pub passed: bool,
    /// Whether advancing anyway requires a `readiness_ack` and nonblank reason.
    pub ack_required: bool,
    /// Percentage of reported devices that met `max_would_block_per_device` (`0..=100`).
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
    /// Validates `template` and generates staggered transition schedules for every ring.
    ///
    /// # Errors
    ///
    /// Returns [`RolloutError`] if pilot size, audit duration, ring percentages, or time-box bounds are invalid.
    pub fn generate(template: &RolloutTemplate) -> Result<Self, RolloutError> {
        if template.name.trim().is_empty() {
            return Err(RolloutError::EmptyName);
        }
        if let Some(t) = &template.ticket
            && (t.trim().is_empty() || t.chars().count() > 128)
        {
            return Err(RolloutError::InvalidTicket);
        }
        let Some(first) = template.rings.first() else {
            return Err(RolloutError::NoRings);
        };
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
            let timed = |from_mode, to_mode, start: i64, days: u32, phase_label: &str| {
                let end = start.saturating_add(i64::from(days).saturating_mul(SECS_PER_DAY));
                let reason =
                    truncate_reason(&format!("{}: {} {phase_label}", template.name, ring.name));
                (
                    end,
                    ScheduledTransition {
                        ring_index: i,
                        ring_name: ring.name.clone(),
                        from_mode,
                        to_mode,
                        starts_at: Timestamp(start),
                        ends_at: Some(Timestamp(end)),
                        requires_readiness_gate: false,
                        gate: None,
                        time_box: Some(ModeTimeBox {
                            mode: to_mode,
                            from: Timestamp(start),
                            until: Timestamp(end),
                            reason,
                            ticket: template.ticket.clone(),
                        }),
                    },
                )
            };

            if ring.learning_days > 0 {
                let (end, tr) = timed(
                    current_mode,
                    Mode::Learning,
                    phase_start,
                    ring.learning_days,
                    "initial learning phase",
                );
                transitions.push(tr);
                phase_start = end;
                current_mode = Mode::Learning;
            }
            let (audit_end, audit_tr) = timed(
                current_mode,
                Mode::Audit,
                phase_start,
                ring.audit_days,
                "audit validation phase",
            );
            transitions.push(audit_tr);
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
            cursor = audit_end;
        }

        Ok(Self {
            name: template.name.clone(),
            start_at: template.start_at,
            ticket: template.ticket.clone(),
            rings: schedules,
        })
    }

    /// Evaluates whether a ring's readiness gate passes given `report` (fails closed on empty telemetry).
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
        let mut out: Vec<_> = self
            .rings
            .iter()
            .flat_map(|r| r.transitions.iter())
            .collect();
        out.sort_by_key(|t| (t.starts_at.0, t.ring_index));
        out
    }

    /// Total planned duration from Ring 0 start until the final ring's scheduled `enforce_at`, in days.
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
    let err = |message: String| Err(RolloutError::InvalidRing { index, message });
    if ring.name.trim().is_empty() {
        return err("ring name must not be empty".to_owned());
    }
    if ring.audit_days == 0 {
        return err("audit_days must be at least 1".to_owned());
    }
    let audit_secs = i64::from(ring.audit_days).saturating_mul(SECS_PER_DAY);
    if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&audit_secs) {
        return err(format!(
            "audit_days ({}) exceeds the 90-day time-box limit",
            ring.audit_days
        ));
    }
    if ring.learning_days > 0 {
        let learning_secs = i64::from(ring.learning_days).saturating_mul(SECS_PER_DAY);
        if !(TIME_BOX_MIN_SECS..=TIME_BOX_MAX_SECS).contains(&learning_secs) {
            return err(format!(
                "learning_days ({}) exceeds the 90-day time-box limit",
                ring.learning_days
            ));
        }
    }
    if let Some(pct) = ring.target_pct {
        if !(1..=100).contains(&pct) {
            return err(format!("target_pct ({pct}) must be in 1..=100"));
        }
        if let Some(prev) = *prev_pct
            && pct < prev
        {
            return err(format!(
                "target_pct ({pct}) must not be smaller than prior ring ({prev})"
            ));
        }
        *prev_pct = Some(pct);
    }
    if ring.gate.window_days == 0 {
        return err("gate.window_days must be at least 1".to_owned());
    }
    if ring.gate.min_ready_device_pct > 100 {
        return err(format!(
            "gate.min_ready_device_pct ({}) must be at most 100",
            ring.gate.min_ready_device_pct
        ));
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

    fn dev(id: &str, events: u64, would_block: u64) -> DeviceReadiness {
        DeviceReadiness {
            device_id: id.to_owned(),
            events,
            would_block,
            ready: would_block == 0,
        }
    }

    fn report(devices: Vec<DeviceReadiness>, would_block_events: u64) -> ReadinessReport {
        let ready_devices = devices.iter().filter(|d| d.ready).count() as u64;
        let devices_affected = devices.iter().filter(|d| d.would_block > 0).count() as u64;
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
                devices_affected,
                days: 7,
                ack_required: would_block_events > 0,
                message: format!("{would_block_events} would-block events"),
            },
        }
    }

    #[test]
    fn standard_template_generates_four_staged_rings_with_pilot_and_readiness_gates() {
        let start = Timestamp(1_700_000_000);
        let plan = RolloutPlan::generate(
            &RolloutTemplate::standard("Q4 Workstation Enforcement", start).with_ticket("CHG-6900"),
        )
        .unwrap();
        assert_eq!(
            (
                plan.rings.len(),
                plan.total_duration_days(),
                plan.all_transitions().len()
            ),
            (4, 56, 8)
        );

        let r0 = &plan.rings[0];
        assert_eq!(
            (r0.ring.stage, r0.ring.max_devices, r0.ring.audit_days),
            (RingStage::Pilot, Some(200), 14)
        );
        assert_eq!(
            (r0.starts_at, r0.enforce_at),
            (start, Timestamp(start.0 + 14 * SECS_PER_DAY))
        );
        assert_eq!(r0.transitions.len(), 2);
        assert_eq!(
            (
                r0.transitions[0].to_mode,
                r0.transitions[0].requires_readiness_gate
            ),
            (Mode::Audit, false)
        );
        assert_eq!(
            r0.transitions[0]
                .time_box
                .as_ref()
                .unwrap()
                .ticket
                .as_deref(),
            Some("CHG-6900")
        );
        assert_eq!(
            (
                r0.transitions[1].to_mode,
                r0.transitions[1].requires_readiness_gate
            ),
            (Mode::Enforce, true)
        );
        for pair in plan.rings.windows(2) {
            assert_eq!(pair[1].starts_at, pair[0].enforce_at);
        }
    }

    #[test]
    fn template_with_initial_learning_generates_learning_then_audit_then_enforce() {
        let start = Timestamp(1_700_000_000);
        let plan = RolloutPlan::generate(&RolloutTemplate::with_initial_learning(
            "Learn First",
            start,
            7,
        ))
        .unwrap();
        assert_eq!(plan.total_duration_days(), 4 * (7 + 14));
        let r0 = &plan.rings[0];
        let modes: Vec<_> = r0.transitions.iter().map(|t| t.to_mode).collect();
        assert_eq!(modes, [Mode::Learning, Mode::Audit, Mode::Enforce]);
        assert_eq!(r0.enforce_at, Timestamp(start.0 + 21 * SECS_PER_DAY));
    }

    #[test]
    fn rejects_pilot_over_200_devices_or_under_14_days_audit() {
        fn check(edit: impl FnOnce(&mut RolloutRing), expected: RolloutError) {
            let mut t = RolloutTemplate::standard("Bad", Timestamp(1_700_000_000));
            edit(&mut t.rings[0]);
            assert_eq!(RolloutPlan::generate(&t), Err(expected));
        }
        check(
            |r| r.max_devices = Some(201),
            RolloutError::InvalidPilotSize {
                max_devices: Some(201),
            },
        );
        check(
            |r| r.audit_days = 13,
            RolloutError::PilotAuditTooShort { audit_days: 13 },
        );
        check(
            |r| r.stage = RingStage::EarlyAdopters,
            RolloutError::FirstRingMustBePilot,
        );
    }

    #[test]
    fn gate_evaluation_passes_clean_ring_and_holds_on_would_blocks_or_empty_telemetry() {
        let ring = &RolloutTemplate::standard("Pilot", Timestamp(1_700_000_000)).rings[0];

        let empty = RolloutPlan::evaluate_gate(ring, &report(vec![], 0));
        assert!(!empty.passed && empty.ack_required);

        let clean =
            RolloutPlan::evaluate_gate(ring, &report(vec![dev("d1", 50, 0), dev("d2", 50, 0)], 0));
        assert!(clean.passed && !clean.ack_required && clean.ready_pct == 100);

        let blocked =
            RolloutPlan::evaluate_gate(ring, &report(vec![dev("d1", 50, 0), dev("d2", 50, 2)], 2));
        assert!(!blocked.passed && blocked.ack_required);
        assert_eq!((blocked.ready_pct, blocked.reasons.len()), (50, 2));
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
                    message: expected.to_owned()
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
        let ring = &RolloutTemplate::standard("Workstations", Timestamp(0)).rings[0];
        let mut obs = report(vec![dev("pilot-1", 20, 0)], 0);

        obs.devices_omitted = 1;
        let incomplete = RolloutPlan::evaluate_gate(ring, &obs);
        assert!(!incomplete.passed && incomplete.ack_required && incomplete.ready_pct == 50);

        obs.devices.push(dev("pilot-2", 12, 0));
        obs.devices_omitted = 0;
        obs.ready_devices = 2;
        obs.gate.ack_required = true;
        obs.gate.message = "insufficient observation days".to_owned();
        let needs_ack = RolloutPlan::evaluate_gate(ring, &obs);
        assert!(!needs_ack.passed && needs_ack.ack_required);
        assert_eq!(needs_ack.reasons, [obs.gate.message.clone()]);

        obs.gate.ack_required = false;
        let ready = RolloutPlan::evaluate_gate(ring, &obs);
        assert!(
            ready.passed
                && !ready.ack_required
                && ready.ready_pct == 100
                && ready.reasons.is_empty()
        );
    }
}
