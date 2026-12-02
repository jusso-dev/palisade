//! Group-level initial learning and baseline scan wait (#69).
//!
//! When a policy sets `mode_options.initial_learning_hours > 0`, a newly
//! enrolled device starts in [`Mode::Learning`] for that duration (measured
//! from its enrolment timestamp in trusted time, ADR 0018) before moving to
//! the group's base mode.
//!
//! If `mode_options.wait_for_baseline` is `true` (the default) and the
//! device's initial baseline inventory scan (#60) has not yet completed when
//! the initial learning window ends, the transition waits: the device stays
//! in `learning` and reports [`InitialLearningState::WaitingForBaseline`] so
//! agent health surfaces `WaitingForBaseline`. Once the initial baseline scan
//! completes, the next tick completes the transition to the group's base mode
//! (or any active [`ModeTimeBox`](crate::model::ModeTimeBox)).
//!
//! **Fail closed (ADR 0018).** Without trusted time (`now == None`), initial
//! learning is never granted on an untrusted clock; the policy's stricter base
//! mode applies until trusted time is established.

use crate::model::{Mode, Policy};

use super::time_box::{self, BoxState};

/// Where a device stands in its group's initial learning phase (#69).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitialLearningState {
    /// `initial_learning_hours` is `0`, or no enrolment timestamp is known.
    Disabled,
    /// The device is inside its initial learning window until `until`
    /// (trusted unix seconds).
    Active {
        /// When the initial learning window ends, in unix seconds.
        until: i64,
    },
    /// The initial learning duration elapsed, `wait_for_baseline` is `true`,
    /// and the initial baseline inventory scan (#60) has not completed yet.
    /// Transition waits and agent health reports `WaitingForBaseline`.
    WaitingForBaseline,
    /// Initial learning finished (and the baseline scan completed when
    /// required); the group's base mode (or active time box) applies.
    Complete,
    /// Initial learning is configured, but the agent holds no trusted time
    /// yet (ADR 0018), so the stricter policy mode applies.
    Untrusted,
}

/// Computes the initial learning state for a device enrolled at `enrolled_at`
/// (unix seconds), at trusted time `now` (unix seconds), given whether the
/// initial baseline scan (#60) has finished (`baseline_complete`).
#[must_use]
pub const fn state(
    policy: &Policy,
    enrolled_at: Option<i64>,
    now: Option<i64>,
    baseline_complete: bool,
) -> InitialLearningState {
    let hours = policy.mode_options.initial_learning_hours;
    if hours == 0 {
        return InitialLearningState::Disabled;
    }
    let Some(enrolled) = enrolled_at else {
        return InitialLearningState::Disabled;
    };
    let Some(t) = now else {
        return InitialLearningState::Untrusted;
    };
    let duration_secs = (hours as i64).saturating_mul(3_600);
    let until = enrolled.saturating_add(duration_secs);
    if t < until {
        return InitialLearningState::Active { until };
    }
    if policy.mode_options.wait_for_baseline && !baseline_complete {
        return InitialLearningState::WaitingForBaseline;
    }
    InitialLearningState::Complete
}

/// Combined base-mode resolution taking both group-level initial learning
/// (#69) and any signed [`ModeTimeBox`](crate::model::ModeTimeBox) into
/// account.
///
/// While initial learning is [`InitialLearningState::Active`] or
/// [`InitialLearningState::WaitingForBaseline`], the device remains in
/// [`Mode::Learning`]. Otherwise, [`time_box::base_mode`] determines the
/// effective base mode.
#[must_use]
pub fn effective_base_mode(
    policy: &Policy,
    enrolled_at: Option<i64>,
    now: Option<i64>,
    baseline_complete: bool,
) -> (Mode, InitialLearningState, BoxState) {
    let initial = state(policy, enrolled_at, now, baseline_complete);
    let (boxed_mode, boxed) = time_box::base_mode(policy, now);
    match initial {
        InitialLearningState::Active { .. } | InitialLearningState::WaitingForBaseline => {
            (Mode::Learning, initial, boxed)
        }
        InitialLearningState::Disabled
        | InitialLearningState::Complete
        | InitialLearningState::Untrusted => (boxed_mode, initial, boxed),
    }
}

/// Seconds from trusted time `now` until the next scheduled base-mode change
/// from either initial learning or a signed time box, or `None` if no timed
/// change is pending or trusted time is unavailable.
#[must_use]
pub fn next_change(
    policy: &Policy,
    enrolled_at: Option<i64>,
    now: Option<i64>,
    baseline_complete: bool,
) -> Option<u64> {
    let t = now?;
    let initial_next = match state(policy, enrolled_at, Some(t), baseline_complete) {
        InitialLearningState::Active { until } => u64::try_from(until.saturating_sub(t)).ok(),
        _ => None,
    };
    let box_next = time_box::next_change(policy, Some(t));
    match (initial_next, box_next) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ModeTimeBox, PolicyDocument, Timestamp};

    fn policy(mode: Mode, initial_learning_hours: u32, wait_for_baseline: bool) -> Policy {
        let json = serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {
                "id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
                "name": "Initial learning",
                "revision": 1,
                "mode": mode,
            },
        });
        let mut p = PolicyDocument::from_json(&json.to_string()).unwrap().policy;
        p.mode_options.initial_learning_hours = initial_learning_hours;
        p.mode_options.wait_for_baseline = wait_for_baseline;
        p
    }

    #[test]
    fn disabled_when_hours_zero_or_unassigned_enrolment() {
        let p0 = policy(Mode::Enforce, 0, true);
        assert_eq!(
            effective_base_mode(&p0, Some(1_000), Some(1_000), false),
            (
                Mode::Enforce,
                InitialLearningState::Disabled,
                BoxState::None
            )
        );
        let p24 = policy(Mode::Enforce, 24, true);
        assert_eq!(
            effective_base_mode(&p24, None, Some(1_000), false),
            (
                Mode::Enforce,
                InitialLearningState::Disabled,
                BoxState::None
            )
        );
    }

    #[test]
    fn active_then_waits_for_baseline_then_transitions() {
        let p = policy(Mode::Enforce, 24, true);
        let enrolled = 10_000;
        let deadline = enrolled + 24 * 3_600;

        // During initial learning window -> Learning.
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(enrolled), false),
            (
                Mode::Learning,
                InitialLearningState::Active { until: deadline },
                BoxState::None
            )
        );
        assert_eq!(
            next_change(&p, Some(enrolled), Some(enrolled), false),
            Some(24 * 3_600)
        );

        // At deadline, baseline not done -> WaitingForBaseline, stays in Learning.
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline), false),
            (
                Mode::Learning,
                InitialLearningState::WaitingForBaseline,
                BoxState::None
            )
        );
        assert_eq!(next_change(&p, Some(enrolled), Some(deadline), false), None);

        // Once baseline completes -> transitions to Enforce.
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline), true),
            (
                Mode::Enforce,
                InitialLearningState::Complete,
                BoxState::None
            )
        );
    }

    #[test]
    fn wait_for_baseline_false_transitions_immediately_at_deadline() {
        let p = policy(Mode::Audit, 2, false);
        let enrolled = 1_000;
        let deadline = enrolled + 7_200;

        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline - 1), false),
            (
                Mode::Learning,
                InitialLearningState::Active { until: deadline },
                BoxState::None
            )
        );
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline), false),
            (Mode::Audit, InitialLearningState::Complete, BoxState::None)
        );
    }

    #[test]
    fn untrusted_time_fails_closed_to_base_mode() {
        let p = policy(Mode::Enforce, 48, true);
        assert_eq!(
            effective_base_mode(&p, Some(1_000), None, false),
            (
                Mode::Enforce,
                InitialLearningState::Untrusted,
                BoxState::None
            )
        );
        assert_eq!(next_change(&p, Some(1_000), None, false), None);
    }

    #[test]
    fn falls_through_to_active_time_box_after_initial_learning_completes() {
        let mut p = policy(Mode::Enforce, 1, true);
        p.mode_options.time_box = Some(ModeTimeBox {
            mode: Mode::Audit,
            from: Timestamp(1_000),
            until: Timestamp(10_000),
            reason: "post-learning audit".to_owned(),
            ticket: None,
        });
        // Initial learning finishes at 4_600; time box is still active until 10_000.
        assert_eq!(
            effective_base_mode(&p, Some(1_000), Some(5_000), true),
            (
                Mode::Audit,
                InitialLearningState::Complete,
                BoxState::Active
            )
        );
        assert_eq!(next_change(&p, Some(1_000), Some(5_000), true), Some(5_000));
    }
}
