//! Group-level initial learning and baseline scan wait (#69).

use crate::model::{Mode, Policy};

use super::time_box::{self, BoxState};

/// Where a device stands in its group's initial learning phase (#69).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitialLearningState {
    /// `initial_learning_hours` is `0`, or no enrolment timestamp is known.
    Disabled,
    /// The device is inside its initial learning window until `until` (trusted unix seconds).
    Active {
        /// When the initial learning window ends, in unix seconds.
        until: i64,
    },
    /// Initial learning elapsed, `wait_for_baseline` is `true`, and the baseline scan (#60) is not done.
    WaitingForBaseline,
    /// Initial learning (and baseline scan when required) finished; the base mode or time box applies.
    Complete,
    /// Initial learning is configured, but trusted time is absent (ADR 0018), so the stricter mode applies.
    Untrusted,
}

/// Computes the initial learning state from `enrolled_at`, trusted `now`, and `baseline_complete`.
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
    let until = enrolled.saturating_add((hours as i64).saturating_mul(3_600));
    if t < until {
        return InitialLearningState::Active { until };
    }
    if policy.mode_options.wait_for_baseline && !baseline_complete {
        return InitialLearningState::WaitingForBaseline;
    }
    InitialLearningState::Complete
}

/// Resolves the effective base mode combining group initial learning (#69) and any signed time box.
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

/// Seconds from trusted `now` until the next scheduled base-mode change, or `None`.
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
    match (initial_next, time_box::next_change(policy, Some(t))) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{InitialLearningState as S, *};
    use crate::model::{ModeTimeBox, PolicyDocument, Timestamp};

    fn policy(mode: Mode, initial_learning_hours: u32, wait_for_baseline: bool) -> Policy {
        let j = serde_json::json!({
            "schema_version": "1.0.0",
            "policy": {"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "name": "Initial learning", "revision": 1, "mode": mode},
        });
        let mut p = PolicyDocument::from_json(&j.to_string()).unwrap().policy;
        p.mode_options.initial_learning_hours = initial_learning_hours;
        p.mode_options.wait_for_baseline = wait_for_baseline;
        p
    }

    #[test]
    fn disabled_when_hours_zero_or_unassigned_enrolment() {
        for (hours, enrolled) in [(0, Some(1_000)), (24, None)] {
            assert_eq!(
                effective_base_mode(
                    &policy(Mode::Enforce, hours, true),
                    enrolled,
                    Some(1_000),
                    false
                ),
                (Mode::Enforce, S::Disabled, BoxState::None)
            );
        }
    }

    #[test]
    fn active_then_waits_for_baseline_then_transitions() {
        let p = policy(Mode::Enforce, 24, true);
        let (enrolled, deadline) = (10_000, 10_000 + 24 * 3_600);
        for (now, done, want, next) in [
            (
                enrolled,
                false,
                (
                    Mode::Learning,
                    S::Active { until: deadline },
                    BoxState::None,
                ),
                Some(24 * 3_600),
            ),
            (
                deadline,
                false,
                (Mode::Learning, S::WaitingForBaseline, BoxState::None),
                None,
            ),
            (
                deadline,
                true,
                (Mode::Enforce, S::Complete, BoxState::None),
                None,
            ),
        ] {
            assert_eq!(
                effective_base_mode(&p, Some(enrolled), Some(now), done),
                want
            );
            assert_eq!(next_change(&p, Some(enrolled), Some(now), done), next);
        }
    }

    #[test]
    fn wait_for_baseline_false_transitions_immediately_at_deadline() {
        let p = policy(Mode::Audit, 2, false);
        let (enrolled, deadline) = (1_000, 1_000 + 7_200);
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline - 1), false),
            (
                Mode::Learning,
                S::Active { until: deadline },
                BoxState::None
            )
        );
        assert_eq!(
            effective_base_mode(&p, Some(enrolled), Some(deadline), false),
            (Mode::Audit, S::Complete, BoxState::None)
        );
    }

    #[test]
    fn untrusted_time_fails_closed_to_base_mode() {
        let p = policy(Mode::Enforce, 48, true);
        assert_eq!(
            effective_base_mode(&p, Some(1_000), None, false),
            (Mode::Enforce, S::Untrusted, BoxState::None)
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
        assert_eq!(
            effective_base_mode(&p, Some(1_000), Some(5_000), true),
            (Mode::Audit, S::Complete, BoxState::Active)
        );
        assert_eq!(next_change(&p, Some(1_000), Some(5_000), true), Some(5_000));
    }
}
